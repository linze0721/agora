package main

// serve：节点守护进程的组装与运行。唯一的多模块接线点。

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"connectrpc.com/connect"
	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/gen/agora/v1/agorav1connect"
	"github.com/linze0721/agora/internal/admin"
	"github.com/linze0721/agora/internal/audit"
	"github.com/linze0721/agora/internal/blob"
	"github.com/linze0721/agora/internal/config"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/grants"
	"github.com/linze0721/agora/internal/identity"
	"github.com/linze0721/agora/internal/mbx"
	"github.com/linze0721/agora/internal/mcp"
	"github.com/linze0721/agora/internal/mdns"
	"github.com/linze0721/agora/internal/peerctx"
	"github.com/linze0721/agora/internal/relay"
	"github.com/linze0721/agora/internal/store"
	"github.com/linze0721/agora/internal/sync"
	"github.com/linze0721/agora/internal/transport"
	"github.com/linze0721/agora/internal/trust"
	"go.etcd.io/bbolt"
)

const version = "0.1.0"

type node struct {
	cfg   *config.Config
	db    *store.DB
	id    *identity.Identity
	box   *mbx.Box
	peers *identity.PeerStore
}

func loadNode(cfgPath string) (*node, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, err
	}
	if err := ensureDir(cfg.DataDir); err != nil {
		return nil, err
	}
	db, err := store.Open(cfg.DataDir + "/agora.db")
	if err != nil {
		return nil, err
	}
	id, err := loadNodeIdentity(cfg, db)
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("identity: %w", err)
	}
	return &node{cfg: cfg, db: db, id: id, box: mbx.New(db), peers: identity.NewPeerStore(db)}, nil
}

// identityPath 是节点身份文件（CONTROLPLANE §1），无锁，serve 在线时 CLI 也能读。
func identityPath(cfg *config.Config) string {
	return filepath.Join(cfg.DataDir, "identity.json")
}

// loadNodeIdentity 加载文件身份。文件不存在时一次性从 db 迁移：db 里已有身份则导出它，
// 没有则 db 版生成后导出，db 与文件始终是同一份身份。
func loadNodeIdentity(cfg *config.Config, db *store.DB) (*identity.Identity, error) {
	path := identityPath(cfg)
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		legacy, err := identity.LoadOrCreate(db, "")
		if err != nil {
			return nil, err
		}
		if err := legacy.ExportToFile(path); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
	}
	return identity.LoadOrCreateFile(path, cfg.DisplayName)
}

// loadCLIIdentity 只读身份文件与配置，不开 db，节点在线时也可用。
func loadCLIIdentity(cfgPath string) (*identity.Identity, *config.Config, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, nil, err
	}
	id, err := identity.LoadFile(identityPath(cfg))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, fmt.Errorf("本机身份文件不存在；请先运行一次 agora serve: %w", err)
	}
	if err != nil {
		return nil, nil, err
	}
	return id, cfg, nil
}

// ensureCLIToken 确保 agent `cli` 有 token，并把它原子写到 cliTokenPath（0600，纯 token）。
func ensureCLIToken(cfg *config.Config, tokens *mcp.TokenStore) error {
	token, ok := tokens.TokenFor("cli")
	if !ok {
		var err error
		if token, err = tokens.Add("cli"); err != nil {
			return err
		}
	}
	path := cliTokenPath(cfg)
	file, err := os.CreateTemp(filepath.Dir(path), ".cli-token-*") // CreateTemp 以 0600 创建
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.WriteString(token)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func ensureDir(dir string) error {
	return os.MkdirAll(dir, 0o700)
}

func serve(ctx context.Context, cfgPath string) error {
	n, err := loadNode(cfgPath)
	if err != nil {
		return err
	}
	defer n.db.Close()
	log := slog.With("node", n.id.NodeID()[:8])

	// ---- 基础模块 ----
	blobs := blob.New(n.db)
	outbox := sync.NewOutbox(n.db, n.id, blobs)
	grantChecker := grants.New(n.db, n.id)
	auditLog, err := audit.New(n.db, n.id)
	if err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	witness := audit.NewWitness(n.db)

	// topics：读 bbolt BucketTopics（mcp 层也写这里）
	topicsFn := func() []string { return listTopics(n.db) }

	// ---- 传输层 ----
	mux := http.NewServeMux()
	verify := identity.Verifier(n.peers)

	dialer := transport.NewDialer(n.id, n.peers, verify)
	defer dialer.Shutdown()

	tunnelMgr := relay.NewTunnelManager(dialer)
	relayHandler := relay.NewHandlerWithBlobs(grantChecker, auditLog, blobs)

	// connect RPC handlers
	syncSrv := sync.NewServer(outbox, n.box, n.db, topicsFn, n.id, peerctx.PeerNode)
	adminSrv := admin.NewServer(grantChecker, blobs, auditLog, witness, n.id, topicsFn, outbox.High, version)

	syncPath, syncH := agorav1connect.NewSyncServiceHandler(syncSrv)
	relayPath, relayH := agorav1connect.NewRelayServiceHandler(relayHandler)
	adminPath, adminH := agorav1connect.NewAdminServiceHandler(adminSrv)
	mux.Handle(syncPath, syncH)
	mux.Handle(relayPath, relayH)
	mux.Handle(adminPath, adminH)
	mux.Handle(agorav1connect.NewTrustServiceHandler(trust.NewServer(n.id, n.peers, n.db)))

	// QUIC 裸隧道回调：从 conn 提取认证身份，塞 ctx 后交给 relay
	onTunnel := func(conn net.Conn, meta transport.TunnelMeta) {
		peer := transport.TunnelPeer(conn)
		ctx := peerctx.WithPeerNode(context.Background(), peer)
		relayHandler.AcceptTunnel(ctx, conn, relay.TunnelMeta{
			GrantID:    meta.GrantID,
			TargetHost: meta.TargetHost,
			TargetPort: meta.TargetPort,
		})
	}

	udpAddr := fmt.Sprintf(":%d", n.cfg.RPCPort)
	tcpAddr := fmt.Sprintf(":%d", n.cfg.RPCPort)
	tr, err := transport.New(transport.Config{
		UDPAddr:  udpAddr,
		TCPAddr:  tcpAddr,
		ID:       n.id,
		Verify:   verify,
		Mux:      mux,
		OnTunnel: onTunnel,
	})
	if err != nil {
		return fmt.Errorf("transport: %w", err)
	}
	defer tr.Close()
	log.Info("transport up", "udp", tr.UDPAddr(), "tcp", tr.TCPAddr())

	// ---- 发现 ----
	disc := mdns.New(n.id, n.peers, n.cfg.RPCPort)
	for _, s := range n.cfg.Seeds {
		if err := disc.AddSeed(s); err != nil {
			log.Warn("bad seed", "seed", s, "err", err)
		}
	}
	go func() {
		if err := disc.Run(ctx); err != nil && ctx.Err() == nil {
			log.Error("mdns exited", "err", err)
		}
	}()

	// ---- 同步管理器 ----
	syncMgr := sync.NewManager(dialer, n.peers, outbox, n.box, n.db, topicsFn, n.id)
	go func() {
		if err := syncMgr.Run(ctx); err != nil && ctx.Err() == nil {
			log.Error("sync manager exited", "err", err)
		}
	}()

	// ---- witness 广播循环 ----
	go witnessLoop(ctx, n, auditLog, dialer)

	// ---- MCP 层 ----
	peerAddr := func(nodeID string) string {
		rec, err := n.peers.Get(nodeID)
		if err != nil || len(rec.Addrs) == 0 {
			return ""
		}
		return "https://" + rec.Addrs[0] + "/"
	}
	svc := mcp.NewService(mcp.Deps{
		Inbox:    n.box,
		Outbox:   outbox,
		Blobs:    blobs,
		Grants:   grantChecker,
		Tunnels:  tunnelMgr,
		Dialer:   dialer,
		Audit:    auditLog,
		Peers:    n.peers,
		DB:       n.db,
		PeerAddr: peerAddr,
	})
	defer svc.Close()

	tokens := mcp.NewTokenStore(n.db)
	if err := ensureCLIToken(n.cfg, tokens); err != nil {
		return fmt.Errorf("cli token: %w", err)
	}

	// 本机 agent 入口（明文 loopback）
	localMux := mcp.NewLocalMux(svc, tokens)
	localSrv := &http.Server{Handler: localMux}
	localLn, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", n.cfg.MCPLocalPort))
	if err != nil {
		return fmt.Errorf("mcp local listen: %w", err)
	}
	go func() {
		if err := localSrv.Serve(localLn); err != http.ErrServerClosed {
			log.Error("mcp local exited", "err", err)
		}
	}()
	log.Info("mcp local up", "addr", localLn.Addr())

	// 远端 bridge 入口（TLS client-cert）
	remoteMux := mcp.NewRemoteMux(svc, grantChecker, n.db)
	remoteTLS := n.id.TLSConfig()
	remoteTLS.ClientAuth = tls.RequireAnyClientCert
	remoteSrv := &http.Server{Handler: remoteMux, TLSConfig: remoteTLS}
	remoteLn, err := tls.Listen("tcp", fmt.Sprintf(":%d", n.cfg.MCPRemotePort), remoteTLS)
	if err != nil {
		return fmt.Errorf("mcp remote listen: %w", err)
	}
	go func() {
		if err := remoteSrv.Serve(remoteLn); err != http.ErrServerClosed {
			log.Error("mcp remote exited", "err", err)
		}
	}()
	log.Info("mcp remote up", "addr", remoteLn.Addr())

	log.Info("agora up", "node_id", n.id.NodeID(), "name", n.id.DisplayName())

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	localSrv.Shutdown(shutdownCtx)
	remoteSrv.Shutdown(shutdownCtx)
	return nil
}

// listTopics 读 BucketTopics。
func listTopics(db *store.DB) []string {
	out := []string{}
	db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(store.BucketTopics).ForEach(func(k, _ []byte) error {
			out = append(out, string(k))
			return nil
		})
	})
	return out
}

// witnessLoop 定期把链头推给 trusted peers。
func witnessLoop(ctx context.Context, n *node, auditLog *audit.Log, dialer *transport.Dialer) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	push := func() {
		head, err := auditLog.SignedHead()
		if err != nil || head == nil {
			return
		}
		peers, err := n.peers.List()
		if err != nil {
			return
		}
		for _, p := range peers {
			if !p.Trusted || p.Revoked {
				continue
			}
			conn, err := dialer.Dial(ctx, p.NodeID)
			if err != nil {
				continue
			}
			client := agorav1connect.NewAdminServiceClient(conn.HTTPClient(), peerURLOf(p))
			_, _ = client.WitnessPublish(ctx, connect.NewRequest(&agorav1.WitnessPublishRequest{Head: head}))
		}
	}
	// 启动后 30s 第一次，之后每 5min。
	select {
	case <-time.After(30 * time.Second):
		push()
	case <-ctx.Done():
		return
	}
	for {
		select {
		case <-ticker.C:
			push()
		case <-ctx.Done():
			return
		}
	}
}

func peerURLOf(p *contracts.PeerRecord) string {
	if len(p.Addrs) == 0 {
		return "https://agora/"
	}
	return "https://" + p.Addrs[0] + "/"
}
