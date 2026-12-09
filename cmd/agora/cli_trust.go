package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/gen/agora/v1/agorav1connect"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/identity"
	agmcp "github.com/linze0721/agora/internal/mcp"
	"github.com/linze0721/agora/internal/trust"
	"golang.org/x/net/http2"
)

func cmdInvite(ctx context.Context, args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("用法: agora invite")
	}
	oc, err := onlineSession(ctx)
	if err != nil {
		return err
	}
	if oc != nil {
		defer oc.close()
		out, err := callInto[agmcp.InviteOutput](ctx, oc, "agora_invite", nil)
		if err != nil {
			return err
		}
		_, err = fmt.Printf("%s\n一次性邀请码，%d 分钟有效。\n", out.Code, out.TTLSeconds/60)
		return err
	}
	n, err := loadCLINode()
	if err != nil {
		return err
	}
	defer n.db.Close()
	code, err := trust.GenerateInvite(n.db)
	if err != nil {
		return err
	}
	// 码已存入 db，但只有运行中的 serve 能受理 Join。
	_, err = fmt.Printf("%s\n一次性邀请码，%d 分钟有效。\n本机节点未运行：请在有效期内启动 agora serve，对方才能 join。\n", code, identity.InviteTTL/time.Minute)
	return err
}

func cmdJoin(ctx context.Context, args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("用法: agora join <host:port> <code>")
	}
	addr, err := rpcAddress(args[0])
	if err != nil {
		return err
	}
	code := strings.TrimSpace(args[1])
	if len(code) != 8 {
		return fmt.Errorf("无效邀请码，需要 8 位邀请码")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	oc, err := onlineSession(ctx)
	if err != nil {
		return err
	}
	if oc != nil {
		defer oc.close()
		return joinOnline(ctx, oc, addr, code)
	}
	n, err := loadCLINode()
	if err != nil {
		return err
	}
	defer n.db.Close()
	peer, err := joinPeer(ctx, n.id, n.cfg.RPCPort, n.peers.Get, addr, code)
	if err != nil {
		return err
	}
	if err := n.peers.Put(peer); err != nil {
		return fmt.Errorf("保存签发邀请码的节点: %w", err)
	}
	_, err = fmt.Printf("node_id=%s trusted=true\n", peer.NodeID)
	return err
}

// joinOnline 在 CLI 侧用文件身份握手，再经 agora_peer_import 让在线的 serve 落库。
func joinOnline(ctx context.Context, oc *onlineClient, addr, code string) error {
	id, cfg, err := loadCLIIdentity(configPath())
	if err != nil {
		return err
	}
	known, err := onlinePeers(ctx, oc)
	if err != nil {
		return err
	}
	lookup := func(nodeID string) (*contracts.PeerRecord, error) {
		for _, p := range known {
			if p.NodeID != nodeID {
				continue
			}
			pin, err := base64.StdEncoding.DecodeString(p.CertHash)
			if err != nil {
				return nil, fmt.Errorf("decode agora_peers cert_hash of %q: %w", nodeID, err)
			}
			return &contracts.PeerRecord{NodeID: p.NodeID, DisplayName: p.DisplayName, CertHash: pin, Addrs: p.Addrs}, nil
		}
		return nil, identity.ErrPeerNotFound
	}
	peer, err := joinPeer(ctx, id, cfg.RPCPort, lookup, addr, code)
	if err != nil {
		return err
	}
	encode := base64.StdEncoding.EncodeToString
	if _, err := oc.call(ctx, "agora_peer_import", agmcp.PeerImportInput{
		NodeID: peer.NodeID, DisplayName: peer.DisplayName, Ed25519Pub: encode(peer.Ed25519Pub),
		CertHash: encode(peer.CertHash), Addrs: peer.Addrs, Trusted: true,
	}); err != nil {
		return fmt.Errorf("保存签发邀请码的节点: %w", err)
	}
	_, err = fmt.Printf("node_id=%s trusted=true\n", peer.NodeID)
	return err
}

// joinPeer 用身份 id 向 addr 出示邀请码，返回已校验并合并进 lookup 现有记录的受信 peer（未落库）。
// 握手是裸 TLS 连接，不需要 db；lookup 只用于核对已有 pin，查无记录时返回 identity.ErrPeerNotFound。
func joinPeer(ctx context.Context, id *identity.Identity, rpcPort int, lookup func(nodeID string) (*contracts.PeerRecord, error), addr, code string) (*contracts.PeerRecord, error) {
	cfg := id.TLSConfig("h2")
	// A new peer is not pinned yet. The Join response must authenticate the
	// certificate on this exact connection before it can grant any trust.
	cfg.InsecureSkipVerify = true
	dialer := tls.Dialer{Config: cfg}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("连接 %s 失败，请确认对端运行支持邀请码的 agora serve: %w", addr, err)
	}
	defer conn.Close()
	state := conn.(*tls.Conn).ConnectionState()
	if state.NegotiatedProtocol != "h2" || len(state.PeerCertificates) == 0 {
		return nil, fmt.Errorf("对端 %s 未提供 TrustService.Join 所需的 HTTP/2 TLS 连接", addr)
	}
	cert := state.PeerCertificates[0]
	hostID, pin := cert.Subject.CommonName, sha256.Sum256(cert.Raw)
	if hostID == "" || hostID == id.NodeID() {
		return nil, fmt.Errorf("对端证书节点 ID 无效")
	}
	peer, err := lookup(hostID)
	if errors.Is(err, identity.ErrPeerNotFound) {
		peer = &contracts.PeerRecord{NodeID: hostID}
	} else if err != nil {
		return nil, err
	} else if !bytes.Equal(peer.CertHash, pin[:]) {
		return nil, fmt.Errorf("节点 %q: %w", hostID, identity.ErrCertMismatch)
	}
	h2, err := new(http2.Transport).NewClientConn(conn)
	if err != nil {
		return nil, fmt.Errorf("建立 TrustService.Join 的 HTTP/2 连接: %w", err)
	}
	defer h2.Close()

	req := &agorav1.JoinRequest{
		NodeId: id.NodeID(), Ed25519Pub: id.Ed25519Pub(), CertHash: id.CertHash(),
		Mac: identity.InviteMAC(code, id.NodeID(), id.CertHash()),
	}
	if rpcPort > 0 && rpcPort <= 65535 {
		ip := conn.LocalAddr().(*net.TCPAddr).IP.String()
		req.Addrs = []string{net.JoinHostPort(ip, strconv.Itoa(rpcPort))}
	}
	baseURL := (&url.URL{Scheme: "https", Host: addr}).String()
	client := agorav1connect.NewTrustServiceClient(joinHTTPClient{h2}, baseURL)
	res, err := client.Join(ctx, connect.NewRequest(req))
	if err != nil {
		if connect.CodeOf(err) == connect.CodeUnimplemented {
			return nil, fmt.Errorf("对端 %s 未提供 TrustService.Join；请运行支持邀请码的 agora serve: %w", addr, err)
		}
		return nil, fmt.Errorf("调用 TrustService.Join: %w", err)
	}
	m := res.Msg
	if !m.Accepted {
		return nil, fmt.Errorf("对端拒绝加入: %s", m.Reason)
	}
	if m.HostNodeId != hostID || !bytes.Equal(m.HostCertHash, pin[:]) ||
		len(m.HostEd25519Pub) != ed25519.PublicKeySize || identity.NodeIDFromPub(m.HostEd25519Pub) != hostID ||
		!identity.VerifyInviteMAC(code, hostID, pin[:], m.HostMac) {
		return nil, fmt.Errorf("对端的身份或邀请码校验失败；未保存信任记录")
	}
	peer.Ed25519Pub, peer.CertHash = m.HostEd25519Pub, pin[:]
	peer.Trusted, peer.Revoked, peer.TrustedAt = true, false, time.Now()
	if !slices.Contains(peer.Addrs, addr) {
		peer.Addrs = append(peer.Addrs, addr)
	}
	return peer, nil
}

// Bind Connect to the exact TLS connection whose peer certificate Join verifies.
type joinHTTPClient struct{ *http2.ClientConn }

func (c joinHTTPClient) Do(req *http.Request) (*http.Response, error) { return c.RoundTrip(req) }
