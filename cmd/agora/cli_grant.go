package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"connectrpc.com/connect"
	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/gen/agora/v1/agorav1connect"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/grants"
	"github.com/linze0721/agora/internal/identity"
	agmcp "github.com/linze0721/agora/internal/mcp"
	"github.com/linze0721/agora/internal/transport"
	"google.golang.org/protobuf/encoding/protojson"
)

func cmdGrant(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("用法: agora grant new|ls|revoke|present ...")
	}
	switch args[0] {
	case "new":
		return cmdGrantNew(ctx, args[1:])
	case "ls":
		return cmdGrantList(ctx, args[1:])
	case "revoke":
		if len(args) != 2 || args[1] == "" {
			return fmt.Errorf("用法: agora grant revoke <id>")
		}
		return cmdGrantRevoke(ctx, args[1])
	case "present":
		if len(args) != 2 {
			return fmt.Errorf("用法: agora grant present <file>")
		}
		return cmdGrantPresent(ctx, args[1])
	default:
		return fmt.Errorf("未知 grant 子命令 %q（支持 new|ls|revoke|present）", args[0])
	}
}

func cmdGrantNew(ctx context.Context, args []string) error {
	var positional []string
	ttl, purpose := 24*time.Hour, ""
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		if arg == "--" {
			positional = append(positional, args...)
			break
		}
		if !strings.HasPrefix(arg, "-") {
			positional = append(positional, arg)
			continue
		}
		flag, value, hasValue := strings.Cut(arg, "=")
		if flag != "--ttl" && flag != "--purpose" {
			return fmt.Errorf("未知 grant new 参数 %q", flag)
		}
		if !hasValue {
			if len(args) == 0 || strings.HasPrefix(args[0], "--") {
				return fmt.Errorf("参数 %s 缺少值", flag)
			}
			value, args = args[0], args[1:]
		}
		if flag == "--purpose" {
			purpose = value
		} else {
			parsed, err := time.ParseDuration(value)
			if err != nil || parsed < time.Second {
				return fmt.Errorf("无效 --ttl %q，需要不少于 1s 的时长（例如 24h）", value)
			}
			ttl = parsed
		}
	}
	if len(positional) < 2 {
		return fmt.Errorf("用法: agora grant new <peer> <cap>... [--ttl 24h] [--purpose ...]")
	}
	oc, err := onlineSession(ctx)
	if err != nil {
		return err
	}
	var id string
	var data []byte
	if oc != nil {
		defer oc.close()
		out, err := callInto[agmcp.GrantNewOutput](ctx, oc, "agora_grant_new",
			agmcp.GrantNewInput{Peer: positional[0], Caps: positional[1:], TTLHours: ttl.Hours(), Purpose: purpose})
		if err != nil {
			return err
		}
		id, data = out.GrantID, []byte(out.GrantJSON)
	} else {
		n, err := loadCLINode()
		if err != nil {
			return err
		}
		defer n.db.Close()
		g, err := grants.New(n.db, n.id).Issue(positional[0], positional[1:], ttl, purpose)
		if err != nil {
			return err
		}
		id = g.Id
		if data, err = (protojson.MarshalOptions{Multiline: true, UseProtoNames: true}).Marshal(g); err != nil {
			return fmt.Errorf("grant %s 已签发，但无法导出文件: %w", id, err)
		}
	}
	path, err := writeGrantFile(id, data)
	if err != nil {
		return fmt.Errorf("grant %s 已签发，但无法导出文件: %w", id, err)
	}
	_, err = fmt.Println(path)
	return err
}

// writeGrantFile 把 grant 文件 JSON 写到当前目录的 <id>.grant.json（0600，不覆盖已有文件）。
func writeGrantFile(id string, data []byte) (string, error) {
	path, err := filepath.Abs(id + ".grant.json")
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	_, err = f.Write(data)
	if err := errors.Join(err, f.Close()); err != nil {
		return "", errors.Join(err, os.Remove(path))
	}
	return path, nil
}

func cmdGrantRevoke(ctx context.Context, grantID string) error {
	oc, err := onlineSession(ctx)
	if err != nil {
		return err
	}
	if oc != nil {
		defer oc.close()
		if _, err := oc.call(ctx, "agora_grant_revoke", agmcp.GrantIDInput{GrantID: grantID}); err != nil {
			return err
		}
	} else {
		n, err := loadCLINode()
		if err != nil {
			return err
		}
		defer n.db.Close()
		if err := grants.New(n.db, n.id).Revoke(grantID); err != nil {
			return err
		}
	}
	_, err = fmt.Printf("grant_id=%s revoked=true\n", grantID)
	return err
}

func cmdGrantList(ctx context.Context, args []string) error {
	mine, held := true, true
	if len(args) == 1 {
		mine, held = args[0] == "--mine", args[0] == "--held"
	}
	if len(args) > 1 || !mine && !held {
		return fmt.Errorf("用法: agora grant ls [--mine|--held]")
	}
	oc, err := onlineSession(ctx)
	if err != nil {
		return err
	}
	var issued, received []agmcp.GrantSummary
	if oc != nil {
		defer oc.close()
		out, err := callInto[agmcp.GrantsOutput](ctx, oc, "agora_grants", nil)
		if err != nil {
			return err
		}
		if mine {
			issued = out.Mine
		}
		if held {
			received = out.Held
		}
	} else {
		n, err := loadCLINode()
		if err != nil {
			return err
		}
		defer n.db.Close()
		checker := grants.New(n.db, n.id)
		if mine {
			list, err := checker.ListMine()
			if err != nil {
				return err
			}
			issued = grantSummaries(list)
		}
		if held {
			list, err := checker.ListHeld()
			if err != nil {
				return err
			}
			received = grantSummaries(list)
		}
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "DIRECTION\tID\tISSUER\tGRANTEE\tEXPIRES\tCAPS\tPURPOSE")
	printGrants := func(direction string, grants []agmcp.GrantSummary) {
		for _, g := range grants {
			fmt.Fprintf(w, "%s\t%s\t%s\t%q\t%s\t%q\t%q\n", direction, g.ID, g.Issuer, g.Grantee,
				time.Unix(g.NotAfter, 0).UTC().Format(time.RFC3339), strings.Join(g.Caps, ", "), g.Purpose)
		}
	}
	printGrants("mine", issued)
	printGrants("held", received)
	return w.Flush()
}

func grantSummaries(list []*agorav1.Grant) []agmcp.GrantSummary {
	out := make([]agmcp.GrantSummary, len(list))
	for i, g := range list {
		out[i] = agmcp.GrantSummary{ID: g.Id, Issuer: g.Issuer, Grantee: g.Grantee, Caps: g.Caps,
			NotBefore: g.NotBefore, NotAfter: g.NotAfter, Purpose: g.Purpose}
	}
	return out
}

// cmdGrantPresent 在 CLI 侧与签发节点做 pin 校验的握手并出示 grant，签发节点接受后登记为 held。
// 在线时 db 被 serve 锁住：签发节点记录（含 cert_hash pin）取自 agora_peers，held 经 agora_grant_import 落库。
func cmdGrantPresent(ctx context.Context, path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("读取 grant 文件: %w", err)
	}
	var g agorav1.Grant
	if err := protojson.Unmarshal(data, &g); err != nil {
		return fmt.Errorf("解析 grant 文件 %q: %w", path, err)
	}
	if g.Id == "" || g.Issuer == "" || g.Grantee == "" {
		return fmt.Errorf("grant 文件 %q 缺少 id、issuer 或 grantee", path)
	}
	oc, err := onlineSession(ctx)
	if err != nil {
		return err
	}
	if oc == nil {
		return presentGrantOffline(ctx, &g)
	}
	defer oc.close()
	id, _, err := loadCLIIdentity(configPath())
	if err != nil {
		return err
	}
	if err := checkPresentable(&g, id.NodeID()); err != nil {
		return err
	}
	peers, err := onlinePeers(ctx, oc)
	if err != nil {
		return err
	}
	var issuer *agmcp.PeerSummary
	for i := range peers {
		if peers[i].NodeID == g.Issuer {
			issuer = &peers[i]
			break
		}
	}
	if issuer == nil {
		return fmt.Errorf("未找到签发节点 %q；请先建立节点信任", g.Issuer)
	}
	if !issuer.Trusted || issuer.Revoked || len(issuer.Addrs) == 0 {
		return fmt.Errorf("签发节点 %q 未受信任或没有可用地址；请先建立节点信任", g.Issuer)
	}
	certHash, err := base64.StdEncoding.DecodeString(issuer.CertHash)
	if err != nil || len(certHash) != sha256.Size {
		return fmt.Errorf("agora_peers 未返回签发节点 %q 的证书指纹 cert_hash，无法校验其身份；请升级并重启 agora serve", g.Issuer)
	}
	pub, err := base64.StdEncoding.DecodeString(issuer.Ed25519Pub)
	if err != nil {
		return fmt.Errorf("签发节点 %q 的 ed25519_pub 无效: %w", g.Issuer, err)
	}
	rec := &contracts.PeerRecord{NodeID: issuer.NodeID, DisplayName: issuer.DisplayName, Ed25519Pub: pub,
		CertHash: certHash, Addrs: issuer.Addrs, Trusted: true}
	reason, err := presentGrant(ctx, id, pinnedPeer{rec}, rec, &g)
	if err != nil {
		return err
	}
	if _, err := oc.call(ctx, "agora_grant_import", agmcp.GrantImportInput{GrantJSON: string(data)}); err != nil {
		return fmt.Errorf("签发节点已接受 grant，但无法保存到本地: %w", err)
	}
	_, err = fmt.Printf("accepted=true reason=%q\n", reason)
	return err
}

func presentGrantOffline(ctx context.Context, g *agorav1.Grant) error {
	n, err := loadCLINode()
	if err != nil {
		return err
	}
	defer n.db.Close()
	if err := checkPresentable(g, n.id.NodeID()); err != nil {
		return err
	}
	peer, err := n.peers.Get(g.Issuer)
	if errors.Is(err, identity.ErrPeerNotFound) {
		return fmt.Errorf("未找到签发节点 %q；请先建立节点信任", g.Issuer)
	}
	if err != nil {
		return err
	}
	if !peer.Trusted || peer.Revoked || len(peer.Addrs) == 0 {
		return fmt.Errorf("签发节点 %q 未受信任或没有可用地址；请先建立节点信任", g.Issuer)
	}
	reason, err := presentGrant(ctx, n.id, n.peers, peer, g)
	if err != nil {
		return err
	}
	if err := grants.New(n.db, n.id).ImportHeld(g); err != nil {
		return fmt.Errorf("签发节点已接受 grant，但无法保存到本地: %w", err)
	}
	_, err = fmt.Printf("accepted=true reason=%q\n", reason)
	return err
}

func checkPresentable(g *agorav1.Grant, self string) error {
	if grantee, _, _ := strings.Cut(g.Grantee, "/"); grantee != self {
		return fmt.Errorf("grant %q 未授权给本节点", g.Id)
	}
	if g.Issuer == self {
		return fmt.Errorf("grant %q 由本节点签发，已在本地登记", g.Id)
	}
	return nil
}

// presentGrant 拨号签发节点 issuer（按 peers 中记录的 cert_hash 校验对端）并调用 GrantPresent，
// 未被接受时返回错误。
func presentGrant(ctx context.Context, id contracts.Identity, peers contracts.PeerStore, issuer *contracts.PeerRecord, g *agorav1.Grant) (reason string, err error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	dialer := transport.NewDialer(id, peers, identity.Verifier(peers))
	defer dialer.Shutdown()
	conn, err := dialer.Dial(ctx, issuer.NodeID)
	if err != nil {
		return "", fmt.Errorf("无法连接签发节点 %q，请确认对端 agora serve 正在运行: %w", issuer.NodeID, err)
	}
	baseURL := (&url.URL{Scheme: "https", Host: issuer.Addrs[0]}).String()
	client := agorav1connect.NewAdminServiceClient(conn.HTTPClient(), baseURL)
	res, err := client.GrantPresent(ctx, connect.NewRequest(&agorav1.GrantPresentRequest{Grant: g}))
	if err != nil {
		return "", fmt.Errorf("调用 GrantPresent: %w", err)
	}
	if !res.Msg.Accepted {
		return "", fmt.Errorf("grant present: accepted=false reason=%q", res.Msg.Reason)
	}
	return res.Msg.Reason, nil
}

// pinnedPeer 是只含签发节点一条记录的只读 PeerStore。在线时 CLI 打不开 db，
// Dialer 与 pin 校验改用 agora_peers 返回的这条记录。
type pinnedPeer struct{ rec *contracts.PeerRecord }

var _ contracts.PeerStore = pinnedPeer{}

func (p pinnedPeer) Get(nodeID string) (*contracts.PeerRecord, error) {
	if nodeID != p.rec.NodeID {
		return nil, fmt.Errorf("get peer %s: %w", nodeID, identity.ErrPeerNotFound)
	}
	return p.rec, nil
}

func (p pinnedPeer) Put(*contracts.PeerRecord) error {
	return errors.New("pinned peer store is read-only")
}

func (p pinnedPeer) List() ([]*contracts.PeerRecord, error) {
	return []*contracts.PeerRecord{p.rec}, nil
}

func (p pinnedPeer) Revoke(string) error { return errors.New("pinned peer store is read-only") }
