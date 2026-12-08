package main

import (
	"context"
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
	"github.com/linze0721/agora/internal/grants"
	"github.com/linze0721/agora/internal/identity"
	"github.com/linze0721/agora/internal/transport"
	"google.golang.org/protobuf/encoding/protojson"
)

func cmdGrant(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("用法: agora grant new|ls|revoke|present ...")
	}
	switch args[0] {
	case "new":
		return cmdGrantNew(args[1:])
	case "ls":
		return cmdGrantList(args[1:])
	case "revoke":
		if len(args) != 2 || args[1] == "" {
			return fmt.Errorf("用法: agora grant revoke <id>")
		}
		n, err := loadCLINode()
		if err != nil {
			return err
		}
		defer n.db.Close()
		if err := grants.New(n.db, n.id).Revoke(args[1]); err != nil {
			return err
		}
		_, err = fmt.Printf("grant_id=%s revoked=true\n", args[1])
		return err
	case "present":
		if len(args) != 2 {
			return fmt.Errorf("用法: agora grant present <file>")
		}
		return cmdGrantPresent(ctx, args[1])
	default:
		return fmt.Errorf("未知 grant 子命令 %q（支持 new|ls|revoke|present）", args[0])
	}
}

func cmdGrantNew(args []string) error {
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
	n, err := loadCLINode()
	if err != nil {
		return err
	}
	defer n.db.Close()
	g, err := grants.New(n.db, n.id).Issue(positional[0], positional[1:], ttl, purpose)
	if err != nil {
		return err
	}
	path, err := exportGrant(g)
	if err != nil {
		return fmt.Errorf("grant %s 已签发，但无法导出文件: %w", g.Id, err)
	}
	_, err = fmt.Println(path)
	return err
}

func exportGrant(g *agorav1.Grant) (string, error) {
	path, err := filepath.Abs(g.Id + ".grant.json")
	if err != nil {
		return "", err
	}
	data, err := (protojson.MarshalOptions{Multiline: true, UseProtoNames: true}).Marshal(g)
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

func cmdGrantList(args []string) error {
	mine, held := true, true
	if len(args) == 1 {
		mine, held = args[0] == "--mine", args[0] == "--held"
	}
	if len(args) > 1 || !mine && !held {
		return fmt.Errorf("用法: agora grant ls [--mine|--held]")
	}
	n, err := loadCLINode()
	if err != nil {
		return err
	}
	defer n.db.Close()
	checker := grants.New(n.db, n.id)
	var issued, received []*agorav1.Grant
	if mine {
		issued, err = checker.ListMine()
		if err != nil {
			return err
		}
	}
	if held {
		received, err = checker.ListHeld()
		if err != nil {
			return err
		}
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "DIRECTION\tID\tISSUER\tGRANTEE\tEXPIRES\tCAPS\tPURPOSE")
	printGrants := func(direction string, grants []*agorav1.Grant) {
		for _, g := range grants {
			fmt.Fprintf(w, "%s\t%s\t%s\t%q\t%s\t%q\t%q\n", direction, g.Id, g.Issuer, g.Grantee,
				time.Unix(g.NotAfter, 0).UTC().Format(time.RFC3339), strings.Join(g.Caps, ", "), g.Purpose)
		}
	}
	printGrants("mine", issued)
	printGrants("held", received)
	return w.Flush()
}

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
	n, err := loadCLINode()
	if err != nil {
		return err
	}
	defer n.db.Close()
	if grantee, _, _ := strings.Cut(g.Grantee, "/"); grantee != n.id.NodeID() {
		return fmt.Errorf("grant %q 未授权给本节点", g.Id)
	}
	if g.Issuer == n.id.NodeID() {
		return fmt.Errorf("grant %q 由本节点签发，已在本地登记", g.Id)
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
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	dialer := transport.NewDialer(n.id, n.peers, identity.Verifier(n.peers))
	defer dialer.Shutdown()
	conn, err := dialer.Dial(ctx, peer.NodeID)
	if err != nil {
		return fmt.Errorf("无法连接签发节点 %q，请确认对端 agora serve 正在运行: %w", peer.NodeID, err)
	}
	baseURL := (&url.URL{Scheme: "https", Host: peer.Addrs[0]}).String()
	client := agorav1connect.NewAdminServiceClient(conn.HTTPClient(), baseURL)
	res, err := client.GrantPresent(ctx, connect.NewRequest(&agorav1.GrantPresentRequest{Grant: &g}))
	if err != nil {
		return fmt.Errorf("调用 GrantPresent: %w", err)
	}
	if !res.Msg.Accepted {
		return fmt.Errorf("grant present: accepted=false reason=%q", res.Msg.Reason)
	}
	if err := grants.New(n.db, n.id).ImportHeld(&g); err != nil {
		return fmt.Errorf("签发节点已接受 grant，但无法保存到本地: %w", err)
	}
	_, err = fmt.Printf("accepted=true reason=%q\n", res.Msg.Reason)
	return err
}
