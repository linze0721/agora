package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/blob"
	"github.com/linze0721/agora/internal/config"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/identity"
	"github.com/linze0721/agora/internal/sync"
)

func cmdTrust(args []string, trust bool) error {
	if len(args) != 1 || strings.TrimSpace(args[0]) == "" {
		if trust {
			return fmt.Errorf("用法: agora trust <node-id>")
		}
		return fmt.Errorf("用法: agora untrust <node-id>")
	}
	n, err := loadCLINode()
	if err != nil {
		return err
	}
	defer n.db.Close()
	if !trust {
		if err := n.peers.Revoke(args[0]); err != nil {
			return err
		}
		_, err = fmt.Printf("node_id=%s trusted=false revoked=true\n", args[0])
		return err
	}
	p, err := n.peers.Get(args[0])
	if errors.Is(err, identity.ErrPeerNotFound) {
		return fmt.Errorf("节点 %q 未发现；请先通过 mDNS 发现，或执行 agora seed add <host:port> 后运行 serve 以发现节点", args[0])
	}
	if err != nil {
		return err
	}
	if !p.Trusted || p.Revoked {
		if len(p.Ed25519Pub) == 0 {
			return fmt.Errorf("节点 %q 的发现记录缺少身份公钥；请使用 agora join <host:port> <code> 建立信任", p.NodeID)
		}
		p.Trusted, p.Revoked, p.TrustedAt = true, false, time.Now()
		if err := n.peers.Put(p); err != nil {
			return err
		}
	}
	_, err = fmt.Printf("node_id=%s trusted=true revoked=false\n", p.NodeID)
	return err
}

func cmdPeers(args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("用法: agora peers")
	}
	n, err := loadCLINode()
	if err != nil {
		return err
	}
	defer n.db.Close()
	peers, err := n.peers.List()
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NODE_ID\tNAME\tTRUSTED\tREVOKED\tADDRS")
	for _, p := range peers {
		fmt.Fprintf(w, "%s\t%q\t%t\t%t\t%s\n", p.NodeID, p.DisplayName, p.Trusted, p.Revoked, strings.Join(p.Addrs, ","))
	}
	return w.Flush()
}

func cmdSeed(args []string) error {
	var addr string
	switch {
	case len(args) == 1 && args[0] == "list":
	case len(args) == 2 && args[0] == "add":
		var err error
		addr, err = rpcAddress(args[1])
		if err != nil {
			return err
		}
	default:
		return fmt.Errorf("用法: agora seed add <host:port> | list")
	}
	path := configPath()
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	if args[0] == "list" {
		for _, seed := range cfg.Seeds {
			if _, err := fmt.Println(seed); err != nil {
				return err
			}
		}
		return nil
	}
	if !slices.Contains(cfg.Seeds, addr) {
		cfg.Seeds = append(cfg.Seeds, addr)
		if err := cfg.Save(path); err != nil {
			return fmt.Errorf("保存静态种子: %w", err)
		}
	}
	_, err = fmt.Println(addr)
	return err
}

func rpcAddress(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("无效 RPC 地址 %q: %w", addr, err)
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if host == "" || strings.ContainsAny(host, " \t\r\n/\\?#@[]") || err != nil || p == 0 {
		return "", fmt.Errorf("无效 RPC 地址 %q，需要 host:port（端口 1–65535）", addr)
	}
	if strings.ContainsAny(host, ":%") {
		if ip, err := netip.ParseAddr(host); err != nil || !ip.Is6() {
			return "", fmt.Errorf("无效 IPv6 地址 %q", host)
		}
	}
	return net.JoinHostPort(host, strconv.FormatUint(p, 10)), nil
}

func cmdSend(ctx context.Context, args []string, broadcast bool) error {
	var req contracts.SendRequest
	if broadcast {
		if len(args) != 2 || strings.TrimSpace(args[0]) == "" {
			return fmt.Errorf("用法: agora broadcast <topic> <text>")
		}
		req.Topic = args[0]
	} else {
		if len(args) != 2 {
			return fmt.Errorf("用法: agora send <node|node/agent> <text>")
		}
		node, agent, scoped := strings.Cut(args[0], "/")
		if strings.TrimSpace(node) == "" || scoped && (strings.TrimSpace(agent) == "" || strings.Contains(agent, "/")) {
			return fmt.Errorf("无效发送目标 %q，需要 node 或 node/agent", args[0])
		}
		req.ToNode, req.ToAgent = node, agent
	}
	req.Mode = agorav1.DeliveryMode_DELIVERY_MODE_FANOUT
	req.Mime, req.Inline, req.FromAgent = "text/plain", []byte(args[1]), "cli"
	n, err := loadCLINode()
	if err != nil {
		return err
	}
	defer n.db.Close()
	outbox := sync.NewOutbox(n.db, n.id, blob.New(n.db))
	env, err := outbox.Append(ctx, &req)
	if err != nil {
		return err
	}
	_, err = fmt.Printf("msg_id=%s seq=%d\n", env.MsgId, env.Seq)
	return err
}

func cmdInbox(args []string) error {
	fs := flag.NewFlagSet("inbox", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	agent := fs.String("agent", "cli", "")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("用法: agora inbox [--agent name]: %w", err)
	}
	if fs.NArg() != 0 || strings.TrimSpace(*agent) == "" {
		return fmt.Errorf("用法: agora inbox [--agent name]")
	}
	n, err := loadCLINode()
	if err != nil {
		return err
	}
	defer n.db.Close()
	msgs, _, err := n.box.Poll(*agent, "", 0)
	if err != nil {
		return err
	}
	if len(msgs) == 0 {
		_, err = fmt.Println("（无新消息）")
		return err
	}
	for _, m := range msgs {
		from, to := m.FromNode, m.ToNode
		if m.FromAgent != "" {
			from += "/" + m.FromAgent
		}
		if m.ToAgent != "" {
			to += "/" + m.ToAgent
		}
		if m.Topic != "" {
			to = "topic:" + m.Topic
		}
		if ref := m.Content.GetBlob(); ref != nil {
			_, err = fmt.Printf("msg_id=%s from=%q to=%q blob=%s size=%d mime=%q name=%q\n", m.MsgId, from, to, ref.Sha256, ref.Size, m.Content.GetMime(), ref.Name)
		} else {
			_, err = fmt.Printf("msg_id=%s from=%q to=%q text=%q\n", m.MsgId, from, to, m.Content.GetInline())
		}
		if err != nil {
			return err
		}
	}
	return nil
}
