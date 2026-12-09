package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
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
	agmcp "github.com/linze0721/agora/internal/mcp"
	"github.com/linze0721/agora/internal/sync"
)

// storedPeers 列出离线 db 里的 peer，形状与在线 agora_peers 一致。
func storedPeers(n *node) ([]agmcp.PeerSummary, error) {
	recs, err := n.peers.List()
	if err != nil {
		return nil, err
	}
	peers := make([]agmcp.PeerSummary, len(recs))
	for i, p := range recs {
		peers[i] = agmcp.PeerSummary{NodeID: p.NodeID, DisplayName: p.DisplayName, Addrs: p.Addrs, Trusted: p.Trusted, Revoked: p.Revoked}
	}
	return peers, nil
}

// knownPeer 把 trust/untrust 的目标解析为已知 peer 的 NodeID；未知节点不回退为字面 NodeID。
func knownPeer(peers []agmcp.PeerSummary, target string) (string, error) {
	nodeID, agent, err := matchPeer(peers, target)
	if errors.Is(err, errUnknownPeer) {
		return "", fmt.Errorf("节点 %q 未发现；请先通过 mDNS 发现，或执行 agora seed add <host:port> 后运行 serve 以发现节点", target)
	}
	if err != nil {
		return "", err
	}
	if agent != "" {
		return "", fmt.Errorf("信任针对节点，不接受 node/agent 目标 %q", target)
	}
	return nodeID, nil
}

func cmdTrust(ctx context.Context, args []string, trust bool) error {
	if len(args) != 1 || strings.TrimSpace(args[0]) == "" {
		if trust {
			return fmt.Errorf("用法: agora trust <node-id|name>")
		}
		return fmt.Errorf("用法: agora untrust <node-id|name>")
	}
	state := "trusted=true revoked=false"
	if !trust {
		state = "trusted=false revoked=true"
	}
	oc, err := onlineSession(ctx)
	if err != nil {
		return err
	}
	if oc != nil {
		defer oc.close()
		peers, err := onlinePeers(ctx, oc)
		if err != nil {
			return err
		}
		nodeID, err := knownPeer(peers, args[0])
		if err != nil {
			return err
		}
		tool := "agora_trust"
		if !trust {
			tool = "agora_untrust"
		}
		if _, err := oc.call(ctx, tool, agmcp.NodeInput{NodeID: nodeID}); err != nil {
			return err
		}
		_, err = fmt.Printf("node_id=%s %s\n", nodeID, state)
		return err
	}

	n, err := loadCLINode()
	if err != nil {
		return err
	}
	defer n.db.Close()
	peers, err := storedPeers(n)
	if err != nil {
		return err
	}
	nodeID, err := knownPeer(peers, args[0])
	if err != nil {
		return err
	}
	if !trust {
		if err := n.peers.Revoke(nodeID); err != nil {
			return err
		}
		_, err = fmt.Printf("node_id=%s %s\n", nodeID, state)
		return err
	}
	p, err := n.peers.Get(nodeID)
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
	_, err = fmt.Printf("node_id=%s %s\n", p.NodeID, state)
	return err
}

// listPeers 在线经 agora_peers、离线读 peerStore 列出已知 peer。
func listPeers(ctx context.Context) ([]agmcp.PeerSummary, error) {
	oc, err := onlineSession(ctx)
	if err != nil {
		return nil, err
	}
	if oc != nil {
		defer oc.close()
		return onlinePeers(ctx, oc)
	}
	n, err := loadCLINode()
	if err != nil {
		return nil, err
	}
	defer n.db.Close()
	return storedPeers(n)
}

func cmdPeers(ctx context.Context, args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("用法: agora peers")
	}
	peers, err := listPeers(ctx)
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

// sendTarget 解析 send 目标；未知节点按字面 NodeID 透传，使消息先排队、对方上线后补拉。
func sendTarget(peers []agmcp.PeerSummary, target string) (nodeID, agent string, err error) {
	nodeID, agent, err = matchPeer(peers, target)
	if errors.Is(err, errUnknownPeer) {
		nodeID, agent, _ = strings.Cut(target, "/")
		return nodeID, agent, nil
	}
	return nodeID, agent, err
}

func cmdSend(ctx context.Context, args []string, broadcast bool) error {
	if broadcast {
		if len(args) != 2 || strings.TrimSpace(args[0]) == "" {
			return fmt.Errorf("用法: agora broadcast <topic> <text>")
		}
	} else {
		if len(args) != 2 {
			return fmt.Errorf("用法: agora send <node|node/agent> <text>")
		}
		node, agent, scoped := strings.Cut(args[0], "/")
		if strings.TrimSpace(node) == "" || scoped && (strings.TrimSpace(agent) == "" || strings.Contains(agent, "/")) {
			return fmt.Errorf("无效发送目标 %q，需要 node 或 node/agent", args[0])
		}
	}
	oc, err := onlineSession(ctx)
	if err != nil {
		return err
	}
	if oc != nil {
		defer oc.close()
		in := agmcp.SendInput{Text: &args[1], Mode: "fanout"}
		if broadcast {
			in.Topic = args[0]
		} else {
			peers, err := onlinePeers(ctx, oc)
			if err != nil {
				return err
			}
			if in.ToNode, in.ToAgent, err = sendTarget(peers, args[0]); err != nil {
				return err
			}
		}
		raw, err := oc.call(ctx, "agora_send", in)
		if err != nil {
			return err
		}
		var out agmcp.SendOutput
		if err := json.Unmarshal(raw, &out); err != nil {
			return fmt.Errorf("decode agora_send: %w", err)
		}
		_, err = fmt.Printf("msg_id=%s seq=%d\n", out.MsgID, out.Seq)
		return err
	}

	n, err := loadCLINode()
	if err != nil {
		return err
	}
	defer n.db.Close()
	req := contracts.SendRequest{Mode: agorav1.DeliveryMode_DELIVERY_MODE_FANOUT, Mime: "text/plain", Inline: []byte(args[1]), FromAgent: cliAgent}
	if broadcast {
		req.Topic = args[0]
	} else {
		peers, err := storedPeers(n)
		if err != nil {
			return err
		}
		if req.ToNode, req.ToAgent, err = sendTarget(peers, args[0]); err != nil {
			return err
		}
	}
	outbox := sync.NewOutbox(n.db, n.id, blob.New(n.db))
	env, err := outbox.Append(ctx, &req)
	if err != nil {
		return err
	}
	_, err = fmt.Printf("msg_id=%s seq=%d\n", env.MsgId, env.Seq)
	return err
}

func cmdInbox(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("inbox", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	agent := fs.String("agent", cliAgent, "")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("用法: agora inbox [--agent name]: %w", err)
	}
	if fs.NArg() != 0 || strings.TrimSpace(*agent) == "" {
		return fmt.Errorf("用法: agora inbox [--agent name]")
	}
	msgs, err := pollInbox(ctx, *agent)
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
		if ref := m.Blob; ref != nil {
			_, err = fmt.Printf("msg_id=%s from=%q to=%q blob=%s size=%d mime=%q name=%q\n", m.MsgID, from, to, ref.SHA256, ref.Size, m.MIME, ref.Name)
		} else {
			text := []byte(m.Text)
			if m.DataBase64 != "" {
				if text, err = base64.StdEncoding.DecodeString(m.DataBase64); err != nil {
					return fmt.Errorf("decode message %s: %w", m.MsgID, err)
				}
			}
			_, err = fmt.Printf("msg_id=%s from=%q to=%q text=%q\n", m.MsgID, from, to, text)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// pollInbox 读取 agent 的 fanout 新消息并推进其游标。在线时 MCP 会话的 agent 由 cli token
// 决定，只能读 cli 自己的收件箱。
func pollInbox(ctx context.Context, agent string) ([]agmcp.Message, error) {
	oc, err := onlineSession(ctx)
	if err != nil {
		return nil, err
	}
	if oc != nil {
		defer oc.close()
		if agent != cliAgent {
			return nil, fmt.Errorf("节点在线时只能读取 %s 的收件箱；agent %q 请用其自己的 MCP token 调用 agora_inbox", cliAgent, agent)
		}
		raw, err := oc.call(ctx, "agora_inbox", agmcp.InboxInput{})
		if err != nil {
			return nil, err
		}
		var out agmcp.InboxOutput
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, fmt.Errorf("decode agora_inbox: %w", err)
		}
		return out.Messages, nil
	}
	n, err := loadCLINode()
	if err != nil {
		return nil, err
	}
	defer n.db.Close()
	envs, _, err := n.box.Poll(agent, "", 0)
	if err != nil {
		return nil, err
	}
	msgs := make([]agmcp.Message, len(envs))
	for i, env := range envs {
		c := env.GetContent()
		msgs[i] = agmcp.Message{
			MsgID: env.GetMsgId(), FromNode: env.GetFromNode(), FromAgent: env.GetFromAgent(),
			ToNode: env.GetToNode(), ToAgent: env.GetToAgent(), Topic: env.GetTopic(),
			MIME: c.GetMime(), Text: string(c.GetInline()),
		}
		if ref := c.GetBlob(); ref != nil {
			msgs[i].Blob = &agmcp.BlobRef{SHA256: ref.GetSha256(), Size: ref.GetSize(), Name: ref.GetName()}
		}
	}
	return msgs, nil
}
