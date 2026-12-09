// agora 节点守护进程 + CLI。
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/linze0721/agora/internal/identity"
	agmcp "github.com/linze0721/agora/internal/mcp"
)

func usage() {
	fmt.Fprint(os.Stderr, `agora — 内网 agent 互联节点

用法: agora <命令> [参数]

守护进程:
  serve                        运行节点（mDNS + QUIC/TCP + MCP + sync）

节点与信任:
  status                       节点 ID、地址、peer、链头
  trust <node-id>              信任 pending 节点
  untrust <node-id>            吊销信任
  invite                       生成一次性邀请码
  join <host:port> <code>      用邀请码加入
  seed add <host:port>         加静态种子
  seed list                    列出静态种子
  peers                        peer 列表

agent 管理:
  agent add <name> [--remote]  注册 agent，输出 token/凭证
  agent rm <name>              吊销
  agent list

授权:
  grant new <peer> <cap>... [--ttl 24h] [--purpose "..."]
  grant present <file>
  grant ls [--mine|--held]
  grant revoke <id>

消息（调试用）:
  send <node|node/agent> <text>
  broadcast <topic> <text>
  inbox [--agent name]
  topic subscribe|unsubscribe|ls

审计:
  audit head|verify|query <grant-id>|witness <node-id>

桥接:
  bridge init --agent <name> --node <host:port> --cred <file>   生成桥接密钥
  bridge --node <host:port> --cred <file>   stdio MCP 桥接

全局参数:
  --config <path>   默认 ~/.agora/config.yaml
`)
	os.Exit(2)
}

func main() {
	// 剥离 --config <path>，剩下第一个非 flag 参数为命令。
	args := []string{}
	for i := 1; i < len(os.Args); i++ {
		if os.Args[i] == "--config" && i+1 < len(os.Args) {
			i++ // 跳过值
			continue
		}
		args = append(args, os.Args[i])
	}
	if len(args) < 1 {
		usage()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch args[0] {
	case "serve":
		err = serve(ctx, configPath())
	case "status":
		err = cmdStatus(ctx)
	case "agent":
		err = cmdAgent(ctx, args[1:])
	case "audit":
		err = cmdAudit(ctx, args[1:])
	case "trust":
		err = cmdTrust(ctx, args[1:], true)
	case "untrust":
		err = cmdTrust(ctx, args[1:], false)
	case "invite":
		err = cmdInvite(ctx, args[1:])
	case "join":
		err = cmdJoin(ctx, args[1:])
	case "seed":
		err = cmdSeed(args[1:])
	case "peers":
		err = cmdPeers(ctx, args[1:])
	case "grant":
		err = cmdGrant(ctx, args[1:])
	case "send":
		err = cmdSend(ctx, args[1:], false)
	case "broadcast":
		err = cmdSend(ctx, args[1:], true)
	case "inbox":
		err = cmdInbox(ctx, args[1:])
	case "topic":
		err = cmdTopic(ctx, args[1:])
	case "bridge":
		err = cmdBridge(ctx, args[1:])
	case "-h", "--help", "help":
		usage()
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "agora:", err)
		os.Exit(1)
	}
}

func configPath() string {
	for i, a := range os.Args {
		if a == "--config" && i+1 < len(os.Args) {
			return os.Args[i+1]
		}
	}
	home, _ := os.UserHomeDir()
	return home + "/.agora/config.yaml"
}

func cmdStatus(ctx context.Context) error {
	oc, err := onlineSession(ctx)
	if err != nil {
		return err
	}
	var (
		id    *identity.Identity
		peers []agmcp.PeerSummary
	)
	if oc != nil {
		// 在线：身份读文件（无锁），peer 走 agora_peers。
		defer oc.close()
		if id, _, err = loadCLIIdentity(configPath()); err != nil {
			return err
		}
		if peers, err = onlinePeers(ctx, oc); err != nil {
			return err
		}
	} else {
		n, err := loadCLINode()
		if err != nil {
			return err
		}
		defer n.db.Close()
		id = n.id
		if peers, err = storedPeers(n); err != nil {
			return err
		}
	}
	fmt.Printf("node_id: %s\nname:    %s\npeers:   %d\n", id.NodeID(), id.DisplayName(), len(peers))
	for _, p := range peers {
		fmt.Printf("  %s %s trusted=%v revoked=%v addrs=%v\n", p.NodeID, p.DisplayName, p.Trusted, p.Revoked, p.Addrs)
	}
	return nil
}
