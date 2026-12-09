package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/config"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/identity"
	"google.golang.org/protobuf/encoding/protojson"
)

// onlineTestNode 是一个配置在临时目录、可在本进程内启动 serve 的节点。
type onlineTestNode struct {
	cfgPath string
	cfg     *config.Config
	id      *identity.Identity
}

func newOnlineTestNode(t *testing.T, name string) *onlineTestNode {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.DisplayName = name
	cfg.DataDir = dir
	cfg.RPCPort, cfg.MCPLocalPort, cfg.MCPRemotePort = freePort(t), freePort(t), freePort(t)
	cfg.Topics = nil
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}
	n, err := loadNode(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer n.db.Close()
	return &onlineTestNode{cfgPath: cfgPath, cfg: cfg, id: n.id}
}

// trust 在离线 db 里把 peer 记为受信（带 pin 和 RPC 地址）。
func (n *onlineTestNode) trust(t *testing.T, peer *onlineTestNode) {
	t.Helper()
	node, err := loadNode(n.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer node.db.Close()
	if err := node.peers.Put(&contracts.PeerRecord{
		NodeID: peer.id.NodeID(), DisplayName: peer.cfg.DisplayName, Ed25519Pub: peer.id.Ed25519Pub(),
		CertHash: peer.id.CertHash(), Addrs: []string{net.JoinHostPort("127.0.0.1", strconv.Itoa(peer.cfg.RPCPort))},
		Trusted: true, TrustedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
}

func (n *onlineTestNode) serve(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, n.cfgPath) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	for deadline := time.Now().Add(10 * time.Second); !nodeOnline(n.cfg); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("serve did not open its local MCP port")
		}
	}
	if _, err := os.Stat(cliTokenPath(n.cfg)); err != nil {
		t.Fatalf("serve must publish the cli token: %v", err)
	}
}

// run 以真实 CLI 进程执行命令；serve 在线时 db 被锁，成功即说明命令走了 MCP。
func (n *onlineTestNode) run(t *testing.T, args ...string) string {
	t.Helper()
	out, err := runCLI(t, append([]string{"--config", n.cfgPath}, args...)...)
	if err != nil {
		t.Fatalf("agora %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func TestCLIOnlineAgentAndTopic(t *testing.T) {
	n := newOnlineTestNode(t, "self")
	n.serve(t)

	added := n.run(t, "agent", "add", "worker")
	if !strings.Contains(added, "/mcp/") || !strings.Contains(added, strconv.Itoa(n.cfg.MCPLocalPort)) {
		t.Fatalf("agent add must print an MCP URL on the local port:\n%s", added)
	}
	if listed := n.run(t, "agent", "list"); !strings.Contains(listed, "worker") {
		t.Fatalf("agent list must show the new agent:\n%s", listed)
	}
	n.run(t, "agent", "rm", "worker")
	if listed := n.run(t, "agent", "list"); strings.Contains(listed, "worker") {
		t.Fatalf("removed agent must not be listed:\n%s", listed)
	}
	if out, err := runCLI(t, "--config", n.cfgPath, "agent", "rm", "worker"); err == nil {
		t.Fatalf("removing an unknown agent must fail:\n%s", out)
	}

	n.run(t, "topic", "subscribe", "alerts")
	n.run(t, "topic", "subscribe", "builds")
	n.run(t, "topic", "unsubscribe", "alerts")
	if listed := n.run(t, "topic", "ls"); strings.TrimSpace(listed) != "builds" {
		t.Fatalf("want only builds after unsubscribe, got:\n%s", listed)
	}
}

func TestCLIOnlineGrantLifecycleAndPresent(t *testing.T) {
	issuer, holder := newOnlineTestNode(t, "issuer"), newOnlineTestNode(t, "holder")
	issuer.trust(t, holder)
	holder.trust(t, issuer)
	issuer.serve(t)
	holder.serve(t)

	work := t.TempDir()
	t.Chdir(work)
	file := strings.TrimSpace(issuer.run(t, "grant", "new", holder.id.NodeID(), "tcp:127.0.0.1:5432", "--ttl", "2h", "--purpose", "db repair"))
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("grant file must be 0600: %v %v", info.Mode(), err)
	}
	var g agorav1.Grant
	if err := protojson.Unmarshal(data, &g); err != nil {
		t.Fatalf("grant file must be protobuf JSON: %v", err)
	}
	if g.Issuer != issuer.id.NodeID() || g.NotAfter-g.NotBefore != 7200 || g.Purpose != "db repair" {
		t.Fatalf("unexpected grant: %v", &g)
	}
	if listed := issuer.run(t, "grant", "ls", "--mine"); !strings.Contains(listed, g.Id) {
		t.Fatalf("issued grant missing from --mine:\n%s", listed)
	}

	if out := holder.run(t, "grant", "present", file); !strings.Contains(out, "accepted=true") {
		t.Fatalf("present must be accepted:\n%s", out)
	}
	if listed := holder.run(t, "grant", "ls", "--held"); !strings.Contains(listed, g.Id) {
		t.Fatalf("presented grant must be held:\n%s", listed)
	}

	if out := issuer.run(t, "grant", "revoke", g.Id); !strings.Contains(out, "revoked=true") {
		t.Fatalf("revoke:\n%s", out)
	}
	if out, err := runCLI(t, "--config", issuer.cfgPath, "grant", "revoke", "no-such-grant"); err == nil {
		t.Fatalf("revoking an unknown grant must fail:\n%s", out)
	}
}
