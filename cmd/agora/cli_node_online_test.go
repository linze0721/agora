package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/blob"
	"github.com/linze0721/agora/internal/config"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/identity"
	"github.com/linze0721/agora/internal/mbx"
	"github.com/linze0721/agora/internal/sync"
)

// 节点在线时 CLI 不能开 db；node 命令必须经 serve 的 MCP 完成，且离线后结果仍在 db 里。
func TestCLINodeCommandsOnline(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".agora")
	cfg := config.Default()
	cfg.DisplayName = "self"
	cfg.DataDir = dir
	cfg.RPCPort, cfg.MCPLocalPort, cfg.MCPRemotePort = freePort(t), freePort(t), freePort(t)
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	db := openCLITestDB(t, home)
	// 两个 peer 同名 beta，用于验证歧义报错。
	var ids []string
	for i, name := range []string{"alpha", "beta", "beta"} {
		pub := make([]byte, 32)
		pub[0] = byte(i + 1)
		ids = append(ids, identity.NodeIDFromPub(pub))
		if err := identity.NewPeerStore(db).Put(&contracts.PeerRecord{NodeID: ids[i], DisplayName: name, Ed25519Pub: pub}); err != nil {
			t.Fatal(err)
		}
	}
	alpha := ids[0]
	if err := mbx.New(db).Receive(context.Background(), &agorav1.Envelope{
		MsgId: "m-hello", FromNode: alpha, FromAgent: "bot",
		Content: &agorav1.Content{Mime: "text/plain", Body: &agorav1.Content_Inline{Inline: []byte("hello cli")}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfgPath) }()
	stop := func() {
		if cancel == nil {
			return
		}
		cancel()
		cancel = nil
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	}
	t.Cleanup(stop)
	for deadline := time.Now().Add(10 * time.Second); !nodeOnline(cfg); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("serve did not open its local MCP port")
		}
	}

	run := func(want string, args ...string) string {
		t.Helper()
		out, err := runCLI(t, args...)
		if err != nil || !strings.Contains(out, want) {
			t.Fatalf("%v: want %q: %v\n%s", args, want, err, out)
		}
		return out
	}
	fail := func(want string, args ...string) {
		t.Helper()
		if out, err := runCLI(t, args...); err == nil || !strings.Contains(out, want) {
			t.Fatalf("%v must fail with %q: %v\n%s", args, want, err, out)
		}
	}

	run(alpha+" trusted=true revoked=false", "trust", "alpha")
	if out := run(alpha, "peers"); !strings.Contains(strings.Join(strings.Fields(out), " "), alpha+` "alpha" true false`) {
		t.Fatalf("peers must show alpha trusted:\n%s", out)
	}
	run(alpha+" trusted=false revoked=true", "untrust", alpha[:6])
	fail("未发现", "trust", "ghost")
	fail("有歧义", "untrust", "beta")
	run(alpha+" alpha trusted=false revoked=true", "status")
	run("name:    self", "status")

	run("seq=1", "send", "alpha/ops", "direct by name")
	run("seq=2", "send", "ghost", "queued for an undiscovered node")
	run("seq=3", "broadcast", "alerts", "to the topic")
	fail("有歧义", "send", "beta", "x")

	run(`from="`+alpha+`/bot" to="" text="hello cli"`, "inbox")
	run("无新消息", "inbox")
	fail("只能读取 cli", "inbox", "--agent", "ops")

	stop()
	run("seq=4", "send", "alpha", "offline by name")
	run("无新消息", "inbox")

	db = openCLITestDB(t, home)
	defer db.Close()
	outbox := sync.NewOutbox(db, nil, blob.New(db))
	msgs, _, err := outbox.Pull(alpha, 0, nil, 0)
	if err != nil || len(msgs) != 2 || msgs[0].GetToAgent() != "ops" || string(msgs[1].GetContent().GetInline()) != "offline by name" {
		t.Fatalf("alpha must receive both messages addressed by display name: %v %v", msgs, err)
	}
	if msgs, _, err := outbox.Pull("ghost", 0, nil, 0); err != nil || len(msgs) != 1 {
		t.Fatalf("unknown target must queue under its literal node id: %v %v", msgs, err)
	}
	p, err := identity.NewPeerStore(db).Get(alpha)
	if err != nil || p.Trusted || !p.Revoked {
		t.Fatalf("online untrust must persist: %+v %v", p, err)
	}
}
