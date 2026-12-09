package main

import (
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/linze0721/agora/internal/audit"
	"github.com/linze0721/agora/internal/contracts"
)

// 两个在线节点经 invite/join 建立双向信任后，消息能经 sync 送达对端 cli 收件箱。
func TestCLIOnlineInviteJoinSendInbox(t *testing.T) {
	host, joiner := newOnlineTestNode(t, "host"), newOnlineTestNode(t, "joiner")
	host.serve(t)
	joiner.serve(t)

	invited := host.run(t, "invite")
	code, _, _ := strings.Cut(invited, "\n")
	if len(code) != 8 || !strings.Contains(invited, "10 分钟有效") {
		t.Fatalf("invite must print an 8-character code and its validity:\n%s", invited)
	}
	hostAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(host.cfg.RPCPort))
	if out := joiner.run(t, "join", hostAddr, code); strings.TrimSpace(out) != "node_id="+host.id.NodeID()+" trusted=true" {
		t.Fatalf("join must report the trusted host:\n%s", out)
	}
	if out, err := runCLI(t, "--config", joiner.cfgPath, "join", hostAddr, code); err == nil || !strings.Contains(out, "对端拒绝加入") {
		t.Fatalf("a redeemed invite must be refused: %v\n%s", err, out)
	}
	for _, side := range []struct {
		n    *onlineTestNode
		peer *onlineTestNode
	}{{joiner, host}, {host, joiner}} {
		listed := strings.Join(strings.Fields(side.n.run(t, "peers")), " ")
		if !strings.Contains(listed, side.peer.id.NodeID()) || !strings.Contains(listed, " true false ") {
			t.Fatalf("%s must list %s as trusted:\n%s", side.n.cfg.DisplayName, side.peer.cfg.DisplayName, listed)
		}
	}

	joiner.run(t, "send", host.id.NodeID(), "hello host")
	want := `from="` + joiner.id.NodeID() + `/cli" to="` + host.id.NodeID() + `" text="hello host"`
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(500 * time.Millisecond) {
		// inbox advances the cursor, so the first non-empty poll must hold the message.
		out := host.run(t, "inbox")
		if !strings.Contains(out, "无新消息") {
			if !strings.Contains(out, want) {
				t.Fatalf("host inbox must show the joiner's message, want %s:\n%s", want, out)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("message did not reach the host inbox")
		}
	}
}

// 在线 join 也必须核对 serve 已记录的 pin，不一致时拒绝且不改写记录。
func TestCLIOnlineJoinRefusesChangedPin(t *testing.T) {
	host, joiner := newOnlineTestNode(t, "host"), newOnlineTestNode(t, "joiner")
	joiner.trust(t, host)
	node, err := loadNode(joiner.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := node.peers.Get(host.id.NodeID())
	if err == nil {
		rec.CertHash = make([]byte, len(rec.CertHash))
		err = node.peers.Put(rec)
	}
	if closeErr := node.db.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		t.Fatal(err)
	}
	host.serve(t)
	joiner.serve(t)

	code, _, _ := strings.Cut(host.run(t, "invite"), "\n")
	out, err := runCLI(t, "--config", joiner.cfgPath, "join", net.JoinHostPort("127.0.0.1", strconv.Itoa(host.cfg.RPCPort)), code)
	if err == nil || !strings.Contains(out, "certificate hash mismatch") {
		t.Fatalf("join must refuse a host whose certificate differs from the pin: %v\n%s", err, out)
	}
	if listed := joiner.run(t, "peers"); !strings.Contains(strings.Join(strings.Fields(listed), " "), host.id.NodeID()+` "host" true false`) {
		t.Fatalf("refused join must leave the stored peer untouched:\n%s", listed)
	}
}

// audit query 在线（agora_audit_query）与离线（直读 db）输出一致；head/verify 在线时提示离线执行。
func TestCLIAuditOnlineAndOffline(t *testing.T) {
	n := newOnlineTestNode(t, "self")
	node, err := loadNode(n.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	log, err := audit.New(node.db, node.id)
	for _, grant := range []string{"g1", "g2", "g1"} {
		if err == nil {
			err = log.Record(context.Background(), &contracts.AuditEvent{GrantID: grant, Actor: "peer/ops", Action: "tcp", Target: "127.0.0.1:5432", Result: "ok", Detail: map[string]any{"grant": grant}})
		}
	}
	if closeErr := node.db.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		t.Fatal(err)
	}
	head := strings.TrimSpace(n.run(t, "audit", "head"))
	if !strings.HasPrefix(head, "seq=3 hash=") {
		t.Fatalf("offline head:\n%s", head)
	}
	offline := n.run(t, "audit", "query", "g1")
	lines := strings.Split(strings.TrimSpace(offline), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "seq=1 ") || !strings.HasPrefix(lines[1], "seq=3 ") ||
		!strings.Contains(lines[0], `detail={"grant":"g1"}`) || lines[2] != "gap seq=2..2（其他 grant 的记录）" || lines[3] != "head "+head {
		t.Fatalf("offline query must list g1 records, the g2 gap and the head:\n%s", offline)
	}
	if out, err := runCLI(t, "--config", n.cfgPath, "audit", "query"); err == nil || !strings.Contains(out, "用法") {
		t.Fatalf("query without grant id must print usage: %v\n%s", err, out)
	}

	n.serve(t)
	for _, sub := range []string{"head", "verify"} {
		if out, err := runCLI(t, "--config", n.cfgPath, "audit", sub); err == nil || !strings.Contains(out, "需离线执行") {
			t.Fatalf("online audit %s must ask to stop serve: %v\n%s", sub, err, out)
		}
	}
	if online := n.run(t, "audit", "query", "g1"); online != offline {
		t.Fatalf("online query must match offline:\n%s\nvs\n%s", online, offline)
	}
}
