package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/blob"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/grants"
	"github.com/linze0721/agora/internal/identity"
	"github.com/linze0721/agora/internal/mbx"
	"github.com/linze0721/agora/internal/store"
	"github.com/linze0721/agora/internal/sync"
	"google.golang.org/protobuf/encoding/protojson"
)

// The child exercises the same argument processing, output and exit codes as the binary.
func TestCLIProcess(t *testing.T) {
	for i, arg := range os.Args {
		if arg == "--" {
			os.Args = append([]string{os.Args[0]}, os.Args[i+1:]...)
			main()
			os.Exit(0)
		}
	}
}

func runCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestCLIProcess$", "--"}, args...)...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestCLITopicSubscriptionsPersist(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, args := range [][]string{{"topic", "subscribe", "alerts"}, {"topic", "subscribe", "builds"}} {
		if out, err := runCLI(t, args...); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
	}
	if out, err := runCLI(t, "topic", "bogus", "builds"); err == nil || !strings.Contains(out, "用法") {
		t.Fatalf("invalid operation must not act as unsubscribe: %v\n%s", err, out)
	}
	if out, err := runCLI(t, "topic", "unsubscribe", "alerts"); err != nil {
		t.Fatalf("unsubscribe: %v\n%s", err, out)
	}
	if out, err := runCLI(t, "topic", "ls"); err != nil || strings.TrimSpace(out) != "builds" {
		t.Fatalf("want only builds after unsubscribe: %v\n%s", err, out)
	}
}

func TestCLIGrantLifecycle(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Chdir(home)
	created, err := runCLI(t, "grant", "new", "target/agent", "tcp:127.0.0.1:5432", "--ttl", "2h", "--purpose", "database repair", "fs:read:/var/log/**")
	if err != nil {
		t.Fatalf("issue: %v\n%s", err, created)
	}
	file := strings.TrimSpace(created)
	if !strings.HasSuffix(file, ".grant.json") {
		t.Fatalf("issue must print a grant path, got %q", file)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var grant agorav1.Grant
	if err := protojson.Unmarshal(data, &grant); err != nil {
		t.Fatalf("grant file must use protobuf JSON: %v", err)
	}
	if grant.GetGrantee() != "target/agent" || grant.GetPurpose() != "database repair" || grant.GetNotAfter()-grant.GetNotBefore() != 7200 || !slices.Equal(grant.GetCaps(), []string{"tcp:127.0.0.1:5432", "fs:read:/var/log/**"}) {
		t.Fatalf("unexpected grant: %v", &grant)
	}
	if listed, err := runCLI(t, "grant", "ls", "--mine"); err != nil || !strings.Contains(listed, grant.GetId()) {
		t.Fatalf("issued grant missing from --mine: %v\n%s", err, listed)
	}
	if listed, err := runCLI(t, "grant", "ls", "--held"); err != nil || strings.Contains(listed, grant.GetId()) {
		t.Fatalf("issued grant must not appear in --held: %v\n%s", err, listed)
	}
	if err := checkCLIGrant(t, home, grant.GetId()); err != nil {
		t.Fatalf("issued grant should authorize its capability: %v", err)
	}
	if revoked, err := runCLI(t, "grant", "revoke", grant.GetId()); err != nil || !strings.Contains(revoked, grant.GetId()) {
		t.Fatalf("revoke: %v\n%s", err, revoked)
	}
	if err := checkCLIGrant(t, home, grant.GetId()); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked grant must no longer authorize its capability: %v", err)
	}
}

func TestCLISeedAndManualTrust(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, addr := range []string{"[::1]:07400", "[::1]:7400"} {
		if out, err := runCLI(t, "seed", "add", addr); err != nil {
			t.Fatalf("seed add: %v\n%s", err, out)
		}
	}
	if out, err := runCLI(t, "seed", "list"); err != nil || strings.TrimSpace(out) != "[::1]:7400" {
		t.Fatalf("seed should persist a single normalized address: %v\n%s", err, out)
	}
	if out, err := runCLI(t, "trust", "unknown"); err == nil || !strings.Contains(out, "seed add") {
		t.Fatalf("unknown peer should give discovery guidance: %v\n%s", err, out)
	}
	db := openCLITestDB(t, home)
	pub := make([]byte, 32)
	nodeID := identity.NodeIDFromPub(pub)
	if err := identity.NewPeerStore(db).Put(&contracts.PeerRecord{
		NodeID: nodeID, DisplayName: "pending", Ed25519Pub: pub, Addrs: []string{"[::1]:7400"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct{ cmd, state string }{{"trust", "true false"}, {"untrust", "false true"}} {
		if out, err := runCLI(t, step.cmd, nodeID); err != nil {
			t.Fatalf("%s: %v\n%s", step.cmd, err, out)
		}
		listed, err := runCLI(t, "peers")
		if err != nil || !strings.Contains(strings.Join(strings.Fields(listed), " "), nodeID+` "pending" `+step.state+" [::1]:7400") {
			t.Fatalf("%s did not update the peer listing: %v\n%s", step.cmd, err, listed)
		}
	}
}

func TestCLIMessageRoutingAndInbox(t *testing.T) {
	sender, receiver := t.TempDir(), t.TempDir()
	t.Setenv("HOME", sender)
	if out, err := runCLI(t, "send", "target/ops", "check database"); err != nil || !strings.Contains(out, "seq=1") {
		t.Fatalf("send: %v\n%s", err, out)
	}
	if out, err := runCLI(t, "broadcast", "alerts", strings.Repeat("b", 33<<10)); err != nil || !strings.Contains(out, "seq=2") {
		t.Fatalf("broadcast: %v\n%s", err, out)
	}
	db := openCLITestDB(t, sender)
	defer db.Close()
	outbox := sync.NewOutbox(db, nil, blob.New(db))
	if msgs, _, err := outbox.Pull("unsubscribed", 0, nil, 0); err != nil || len(msgs) != 0 {
		t.Fatalf("messages leaked to non-recipient: %v %v", msgs, err)
	}
	msgs, _, err := outbox.Pull("target", 0, []string{"alerts"}, 0)
	if err != nil || len(msgs) != 2 {
		t.Fatalf("target must receive the direct and topic messages: %v %v", msgs, err)
	}
	in := openCLITestDB(t, receiver)
	for _, msg := range msgs {
		if err := mbx.New(in).Receive(context.Background(), msg); err != nil {
			t.Fatal(err)
		}
	}
	if err := in.Close(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", receiver)
	if out, err := runCLI(t, "inbox"); err != nil || !strings.Contains(out, `to="topic:alerts" blob=`) || !strings.Contains(out, `size=33792 mime="text/plain"`) || strings.Contains(out, "check database") {
		t.Fatalf("default agent must see blob metadata but not ops messages: %v\n%s", err, out)
	}
	if out, err := runCLI(t, "inbox", "--agent", "ops"); err != nil || !strings.Contains(out, `/cli" to="target/ops" text="check database"`) {
		t.Fatalf("ops must see its direct text on its own cursor: %v\n%s", err, out)
	}
	if out, err := runCLI(t, "inbox", "--agent=ops"); err != nil || !strings.Contains(out, "无新消息") {
		t.Fatalf("poll must advance the agent cursor: %v\n%s", err, out)
	}
}

func openCLITestDB(t *testing.T, home string) *store.DB {
	t.Helper()
	dir := filepath.Join(home, ".agora")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(filepath.Join(dir, "agora.db"))
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func checkCLIGrant(t *testing.T, home, id string) error {
	t.Helper()
	db := openCLITestDB(t, home)
	defer db.Close()
	node, err := identity.LoadOrCreate(db, "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = grants.New(db, node).Check(id, "tcp:127.0.0.1:5432", "target/agent")
	return err
}

func TestCLIJoinRequiresTrustRPC(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	db := openCLITestDB(t, t.TempDir())
	id, err := identity.LoadOrCreate(db, "without-trust")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	remote := httptest.NewUnstartedServer(http.NotFoundHandler())
	remote.EnableHTTP2 = true
	remote.TLS = id.TLSConfig("h2")
	remote.StartTLS()
	defer remote.Close()

	addr := strings.TrimPrefix(remote.URL, "https://")
	if out, err := runCLI(t, "join", addr, "ABCDEFGH"); err == nil || !strings.Contains(out, "未提供 TrustService.Join；请运行支持邀请码的 agora serve") {
		t.Fatalf("unsupported join must identify the missing RPC: %v\n%s", err, out)
	}
	if out, err := runCLI(t, "peers"); err != nil || strings.Contains(out, id.NodeID()) {
		t.Fatalf("failed join must not persist its TLS peer: %v\n%s", err, out)
	}
}
