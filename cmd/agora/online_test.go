package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/linze0721/agora/internal/config"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/identity"
	agmcp "github.com/linze0721/agora/internal/mcp"
	"github.com/linze0721/agora/internal/store"
)

func TestOnlineClientAgainstServe(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.DisplayName = "self"
	cfg.DataDir = dir
	cfg.RPCPort, cfg.MCPLocalPort, cfg.MCPRemotePort = freePort(t), freePort(t), freePort(t)
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	// Seed peers and a cli token before serve takes the lock.
	db, err := store.Open(filepath.Join(dir, "agora.db"))
	if err != nil {
		t.Fatal(err)
	}
	peers := identity.NewPeerStore(db)
	var ids []string
	for i, name := range []string{"alpha", "beta", "beta"} {
		pub := make([]byte, 32)
		pub[0] = byte(i + 1)
		id := identity.NodeIDFromPub(pub)
		ids = append(ids, id)
		if err := peers.Put(&contracts.PeerRecord{NodeID: id, DisplayName: name, Ed25519Pub: pub}); err != nil {
			t.Fatal(err)
		}
	}
	token, err := agmcp.NewTokenStore(db).Add(cliAgent)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cliTokenPath(cfg)); os.IsNotExist(err) {
		if err := os.WriteFile(cliTokenPath(cfg), []byte(token+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if nodeOnline(cfg) || !canOpenDB(cfgPath) {
		t.Fatal("node must be offline before serve starts")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfgPath) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
		if !canOpenDB(cfgPath) {
			t.Error("db must be openable after serve stops")
		}
	})
	for deadline := time.Now().Add(10 * time.Second); !nodeOnline(cfg); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("serve did not open its local MCP port")
		}
	}
	if canOpenDB(cfgPath) {
		t.Fatal("db must be locked while serve is online")
	}

	oc, err := dialMCP(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer oc.close()
	raw, err := oc.call(ctx, "agora_peers", nil)
	if err != nil {
		t.Fatal(err)
	}
	var listed agmcp.PeersOutput
	if err := json.Unmarshal(raw, &listed); err != nil || len(listed.Peers) != 3 {
		t.Fatalf("agora_peers must list the seeded peers: %v %s", err, raw)
	}
	t.Logf("agora_peers: %s", raw)
	if _, err := oc.call(ctx, "agora_no_such_tool", nil); err == nil {
		t.Fatal("unknown tool must fail")
	}

	for _, tc := range []struct{ target, node, agent string }{
		{"alpha", ids[0], ""},
		{"alpha/ops", ids[0], "ops"},
		{ids[1], ids[1], ""},
		{ids[2][:12] + "/x", ids[2], "x"},
	} {
		node, agent, err := resolvePeer(ctx, oc, tc.target)
		if err != nil || node != tc.node || agent != tc.agent {
			t.Errorf("resolvePeer(%q) = %q %q %v, want %q %q", tc.target, node, agent, err, tc.node, tc.agent)
		}
		t.Logf("resolvePeer(%q) = %s %q", tc.target, node, agent)
	}
	_, _, err = resolvePeer(ctx, oc, "beta")
	if err == nil || !strings.Contains(err.Error(), ids[1]) || !strings.Contains(err.Error(), ids[2]) {
		t.Errorf("ambiguous display name must list both candidates: %v", err)
	}
	t.Logf("resolvePeer(\"beta\"): %v", err)
	if _, _, err := resolvePeer(ctx, oc, "gamma"); err == nil {
		t.Error("unknown node must fail")
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}
