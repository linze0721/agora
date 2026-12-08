package bridge_test

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/linze0721/agora/internal/bridge"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestBridgeListsRemoteToolsOverStdio(t *testing.T) {
	testToolsList(t, "")
}

func TestBridgeListsRemoteToolsWithLegacyMCP(t *testing.T) {
	testToolsList(t, "2025-11-25")
}

func testToolsList(t *testing.T, protocolVersion string) {
	t.Helper()
	node := tlsMCPNode(t, "remote_tool", "", protocolVersion)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	stdio, host := mcp.NewInMemoryTransports()
	completed := make(chan error, 1)
	credPath := filepath.Join(t.TempDir(), "cred.json")
	go func() {
		completed <- bridge.Run(ctx, node.Listener.Addr().String(), credPath, stdio)
	}()

	client := mcp.NewClient(&mcp.Implementation{Name: "host", Version: "1"}, nil)
	session, err := client.Connect(ctx, host, &mcp.ClientSessionOptions{ProtocolVersion: protocolVersion})
	if err != nil {
		t.Fatalf("connect host over stdio: %v", err)
	}
	defer session.Close()
	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("list tools: %v", err)
	}
	if len(tools.Tools) != 1 || tools.Tools[0].Name != "remote_tool" {
		t.Fatalf("tools/list returned %+v, want remote_tool", tools.Tools)
	}
	if err := session.Close(); err != nil {
		t.Fatalf("close stdio: %v", err)
	}
	select {
	case err := <-completed:
		if err != nil {
			t.Fatalf("bridge did not exit cleanly on stdio EOF: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("bridge did not exit on stdio EOF")
	}
}

func TestBridgePersistsAndEnforcesNodePin(t *testing.T) {
	node := tlsMCPNode(t, "remote_tool", "alice", "")
	address := node.Listener.Addr().String()
	path := filepath.Join(t.TempDir(), "private", "cred.json")
	if err := bridge.Init(address, path, "alice"); err != nil {
		t.Fatal(err)
	}
	readCred := func() map[string]string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var cred map[string]string
		if err := json.Unmarshal(data, &cred); err != nil {
			t.Fatalf("decode credential JSON: %v", err)
		}
		return cred
	}
	initial := readCred()
	if initial["agent"] != "alice" || initial["node"] != address || initial["server_cert_hash"] != "" {
		t.Fatal("init did not set the agent and node with an empty pin")
	}
	pair, err := tls.X509KeyPair([]byte(initial["cert_pem"]), []byte(initial["key_pem"]))
	if err != nil {
		t.Fatalf("load generated key pair: %v", err)
	}
	key, ok := pair.PrivateKey.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() != 2048 || pair.Leaf.Subject.CommonName != "alice" {
		t.Fatal("credential did not contain an RSA-2048 key and the agent CN")
	}
	if err := bridge.Init(address, path, "other-agent"); err == nil {
		t.Fatal("init unexpectedly overwrote existing credentials")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	connect := func() (*mcp.ClientSession, <-chan error, error) {
		stdio, host := mcp.NewInMemoryTransports()
		done := make(chan error, 1)
		go func() { done <- bridge.Run(ctx, address, path, stdio) }()
		client := mcp.NewClient(&mcp.Implementation{Name: "host", Version: "1"}, nil)
		session, err := client.Connect(ctx, host, nil)
		return session, done, err
	}
	session, done, err := connect()
	if err != nil {
		t.Fatalf("connect with an empty pin: %v", err)
	}
	session.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("bridge did not stop")
	}
	pinned := readCred()
	certHash := sha256.Sum256(node.Certificate().Raw)
	if got := pinned["server_cert_hash"]; got != hex.EncodeToString(certHash[:]) {
		t.Fatalf("persisted pin = %q, want SHA-256 of node certificate", got)
	}
	if pinned["key_pem"] != initial["key_pem"] || pinned["cert_pem"] != initial["cert_pem"] {
		t.Fatal("pinning replaced the agent key pair")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("credential file mode = %o, want 600", perm)
	}
	wrongPin := strings.Repeat("01", sha256.Size)
	pinned["server_cert_hash"] = wrongPin
	data, err := json.Marshal(pinned)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	session, done, err = connect()
	if err == nil {
		session.Close()
		t.Fatal("bridge accepted a certificate that did not match the existing pin")
	}
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "TLS certificate pin mismatch") {
			t.Fatalf("bridge error = %v, want pin mismatch", err)
		}
	case <-ctx.Done():
		t.Fatal("bridge did not report pin mismatch")
	}
	if got := readCred()["server_cert_hash"]; got != wrongPin {
		t.Fatalf("bridge rewrote an existing pin after a mismatch: %q", got)
	}
}

func TestBridgeCancelsRemoteRequestWhenHostCancels(t *testing.T) {
	started := make(chan struct{})
	canceled := make(chan struct{})
	server := mcp.NewServer(&mcp.Implementation{Name: "remote-node", Version: "1"}, nil)
	server.AddTool(&mcp.Tool{Name: "slow_tool", InputSchema: map[string]any{"type": "object"}}, func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		close(started)
		<-ctx.Done()
		close(canceled)
		return nil, ctx.Err()
	})
	node := serveTLSMCP(t, server, "", "")
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	stdio, host := mcp.NewInMemoryTransports()
	credPath := filepath.Join(t.TempDir(), "cred.json")
	done := make(chan error, 1)
	go func() { done <- bridge.Run(ctx, node.Listener.Addr().String(), credPath, stdio) }()
	client := mcp.NewClient(&mcp.Implementation{Name: "host", Version: "1"}, nil)
	session, err := client.Connect(ctx, host, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	callCtx, cancelCall := context.WithCancel(ctx)
	defer cancelCall()
	result := make(chan error, 1)
	go func() {
		_, err := session.CallTool(callCtx, &mcp.CallToolParams{Name: "slow_tool"})
		result <- err
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("remote tool did not start")
	}
	cancelCall()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("host error = %v, want context canceled", err)
	}
	select {
	case <-canceled:
	case err := <-done:
		t.Fatalf("bridge stopped instead of canceling only the active request: %v", err)
	case <-ctx.Done():
		t.Fatal("host cancellation did not stop the remote request")
	}
	if _, err := session.ListTools(ctx, nil); err != nil {
		t.Fatalf("bridge unusable after cancellation: %v", err)
	}
}

func tlsMCPNode(t *testing.T, tool, agent, legacyVersion string) *httptest.Server {
	t.Helper()
	server := mcp.NewServer(&mcp.Implementation{Name: "remote-node", Version: "1"}, nil)
	server.AddTool(&mcp.Tool{Name: tool, InputSchema: map[string]any{"type": "object"}}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{}, nil
	})
	return serveTLSMCP(t, server, agent, legacyVersion)
}

func serveTLSMCP(t *testing.T, server *mcp.Server, agent, legacyVersion string) *httptest.Server {
	t.Helper()
	streamable := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{
		Stateless:                    true,
		PropagateRequestCancellation: true,
	})
	var initialized atomic.Bool
	node := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cert := r.TLS.PeerCertificates[0]
		if r.URL.Path != "/mcp" || strings.TrimSpace(cert.Subject.CommonName) == "" || (agent != "" && cert.Subject.CommonName != agent) {
			http.NotFound(w, r)
			return
		}
		if legacyVersion != "" && initialized.Swap(true) && r.Header.Get("Mcp-Protocol-Version") != legacyVersion {
			http.Error(w, "missing negotiated protocol version", http.StatusBadRequest)
			return
		}
		streamable.ServeHTTP(w, r)
	}))
	node.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert}
	node.StartTLS()
	t.Cleanup(node.Close)
	return node
}
