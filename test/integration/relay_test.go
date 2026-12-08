package integration

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/audit"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/relay"
)

func TestRelayEnforcesGrantsAndAuditsRequests(t *testing.T) {
	ctx := testContext(t)
	a, b := startTestPair(t)
	conn := a.dial(t, ctx, b)
	actor := a.id.NodeID()

	t.Run("TCP", func(t *testing.T) {
		target := startEchoTarget(t, ctx)
		port := uint32(target.Port)
		grantID := issueGrant(t, b, actor, fmt.Sprintf("tcp:127.0.0.0/8:%d", port))
		const payload = "two-way relay traffic\x00\xff"
		requireEcho(t, ctx, conn, grantID, port, payload)
		requireAuditRecord(t, ctx, b.audit, grantID, actor, "tunnel_open", target.String(), "ok")

		if err := b.grants.Revoke(grantID); err != nil {
			t.Fatalf("revoke TCP grant: %v", err)
		}
		requireTunnelDenied(t, ctx, conn, grantID, port)
		requireAuditRecord(t, ctx, b.audit, grantID, actor, "tunnel_open", target.String(), "denied")
	})

	t.Run("HTTP", func(t *testing.T) {
		var requests atomic.Int32
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			w.WriteHeader(http.StatusAccepted)
			_, _ = fmt.Fprintf(w, "%s %s", r.Method, r.URL.Path)
		}))
		t.Cleanup(target.Close)
		url := target.URL + "/status"
		grantID := issueGrant(t, b, actor, "http:"+url)
		client := relay.NewClient(conn)

		status, _, body, err := client.HTTP(ctx, &agorav1.RelayHTTPRequest{GrantId: grantID, Method: http.MethodGet, Url: url})
		if err != nil || status != http.StatusAccepted || string(body) != "GET /status" {
			t.Fatalf("authorized HTTP relay: status=%d body=%q err=%v", status, body, err)
		}
		_, _, _, err = client.HTTP(ctx, &agorav1.RelayHTTPRequest{Method: http.MethodGet, Url: url})
		if connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Fatalf("HTTP relay without a grant: %v, want permission denied", err)
		}
		if got := requests.Load(); got != 1 {
			t.Fatalf("target received %d requests, want only the authorized request", got)
		}
		requireAuditRecord(t, ctx, b.audit, grantID, actor, "relay_http", url, "ok")
		requireAuditRecord(t, ctx, b.audit, "", actor, "relay_http", url, "denied")
	})

	t.Run("AuditChain", func(t *testing.T) {
		head, err := b.audit.Head()
		if err != nil || head.GetSeq() == 0 {
			t.Fatalf("audit chain has no head after relay requests: %v, %v", head, err)
		}
		if err := b.audit.VerifyChain(ctx); err != nil {
			t.Fatalf("verify relay audit chain: %v", err)
		}
	})
}

func startEchoTarget(t *testing.T, ctx context.Context) *net.TCPAddr {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.AcceptTCP()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(deadline)
			stop := context.AfterFunc(t.Context(), func() { _ = conn.Close() })
			_, _ = io.Copy(conn, conn)
			_ = conn.Close()
			stop()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("echo target did not stop")
		}
	})
	return listener.Addr().(*net.TCPAddr)
}

func issueGrant(t *testing.T, issuer *testNode, grantee, cap string) string {
	t.Helper()
	grant, err := issuer.grants.Issue(grantee, []string{cap}, time.Minute, "integration relay")
	if err != nil {
		t.Fatalf("issue grant for %q: %v", cap, err)
	}
	return grant.GetId()
}

func requireEcho(t *testing.T, ctx context.Context, peer contracts.Conn, grantID string, port uint32, payload string) {
	t.Helper()
	conn, err := peer.OpenTunnel(ctx, grantID, "127.0.0.1", port)
	if err != nil {
		t.Fatalf("open authorized tunnel: %v", err)
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, payload); err != nil {
		t.Fatalf("write tunnel payload: %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != payload {
		t.Fatalf("tunnel echo = %q, %v; want %q", buf, err, payload)
	}
	// Let the relay finish both copies normally before checking the audit result.
	half, ok := conn.(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("tunnel cannot half-close its write side")
	}
	if err := half.CloseWrite(); err != nil {
		t.Fatalf("finish tunnel writes: %v", err)
	}
	if n, err := conn.Read(buf); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("end of echo: received %d extra bytes, err=%v; want EOF", n, err)
	}
}

func requireTunnelDenied(t *testing.T, ctx context.Context, peer contracts.Conn, grantID string, port uint32) {
	t.Helper()
	conn, err := peer.OpenTunnel(ctx, grantID, "127.0.0.1", port)
	if err != nil {
		if connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Fatalf("open tunnel with revoked grant: %v, want permission denied", err)
		}
		return
	}
	// A raw QUIC stream can open locally before B checks the grant. It must
	// close without returning any target bytes; the audit records the denial.
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, "must not reach echo target")
	var b [1]byte
	n, err := conn.Read(b[:])
	var netErr net.Error
	if n != 0 || err == nil || (errors.As(err, &netErr) && netErr.Timeout()) {
		t.Fatalf("tunnel with revoked grant: read %d bytes, err=%v; want immediate rejection", n, err)
	}
}

func requireAuditRecord(t *testing.T, ctx context.Context, log *audit.Log, grant, actor, action, target, result string) {
	t.Helper()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		records, _, _, err := log.Query(grant, 0)
		if err != nil {
			t.Fatalf("query %s audit records: %v", action, err)
		}
		for _, rec := range records {
			if rec.GetGrantId() == grant && rec.GetActor() == actor && rec.GetAction() == action && rec.GetTarget() == target && rec.GetResult() == result {
				return
			}
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			t.Fatalf("missing %s (%s) audit entry for %s as %s: found %v", action, result, target, actor, records)
		}
	}
}
