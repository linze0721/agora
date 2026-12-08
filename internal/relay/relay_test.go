package relay_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/gen/agora/v1/agorav1connect"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/relay"
)

const peer = "requesting-node"

func TestRelayHTTP(t *testing.T) {
	written := make(chan [3]string, 1)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		written <- [3]string{r.URL.RequestURI(), string(body), r.Header.Get("X-Request")}
		w.Header().Set("X-Response", "target")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, "created")
	}))
	defer target.Close()

	audit := new(recordedAudit)
	h := relay.NewHandler(checkCap("http:"+target.URL+"/resource"), audit)
	server := startRPC(t, h, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	status, headers, body, err := relay.NewClient(server).HTTP(ctx, &agorav1.RelayHTTPRequest{
		GrantId: "grant", Method: http.MethodPost, Url: target.URL + "/resource?format=short",
		Body: []byte("request"), Headers: map[string]string{"X-Request": "caller"},
	})
	if err != nil || status != http.StatusCreated || headers.Get("X-Response") != "target" || string(body) != "created" {
		t.Fatalf("relay response: %d %v %q, %v", status, headers, body, err)
	}
	if got := <-written; got != [3]string{"/resource?format=short", "request", "caller"} {
		t.Fatalf("target received: %q", got)
	}
	assertEvent(t, audit, contracts.AuditEvent{GrantID: "grant", Actor: peer, Action: "relay_http", Target: target.URL + "/resource?format=short", Bytes: 7, Result: "ok"})
}

// The fixture changes the HTTP destination, as the transport adapter does.
type rpcConn struct {
	contracts.Conn
	client *http.Client
	target *url.URL
}

func (c rpcConn) HTTPClient() connect.HTTPClient { return c }

func (c rpcConn) Do(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.URL.Scheme, req.URL.Host = c.target.Scheme, c.target.Host
	return c.client.Do(req)
}

func startRPC(t *testing.T, relayHandler agorav1connect.RelayServiceHandler, admin agorav1connect.AdminServiceHandler) rpcConn {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle(agorav1connect.NewRelayServiceHandler(relayHandler))
	if admin != nil {
		mux.Handle(agorav1connect.NewAdminServiceHandler(admin))
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mux.ServeHTTP(w, r.WithContext(relay.WithPeer(r.Context(), peer)))
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	return rpcConn{client: server.Client(), target: target}
}

type checker struct {
	contracts.GrantChecker
	allows func(string) bool
}

func checkCap(cap string) checker { return checker{allows: func(got string) bool { return got == cap }} }

func (c checker) Check(grant, cap, grantee string) (*agorav1.Grant, error) {
	if grant != "grant" || grantee != peer || !c.allows(cap) {
		return nil, errors.New("grant does not cover " + cap)
	}
	return &agorav1.Grant{}, nil
}

type recordedAudit struct {
	contracts.AuditLog
	mu     sync.Mutex
	events []contracts.AuditEvent
}

func (a *recordedAudit) Record(_ context.Context, event *contracts.AuditEvent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, *event)
	return nil
}

func assertEvent(t *testing.T, a *recordedAudit, wants ...contracts.AuditEvent) {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.events) != len(wants) {
		t.Fatalf("audit events = %+v, want %d", a.events, len(wants))
	}
	for i, want := range wants {
		got := a.events[i]
		if got.GrantID != want.GrantID || got.Actor != want.Actor || got.Action != want.Action || got.Target != want.Target || got.Bytes != want.Bytes || got.Result != want.Result {
			t.Fatalf("audit event %d = %+v, want %+v", i, got, want)
		}
	}
}
