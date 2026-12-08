package integration

import (
	"context"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/linze0721/agora/gen/agora/v1/agorav1connect"
	"github.com/linze0721/agora/internal/admin"
	"github.com/linze0721/agora/internal/audit"
	"github.com/linze0721/agora/internal/blob"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/grants"
	"github.com/linze0721/agora/internal/identity"
	"github.com/linze0721/agora/internal/mbx"
	"github.com/linze0721/agora/internal/mcp"
	"github.com/linze0721/agora/internal/peerctx"
	"github.com/linze0721/agora/internal/relay"
	"github.com/linze0721/agora/internal/store"
	peersync "github.com/linze0721/agora/internal/sync"
	"github.com/linze0721/agora/internal/transport"
)

const loopback = "127.0.0.1:0"

type nodeConfig struct {
	topics   []string
	forceTCP bool
}

type testNode struct {
	id      *identity.Identity
	peers   *identity.PeerStore
	outbox  *peersync.Outbox
	inbox   *mbx.Box
	blobs   *blob.Store
	grants  *grants.Checker
	audit   *audit.Log
	tokens  *mcp.TokenStore
	sync    *peersync.Manager
	dialer  *transport.Dialer
	address string
}

func startTestNode(t *testing.T, name string, cfg nodeConfig) *testNode {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "agora.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close %s store: %v", name, err)
		}
	})
	id, err := identity.LoadOrCreate(db, name)
	if err != nil {
		t.Fatal(err)
	}
	n := &testNode{
		id:     id,
		peers:  identity.NewPeerStore(db),
		inbox:  mbx.New(db),
		blobs:  blob.New(db),
		grants: grants.New(db, id),
		tokens: mcp.NewTokenStore(db),
	}
	n.outbox = peersync.NewOutbox(db, id, n.blobs)
	n.audit, err = audit.New(db, id)
	if err != nil {
		t.Fatal(err)
	}
	topics := func() []string { return cfg.topics }
	verify := identity.Verifier(n.peers)
	relayHandler := relay.NewHandlerWithBlobs(n.grants, n.audit, n.blobs)
	mux := http.NewServeMux()
	mux.Handle(agorav1connect.NewSyncServiceHandler(peersync.NewServer(n.outbox, n.inbox, db, topics, id, peerctx.PeerNode)))
	mux.Handle(agorav1connect.NewRelayServiceHandler(relayHandler))
	mux.Handle(agorav1connect.NewAdminServiceHandler(admin.NewServer(n.grants, n.blobs, n.audit, audit.NewWitness(db), id, topics, n.outbox.High, "integration")))

	tcpAddr := loopback
	if cfg.forceTCP {
		// Keep UDP bound but unread at the advertised TCP port to force fallback.
		blackhole, err := net.ListenPacket("udp", loopback)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = blackhole.Close() })
		tcpAddr = blackhole.LocalAddr().String()
	}
	tr, err := transport.New(transport.Config{
		UDPAddr: loopback,
		TCPAddr: tcpAddr,
		ID:      id,
		Verify:  verify,
		Mux:     mux,
		OnTunnel: func(conn net.Conn, meta transport.TunnelMeta) {
			ctx := peerctx.WithPeerNode(context.Background(), transport.TunnelPeer(conn))
			relayHandler.AcceptTunnel(ctx, conn, relay.TunnelMeta(meta))
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := tr.Close(); err != nil {
			t.Errorf("close %s transport: %v", name, err)
		}
	})
	n.address = tr.UDPAddr().String()
	if cfg.forceTCP {
		n.address = tr.TCPAddr().String()
	}
	n.dialer = transport.NewDialer(id, n.peers, verify)
	t.Cleanup(n.dialer.Shutdown)
	n.sync = peersync.NewManager(n.dialer, n.peers, n.outbox, n.inbox, db, topics, id)
	return n
}

func startTestPair(t *testing.T) (*testNode, *testNode) {
	t.Helper()
	a := startTestNode(t, "A", nodeConfig{})
	b := startTestNode(t, "B", nodeConfig{})
	linkPeers(t, a, b)
	return a, b
}

func linkPeers(t *testing.T, a, b *testNode) {
	t.Helper()
	for _, pair := range [][2]*testNode{{a, b}, {b, a}} {
		local, remote := pair[0], pair[1]
		if err := local.peers.Put(&contracts.PeerRecord{
			NodeID:      remote.id.NodeID(),
			DisplayName: remote.id.DisplayName(),
			CertHash:    remote.id.CertHash(),
			Ed25519Pub:  remote.id.Ed25519Pub(),
			Addrs:       []string{remote.address},
			Trusted:     true,
		}); err != nil {
			t.Fatalf("trust %s at %s: %v", remote.id.DisplayName(), local.id.DisplayName(), err)
		}
	}
	// Close both directions before shutting down either listener or database.
	t.Cleanup(func() {
		a.dialer.Close(b.id.NodeID())
		b.dialer.Close(a.id.NodeID())
	})
}

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func (n *testNode) startSync(t *testing.T, ctx context.Context) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- n.sync.Run(ctx) }()
	stop := sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil && !errors.Is(err, ctx.Err()) {
				t.Errorf("run %s sync: %v", n.id.DisplayName(), err)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("%s sync did not stop", n.id.DisplayName())
		}
	})
	t.Cleanup(stop)
	return stop
}

func (n *testNode) dial(t *testing.T, ctx context.Context, remote *testNode) contracts.Conn {
	t.Helper()
	conn, err := n.dialer.Dial(ctx, remote.id.NodeID())
	if err != nil {
		t.Fatalf("dial %s from %s: %v", remote.id.DisplayName(), n.id.DisplayName(), err)
	}
	return conn
}
