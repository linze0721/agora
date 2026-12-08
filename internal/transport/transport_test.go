package transport_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"connectrpc.com/connect"
	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/gen/agora/v1/agorav1connect"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/identity"
	"github.com/linze0721/agora/internal/peerctx"
	"github.com/linze0721/agora/internal/transport"
)

func TestQUICConnectUnaryAuthenticatesPeer(t *testing.T) {
	alice, bob := node(t, "alice"), node(t, "bob")
	mux := http.NewServeMux()
	path, handler := agorav1connect.NewAdminServiceHandler(peerInfoEcho{})
	mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test-HTTP-Version", r.Proto)
		handler.ServeHTTP(w, r)
	})
	server := startNode(t, bob, &peerStore{record(alice, "")}, mux, nil)
	local := startNode(t, alice, &peerStore{record(bob, server.UDPAddr().String())}, http.NewServeMux(), nil)
	if local.UDPAddr().String() == server.UDPAddr().String() {
		t.Fatal("nodes share a UDP listener")
	}
	dialer := newDialer(t, alice, server.UDPAddr().String(), bob)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	conn, err := dialer.Dial(ctx, bob.NodeID())
	if err != nil {
		t.Fatal(err)
	}
	client := agorav1connect.NewAdminServiceClient(conn.HTTPClient(), "https://"+server.UDPAddr().String()+"/")
	reply, err := client.PeerInfo(ctx, connect.NewRequest(&agorav1.PeerInfoRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if got := reply.Msg.GetIdentity().GetNodeId(); got != "alice" {
		t.Fatalf("peer = %q; want alice", got)
	}
	if got := reply.Header().Get("X-Test-HTTP-Version"); got != "HTTP/3.0" {
		t.Fatalf("protocol = %q; want HTTP/3.0", got)
	}
}

func TestUnknownPeerCanReachOnlyJoin(t *testing.T) {
	alice, bob := node(t, "alice"), node(t, "bob")
	mux := http.NewServeMux()
	mux.Handle(agorav1connect.NewTrustServiceHandler(agorav1connect.UnimplementedTrustServiceHandler{}))
	mux.Handle(agorav1connect.NewSyncServiceHandler(agorav1connect.UnimplementedSyncServiceHandler{}))
	server := startNode(t, bob, &peerStore{record(bob, "")}, mux, nil)
	addr := server.UDPAddr().String()
	dialer := newDialer(t, alice, addr, bob)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	conn, err := dialer.Dial(ctx, bob.NodeID())
	if err != nil {
		t.Fatalf("unknown peer could not establish a connection for Join: %v", err)
	}
	baseURL := "https://" + addr + "/"
	join := agorav1connect.NewTrustServiceClient(conn.HTTPClient(), baseURL)
	if _, err := join.Join(ctx, connect.NewRequest(&agorav1.JoinRequest{})); connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Fatalf("Join returned %v; want to reach the registered Join handler", err)
	}
	sync := agorav1connect.NewSyncServiceClient(conn.HTTPClient(), baseURL)
	stream, err := sync.Pull(ctx, connect.NewRequest(&agorav1.PullRequest{}))
	if err == nil {
		defer stream.Close()
		if stream.Receive() {
			t.Fatal("unknown peer received a SyncService response")
		}
		err = stream.Err()
	}
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("unknown peer called SyncService: %v; want permission denied", err)
	}
}

func TestJoinRejectsKnownPeerWithMismatchedCertificate(t *testing.T) {
	alice, bob := node(t, "alice"), node(t, "bob")
	replacement := node(t, alice.NodeID())
	mux := http.NewServeMux()
	mux.Handle(agorav1connect.NewTrustServiceHandler(agorav1connect.UnimplementedTrustServiceHandler{}))
	server := startNode(t, bob, &peerStore{record(alice, "")}, mux, nil)
	addr := server.UDPAddr().String()
	dialer := newDialer(t, replacement, addr, bob)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	conn, err := dialer.Dial(ctx, bob.NodeID())
	if err != nil {
		return // QUIC can report the server's TLS rejection at dial or at first use.
	}
	join := agorav1connect.NewTrustServiceClient(conn.HTTPClient(), "https://"+addr+"/")
	if _, err := join.Join(ctx, connect.NewRequest(&agorav1.JoinRequest{})); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("Join returned %v; want TLS rejection for a known peer with the wrong pin", err)
	}
}

func TestDialRejectsUnexpectedCertificatePin(t *testing.T) {
	alice, bob := node(t, "alice"), node(t, "bob")
	server := startNode(t, bob, &peerStore{record(alice, "")}, http.NewServeMux(), nil)
	peer := record(bob, server.UDPAddr().String())
	peer.CertHash = alice.CertHash()
	ps := &peerStore{peer}
	dialer := transport.NewDialer(alice, ps, identity.Verifier(ps))
	t.Cleanup(dialer.Shutdown)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if _, err := dialer.Dial(ctx, bob.NodeID()); !errors.Is(err, identity.ErrCertMismatch) {
		t.Fatalf("dial with wrong peer pin: %v; want certificate mismatch", err)
	}
}

type peerInfoEcho struct {
	agorav1connect.UnimplementedAdminServiceHandler
}

func (peerInfoEcho) PeerInfo(ctx context.Context, _ *connect.Request[agorav1.PeerInfoRequest]) (*connect.Response[agorav1.PeerInfoResponse], error) {
	return connect.NewResponse(&agorav1.PeerInfoResponse{Identity: &agorav1.NodeIdentity{NodeId: peerctx.PeerNode(ctx)}}), nil
}

type testNode struct {
	cert tls.Certificate
	id   string
	pub  ed25519.PublicKey
	key  ed25519.PrivateKey
	hash [32]byte
}

func node(t *testing.T, id string) *testNode {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: id}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return &testNode{id: id, pub: pub, key: key, hash: sha256.Sum256(der), cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}}
}

func (n *testNode) NodeID() string                { return n.id }
func (n *testNode) DisplayName() string           { return n.id }
func (n *testNode) Ed25519Pub() ed25519.PublicKey { return n.pub }
func (n *testNode) Sign(msg []byte) []byte        { return ed25519.Sign(n.key, msg) }
func (n *testNode) CertHash() []byte              { return n.hash[:] }
func (n *testNode) TLSConfig(alpn ...string) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{n.cert}, NextProtos: alpn}
}

func record(node *testNode, addr string) *contracts.PeerRecord {
	return &contracts.PeerRecord{NodeID: node.NodeID(), CertHash: node.CertHash(), Ed25519Pub: node.pub, Trusted: true, Addrs: []string{addr}}
}

type peerStore struct{ rec *contracts.PeerRecord }

func (s *peerStore) Get(id string) (*contracts.PeerRecord, error) {
	if id != s.rec.NodeID {
		return nil, identity.ErrPeerNotFound
	}
	return s.rec, nil
}
func (s *peerStore) Put(*contracts.PeerRecord) error { return fmt.Errorf("read-only peer store") }
func (s *peerStore) List() ([]*contracts.PeerRecord, error) {
	return []*contracts.PeerRecord{s.rec}, nil
}
func (s *peerStore) Revoke(string) error { return fmt.Errorf("read-only peer store") }

func startNode(t *testing.T, id *testNode, ps *peerStore, mux *http.ServeMux, onTunnel func(net.Conn, transport.TunnelMeta)) *transport.Transport {
	t.Helper()
	tr, err := transport.New(transport.Config{UDPAddr: "127.0.0.1:0", TCPAddr: "127.0.0.1:0", ID: id, Verify: identity.Verifier(ps), Mux: mux, OnTunnel: onTunnel})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := tr.Close(); err != nil {
			t.Error(err)
		}
	})
	return tr
}

func newDialer(t *testing.T, local *testNode, addr string, remote *testNode) *transport.Dialer {
	t.Helper()
	ps := &peerStore{record(remote, addr)}
	d := transport.NewDialer(local, ps, identity.Verifier(ps))
	t.Cleanup(d.Shutdown)
	return d
}
