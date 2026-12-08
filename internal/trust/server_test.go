package trust_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"
	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/gen/agora/v1/agorav1connect"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/identity"
	"github.com/linze0721/agora/internal/mbx"
	"github.com/linze0721/agora/internal/peerctx"
	"github.com/linze0721/agora/internal/store"
	"github.com/linze0721/agora/internal/sync"
	"github.com/linze0721/agora/internal/transport"
	"github.com/linze0721/agora/internal/trust"
)

func TestInviteBootstrapsTrustOverHTTP2(t *testing.T) {
	hostPath := filepath.Join(t.TempDir(), "host.db")
	issuingDB := openDB(t, hostPath)
	code, err := trust.GenerateInvite(issuingDB)
	if err != nil {
		t.Fatal(err)
	}
	if err := issuingDB.Close(); err != nil {
		t.Fatal(err)
	}
	db := openDB(t, hostPath)
	t.Cleanup(func() { _ = db.Close() })
	host := loadID(t, db, "host")
	joinerDB := openDB(t, filepath.Join(t.TempDir(), "joiner.db"))
	t.Cleanup(func() { _ = joinerDB.Close() })
	joiner := loadID(t, joinerDB, "joiner")
	peers := identity.NewPeerStore(db)
	mux := http.NewServeMux()
	mux.Handle(agorav1connect.NewTrustServiceHandler(trust.NewServer(host, peers, db)))
	outbox := sync.NewOutbox(db, host, nil)
	const private = "visible only to the trusted peer"
	if _, err := outbox.Append(t.Context(), &contracts.SendRequest{ToNode: joiner.NodeID(), Inline: []byte(private)}); err != nil {
		t.Fatal(err)
	}
	mux.Handle(agorav1connect.NewSyncServiceHandler(sync.NewServer(outbox, mbx.New(db), db, nil, host, peerctx.PeerNode)))
	server, err := transport.New(transport.Config{
		UDPAddr: "127.0.0.1:0", TCPAddr: "127.0.0.1:0", ID: host, Verify: identity.Verifier(peers), Mux: mux,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Error(err)
		}
	})
	clientTLS := joiner.TLSConfig()
	clientTLS.InsecureSkipVerify = true // Verify the test host's generated pin below.
	clientTLS.VerifyConnection = func(state tls.ConnectionState) error {
		cert := state.PeerCertificates[0]
		pin := sha256.Sum256(cert.Raw)
		if cert.Subject.CommonName != host.NodeID() || !bytes.Equal(pin[:], host.CertHash()) {
			return fmt.Errorf("unexpected host certificate on HTTP/2 connection")
		}
		return nil
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	rt := &http.Transport{TLSClientConfig: clientTLS, Protocols: protocols}
	t.Cleanup(rt.CloseIdleConnections)
	client := &http.Client{Transport: rt}
	url := "https://" + server.TCPAddr().String()
	joinClient := agorav1connect.NewTrustServiceClient(client, url)
	syncClient := agorav1connect.NewSyncServiceClient(client, url)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()

	if _, err := pull(ctx, syncClient); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("before joining, Pull returned %v; want permission denied", err)
	}
	join := func(code, nodeID string, pin []byte) *agorav1.JoinResponse {
		t.Helper()
		reply, err := joinClient.Join(ctx, connect.NewRequest(&agorav1.JoinRequest{
			NodeId: nodeID, Ed25519Pub: joiner.Ed25519Pub(), CertHash: pin,
			Mac: identity.InviteMAC(code, nodeID, pin), Addrs: []string{"192.0.2.1:7400"},
		}))
		if err != nil {
			t.Fatal(err)
		}
		return reply.Msg
	}
	if reply := join("not-an-invite", joiner.NodeID(), joiner.CertHash()); reply.GetAccepted() {
		t.Fatal("accepted an invalid invite")
	}
	if reply := join(code, host.NodeID(), joiner.CertHash()); reply.GetAccepted() {
		t.Fatal("accepted a NodeID that does not match the TLS client certificate")
	}
	reply := join(code, joiner.NodeID(), joiner.CertHash())
	if !reply.GetAccepted() {
		t.Fatalf("valid persisted invite rejected: %s", reply.GetReason())
	}
	if reply.GetHostNodeId() != host.NodeID() || !bytes.Equal(reply.GetHostEd25519Pub(), host.Ed25519Pub()) || !bytes.Equal(reply.GetHostCertHash(), host.CertHash()) {
		t.Fatal("Join response does not identify the host")
	}
	if !identity.VerifyInviteMAC(code, reply.GetHostNodeId(), reply.GetHostCertHash(), reply.GetHostMac()) {
		t.Fatal("host did not prove possession of the invite")
	}
	peer, err := peers.Get(joiner.NodeID())
	if err != nil {
		t.Fatal(err)
	}
	if !peer.Trusted || !bytes.Equal(peer.Ed25519Pub, joiner.Ed25519Pub()) || !bytes.Equal(peer.CertHash, joiner.CertHash()) || len(peer.Addrs) != 1 || peer.Addrs[0] != "192.0.2.1:7400" {
		t.Fatalf("unexpected trusted record: %+v", peer)
	}
	if replay := join(code, joiner.NodeID(), joiner.CertHash()); replay.GetAccepted() {
		t.Fatal("accepted an already consumed invite")
	}
	msg, err := pull(ctx, syncClient)
	if err != nil || string(msg.GetEnvelope().GetContent().GetInline()) != private {
		t.Fatalf("after joining, Pull returned %v, %v; want private message", msg, err)
	}

	// A Join authenticates the claimed pin via the invite, but the connection
	// must not gain ordinary RPC access if it is using a different certificate.
	code, err = trust.GenerateInvite(db)
	if err != nil {
		t.Fatal(err)
	}
	if reply := join(code, joiner.NodeID(), host.CertHash()); !reply.GetAccepted() {
		t.Fatalf("Join with an authenticated reported pin was rejected: %s", reply.GetReason())
	}
	if _, err := pull(ctx, syncClient); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("after pin changed, the old connection returned %v; want permission denied", err)
	}
	if _, err := joinClient.Join(ctx, connect.NewRequest(&agorav1.JoinRequest{})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("after pin changed, the old connection reached Join: %v; want permission denied", err)
	}
}

func openDB(t *testing.T, path string) *store.DB {
	t.Helper()
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func loadID(t *testing.T, db *store.DB, name string) *identity.Identity {
	t.Helper()
	id, err := identity.LoadOrCreate(db, name)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func pull(ctx context.Context, syncClient agorav1connect.SyncServiceClient) (*agorav1.PullResponse, error) {
	stream, err := syncClient.Pull(ctx, connect.NewRequest(&agorav1.PullRequest{}))
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	if stream.Receive() {
		return stream.Msg(), nil
	}
	return nil, stream.Err()
}
