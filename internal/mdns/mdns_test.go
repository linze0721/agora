package mdns

import (
	"context"
	"crypto/sha256"
	"path/filepath"
	"slices"
	"testing"

	"connectrpc.com/connect"
	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/identity"
	"github.com/linze0721/agora/internal/peerctx"
	"github.com/linze0721/agora/internal/store"
	"github.com/linze0721/agora/internal/trust"
	"go.etcd.io/bbolt"
)

// mDNS discovery of a joiner can land while the host accepts its invite. Neither
// write may lose the other: the joiner stays trusted and keeps every address.
func TestDiscoveryAndJoinDoNotLoseEachOther(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "host.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	host, err := identity.LoadOrCreate(db, "host")
	if err != nil {
		t.Fatal(err)
	}
	joinerDB, err := store.Open(filepath.Join(t.TempDir(), "joiner.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = joinerDB.Close() })
	joiner, err := identity.LoadOrCreate(joinerDB, "joiner")
	if err != nil {
		t.Fatal(err)
	}
	peers := identity.NewPeerStore(db)
	server := trust.NewServer(host, peers, db)
	disc := New(host, peers, 7400)
	discovered := discoveredPeer{nodeID: joiner.NodeID(), pin: [sha256.Size]byte(joiner.CertHash())}
	const joinAddr = "127.0.0.1:7401"
	mdnsAddrs := []string{"192.168.1.20:7401", "10.0.0.20:7401"}
	ctx := peerctx.WithPeerNode(context.Background(), joiner.NodeID())

	for i := range 10 {
		if err := db.Update(func(tx *bbolt.Tx) error { return tx.Bucket(store.BucketPeers).Delete([]byte(joiner.NodeID())) }); err != nil {
			t.Fatal(err)
		}
		code, err := trust.GenerateInvite(db)
		if err != nil {
			t.Fatal(err)
		}
		stop, done := make(chan struct{}), make(chan error)
		go func() {
			for {
				select {
				case <-stop:
					close(done)
					return
				default:
				}
				if err := disc.upsert(discovered, slices.Clone(mdnsAddrs), ""); err != nil {
					done <- err
					return
				}
			}
		}()
		res, err := server.Join(ctx, connect.NewRequest(&agorav1.JoinRequest{
			NodeId: joiner.NodeID(), Ed25519Pub: joiner.Ed25519Pub(), CertHash: joiner.CertHash(),
			Mac: identity.InviteMAC(code, joiner.NodeID(), joiner.CertHash()), Addrs: []string{joinAddr},
		}))
		close(stop)
		if err := <-done; err != nil {
			t.Fatalf("iteration %d: upsert: %v", i, err)
		}
		if err != nil || !res.Msg.Accepted {
			t.Fatalf("iteration %d: join: %v %v", i, res, err)
		}
		// One more discovery after trust exists must keep it too.
		if err := disc.upsert(discovered, slices.Clone(mdnsAddrs), ""); err != nil {
			t.Fatal(err)
		}
		rec, err := peers.Get(joiner.NodeID())
		if err != nil {
			t.Fatal(err)
		}
		if !rec.Trusted || rec.Revoked || len(rec.Ed25519Pub) == 0 || rec.TrustedAt.IsZero() {
			t.Fatalf("iteration %d: discovery lost the invite trust: %+v", i, rec)
		}
		for _, addr := range append([]string{joinAddr}, mdnsAddrs...) {
			if !slices.Contains(rec.Addrs, addr) {
				t.Fatalf("iteration %d: address %s lost: %v", i, addr, rec.Addrs)
			}
		}
	}
}
