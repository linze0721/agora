package audit_test

import (
	"path/filepath"
	"testing"

	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/audit"
	"github.com/linze0721/agora/internal/store"
	"google.golang.org/protobuf/proto"
)

func TestWitnessReturnsHighestPersistedSequenceForExactNode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "witness.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if db != nil {
			db.Close()
		}
	})
	w := audit.NewWitness(db)
	latest := &agorav1.ChainHead{NodeId: "peer", Seq: 256, Hash: []byte("latest hash"), Ts: 3, Sig: []byte("signature")}
	for _, head := range []*agorav1.ChainHead{
		latest,
		{NodeId: "peer-longer", Seq: 257},
		{NodeId: "peer", Seq: 255},
		latest,
	} {
		if err := w.Put(head); err != nil {
			t.Fatal(err)
		}
	}
	fork := proto.CloneOf(latest)
	fork.Hash = []byte("conflicting hash")
	if err := w.Put(fork); err == nil {
		t.Fatal("witness allowed a conflicting head to overwrite its evidence")
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	w = audit.NewWitness(db)
	if got, err := w.Latest("peer"); err != nil || !proto.Equal(got, latest) {
		t.Fatalf("Latest(peer) = %v, %v; want %v", got, err, latest)
	}
	if got, err := w.Latest("pee"); err != nil || got != nil {
		t.Fatalf("Latest(pee) = %v, %v; want nil, nil", got, err)
	}
}
