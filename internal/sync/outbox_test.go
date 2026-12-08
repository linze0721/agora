package sync_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"io"
	"path/filepath"
	"slices"
	"testing"

	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/blob"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/store"
	"github.com/linze0721/agora/internal/sync"
	"google.golang.org/protobuf/proto"
)

type testIdentity struct {
	node string
	key  ed25519.PrivateKey
}

func (id testIdentity) NodeID() string                 { return id.node }
func (id testIdentity) DisplayName() string            { return id.node }
func (id testIdentity) Ed25519Pub() ed25519.PublicKey   { return id.key.Public().(ed25519.PublicKey) }
func (id testIdentity) Sign(msg []byte) []byte         { return ed25519.Sign(id.key, msg) }
func (id testIdentity) TLSConfig(...string) *tls.Config { return nil }
func (id testIdentity) CertHash() []byte               { return nil }

func newTestOutbox(t *testing.T, node string) (*store.DB, testIdentity, *blob.Store, *sync.Outbox) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	id := testIdentity{node, key}
	blobs := blob.New(db)
	return db, id, blobs, sync.NewOutbox(db, id, blobs)
}

func appendMessage(t *testing.T, outbox *sync.Outbox, req contracts.SendRequest) *agorav1.Envelope {
	t.Helper()
	env, err := outbox.Append(t.Context(), &req)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func TestOutboxPullFiltersUnicastAndTopicAndPreservesWatermark(t *testing.T) {
	_, id, _, outbox := newTestOutbox(t, "alice")
	first := appendMessage(t, outbox, contracts.SendRequest{ToNode: "bob", Mime: "text/plain", Inline: []byte("first")})
	appendMessage(t, outbox, contracts.SendRequest{ToNode: "eve", Topic: "subscribed"})
	appendMessage(t, outbox, contracts.SendRequest{Topic: "other"})
	fourth := appendMessage(t, outbox, contracts.SendRequest{Topic: "subscribed"})
	appendMessage(t, outbox, contracts.SendRequest{ToNode: "eve"})
	pull := func(from uint64, topics []string, max uint32, want ...uint64) {
		t.Helper()
		msgs, high, err := outbox.Pull("bob", from, topics, max)
		var seqs []uint64
		for _, e := range msgs {
			seqs = append(seqs, e.GetSeq())
		}
		if err != nil || high != 5 || !slices.Equal(seqs, want) {
			t.Fatalf("pull from %d = (seqs %v, high %d, %v), want %v at high 5", from, seqs, high, err, want)
		}
	}
	pull(0, []string{"subscribed"}, 1, 1)
	pull(1, []string{"subscribed"}, 10, 4)
	pull(0, nil, 10, 1)
	pull(5, []string{"subscribed"}, 10)
	for _, env := range []*agorav1.Envelope{first, fourth} {
		unsigned := proto.CloneOf(env)
		unsigned.Sig = nil
		wire, err := (proto.MarshalOptions{Deterministic: true}).Marshal(unsigned)
		if err != nil || !ed25519.Verify(id.Ed25519Pub(), wire, env.GetSig()) {
			t.Fatalf("invalid envelope signature at seq %d: %v", env.GetSeq(), err)
		}
	}
}

func TestOutboxPromotesOversizedInlineContent(t *testing.T) {
	_, _, blobs, outbox := newTestOutbox(t, "alice")
	contents := bytes.Repeat([]byte("data"), 9_000)
	env := appendMessage(t, outbox, contracts.SendRequest{ToNode: "bob", Mime: "text/plain", Inline: contents})
	content := env.GetContent()
	if content.GetInline() != nil || content.GetBlob().GetSize() != uint64(len(contents)) {
		t.Fatalf("not a blob reference: %v", content.GetBlob())
	}
	r, _, mime, err := blobs.Open(context.Background(), content.GetBlob().GetSha256())
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	got, err := io.ReadAll(r)
	if err != nil || mime != "text/plain" || !bytes.Equal(got, contents) {
		t.Fatalf("read promoted blob = (%d bytes, %q, %v)", len(got), mime, err)
	}
}
