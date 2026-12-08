package blob_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"testing"

	"github.com/linze0721/agora/internal/blob"
	"github.com/linze0721/agora/internal/store"
	"go.etcd.io/bbolt"
)

func TestBlobRoundtripAndDuplicate(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	blobs := blob.New(db)
	ctx := context.Background()
	contents := bytes.Repeat([]byte("multi-chunk!"), 50_000)
	key := fmt.Sprintf("%x", sha256.Sum256(contents))
	if duplicate, err := blobs.Put(ctx, bytes.NewReader(contents), uint64(len(contents)), key, "text/plain", "test.txt"); err != nil || duplicate {
		t.Fatalf("initial put = (%v, %v)", duplicate, err)
	}
	if duplicate, err := blobs.Put(ctx, bytes.NewReader(contents), uint64(len(contents)), key, "image/png", "duplicate.png"); err != nil || !duplicate {
		t.Fatalf("second put = (%v, %v)", duplicate, err)
	}
	r, ref, mime, err := blobs.Open(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	got, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(got, contents) {
		t.Fatalf("roundtrip read = (%d bytes, %v)", len(got), err)
	}
	if ref.GetSha256() != key || ref.GetSize() != uint64(len(contents)) || ref.GetName() != "test.txt" || mime != "text/plain" {
		t.Fatalf("metadata = (%v, %q)", ref, mime)
	}
}

func TestBlobRejectsCorruptUpload(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	blobs := blob.New(db)
	ctx := context.Background()
	contents := bytes.Repeat([]byte("a"), 300_000)
	corrupt := bytes.Repeat([]byte("b"), len(contents))
	key := fmt.Sprintf("%x", sha256.Sum256(contents))
	if _, err := blobs.Put(ctx, bytes.NewReader(corrupt), uint64(len(corrupt)), key, "", ""); err == nil {
		t.Fatal("accepted a bad hash")
	}
	if r, _, _, err := blobs.Open(ctx, key); !errors.Is(err, blob.ErrNotFound) {
		if r != nil {
			_ = r.Close()
		}
		t.Fatalf("bad upload marked as available: %v", err)
	}
	if _, err := blobs.Put(ctx, bytes.NewReader(contents), uint64(len(contents)-1), key, "", ""); err == nil {
		t.Fatal("accepted a wrong size")
	}
	if duplicate, err := blobs.Put(ctx, bytes.NewReader(contents), uint64(len(contents)), key, "", ""); err != nil || duplicate {
		t.Fatalf("put after rejection = (%v, %v)", duplicate, err)
	}
	if _, err := blobs.Put(ctx, bytes.NewReader(corrupt), uint64(len(corrupt)), key, "", ""); err == nil {
		t.Fatal("accepted corrupt data addressed to an existing blob")
	}
}

func TestBlobGCOnlyRemovesOldUnreferencedBlobs(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	blobs := blob.New(db)
	ctx := context.Background()
	put := func(fill byte) string {
		t.Helper()
		data := bytes.Repeat([]byte{fill}, 300_000)
		key := fmt.Sprintf("%x", sha256.Sum256(data))
		if _, err := blobs.Put(ctx, bytes.NewReader(data), uint64(len(data)), key, "", ""); err != nil {
			t.Fatal(err)
		}
		return key
	}
	fresh, old1, old2, referenced := put('a'), put('b'), put('c'), put('d')
	if err := blobs.IncrRef(referenced); err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(store.BucketBlobs)
		for _, key := range []string{old1, old2, referenced} {
			var m map[string]json.RawMessage
			if err := json.Unmarshal(bucket.Get([]byte(key)), &m); err != nil {
				return err
			}
			m["created_at"] = json.RawMessage(`"2020-01-01T00:00:00Z"`)
			data, err := json.Marshal(m)
			if err != nil {
				return err
			}
			if err := bucket.Put([]byte(key), data); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := blobs.GC(ctx); err != nil {
		t.Fatal(err)
	}
	if blobs.Has(old1) || blobs.Has(old2) || !blobs.Has(fresh) || !blobs.Has(referenced) {
		t.Fatal("GC failed to distinguish old unreferenced blobs from live blobs")
	}
	if err := blobs.DecrRef(referenced); err != nil {
		t.Fatal(err)
	}
	if err := blobs.GC(ctx); err != nil {
		t.Fatal(err)
	}
	if blobs.Has(referenced) || !blobs.Has(fresh) {
		t.Fatal("GC did not reclaim an old blob after its last reference was released")
	}
}
