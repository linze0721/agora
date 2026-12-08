package blob

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"

	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/store"
	"go.etcd.io/bbolt"
)

const (
	chunkSize = 256 << 10
	hashLen   = sha256.Size * 2
	gcAge     = 24 * time.Hour
)

var ErrNotFound = errors.New("blob not found")

type Store struct{ db *store.DB }

var _ contracts.BlobStore = (*Store)(nil)

func New(db *store.DB) *Store { return &Store{db: db} }

type metadata struct {
	Size      uint64    `json:"size"`
	Mime      string    `json:"mime"`
	Name      string    `json:"name"`
	RefCount  int64     `json:"refcount"`
	CreatedAt time.Time `json:"created_at"`
}

func hashKey(sum string) ([]byte, error) {
	var decoded [sha256.Size]byte
	if len(sum) != hashLen {
		return nil, fmt.Errorf("invalid SHA-256 %q", sum)
	}
	if _, err := hex.Decode(decoded[:], []byte(sum)); err != nil {
		return nil, fmt.Errorf("invalid SHA-256 %q: %w", sum, err)
	}
	return []byte(strings.ToLower(sum)), nil
}

func (s *Store) Put(ctx context.Context, r io.Reader, size uint64, sum, mime, name string) (bool, error) {
	key, err := hashKey(sum)
	if err != nil {
		return false, err
	}
	var already bool
	err = s.db.Update(func(tx *bbolt.Tx) error {
		var err error
		already, err = put(ctx, tx, r, size, key, mime, name)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("put blob %s: %w", key, err)
	}
	return already, nil
}

// put hashes as it reads and stores each chunk in the same transaction as the
// metadata. A bad hash, wrong size or failed read rolls back all the chunks.
func put(ctx context.Context, tx *bbolt.Tx, r io.Reader, size uint64, key []byte, mime, name string) (bool, error) {
	if size > (uint64(math.MaxUint32)+1)*chunkSize {
		return false, errors.New("blob exceeds chunk index limit")
	}
	meta, data := tx.Bucket(store.BucketBlobs), tx.Bucket(store.BucketBlobData)
	already := meta.Get(key) != nil
	var ck [hashLen + 4]byte
	copy(ck[:], key)
	hash := sha256.New()
	var chunk []byte
	for offset := uint64(0); offset < size; {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		n := int(min(size-offset, chunkSize))
		if !already || chunk == nil {
			// bbolt retains values until commit; only duplicates can reuse a buffer.
			chunk = make([]byte, n)
		}
		if _, err := io.ReadFull(r, chunk[:n]); err != nil {
			return false, fmt.Errorf("read blob chunk at %d: %w", offset, err)
		}
		_, _ = hash.Write(chunk[:n])
		if !already {
			binary.BigEndian.PutUint32(ck[hashLen:], uint32(offset/chunkSize))
			if err := data.Put(ck[:], chunk[:n]); err != nil {
				return false, err
			}
		}
		offset += uint64(n)
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	var extra [1]byte
	if n, err := io.ReadFull(r, extra[:]); n > 0 {
		return false, errors.New("blob data exceeds declared size")
	} else if err != io.EOF {
		return false, fmt.Errorf("read blob end: %w", err)
	}
	var digest [sha256.Size]byte
	var hexDigest [hashLen]byte
	hex.Encode(hexDigest[:], hash.Sum(digest[:0]))
	if !bytes.Equal(hexDigest[:], key) {
		return false, errors.New("blob SHA-256 mismatch")
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if already {
		return true, nil
	}
	m := metadata{Size: size, Mime: mime, Name: name, CreatedAt: time.Now().UTC()}
	return false, saveMetadata(meta, key, &m)
}

func readMetadata(bucket *bbolt.Bucket, key []byte) (metadata, error) {
	var m metadata
	v := bucket.Get(key)
	if v == nil {
		return m, ErrNotFound
	}
	return m, json.Unmarshal(v, &m)
}

func saveMetadata(bucket *bbolt.Bucket, key []byte, m *metadata) error {
	v, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return bucket.Put(key, v)
}

// AddReference takes a reference in the transaction that records its owner.
// If content is non-nil it also stores the inline content with this reference.
func (s *Store) AddReference(ctx context.Context, tx *bbolt.Tx, ref *agorav1.BlobRef, mime string, content []byte) error {
	key, err := hashKey(ref.GetSha256())
	if err != nil {
		return err
	}
	if content != nil {
		if _, err := put(ctx, tx, bytes.NewReader(content), ref.GetSize(), key, mime, ref.GetName()); err != nil {
			return err
		}
	}
	b := tx.Bucket(store.BucketBlobs)
	m, err := readMetadata(b, key)
	if err != nil {
		return err
	}
	if m.Size != ref.GetSize() {
		return errors.New("blob reference size mismatch")
	}
	return adjustReference(b, key, &m, 1)
}

func (s *Store) IncrRef(sum string) error { return s.changeRef(sum, 1) }
func (s *Store) DecrRef(sum string) error { return s.changeRef(sum, -1) }

func (s *Store) changeRef(sum string, delta int64) error {
	key, err := hashKey(sum)
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(store.BucketBlobs)
		m, err := readMetadata(b, key)
		if err != nil {
			return fmt.Errorf("change reference for %s: %w", key, err)
		}
		return adjustReference(b, key, &m, delta)
	})
}

func adjustReference(b *bbolt.Bucket, key []byte, m *metadata, delta int64) error {
	if delta < 0 && m.RefCount <= 0 {
		return nil
	}
	if delta > 0 && m.RefCount == math.MaxInt64 {
		return errors.New("blob reference count exhausted")
	}
	m.RefCount += delta
	return saveMetadata(b, key, m)
}

func (s *Store) Has(sum string) bool {
	key, err := hashKey(sum)
	if err != nil {
		return false
	}
	var found bool
	_ = s.db.View(func(tx *bbolt.Tx) error {
		found = tx.Bucket(store.BucketBlobs).Get(key) != nil
		return nil
	})
	return found
}

// Open returns a streaming snapshot; the caller must close it promptly.
func (s *Store) Open(ctx context.Context, sum string) (io.ReadCloser, *agorav1.BlobRef, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, "", err
	}
	key, err := hashKey(sum)
	if err != nil {
		return nil, nil, "", err
	}
	tx, err := s.db.Begin(false)
	if err != nil {
		return nil, nil, "", fmt.Errorf("open blob %s: %w", key, err)
	}
	m, err := readMetadata(tx.Bucket(store.BucketBlobs), key)
	if err != nil {
		_ = tx.Rollback()
		return nil, nil, "", fmt.Errorf("open blob %s: %w", key, err)
	}
	r := &reader{ctx: ctx, tx: tx, data: tx.Bucket(store.BucketBlobData), size: m.Size}
	copy(r.key[:], key)
	return r, &agorav1.BlobRef{Sha256: string(key), Size: m.Size, Name: m.Name}, m.Mime, nil
}

type reader struct {
	ctx          context.Context
	tx           *bbolt.Tx
	data         *bbolt.Bucket
	key          [hashLen + 4]byte
	size, offset uint64
	chunk        []byte
}

func (r *reader) Read(p []byte) (int, error) {
	if r.tx == nil {
		return 0, io.ErrClosedPipe
	}
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if r.offset == r.size {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	if len(r.chunk) == 0 {
		binary.BigEndian.PutUint32(r.key[hashLen:], uint32(r.offset/chunkSize))
		r.chunk = r.data.Get(r.key[:])
		if uint64(len(r.chunk)) != min(r.size-r.offset, chunkSize) {
			return 0, fmt.Errorf("invalid blob chunk at %d: %w", r.offset, io.ErrUnexpectedEOF)
		}
	}
	n := copy(p, r.chunk)
	r.chunk = r.chunk[n:]
	r.offset += uint64(n)
	return n, nil
}

func (r *reader) Close() error {
	if r.tx == nil {
		return nil
	}
	err := r.tx.Rollback()
	r.tx, r.data, r.chunk = nil, nil, nil
	return err
}

func (s *Store) GC(ctx context.Context) error {
	cutoff := time.Now().Add(-gcAge)
	return s.db.Update(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(store.BucketBlobs).Cursor()
		data := tx.Bucket(store.BucketBlobData).Cursor()
		var key [hashLen + 4]byte
		for k, v := meta.First(); k != nil; {
			if err := ctx.Err(); err != nil {
				return err
			}
			var m metadata
			if err := json.Unmarshal(v, &m); err != nil {
				return fmt.Errorf("read blob metadata %s: %w", k, err)
			}
			if m.RefCount > 0 || !m.CreatedAt.Before(cutoff) {
				k, v = meta.Next()
				continue
			}
			prefix := key[:hashLen]
			copy(prefix, k)
			for ck, _ := data.Seek(prefix); bytes.HasPrefix(ck, prefix); ck, _ = data.Seek(key[:]) {
				if err := ctx.Err(); err != nil {
					return err
				}
				copy(key[:], ck)
				if err := data.Delete(); err != nil {
					return err
				}
			}
			if err := meta.Delete(); err != nil {
				return err
			}
			k, v = meta.Seek(prefix)
		}
		return ctx.Err()
	})
}
