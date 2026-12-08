// Package audit stores an encrypted, signed audit chain and peer witness heads.
package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"time"

	"go.etcd.io/bbolt"
	"google.golang.org/protobuf/proto"

	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/store"
)

// Log appends and reads the audit chain for a local node identity.
type Log struct {
	db    *store.DB
	id    contracts.Identity
	rsa   *rsa.PrivateKey
	keyID string
}

var _ contracts.AuditLog = (*Log)(nil)

// New opens an audit log using the identity's RSAKey capability for DEK wrapping.
func New(db *store.DB, id contracts.Identity) (*Log, error) {
	identity, ok := id.(interface{ RSAKey() *rsa.PrivateKey })
	if !ok {
		return nil, fmt.Errorf("audit identity does not provide an RSA key")
	}
	key := identity.RSAKey()
	if key == nil {
		return nil, fmt.Errorf("audit identity does not have an RSA key")
	}
	keyID, err := publicKeyID(&key.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("fingerprint owner key: %w", err)
	}
	return &Log{db: db, id: id, rsa: key, keyID: keyID}, nil
}

// Record encrypts an event's details and appends the signed record atomically.
// Record timestamps are Unix nanoseconds.
func (l *Log) Record(ctx context.Context, e *contracts.AuditEvent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if e == nil {
		return fmt.Errorf("missing audit event")
	}
	rec := &agorav1.AuditRecord{
		Ts:      time.Now().UnixNano(),
		GrantId: e.GrantID,
		Actor:   e.Actor,
		Action:  e.Action,
		Target:  e.Target,
		Bytes:   e.Bytes,
		Result:  e.Result,
	}
	if err := l.encrypt(rec, e); err != nil {
		return err
	}
	err := l.db.Update(func(tx *bbolt.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		bucket := tx.Bucket(store.BucketAudit)
		previous, err := lastRecord(bucket)
		if err != nil {
			return err
		}
		var prevHash [sha256.Size]byte
		if previous != nil {
			prevHash, err = recordHash(previous)
			if err != nil {
				return err
			}
		}
		rec.Seq = previous.GetSeq() + 1
		if rec.Seq == 0 {
			return fmt.Errorf("audit sequence exhausted")
		}
		rec.PrevHash = prevHash[:]
		hash, err := recordHash(rec)
		if err != nil {
			return err
		}
		rec.Sig = l.id.Sign(hash[:])
		raw, err := wire.Marshal(rec)
		if err != nil {
			return fmt.Errorf("marshal audit record %d: %w", rec.Seq, err)
		}
		return bucket.Put(binary.BigEndian.AppendUint64(nil, rec.Seq), raw)
	})
	if err != nil {
		return fmt.Errorf("append audit record: %w", err)
	}
	return nil
}

// Head returns the latest record's hash and signature, or (nil, nil) on an empty chain.
func (l *Log) Head() (head *agorav1.ChainHead, err error) {
	err = l.db.View(func(tx *bbolt.Tx) error {
		rec, err := lastRecord(tx.Bucket(store.BucketAudit))
		if err != nil || rec == nil {
			return err
		}
		head, err = l.headFor(rec)
		return err
	})
	return head, err
}

// SignedHead returns Head for witness publication.
func (l *Log) SignedHead() (*agorav1.ChainHead, error) { return l.Head() }

// Query returns records for exactly grantID from fromSeq (inclusive), with one
// gap per contiguous run of omitted records and the head from the same snapshot.
// A fromSeq of zero starts at genesis. The empty chain has a nil head.
func (l *Log) Query(grantID string, fromSeq uint64) (records []*agorav1.AuditRecord, gaps []*agorav1.AuditGap, head *agorav1.ChainHead, err error) {
	err = l.db.View(func(tx *bbolt.Tx) error {
		cursor := tx.Bucket(store.BucketAudit).Cursor()
		var last *agorav1.AuditRecord
		var gap *agorav1.AuditGap
		seq := max(fromSeq, 1)
		var start [8]byte
		binary.BigEndian.PutUint64(start[:], seq)
		for key, raw := cursor.Seek(start[:]); key != nil; key, raw = cursor.Next() {
			rec, err := decodeRecord(key, raw)
			if err != nil {
				return err
			}
			if rec.Seq != seq {
				return fmt.Errorf("missing audit record at sequence %d", seq)
			}
			seq++
			if rec.GrantId == grantID {
				if gap != nil {
					hash, err := recordHash(last)
					if err != nil {
						return err
					}
					gap.ToSeq, gap.HashAtTo = last.Seq, hash[:]
					gap = nil
				}
				records = append(records, rec)
			} else if gap == nil {
				gap = &agorav1.AuditGap{FromSeq: rec.Seq}
				gaps = append(gaps, gap)
			}
			last = rec
		}
		if last == nil {
			var err error
			last, err = lastRecord(cursor.Bucket())
			if err != nil || last == nil {
				return err
			}
		}
		h, err := l.headFor(last)
		if err != nil {
			return err
		}
		head = h
		if gap != nil {
			gap.ToSeq, gap.HashAtTo = h.Seq, h.Hash
		}
		return nil
	})
	if err != nil {
		return nil, nil, nil, err
	}
	return records, gaps, head, nil
}

// VerifyChain checks the persisted sequence, parent hashes and node signatures
// from genesis. An empty chain is valid.
func (l *Log) VerifyChain(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	pub := l.id.Ed25519Pub()
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid audit signing public key")
	}
	return l.db.View(func(tx *bbolt.Tx) error {
		cursor := tx.Bucket(store.BucketAudit).Cursor()
		var prevHash [sha256.Size]byte
		seq := uint64(1)
		for key, raw := cursor.First(); key != nil; key, raw = cursor.Next() {
			if err := ctx.Err(); err != nil {
				return err
			}
			rec, err := decodeRecord(key, raw)
			if err != nil {
				return err
			}
			if rec.Seq != seq || !bytes.Equal(rec.PrevHash, prevHash[:]) {
				return fmt.Errorf("invalid audit link at sequence %d", seq)
			}
			hash, err := recordHash(rec)
			if err != nil {
				return err
			}
			if !ed25519.Verify(pub, hash[:], rec.Sig) {
				return fmt.Errorf("invalid audit signature at sequence %d", seq)
			}
			prevHash = hash
			seq++
		}
		return nil
	})
}

func (l *Log) headFor(rec *agorav1.AuditRecord) (*agorav1.ChainHead, error) {
	hash, err := recordHash(rec)
	if err != nil {
		return nil, err
	}
	return &agorav1.ChainHead{NodeId: l.id.NodeID(), Seq: rec.Seq, Hash: hash[:], Ts: rec.Ts, Sig: rec.Sig}, nil
}

var wire = proto.MarshalOptions{Deterministic: true}

// Use deterministic protobuf encoding because wrapped_dek is a map. The record
// is private to the current operation, so temporarily clearing Sig needs no clone.
func recordHash(rec *agorav1.AuditRecord) ([sha256.Size]byte, error) {
	sig := rec.Sig
	rec.Sig = nil
	raw, err := wire.Marshal(rec)
	rec.Sig = sig
	if err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("hash audit record %d: %w", rec.Seq, err)
	}
	return sha256.Sum256(raw), nil
}

func lastRecord(bucket *bbolt.Bucket) (*agorav1.AuditRecord, error) {
	key, raw := bucket.Cursor().Last()
	if key == nil {
		return nil, nil
	}
	return decodeRecord(key, raw)
}

func decodeRecord(key, raw []byte) (*agorav1.AuditRecord, error) {
	if len(key) != 8 {
		return nil, fmt.Errorf("invalid audit record storage key")
	}
	seq := binary.BigEndian.Uint64(key)
	rec := new(agorav1.AuditRecord)
	if err := proto.Unmarshal(raw, rec); err != nil {
		return nil, fmt.Errorf("decode audit record %d: %w", seq, err)
	}
	if seq == 0 || rec.Seq != seq {
		return nil, fmt.Errorf("audit record sequence %d does not match valid storage sequence (key: %d)", rec.Seq, seq)
	}
	return rec, nil
}
