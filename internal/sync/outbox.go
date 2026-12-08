package sync

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/blob"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/store"
	"go.etcd.io/bbolt"
	"google.golang.org/protobuf/proto"
)

const (
	inlineLimit = 32 << 10
	pullBatch   = 128
)

type Outbox struct {
	db    *store.DB
	id    contracts.Identity
	blobs *blob.Store

	cursorMu sync.Mutex
	cursors  map[string]*receiveCursor
}

var _ contracts.Outbox = (*Outbox)(nil)

func NewOutbox(db *store.DB, id contracts.Identity, blobs *blob.Store) *Outbox {
	return &Outbox{db: db, id: id, blobs: blobs, cursors: make(map[string]*receiveCursor)}
}

func (o *Outbox) Append(ctx context.Context, req *contracts.SendRequest) (*agorav1.Envelope, error) {
	if req == nil || req.ToNode == "" && req.Topic == "" {
		return nil, errors.New("append envelope: missing destination")
	}
	if req.BlobRef != nil && len(req.Inline) != 0 {
		return nil, errors.New("append envelope: blob reference and inline content are mutually exclusive")
	}
	var uuid [16]byte
	_, _ = rand.Read(uuid[:])
	uuid[6] = uuid[6]&0x0f | 0x40
	uuid[8] = uuid[8]&0x3f | 0x80
	env := &agorav1.Envelope{
		MsgId:     fmt.Sprintf("%x-%x-%x-%x-%x", uuid[:4], uuid[4:6], uuid[6:8], uuid[8:10], uuid[10:]),
		FromNode:  o.id.NodeID(),
		FromAgent: req.FromAgent,
		ToNode:    req.ToNode,
		ToAgent:   req.ToAgent,
		Topic:     req.Topic,
		Mode:      req.Mode,
		Content:   &agorav1.Content{Mime: req.Mime},
		CreatedAt: time.Now().UnixNano(),
	}
	ref := proto.CloneOf(req.BlobRef)
	var promoted []byte
	if len(req.Inline) > inlineLimit {
		promoted = req.Inline
		ref = &agorav1.BlobRef{Sha256: fmt.Sprintf("%x", sha256.Sum256(promoted)), Size: uint64(len(promoted))}
	}
	if ref == nil {
		env.Content.Body = &agorav1.Content_Inline{Inline: bytes.Clone(req.Inline)}
	} else {
		env.Content.Body = &agorav1.Content_Blob{Blob: ref}
	}
	marshal := proto.MarshalOptions{Deterministic: true}
	err := o.db.Update(func(tx *bbolt.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		b := tx.Bucket(store.BucketOutbox)
		if b.Sequence() == math.MaxUint64 {
			return errors.New("outbox sequence exhausted")
		}
		var err error
		if env.Seq, err = b.NextSequence(); err != nil {
			return err
		}
		// The new envelope is unsigned until its canonical bytes have been signed.
		unsigned, err := marshal.Marshal(env)
		if err != nil {
			return err
		}
		env.Sig = o.id.Sign(unsigned)
		encoded, err := marshal.Marshal(env)
		if err != nil {
			return err
		}
		if ref != nil {
			if err := o.blobs.AddReference(ctx, tx, ref, req.Mime, promoted); err != nil {
				return fmt.Errorf("reference blob: %w", err)
			}
		}
		var key [8]byte
		binary.BigEndian.PutUint64(key[:], env.Seq)
		return b.Put(key[:], encoded)
	})
	if err != nil {
		return nil, fmt.Errorf("append envelope: %w", err)
	}
	return env, nil
}

func (o *Outbox) High() uint64 {
	var high uint64
	_ = o.db.View(func(tx *bbolt.Tx) error {
		high = tx.Bucket(store.BucketOutbox).Sequence()
		return nil
	})
	return high
}

func (o *Outbox) Pull(peer string, fromSeq uint64, topics []string, max uint32) ([]*agorav1.Envelope, uint64, error) {
	return o.pull(peer, fromSeq, topicSet(topics), max)
}

func (o *Outbox) pull(peer string, fromSeq uint64, topics map[string]struct{}, max uint32) ([]*agorav1.Envelope, uint64, error) {
	if max == 0 {
		max = pullBatch
	}
	var high uint64
	var msgs []*agorav1.Envelope
	err := o.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(store.BucketOutbox)
		high = b.Sequence()
		if fromSeq >= high {
			return nil
		}
		c := b.Cursor()
		var start [8]byte
		binary.BigEndian.PutUint64(start[:], fromSeq+1)
		var env *agorav1.Envelope
		for key, encoded := c.Seek(start[:]); key != nil; key, encoded = c.Next() {
			if env == nil {
				env = new(agorav1.Envelope)
			}
			if err := proto.Unmarshal(encoded, env); err != nil {
				return fmt.Errorf("decode envelope %x: %w", key, err)
			}
			if !visible(env, peer, topics) {
				continue
			}
			msgs = append(msgs, env)
			if len(msgs) == int(max) {
				break
			}
			env = nil
		}
		return nil
	})
	if err != nil {
		return nil, 0, fmt.Errorf("pull outbox: %w", err)
	}
	return msgs, high, nil
}

func topicSet(topics []string) map[string]struct{} {
	if len(topics) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(topics))
	for _, topic := range topics {
		set[topic] = struct{}{}
	}
	return set
}

func visible(env *agorav1.Envelope, peer string, topics map[string]struct{}) bool {
	if env.GetToNode() != "" {
		return env.GetToNode() == peer
	}
	_, subscribed := topics[env.GetTopic()]
	return env.GetTopic() != "" && subscribed
}
