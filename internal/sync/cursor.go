package sync

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/store"
	"go.etcd.io/bbolt"
)

const cursorBatch = 32

type receiveCursor struct {
	db  *store.DB
	key []byte

	// Both directions can carry a stream for the same peer. They share the
	// in-memory cursor so an acknowledged but unflushed push isn't delivered twice.
	users   int // guarded by Outbox.cursorMu
	mu      sync.Mutex
	seq     uint64
	pending int
}

func (o *Outbox) acquireCursor(db *store.DB, peer string) (*receiveCursor, error) {
	o.cursorMu.Lock()
	defer o.cursorMu.Unlock()
	if c := o.cursors[peer]; c != nil {
		c.users++
		return c, nil
	}
	c := &receiveCursor{db: db, key: []byte(peer), users: 1}
	err := db.View(func(tx *bbolt.Tx) error {
		v := tx.Bucket(store.BucketPeerCursor).Get(c.key)
		if v != nil {
			if len(v) != 8 {
				return errors.New("invalid peer cursor encoding")
			}
			c.seq = binary.BigEndian.Uint64(v)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read cursor for %q: %w", peer, err)
	}
	o.cursors[peer] = c
	return c, nil
}

func (o *Outbox) closeCursor(peer string, c *receiveCursor) error {
	err := c.flush()
	o.cursorMu.Lock()
	defer o.cursorMu.Unlock()
	c.users--
	if c.users == 0 {
		delete(o.cursors, peer)
	}
	return err
}

func (c *receiveCursor) last() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.seq
}

func (c *receiveCursor) receive(ctx context.Context, inbox contracts.Inbox, env *agorav1.Envelope) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if env.GetSeq() <= c.seq {
		return nil
	}
	if err := inbox.Receive(ctx, env); err != nil {
		return fmt.Errorf("receive envelope %s: %w", env.GetMsgId(), err)
	}
	c.seq = env.GetSeq()
	c.pending++
	if c.pending >= cursorBatch {
		return c.flushLocked()
	}
	return nil
}

func (c *receiveCursor) flush() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.flushLocked()
}

func (c *receiveCursor) flushLocked() error {
	if c.pending == 0 {
		return nil
	}
	var seq [8]byte
	binary.BigEndian.PutUint64(seq[:], c.seq)
	if err := c.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(store.BucketPeerCursor).Put(c.key, seq[:])
	}); err != nil {
		return fmt.Errorf("save peer cursor %q: %w", c.key, err)
	}
	c.pending = 0
	return nil
}
