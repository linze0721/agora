package audit

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"

	"go.etcd.io/bbolt"
	"google.golang.org/protobuf/proto"

	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/store"
)

// Witness stores peer chain heads without authenticating them.
type Witness struct {
	db *store.DB
}

var _ contracts.WitnessStore = (*Witness)(nil)

// NewWitness opens a witness store using the given DB.
func NewWitness(db *store.DB) *Witness { return &Witness{db: db} }

// Put stores a head already authenticated by the caller. An identical repeat
// is harmless; a conflicting head cannot replace evidence at the same sequence.
func (w *Witness) Put(head *agorav1.ChainHead) error {
	if head.GetNodeId() == "" || head.GetSeq() == 0 {
		return fmt.Errorf("audit witness requires a node ID and nonzero sequence")
	}
	key := binary.BigEndian.AppendUint64([]byte(head.NodeId), head.Seq)
	raw, err := wire.Marshal(head)
	if err != nil {
		return fmt.Errorf("marshal audit witness: %w", err)
	}
	err = w.db.Update(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(store.BucketWitness)
		if old := bucket.Get(key); old != nil {
			if bytes.Equal(old, raw) {
				return nil
			}
			return fmt.Errorf("conflicting head already stored")
		}
		return bucket.Put(key, raw)
	})
	if err != nil {
		return fmt.Errorf("store audit witness for node %q at sequence %d: %w", head.NodeId, head.Seq, err)
	}
	return nil
}

// Latest returns the highest-sequence head for nodeID, or (nil, nil) if unknown.
func (w *Witness) Latest(nodeID string) (head *agorav1.ChainHead, err error) {
	if nodeID == "" {
		return nil, nil
	}
	upper := binary.BigEndian.AppendUint64([]byte(nodeID), math.MaxUint64)
	prefix := upper[:len(nodeID)]
	err = w.db.View(func(tx *bbolt.Tx) error {
		cursor := tx.Bucket(store.BucketWitness).Cursor()
		key, raw := cursor.Seek(upper)
		if key == nil {
			key, raw = cursor.Last()
		} else if !bytes.Equal(key, upper) {
			key, raw = cursor.Prev()
		}
		for ; bytes.HasPrefix(key, prefix); key, raw = cursor.Prev() {
			if len(key) != len(upper) {
				continue // A different node ID may share the requested prefix.
			}
			candidate := new(agorav1.ChainHead)
			if err := proto.Unmarshal(raw, candidate); err != nil {
				return fmt.Errorf("decode audit witness for node %q: %w", nodeID, err)
			}
			head = candidate
			break
		}
		return nil
	})
	return head, err
}
