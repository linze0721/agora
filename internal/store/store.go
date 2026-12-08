// Package store bbolt 持久化封装：bucket 定义与游标工具。
package store

import (
	"fmt"
	"time"

	"go.etcd.io/bbolt"
)

// bucket 名（DESIGN §9）。
var (
	BucketIdentity    = []byte("identity")
	BucketPeers       = []byte("peers")
	BucketOutbox      = []byte("outbox")
	BucketPeerCursor  = []byte("peer_cursor")
	BucketInbox       = []byte("inbox")
	BucketAgentCursor = []byte("agent_cursor")
	BucketQueueLease  = []byte("queue_lease")
	BucketGrants      = []byte("grants")
	BucketBlobs       = []byte("blobs")
	BucketBlobData    = []byte("blob_data")
	BucketAudit       = []byte("audit")
	BucketWitness     = []byte("witness")
	BucketTopics      = []byte("topics")
	BucketConfig      = []byte("config")
)

var AllBuckets = [][]byte{
	BucketIdentity, BucketPeers, BucketOutbox, BucketPeerCursor,
	BucketInbox, BucketAgentCursor, BucketQueueLease, BucketGrants,
	BucketBlobs, BucketBlobData, BucketAudit, BucketWitness,
	BucketTopics, BucketConfig,
}

type DB struct {
	*bbolt.DB
}

func Open(path string) (*DB, error) {
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("open store: %w", err)
	}
	err = db.Update(func(tx *bbolt.Tx) error {
		for _, b := range AllBuckets {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &DB{db}, nil
}
