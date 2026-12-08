package trust

import (
	"bytes"
	"fmt"
	"strconv"
	"time"

	"github.com/linze0721/agora/internal/identity"
	"github.com/linze0721/agora/internal/store"
	"go.etcd.io/bbolt"
)

const invitePrefix = "invite:"

// GenerateInvite persists a single-use invite so issuance and Join can run in
// different processes. The invite is valid for identity.InviteTTL.
func GenerateInvite(db *store.DB) (string, error) {
	var code string
	err := db.Update(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(store.BucketConfig)
		now := time.Now()
		if err := pruneInvites(bucket, now.UnixNano()); err != nil {
			return err
		}
		for {
			var err error
			code, err = identity.GenerateInvite()
			if err != nil {
				return err
			}
			// The wire module can match only persisted invites, not the legacy
			// generator's process-local copy.
			identity.ConfirmInvite(code)
			key := []byte(invitePrefix + code)
			if bucket.Get(key) == nil {
				return bucket.Put(key, strconv.AppendInt(nil, now.Add(identity.InviteTTL).UnixNano(), 10))
			}
		}
	})
	if err != nil {
		return "", fmt.Errorf("persist invite: %w", err)
	}
	return code, nil
}

func pruneInvites(bucket *bbolt.Bucket, now int64) error {
	var expired []string
	cursor := bucket.Cursor()
	for key, value := cursor.Seek([]byte(invitePrefix)); bytes.HasPrefix(key, []byte(invitePrefix)); key, value = cursor.Next() {
		expiry, err := inviteExpiry(value)
		if err != nil {
			return err
		}
		if now >= expiry {
			expired = append(expired, string(key))
		}
	}
	for _, key := range expired {
		if err := bucket.Delete([]byte(key)); err != nil {
			return err
		}
	}
	return nil
}

func inviteExpiry(value []byte) (int64, error) {
	expiry, err := strconv.ParseInt(string(value), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid invite expiry: %w", err)
	}
	return expiry, nil
}
