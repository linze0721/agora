package mcp

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"github.com/linze0721/agora/internal/store"
	"go.etcd.io/bbolt"
)

const tokenPrefix = "token:"

// TokenStore persists credentials for local agents.
type TokenStore struct{ db *store.DB }

func NewTokenStore(db *store.DB) *TokenStore { return &TokenStore{db: db} }

func (s *TokenStore) Add(name string) (string, error) {
	if !validAgentName(name) {
		return "", fmt.Errorf("agent name is empty or contains a NUL")
	}
	var random [32]byte
	rand.Read(random[:])
	token := hex.EncodeToString(random[:])
	if err := s.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(store.BucketConfig).Put([]byte(tokenPrefix+token), []byte(name))
	}); err != nil {
		return "", fmt.Errorf("add agent token: %w", err)
	}
	return token, nil
}

func (s *TokenStore) Lookup(token string) (agent string, ok bool) {
	if len(token) != 64 {
		return "", false
	}
	err := s.db.View(func(tx *bbolt.Tx) error {
		agent = string(tx.Bucket(store.BucketConfig).Get([]byte(tokenPrefix + token)))
		return nil
	})
	return agent, err == nil && agent != ""
}

// TokenFor returns a token registered for the agent name. With several tokens
// for one agent it deterministically picks the lowest.
func (s *TokenStore) TokenFor(name string) (token string, ok bool) {
	prefix := []byte(tokenPrefix)
	err := s.db.View(func(tx *bbolt.Tx) error {
		c := tx.Bucket(store.BucketConfig).Cursor()
		for k, v := c.Seek(prefix); bytes.HasPrefix(k, prefix); k, v = c.Next() {
			if string(v) == name {
				token = string(k[len(prefix):])
				return nil
			}
		}
		return nil
	})
	return token, err == nil && token != ""
}

func (s *TokenStore) Revoke(token string) error {
	if err := s.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(store.BucketConfig).Delete([]byte(tokenPrefix + token))
	}); err != nil {
		return fmt.Errorf("revoke agent token: %w", err)
	}
	return nil
}

// List returns a map of local tokens to agent names.
func (s *TokenStore) List() (map[string]string, error) {
	tokens := make(map[string]string)
	prefix := []byte(tokenPrefix)
	err := s.db.View(func(tx *bbolt.Tx) error {
		c := tx.Bucket(store.BucketConfig).Cursor()
		for k, v := c.Seek(prefix); bytes.HasPrefix(k, prefix); k, v = c.Next() {
			tokens[string(k[len(prefix):])] = string(v)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list agent tokens: %w", err)
	}
	return tokens, nil
}
