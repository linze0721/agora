package identity

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"go.etcd.io/bbolt"

	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/store"
)

var (
	ErrPeerNotFound = errors.New("peer not found")
	// ErrUntrusted 对端未知、pending 或已吊销：拒绝交换任何用户数据。
	ErrUntrusted = errors.New("peer not trusted")
	// ErrCertMismatch 受信对端出示了与记录不符的证书：安全事件，调用方必须断开并告警。
	ErrCertMismatch = errors.New("peer certificate hash mismatch")
)

// PeerStore 实现 contracts.PeerStore：BucketPeers，key=nodeID，value=JSON（[]byte 字段由 encoding/json 编为 base64）。
type PeerStore struct {
	db *store.DB
}

var _ contracts.PeerStore = (*PeerStore)(nil)

func NewPeerStore(db *store.DB) *PeerStore { return &PeerStore{db: db} }

// Get 未知 nodeID 返回 ErrPeerNotFound。
func (s *PeerStore) Get(nodeID string) (*contracts.PeerRecord, error) {
	var rec *contracts.PeerRecord
	err := s.db.View(func(tx *bbolt.Tx) error {
		v := tx.Bucket(store.BucketPeers).Get([]byte(nodeID))
		if v == nil {
			return ErrPeerNotFound
		}
		rec = new(contracts.PeerRecord)
		return json.Unmarshal(v, rec)
	})
	if err != nil {
		return nil, fmt.Errorf("get peer %s: %w", nodeID, err)
	}
	return rec, nil
}

// Put 整条覆盖。Trusted 记录必须带 32 字节 Ed25519Pub 且 NodeID == NodeIDFromPub(Ed25519Pub)：
// 下游（sync 验签等）依赖此不变式，信任路径须先从握手拿到公钥再 Put。
func (s *PeerStore) Put(rec *contracts.PeerRecord) error {
	if rec.NodeID == "" {
		return errors.New("put peer: empty node id")
	}
	if rec.Trusted && (len(rec.Ed25519Pub) != ed25519.PublicKeySize || NodeIDFromPub(rec.Ed25519Pub) != rec.NodeID) {
		return fmt.Errorf("put peer %s: trusted record needs ed25519 pub matching node id", rec.NodeID)
	}
	v, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("put peer %s: %w", rec.NodeID, err)
	}
	if err := s.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(store.BucketPeers).Put([]byte(rec.NodeID), v)
	}); err != nil {
		return fmt.Errorf("put peer %s: %w", rec.NodeID, err)
	}
	return nil
}

// List 按 NodeID 升序。
func (s *PeerStore) List() ([]*contracts.PeerRecord, error) {
	var out []*contracts.PeerRecord
	err := s.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(store.BucketPeers).ForEach(func(k, v []byte) error {
			rec := new(contracts.PeerRecord)
			if err := json.Unmarshal(v, rec); err != nil {
				return fmt.Errorf("peer %s: %w", k, err)
			}
			out = append(out, rec)
			return nil
		})
	})
	if err != nil {
		return nil, fmt.Errorf("list peers: %w", err)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out, nil
}

// Revoke 标记吊销并撤销信任；保留记录以便拒绝其后续连接。未知 nodeID 返回 ErrPeerNotFound。
func (s *PeerStore) Revoke(nodeID string) error {
	err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(store.BucketPeers)
		v := b.Get([]byte(nodeID))
		if v == nil {
			return ErrPeerNotFound
		}
		var rec contracts.PeerRecord
		if err := json.Unmarshal(v, &rec); err != nil {
			return err
		}
		rec.Revoked, rec.Trusted = true, false
		nv, err := json.Marshal(&rec)
		if err != nil {
			return err
		}
		return b.Put([]byte(nodeID), nv)
	})
	if err != nil {
		return fmt.Errorf("revoke peer %s: %w", nodeID, err)
	}
	return nil
}

// VerifyPeerCert 握手 pin 校验：受信且哈希一致 → nil；未知/未信任/已吊销 → ErrUntrusted；哈希不符 → ErrCertMismatch。
func VerifyPeerCert(ps contracts.PeerStore, nodeID string, certHash []byte) error {
	rec, err := ps.Get(nodeID)
	if errors.Is(err, ErrPeerNotFound) {
		return fmt.Errorf("%s: %w", nodeID, ErrUntrusted)
	}
	if err != nil {
		return fmt.Errorf("verify peer %s: %w", nodeID, err)
	}
	if !rec.Trusted || rec.Revoked {
		return fmt.Errorf("%s: %w", nodeID, ErrUntrusted)
	}
	if subtle.ConstantTimeCompare(rec.CertHash, certHash) != 1 {
		return fmt.Errorf("%s: %w", nodeID, ErrCertMismatch)
	}
	return nil
}

// Verifier 把 PeerStore 绑定成 contracts.VerifyPeer。
func Verifier(ps contracts.PeerStore) contracts.VerifyPeer {
	return func(nodeID string, certHash []byte) error { return VerifyPeerCert(ps, nodeID, certHash) }
}
