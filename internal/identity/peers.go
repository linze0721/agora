package identity

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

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
// 基于已存记录修改时用 Update，Get 后 Put 会覆盖其间其他写入者（mDNS、Join）的结果。
func (s *PeerStore) Put(rec *contracts.PeerRecord) error {
	if rec.NodeID == "" {
		return errors.New("put peer: empty node id")
	}
	return s.Update(rec.NodeID, func(*contracts.PeerRecord, bool) (*contracts.PeerRecord, error) { return rec, nil })
}

// Update 在单个写事务里读-改-写 nodeID 的记录。fn 收到已存记录的副本（found=false 时是只填了
// NodeID 的新记录），返回要写入的记录；返回 nil 表示不写，返回错误则原样中止。
// 写入的记录须保持 NodeID 不变并满足 Put 的 Trusted 不变式。
func (s *PeerStore) Update(nodeID string, fn func(rec *contracts.PeerRecord, found bool) (*contracts.PeerRecord, error)) error {
	err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(store.BucketPeers)
		rec := &contracts.PeerRecord{NodeID: nodeID}
		v := b.Get([]byte(nodeID))
		if v != nil {
			if err := json.Unmarshal(v, rec); err != nil {
				return err
			}
		}
		next, err := fn(rec, v != nil)
		if err != nil || next == nil {
			return err
		}
		if next.NodeID != nodeID {
			return fmt.Errorf("record node id changed to %q", next.NodeID)
		}
		if next.Trusted && (len(next.Ed25519Pub) != ed25519.PublicKeySize || NodeIDFromPub(next.Ed25519Pub) != nodeID) {
			return errors.New("trusted record needs ed25519 pub matching node id")
		}
		nv, err := json.Marshal(next)
		if err != nil {
			return err
		}
		return b.Put([]byte(nodeID), nv)
	})
	if err != nil {
		return fmt.Errorf("update peer %s: %w", nodeID, err)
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
	return s.Update(nodeID, func(rec *contracts.PeerRecord, found bool) (*contracts.PeerRecord, error) {
		if !found {
			return nil, ErrPeerNotFound
		}
		rec.Revoked, rec.Trusted = true, false
		return rec, nil
	})
}

// MaxDisplayNameLen 是对端自报显示名的字节上限（mDNS TXT 单串上限 255，留出 "name=" 余量）。
const MaxDisplayNameLen = 64

// ValidDisplayName 报告对端自报的显示名能否落库：非空、合法 UTF-8、不超长、无控制字符。
func ValidDisplayName(name string) bool {
	if name == "" || len(name) > MaxDisplayNameLen || !utf8.ValidString(name) {
		return false
	}
	return !strings.ContainsFunc(name, unicode.IsControl)
}

// SetDisplayName 在同一事务里只改已知 peer 的显示名，信任、吊销、pin 与地址保持不变。
// 显示名只是寻址提示；未知 nodeID 返回 ErrPeerNotFound，名字无效或未变时不写。
func (s *PeerStore) SetDisplayName(nodeID, name string) error {
	if !ValidDisplayName(name) {
		return fmt.Errorf("set display name of %s: invalid name %q", nodeID, name)
	}
	return s.Update(nodeID, func(rec *contracts.PeerRecord, found bool) (*contracts.PeerRecord, error) {
		if !found {
			return nil, ErrPeerNotFound
		}
		if rec.DisplayName == name {
			return nil, nil
		}
		rec.DisplayName = name
		return rec, nil
	})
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
