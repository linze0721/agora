package contracts

import (
	"crypto/ed25519"
	"crypto/tls"
	"time"
)

// Identity 本节点身份。
type Identity interface {
	NodeID() string
	DisplayName() string
	Ed25519Pub() ed25519.PublicKey
	Sign(msg []byte) []byte
	// TLSConfig 返回用于 QUIC/TLS 的配置（含 RSA 自签证书），alpn 为要通告的协议。
	TLSConfig(alpn ...string) *tls.Config
	CertHash() []byte // sha256(der)
}

// PeerRecord 信任的对端节点。
type PeerRecord struct {
	NodeID      string
	DisplayName string
	Ed25519Pub  ed25519.PublicKey
	CertHash    []byte
	Addrs       []string // host:port 候选
	Trusted     bool
	TrustedAt   time.Time
	Revoked     bool
}

// PeerStore 信任记录持久化。
type PeerStore interface {
	Get(nodeID string) (*PeerRecord, error)
	Put(rec *PeerRecord) error
	List() ([]*PeerRecord, error)
	Revoke(nodeID string) error
}

// VerifyPeer 校验对端证书哈希与信任记录匹配。连接握手用。
type VerifyPeer func(nodeID string, certHash []byte) error
