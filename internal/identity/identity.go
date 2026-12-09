// Package identity 节点身份（ed25519 + RSA 自签 TLS 证书）、peer 信任记录与邀请码信任交换（DESIGN §2）。
package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"errors"
	"fmt"
	"sync"
	"time"

	"go.etcd.io/bbolt"

	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/store"
)

// BucketIdentity 内的固定键。
var (
	keySeed = []byte("ed25519_seed")
	keyRSA  = []byte("rsa_key") // PKCS#8 DER
	keyCert = []byte("cert")    // x509 DER
	keyName = []byte("display_name")
)

var nodeIDEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// NodeIDFromPub = base32lower(sha256(pub))[:32]。对端声明的 NodeID 必须用它与其 ed25519 公钥核对。
func NodeIDFromPub(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return nodeIDEncoding.EncodeToString(sum[:20]) // 20 字节恰好编码为 32 个字符
}

// Identity 本节点身份，实现 contracts.Identity。
type Identity struct {
	nodeID   string
	priv     ed25519.PrivateKey
	pub      ed25519.PublicKey
	rsaKey   *rsa.PrivateKey
	cert     tls.Certificate
	certHash []byte

	// save 把落盘内容写回身份所在的存储（db 或文件）。
	save func(stored) error
	mu   sync.RWMutex
	keys stored // keys.name 受 mu 保护
}

var _ contracts.Identity = (*Identity)(nil)

// LoadOrCreate 从 BucketIdentity 加载身份；不存在则生成 ed25519 密钥对与 RSA-3072 自签证书并持久化。
// displayName 非空且与已存值不同时覆盖并持久化；为空则沿用已存值。
func LoadOrCreate(db *store.DB, displayName string) (*Identity, error) {
	var s stored
	if err := db.View(func(tx *bbolt.Tx) error {
		s = readStored(tx.Bucket(store.BucketIdentity))
		return nil
	}); err != nil {
		return nil, fmt.Errorf("load identity: %w", err)
	}
	if s.seed == nil || (displayName != "" && displayName != s.name) {
		err := db.Update(func(tx *bbolt.Tx) error {
			b := tx.Bucket(store.BucketIdentity)
			s = readStored(b)
			if s.seed == nil {
				fresh, err := generate()
				if err != nil {
					return err
				}
				s = fresh
				for _, kv := range [][2][]byte{{keySeed, s.seed}, {keyRSA, s.rsaKey}, {keyCert, s.cert}} {
					if err := b.Put(kv[0], kv[1]); err != nil {
						return err
					}
				}
			}
			if displayName != "" && displayName != s.name {
				s.name = displayName
				return b.Put(keyName, []byte(displayName))
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("create identity: %w", err)
		}
	}
	id, err := s.identity(func(s stored) error {
		return db.Update(func(tx *bbolt.Tx) error {
			return tx.Bucket(store.BucketIdentity).Put(keyName, []byte(s.name))
		})
	})
	if err != nil {
		return nil, fmt.Errorf("load identity: %w", err)
	}
	return id, nil
}

// stored 是身份的落盘内容（已拷出事务），db 与文件两种存储共用。
type stored struct {
	seed, rsaKey, cert []byte
	name               string
}

func readStored(b *bbolt.Bucket) stored {
	return stored{
		seed:   bytes.Clone(b.Get(keySeed)),
		rsaKey: bytes.Clone(b.Get(keyRSA)),
		cert:   bytes.Clone(b.Get(keyCert)),
		name:   string(b.Get(keyName)),
	}
}

func generate() (stored, error) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return stored{}, fmt.Errorf("generate ed25519: %w", err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return stored{}, fmt.Errorf("generate rsa: %w", err)
	}
	now := time.Now()
	// SAN 留空：身份靠证书哈希 pin；CN 携带 NodeID，便于服务端从客户端证书得知对端声明的身份。
	// SerialNumber 为 nil 时由 x509 按 RFC 5280 随机生成。
	tmpl := &x509.Certificate{
		Subject:               pkix.Name{CommonName: NodeIDFromPub(pub)},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return stored{}, fmt.Errorf("create certificate: %w", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return stored{}, fmt.Errorf("marshal rsa key: %w", err)
	}
	return stored{seed: priv.Seed(), rsaKey: pkcs8, cert: der}, nil
}

func (s stored) identity(save func(stored) error) (*Identity, error) {
	if len(s.seed) != ed25519.SeedSize {
		return nil, errors.New("corrupt ed25519 seed")
	}
	k, err := x509.ParsePKCS8PrivateKey(s.rsaKey)
	if err != nil {
		return nil, fmt.Errorf("parse rsa key: %w", err)
	}
	rsaKey, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("tls key is %T, want *rsa.PrivateKey", k)
	}
	leaf, err := x509.ParseCertificate(s.cert)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	priv := ed25519.NewKeyFromSeed(s.seed)
	pub := priv.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(s.cert)
	return &Identity{
		nodeID:   NodeIDFromPub(pub),
		priv:     priv,
		pub:      pub,
		rsaKey:   rsaKey,
		cert:     tls.Certificate{Certificate: [][]byte{s.cert}, PrivateKey: rsaKey, Leaf: leaf},
		certHash: sum[:],
		save:     save,
		keys:     s,
	}, nil
}

func (id *Identity) NodeID() string { return id.nodeID }

func (id *Identity) DisplayName() string {
	id.mu.RLock()
	defer id.mu.RUnlock()
	return id.keys.name
}

// UpdateDisplayName 持久化新显示名。显示名只是提示，不影响身份。
func (id *Identity) UpdateDisplayName(name string) error {
	id.mu.Lock()
	defer id.mu.Unlock()
	s := id.keys
	s.name = name
	if err := id.save(s); err != nil {
		return fmt.Errorf("update display name: %w", err)
	}
	id.keys.name = name
	return nil
}

// Ed25519Pub 返回内部切片，只读。
func (id *Identity) Ed25519Pub() ed25519.PublicKey { return id.pub }

func (id *Identity) Sign(msg []byte) []byte { return ed25519.Sign(id.priv, msg) }

// CertHash = sha256(证书 DER)，返回内部切片，只读。
func (id *Identity) CertHash() []byte { return id.certHash }

// RSAKey TLS 证书对应的 RSA-3072 私钥（审计 HPKE 解包等用）。
func (id *Identity) RSAKey() *rsa.PrivateKey { return id.rsaKey }

// TLSConfig 每次返回新配置，调用方可自由追加字段。要求对端出示证书（mTLS），但不做任何校验：
// 证书自签无 CA，调用方必须自行设置 InsecureSkipVerify（客户端）并用 VerifyPeerCert 做 pin 校验。
// 刻意不预设 InsecureSkipVerify，漏装 pin 校验时客户端握手会失败而不是静默放行。
func (id *Identity) TLSConfig(alpn ...string) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{id.cert},
		NextProtos:   alpn,
		MinVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAnyClientCert,
	}
}
