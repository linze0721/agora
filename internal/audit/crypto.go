package audit

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"

	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/contracts"
)

const dekSize = 32

type eventDetails struct {
	GrantID string         `json:"grant_id"`
	Actor   string         `json:"actor"`
	Action  string         `json:"action"`
	Target  string         `json:"target"`
	Bytes   uint64         `json:"bytes"`
	Result  string         `json:"result"`
	TS      int64          `json:"ts"`
	Detail  map[string]any `json:"detail"`
}

func (l *Log) encrypt(rec *agorav1.AuditRecord, e *contracts.AuditEvent) error {
	plain, err := json.Marshal(eventDetails{
		GrantID: rec.GrantId, Actor: rec.Actor, Action: rec.Action, Target: rec.Target,
		Bytes: rec.Bytes, Result: rec.Result, TS: rec.Ts, Detail: e.Detail,
	})
	if err != nil {
		return fmt.Errorf("marshal audit details: %w", err)
	}
	var dek [dekSize]byte
	rand.Read(dek[:])
	aead, err := newGCM(dek[:])
	if err != nil {
		return err
	}
	rec.Ciphertext = aead.Seal(nil, nil, plain, nil)

	// DESIGN §8 intentionally differs here: RSA keys cannot do HPKE DHKEM.
	// Use RSA-OAEP-SHA256 and index wraps by SHA-256 of the PKIX public key DER.
	ownerWrap, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &l.rsa.PublicKey, dek[:], nil)
	if err != nil {
		return fmt.Errorf("wrap owner DEK: %w", err)
	}
	rec.WrappedDek = map[string][]byte{l.keyID: ownerWrap}
	if e.GranteePubKey != nil {
		keyID, err := publicKeyID(e.GranteePubKey)
		if err != nil {
			return fmt.Errorf("fingerprint grantee key: %w", err)
		}
		if keyID != l.keyID {
			wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, e.GranteePubKey, dek[:], nil)
			if err != nil {
				return fmt.Errorf("wrap grantee DEK: %w", err)
			}
			rec.WrappedDek[keyID] = wrapped
		}
	}
	return nil
}

// DecryptFor returns the details JSON if this identity can unwrap a key and
// authenticate the ciphertext. It does not verify the record's signature.
func (l *Log) DecryptFor(rec *agorav1.AuditRecord) ([]byte, error) {
	open := func(wrapped []byte) ([]byte, error) {
		dek, err := rsa.DecryptOAEP(sha256.New(), nil, l.rsa, wrapped, nil)
		if err != nil {
			return nil, err
		}
		aead, err := newGCM(dek)
		if err != nil {
			return nil, err
		}
		return aead.Open(nil, nil, rec.Ciphertext, nil)
	}
	wraps := rec.GetWrappedDek()
	if wrapped, ok := wraps[l.keyID]; ok {
		if plain, err := open(wrapped); err == nil {
			return plain, nil
		}
	}
	for keyID, wrapped := range wraps {
		if keyID == l.keyID {
			continue
		}
		if plain, err := open(wrapped); err == nil {
			return plain, nil
		}
	}
	return nil, fmt.Errorf("cannot decrypt audit record %d with local key", rec.GetSeq())
}

func publicKeyID(pub *rsa.PublicKey) (string, error) {
	if pub.N == nil || pub.N.Sign() <= 0 || pub.E < 2 {
		return "", fmt.Errorf("invalid RSA public key")
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("marshal PKIX public key: %w", err)
	}
	hash := sha256.Sum256(der)
	return hex.EncodeToString(hash[:]), nil
}

// WithRandomNonce prepends the nonce in Seal and extracts it in Open.
func newGCM(dek []byte) (cipher.AEAD, error) {
	if len(dek) != dekSize {
		return nil, fmt.Errorf("audit DEK must be %d bytes", dekSize)
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, fmt.Errorf("create audit AES cipher: %w", err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, fmt.Errorf("create audit GCM: %w", err)
	}
	return aead, nil
}
