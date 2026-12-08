package bridge

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/gofrs/flock"
)

func pinnedTransport(cred credentials, path string) (*http.Transport, error) {
	cert, err := tls.X509KeyPair([]byte(cred.CertPEM), []byte(cred.KeyPEM))
	if err != nil {
		return nil, fmt.Errorf("load agent TLS key pair: %w", err)
	}
	if cert.Leaf.Subject.CommonName != cred.Agent {
		return nil, errors.New("agent certificate CN does not match credential agent name")
	}
	var mu sync.Mutex
	pin := cred.ServerCertHash
	dialer := &tls.Dialer{
		Config: &tls.Config{
			MinVersion:         tls.VersionTLS13,
			Certificates:       []tls.Certificate{cert},
			InsecureSkipVerify: true, // Verify the node certificate by pin, not CA or hostname.
			VerifyConnection: func(state tls.ConnectionState) error {
				mu.Lock()
				defer mu.Unlock()
				if pin != "" && pin != peerHash(state) {
					return pinMismatch(cred.Node)
				}
				return nil
			},
		},
	}
	return &http.Transport{
		IdleConnTimeout: 90 * time.Second,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			conn, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			// Persist TOFU only after the TLS handshake proves the node holds
			// the private key, and before sending any MCP messages.
			observed := peerHash(conn.(*tls.Conn).ConnectionState())
			mu.Lock()
			defer mu.Unlock()
			if pin == "" {
				if err := recordPin(ctx, cred, path, observed); err != nil {
					conn.Close()
					return nil, err
				}
				pin = observed
			} else if pin != observed {
				// A concurrent first handshake may have installed the pin.
				conn.Close()
				return nil, pinMismatch(cred.Node)
			}
			return conn, nil
		},
	}, nil
}

func peerHash(state tls.ConnectionState) string {
	sum := sha256.Sum256(state.PeerCertificates[0].Raw)
	return hex.EncodeToString(sum[:])
}

func recordPin(ctx context.Context, cred credentials, path, hash string) error {
	// Agent hosts can launch multiple bridge processes with the same credential
	// file. Serialize the read-modify-write so only one first pin wins.
	lock := flock.New(path + ".lock")
	if _, err := lock.TryLockContext(ctx, 10*time.Millisecond); err != nil {
		return fmt.Errorf("lock bridge credentials: %w", err)
	}
	defer lock.Close()
	current, err := readCredentials(path)
	if err != nil {
		return err
	}
	if current.Node != cred.Node || current.CertPEM != cred.CertPEM {
		return errors.New("bridge credentials changed before pinning the node certificate")
	}
	if current.ServerCertHash != "" {
		if current.ServerCertHash != hash {
			return pinMismatch(cred.Node)
		}
		return nil
	}
	current.ServerCertHash = hash
	if err := writeCredentials(path, current, true); err != nil {
		return fmt.Errorf("persist node certificate pin: %w", err)
	}
	return nil
}

func pinMismatch(node string) error {
	return fmt.Errorf("node %q TLS certificate pin mismatch", node)
}
