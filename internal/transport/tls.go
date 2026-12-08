package transport

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"

	"github.com/linze0721/agora/internal/contracts"
)

const (
	alpnRPC    = "agora/rpc"
	alpnTunnel = "agora/tun"
	alpnH2     = "h2"
)

func pinConfig(id contracts.Identity, verify contracts.VerifyPeer, peerNode string, protocols ...string) *tls.Config {
	cfg := id.TLSConfig(protocols...)
	cfg.MinVersion = tls.VersionTLS13
	cfg.SessionTicketsDisabled = true // Every new connection must check the current trust record.
	if peerNode == "" {
		cfg.ClientAuth = tls.RequireAnyClientCert
	} else {
		cfg.InsecureSkipVerify = true // Self-signed certificates; verify the NodeID and pin below.
	}
	cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		cert, err := firstPeerCertificate(rawCerts)
		if err != nil {
			return err
		}
		actual := cert.Subject.CommonName
		if actual == "" || peerNode != "" && actual != peerNode {
			return fmt.Errorf("unexpected peer NodeID %q", actual)
		}
		sum := sha256.Sum256(cert.Raw)
		if err := verify(actual, sum[:]); err != nil {
			return fmt.Errorf("verify peer %q: %w", actual, err)
		}
		return nil
	}
	return cfg
}

func firstPeerCertificate(rawCerts [][]byte) (*x509.Certificate, error) {
	if len(rawCerts) == 0 {
		return nil, fmt.Errorf("peer did not present a certificate")
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return nil, fmt.Errorf("parse peer certificate: %w", err)
	}
	return cert, nil
}

func peerNode(state *tls.ConnectionState) string {
	if state == nil || len(state.PeerCertificates) == 0 {
		return ""
	}
	return state.PeerCertificates[0].Subject.CommonName
}

func contextWithCancelOn(ctx, lifetime context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(lifetime, cancel)
	return ctx, func() { stop(); cancel() }
}
