package transport

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"

	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/identity"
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
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return fmt.Errorf("peer did not present a certificate")
		}
		cert := state.PeerCertificates[0]
		actual := cert.Subject.CommonName
		if actual == "" || peerNode != "" && actual != peerNode {
			return fmt.Errorf("unexpected peer NodeID %q", actual)
		}
		sum := sha256.Sum256(cert.Raw)
		err := verify(actual, sum[:])
		if peerNode == "" && state.NegotiatedProtocol != alpnTunnel && errors.Is(err, identity.ErrUntrusted) {
			// Inbound RPC is allowed to bootstrap trust, not to bypass a known pin.
			return nil
		}
		if err != nil {
			return fmt.Errorf("verify peer %q: %w", actual, err)
		}
		return nil
	}
	return cfg
}

func contextWithCancelOn(ctx, lifetime context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(lifetime, cancel)
	return ctx, func() { stop(); cancel() }
}
