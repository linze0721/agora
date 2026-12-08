package transport

import (
	"crypto/sha256"
	"errors"
	"net/http"

	"connectrpc.com/connect"
	"github.com/linze0721/agora/gen/agora/v1/agorav1connect"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/peerctx"
)

// RequireTrusted authorizes RPCs against the current peer record and the TLS
// certificate. Join requires a TLS identity but is allowed before trust exists.
func RequireTrusted(verify contracts.VerifyPeer, next http.Handler) http.Handler {
	writer := connect.NewErrorWriter()
	denied := errors.New("peer is not trusted")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if nodeID := trustedRPCPeer(r, verify); nodeID != "" {
			next.ServeHTTP(w, r.WithContext(peerctx.WithPeerNode(r.Context(), nodeID)))
			return
		}
		_ = writer.Write(w, r, connect.NewError(connect.CodePermissionDenied, denied))
	})
}

func trustedRPCPeer(r *http.Request, verify contracts.VerifyPeer) string {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return ""
	}
	cert := r.TLS.PeerCertificates[0]
	nodeID := cert.Subject.CommonName
	if nodeID == "" || r.URL.Path == agorav1connect.TrustServiceJoinProcedure {
		return nodeID
	}
	// Check the pin on every RPC: a certificate with an untrusted CN could
	// already be connected when the rightful peer establishes trust.
	if hash := sha256.Sum256(cert.Raw); verify(nodeID, hash[:]) != nil {
		return ""
	}
	return nodeID
}
