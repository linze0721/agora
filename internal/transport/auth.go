package transport

import (
	"crypto/sha256"
	"errors"
	"net/http"

	"connectrpc.com/connect"
	"github.com/linze0721/agora/gen/agora/v1/agorav1connect"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/identity"
	"github.com/linze0721/agora/internal/peerctx"
)

// RequireTrusted authorizes RPCs against the current peer record and the TLS
// certificate. Join requires a TLS identity but is allowed before trust exists.
func RequireTrusted(verify contracts.VerifyPeer, next http.Handler) http.Handler {
	writer := connect.NewErrorWriter()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if nodeID := authorizedRPCPeer(r, verify); nodeID != "" {
			next.ServeHTTP(w, r.WithContext(peerctx.WithPeerNode(r.Context(), nodeID)))
			return
		}
		_ = writer.Write(w, r, connect.NewError(connect.CodePermissionDenied, identity.ErrUntrusted))
	})
}

func authorizedRPCPeer(r *http.Request, verify contracts.VerifyPeer) string {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return ""
	}
	cert := r.TLS.PeerCertificates[0]
	nodeID := cert.Subject.CommonName
	if nodeID == "" {
		return ""
	}
	// Check the current pin even for Join: a cert with an unknown CN could
	// already be connected when the rightful peer establishes trust.
	hash := sha256.Sum256(cert.Raw)
	err := verify(nodeID, hash[:])
	if err == nil || r.URL.Path == agorav1connect.TrustServiceJoinProcedure && errors.Is(err, identity.ErrUntrusted) {
		return nodeID
	}
	return ""
}
