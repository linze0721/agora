package mcp

import (
	"context"
	"net/http"
	"strings"

	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/store"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// NewLocalMux serves MCP at /mcp/<token>. Resolve the token on every request
// so a cached agent server cannot keep a revoked token valid.
func NewLocalMux(svc *Service, tokens *TokenStore) http.Handler {
	return agentMux(svc, func(req *http.Request) (string, bool) {
		token, ok := strings.CutPrefix(req.URL.Path, "/mcp/")
		if !ok {
			return "", false
		}
		return tokens.Lookup(token)
	})
}

// NewRemoteMux treats the authenticated TLS client certificate's CN as the
// agent name. In v1, the TLS listener must perform certificate verification
// and authorization itself; certificate grants and revocation are not checked
// by this handler. grants and db are reserved for that integration.
func NewRemoteMux(svc *Service, _ contracts.GrantChecker, _ *store.DB) http.Handler {
	return agentMux(svc, func(req *http.Request) (string, bool) {
		if (req.URL.Path != "/mcp" && req.URL.Path != "/") || req.TLS == nil || len(req.TLS.PeerCertificates) == 0 {
			return "", false
		}
		name := req.TLS.PeerCertificates[0].Subject.CommonName
		return name, validAgentName(name)
	})
}

type agentKey struct{}

func agentMux(svc *Service, authenticate func(*http.Request) (string, bool)) http.Handler {
	streamable := mcp.NewStreamableHTTPHandler(func(req *http.Request) *mcp.Server {
		return svc.ServerFor(req.Context().Value(agentKey{}).(string))
	}, &mcp.StreamableHTTPOptions{Stateless: true})
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		agent, ok := authenticate(req)
		if !ok {
			http.NotFound(w, req)
			return
		}
		ctx := context.WithValue(req.Context(), agentKey{}, agent)
		streamable.ServeHTTP(w, req.WithContext(ctx))
	})
}

func validAgentName(name string) bool {
	return strings.TrimSpace(name) != "" && !strings.ContainsRune(name, '\x00')
}
