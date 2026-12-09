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
// so a cached agent server cannot keep a revoked token valid. Only here does a
// token of AdminAgent reach the admin tools.
func NewLocalMux(svc *Service, tokens *TokenStore) http.Handler {
	return agentMux(svc, func(req *http.Request) (serverKey, bool) {
		token, ok := strings.CutPrefix(req.URL.Path, "/mcp/")
		if !ok {
			return serverKey{}, false
		}
		agent, ok := tokens.Lookup(token)
		return serverKey{agent: agent, admin: agent == AdminAgent}, ok
	})
}

// NewRemoteMux treats the authenticated TLS client certificate's CN as the
// agent name. In v1, the TLS listener must perform certificate verification
// and authorization itself; certificate grants and revocation are not checked
// by this handler. grants and db are reserved for that integration. Remote
// agents never get admin tools, whatever their CN.
func NewRemoteMux(svc *Service, _ contracts.GrantChecker, _ *store.DB) http.Handler {
	return agentMux(svc, func(req *http.Request) (serverKey, bool) {
		if (req.URL.Path != "/mcp" && req.URL.Path != "/") || req.TLS == nil || len(req.TLS.PeerCertificates) == 0 {
			return serverKey{}, false
		}
		name := req.TLS.PeerCertificates[0].Subject.CommonName
		return serverKey{agent: name}, validAgentName(name)
	})
}

type serverKeyCtx struct{}

func agentMux(svc *Service, authenticate func(*http.Request) (serverKey, bool)) http.Handler {
	streamable := mcp.NewStreamableHTTPHandler(func(req *http.Request) *mcp.Server {
		return svc.serverFor(req.Context().Value(serverKeyCtx{}).(serverKey))
	}, &mcp.StreamableHTTPOptions{Stateless: true})
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		key, ok := authenticate(req)
		if !ok {
			http.NotFound(w, req)
			return
		}
		ctx := context.WithValue(req.Context(), serverKeyCtx{}, key)
		streamable.ServeHTTP(w, req.WithContext(ctx))
	})
}

func validAgentName(name string) bool {
	return strings.TrimSpace(name) != "" && !strings.ContainsRune(name, '\x00')
}
