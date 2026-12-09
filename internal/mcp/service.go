// Package mcp exposes Agora's node operations to agents through MCP.
package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/identity"
	"github.com/linze0721/agora/internal/store"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const inboxURI = "agora://inbox"

// observerAgent is a reserved identity: Inbox.Wait can advance the durable
// cursor even with an explicit cursor. Never observe under an agent's name.
const observerAgent = "\x00agora:mcp:observer"

// Deps are the node operations exposed through MCP. PeerAddr optionally
// resolves a peer's HTTPS authority (host:port); the default uses PeerStore.
type Deps struct {
	Inbox    contracts.Inbox
	Outbox   contracts.Outbox
	Blobs    contracts.BlobStore
	Grants   GrantStore
	Tunnels  contracts.TunnelManager
	Dialer   contracts.Dialer
	Audit    contracts.AuditLog
	Peers    *identity.PeerStore
	DB       *store.DB
	PeerAddr func(nodeID string) string
}

// GrantStore is the grant checker plus importing grants held from other issuers.
type GrantStore interface {
	contracts.GrantChecker
	ImportHeld(g *agorav1.Grant) error
}

// Service owns one MCP server per agent and the shared Inbox observer.
type Service struct {
	deps    Deps
	schemas *mcp.SchemaCache

	mu      sync.Mutex
	servers map[serverKey]*mcp.Server
	cancel  context.CancelFunc
	done    chan struct{}
}

func NewService(deps Deps) *Service {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Service{
		deps: deps, schemas: mcp.NewSchemaCache(), servers: make(map[serverKey]*mcp.Server),
		cancel: cancel, done: make(chan struct{}),
	}
	if deps.Inbox == nil {
		close(s.done)
	} else {
		go s.observeInbox(ctx)
	}
	return s
}

// Close stops the shared Inbox observer. Close the serving HTTP listeners first.
func (s *Service) Close() {
	s.cancel()
	<-s.done
}

// ServerFor returns the cached MCP server bound to agent, without admin tools.
func (s *Service) ServerFor(agent string) *mcp.Server { return s.serverFor(serverKey{agent: agent}) }

// serverKey separates the admin server of AdminAgent on the loopback entrance
// from the plain server any entrance resolves for the same name.
type serverKey struct {
	agent string
	admin bool
}

func (s *Service) serverFor(key serverKey) *mcp.Server {
	agent := key.agent
	s.mu.Lock()
	defer s.mu.Unlock()
	if server := s.servers[key]; server != nil {
		return server
	}
	validateURI := func(uri string) error {
		if uri != inboxURI {
			return mcp.ResourceNotFoundError(uri)
		}
		return nil
	}
	server := mcp.NewServer(&mcp.Implementation{Name: "agora", Version: "0.1.0"}, &mcp.ServerOptions{
		SchemaCache: s.schemas,
		SubscribeHandler: func(_ context.Context, req *mcp.SubscribeRequest) error {
			return validateURI(req.Params.URI)
		},
		UnsubscribeHandler: func(_ context.Context, req *mcp.UnsubscribeRequest) error {
			return validateURI(req.Params.URI)
		},
	})
	s.addMessagingTools(server, agent)
	s.addTopicTools(server)
	s.addBlobTools(server)
	s.addPeerTools(server)
	s.addTunnelTools(server, agent)
	s.addRelayTools(server)
	if key.admin {
		s.addAdminTools(server)
	}
	server.AddResource(&mcp.Resource{
		URI: inboxURI, Name: "Agora inbox", MIMEType: "application/json",
		Description: "Read the next page of unread fanout messages, advancing the agent's inbox cursor.",
	}, func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		page, err := s.pollInbox(agent, InboxInput{})
		if err != nil {
			return nil, err
		}
		text, err := json.Marshal(page)
		if err != nil {
			return nil, fmt.Errorf("marshal inbox resource: %w", err)
		}
		return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{
			{URI: inboxURI, MIMEType: "application/json", Text: string(text)},
		}}, nil
	})
	s.servers[key] = server
	return server
}

func (s *Service) observeInbox(ctx context.Context) {
	defer close(s.done)
	const observeWindow = 500 * time.Millisecond
	cursor := "0"
	var servers []*mcp.Server
	update := &mcp.ResourceUpdatedNotificationParams{URI: inboxURI}
	for ctx.Err() == nil {
		_, next, err := s.deps.Inbox.Wait(ctx, observerAgent, cursor, observeWindow)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			slog.Error("MCP inbox observer", "error", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(observeWindow):
			}
			continue
		}
		// The observer cannot see targeted messages, but its local cursor still
		// advances across them when Wait returns at the end of its window.
		if next == cursor {
			continue
		}
		cursor = next
		s.mu.Lock()
		servers = servers[:0]
		for _, server := range s.servers {
			servers = append(servers, server)
		}
		s.mu.Unlock()
		for _, server := range servers {
			if err := server.ResourceUpdated(ctx, update); err != nil {
				slog.Error("MCP inbox resource update", "error", err)
			}
		}
	}
}

// EmptyInput is used by tools that take no arguments.
type EmptyInput struct{}

// SuccessOutput confirms that an operation completed.
type SuccessOutput struct {
	OK bool `json:"ok"`
}

func addTool[In, Out any](server *mcp.Server, name, description string, handle func(context.Context, In) (Out, error)) {
	mcp.AddTool(server, &mcp.Tool{Name: "agora_" + name, Description: description},
		func(ctx context.Context, _ *mcp.CallToolRequest, in In) (*mcp.CallToolResult, Out, error) {
			out, err := handle(ctx, in)
			return nil, out, err
		})
}
