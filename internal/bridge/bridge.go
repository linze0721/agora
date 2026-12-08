// Package bridge relays an agent host's stdio MCP connection to a node over TLS.
package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Run relays JSON-RPC messages until stdio closes or ctx is canceled. If the
// credential file does not exist, Run initializes it using the local hostname.
func Run(ctx context.Context, node, credPath string, stdio mcp.Transport) error {
	if err := validateNode(node); err != nil {
		return err
	}
	cred, err := loadOrInit(node, credPath)
	if err != nil {
		return err
	}
	httpTransport, err := pinnedTransport(cred, credPath)
	if err != nil {
		return err
	}
	defer httpTransport.CloseIdleConnections()
	versioned := &legacyTransport{Transport: httpTransport}

	local, err := stdio.Connect(ctx)
	if err != nil {
		return fmt.Errorf("connect stdio: %w", err)
	}
	defer local.Close()
	transport := &mcp.StreamableClientTransport{
		Endpoint: (&url.URL{Scheme: "https", Host: node, Path: "/mcp"}).String(),
		HTTPClient: &http.Client{
			Transport: versioned,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	remote, err := transport.Connect(ctx)
	if err != nil {
		return fmt.Errorf("connect remote MCP: %w", err)
	}
	defer remote.Close()

	// The host and node own negotiation and request IDs. Relaying between the
	// SDK transports avoids terminating or reimplementing the MCP session.
	r := relay{local: local, remote: remote, transport: versioned, pending: make(map[jsonrpc.ID]pendingCall)}
	return r.run(ctx)
}

type legacyTransport struct {
	*http.Transport
	version atomic.Pointer[string]
}

func (t *legacyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Modern requests get their headers from _meta automatically. The SDK's
	// legacy version hook is private to Client.Connect, so supply the version
	// negotiated by the forwarded initialize exchange here instead.
	const header = "Mcp-Protocol-Version"
	if version := t.version.Load(); version != nil && req.Header.Get(header) == "" {
		req = req.Clone(req.Context())
		req.Header.Set(header, *version)
	}
	return t.Transport.RoundTrip(req)
}

type relay struct {
	local, remote mcp.Connection
	transport     *legacyTransport
	mu            sync.Mutex
	pending       map[jsonrpc.ID]pendingCall
}

type pendingCall struct {
	ctx        context.Context
	cancel     context.CancelFunc
	stop       func() bool
	initialize bool
}

func (r *relay) run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopped := make(chan error, 1)
	stop := func(err error) {
		select {
		case stopped <- err:
		default:
		}
	}
	go func() { stop(r.toHost(ctx)) }()
	go func() { stop(r.toNode(ctx, stop)) }()

	var err error
	select {
	case err = <-stopped:
	case <-ctx.Done():
		err = ctx.Err()
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return nil
	}
	return err
}

func (r *relay) toHost(ctx context.Context) error {
	for {
		msg, err := r.remote.Read(ctx)
		if err != nil {
			return fmt.Errorf("read remote MCP: %w", err)
		}
		if resp, ok := msg.(*jsonrpc.Response); ok {
			if r.finishCall(resp.ID, nil).initialize && resp.Error == nil {
				var result struct {
					Version string `json:"protocolVersion"`
				}
				if err := json.Unmarshal(resp.Result, &result); err == nil && result.Version != "" {
					r.transport.version.Store(&result.Version)
				}
			}
		}
		if err := r.local.Write(ctx, msg); err != nil {
			return fmt.Errorf("write stdio: %w", err)
		}
	}
}

func (r *relay) toNode(ctx context.Context, stop func(error)) error {
	for {
		msg, err := r.local.Read(ctx)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read stdio: %w", err)
		}
		if req, ok := msg.(*jsonrpc.Request); ok {
			if req.IsCall() {
				callCtx, err := r.beginCall(ctx, req)
				if err != nil {
					return err
				}
				// A POST may wait for an SSE event or a JSON result. Do not
				// block the stdio reader on a long-running request.
				go func() {
					if err := r.post(callCtx, req); err != nil {
						stop(fmt.Errorf("forward %s: %w", req.Method, err))
					}
				}()
				continue
			}
			if req.Method == "notifications/cancelled" {
				r.cancelCall(req.Params)
			}
		}
		if err := r.remote.Write(ctx, msg); err != nil {
			return fmt.Errorf("write remote MCP: %w", err)
		}
	}
}

func (r *relay) beginCall(parent context.Context, req *jsonrpc.Request) (context.Context, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.pending[req.ID]; exists {
		return nil, fmt.Errorf("duplicate in-flight request ID %v", req.ID.Raw())
	}
	// Stop tracking the parent once the reply arrives, without canceling the
	// response body that the SDK is still draining for HTTP connection reuse.
	ctx, cancel := context.WithCancel(context.WithoutCancel(parent))
	r.pending[req.ID] = pendingCall{
		ctx:        ctx,
		cancel:     cancel,
		stop:       context.AfterFunc(parent, cancel),
		initialize: req.Method == "initialize",
	}
	return ctx, nil
}

func (r *relay) finishCall(id jsonrpc.ID, sender context.Context) pendingCall {
	r.mu.Lock()
	call, found := r.pending[id]
	if !found || (sender != nil && call.ctx != sender) {
		r.mu.Unlock()
		return pendingCall{}
	}
	delete(r.pending, id)
	r.mu.Unlock()
	call.stop()
	return call
}

func (r *relay) cancelCall(raw json.RawMessage) {
	var params mcp.CancelledParams
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&params); err != nil {
		return
	}
	id, err := jsonrpc.MakeID(params.RequestID)
	if err != nil {
		return
	}
	// On the stateless node, a separate cancellation POST cannot stop an
	// earlier request. Close that request's HTTP exchange as well.
	if call := r.finishCall(id, nil); call.cancel != nil {
		call.cancel()
	}
}

func (r *relay) post(ctx context.Context, req *jsonrpc.Request) error {
	err := r.remote.Write(ctx, req)
	if err == nil {
		return nil
	}
	if call := r.finishCall(req.ID, ctx); call.cancel == nil || ctx.Err() != nil {
		return nil
	}
	// The SDK wraps network errors with a JSON-RPC transport sentinel.
	// Report the original failure (e.g. a pin mismatch) instead of sending
	// that sentinel as though it were the node's error response.
	var networkErr *url.Error
	if errors.As(err, &networkErr) {
		return networkErr
	}
	var rpcErr *jsonrpc.Error
	if errors.As(err, &rpcErr) {
		return r.local.Write(ctx, &jsonrpc.Response{ID: req.ID, Error: rpcErr})
	}
	return err
}
