package relay

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"connectrpc.com/connect"
	"github.com/linze0721/agora/gen/agora/v1/agorav1connect"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/peerctx"
)

const (
	chunkSize       = 32 << 10
	fileChunkSize   = 256 << 10
	inlineBodyLimit = 1 << 20
	httpBodyLimit   = 8 << 20
	defaultTimeout  = 30 * time.Second
)

// WithPeer binds the authenticated peer identity to a relay request.
func WithPeer(ctx context.Context, nodeID string) context.Context {
	return peerctx.WithPeerNode(ctx, nodeID)
}

func PeerFromCtx(ctx context.Context) string {
	return peerctx.PeerNode(ctx)
}

// Handler executes resource requests on behalf of authenticated peers.
type Handler struct {
	grants contracts.GrantChecker
	audit  contracts.AuditLog
	blobs  contracts.BlobStore
	http   *http.Client
}

var _ agorav1connect.RelayServiceHandler = (*Handler)(nil)

func NewHandler(grants contracts.GrantChecker, audit contracts.AuditLog) *Handler {
	return NewHandlerWithBlobs(grants, audit, nil)
}

// NewHandlerWithBlobs also accepts HTTP request bodies uploaded through BlobPut.
func NewHandlerWithBlobs(grants contracts.GrantChecker, audit contracts.AuditLog, blobs contracts.BlobStore) *Handler {
	return &Handler{grants: grants, audit: audit, blobs: blobs, http: &http.Client{
		Timeout: defaultTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: httpTransport,
	}}
}

var httpTransport = &http.Transport{
	DialContext:           (&net.Dialer{Timeout: defaultTimeout, KeepAlive: defaultTimeout}).DialContext,
	ForceAttemptHTTP2:     true,
	MaxIdleConns:          100,
	IdleConnTimeout:       90 * time.Second,
	TLSHandshakeTimeout:   10 * time.Second,
	ExpectContinueTimeout: time.Second,
	DisableCompression:    true,
}

func rpcError(code connect.Code, message string) error {
	return connect.NewError(code, errors.New(message))
}

func invalid(message string) error { return rpcError(connect.CodeInvalidArgument, message) }

func (h *Handler) authorize(e *contracts.AuditEvent, capability string) error {
	if e.Actor == "" {
		return rpcError(connect.CodeUnauthenticated, "authenticated relay peer required")
	}
	if _, err := h.grants.Check(e.GrantID, capability, e.Actor); err != nil {
		return connect.NewError(connect.CodePermissionDenied, fmt.Errorf("check %s: %w", capability, err))
	}
	return nil
}

func auditEvent(ctx context.Context, action, grant, target string) contracts.AuditEvent {
	return contracts.AuditEvent{GrantID: grant, Actor: peerctx.PeerNode(ctx), Action: action, Target: target}
}

func (h *Handler) finish(ctx context.Context, e *contracts.AuditEvent, result *error) {
	if *result != nil {
		switch connect.CodeOf(*result) {
		case connect.CodePermissionDenied, connect.CodeUnauthenticated:
			e.Result = "denied"
		default:
			e.Result = "error"
		}
	} else if e.Result == "" {
		e.Result = "ok"
	}
	// A disconnected peer must not cause its audit record to be dropped.
	if err := h.audit.Record(context.WithoutCancel(ctx), e); err != nil {
		*result = errors.Join(*result, connect.NewError(connect.CodeInternal, fmt.Errorf("record %s audit: %w", e.Action, err)))
	}
}
