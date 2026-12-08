package peerctx

import "context"

type nodeKey struct{}

// WithPeerNode attaches the authenticated peer NodeID to ctx.
func WithPeerNode(ctx context.Context, nodeID string) context.Context {
	return context.WithValue(ctx, nodeKey{}, nodeID)
}

// PeerNode returns the authenticated peer NodeID, or an empty string.
func PeerNode(ctx context.Context) string {
	nodeID, _ := ctx.Value(nodeKey{}).(string)
	return nodeID
}
