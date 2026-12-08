package sync_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/sync"
)

type fixedPeers struct {
	contracts.PeerStore
	records []*contracts.PeerRecord
}

func (p fixedPeers) List() ([]*contracts.PeerRecord, error) { return p.records, nil }

type waitingDialer struct {
	dialed chan string
}

func (d waitingDialer) Dial(ctx context.Context, peer string) (contracts.Conn, error) {
	d.dialed <- peer
	<-ctx.Done()
	return nil, ctx.Err()
}

func (waitingDialer) Close(string) {}

func TestManagerStartsTrustedPeerAndStopsOnShutdown(t *testing.T) {
	db, id, _, outbox := newTestOutbox(t, "alice")
	peers := fixedPeers{records: []*contracts.PeerRecord{
		{NodeID: "alice", Trusted: true},
		{NodeID: "bob", Trusted: true},
		{NodeID: "eve"},
		{NodeID: "revoked", Trusted: true, Revoked: true},
	}}
	dialer := waitingDialer{dialed: make(chan string, len(peers.records))}
	inbox := &recordingInbox{}
	manager := sync.NewManager(dialer, peers, outbox, inbox, db, func() []string { return nil }, id)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- manager.Run(ctx) }()
	select {
	case node := <-dialer.dialed:
		if node != "bob" {
			t.Fatalf("dialed %q instead of the trusted peer", node)
		}
	case <-time.After(time.Second):
		t.Fatal("did not dial the trusted peer on startup")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("manager shutdown = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("manager failed to cancel its dial")
	}
	select {
	case node := <-dialer.dialed:
		t.Fatalf("unexpected additional dial to %q", node)
	default:
	}
}
