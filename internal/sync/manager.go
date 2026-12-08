package sync

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/store"
)

const scanInterval = 10 * time.Second

type Manager struct {
	dialer   contracts.Dialer
	peers    contracts.PeerStore
	outbox   *Outbox
	inbox    contracts.Inbox
	db       *store.DB
	topicsFn func() []string
	id       contracts.Identity
}

func NewManager(dialer contracts.Dialer, peerStore contracts.PeerStore, outbox *Outbox, inbox contracts.Inbox, db *store.DB, topicsFn func() []string, id contracts.Identity) *Manager {
	return &Manager{dialer: dialer, peers: peerStore, outbox: outbox, inbox: inbox, db: db, topicsFn: topicsFn, id: id}
}

func (m *Manager) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
	}()
	type worker struct {
		cancel context.CancelFunc
		done   chan struct{}
	}
	active := make(map[string]worker)
	period := time.NewTicker(scanInterval)
	defer period.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		peers, err := m.peers.List()
		if err != nil {
			return fmt.Errorf("list sync peers: %w", err)
		}
		trusted := make(map[string]struct{}, len(peers))
		for _, record := range peers {
			if record.Trusted && !record.Revoked && record.NodeID != "" && record.NodeID != m.id.NodeID() {
				trusted[record.NodeID] = struct{}{}
			}
		}
		for peer, w := range active {
			if _, ok := trusted[peer]; !ok {
				w.cancel()
				m.dialer.Close(peer)
				delete(active, peer)
				continue
			}
			select {
			case <-w.done:
				w.cancel()
				delete(active, peer)
			default:
			}
		}
		for peer := range trusted {
			if _, running := active[peer]; running {
				continue
			}
			peerCtx, stop := context.WithCancel(ctx)
			done := make(chan struct{})
			active[peer] = worker{cancel: stop, done: done}
			workers.Go(func() {
				defer close(done)
				m.syncPeer(peerCtx, peer)
			})
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-period.C:
		}
	}
}

func (m *Manager) syncPeer(ctx context.Context, peer string) {
	conn, err := m.dialer.Dial(ctx, peer)
	if err == nil {
		err = NewPeerSync(peer, conn, m.outbox, m.inbox, m.db, m.topicsFn, m.id).Run(ctx)
	}
	if err != nil && ctx.Err() == nil {
		m.dialer.Close(peer)
		slog.DebugContext(ctx, "peer sync stopped; retrying on next scan", "peer", peer, "error", err)
	}
}
