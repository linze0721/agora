package sync

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"connectrpc.com/connect"
	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/gen/agora/v1/agorav1connect"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/store"
)

const rpcBaseURL = "https://agora"

type PeerSync struct {
	peer     string
	client   agorav1connect.SyncServiceClient
	outbox   *Outbox
	inbox    contracts.Inbox
	db       *store.DB
	topicsFn func() []string
	id       contracts.Identity
	onHello  func(*agorav1.SyncHello)
}

func NewPeerSync(nodeID string, conn contracts.Conn, outbox *Outbox, inbox contracts.Inbox, db *store.DB, topicsFn func() []string, id contracts.Identity) *PeerSync {
	client := agorav1connect.NewSyncServiceClient(conn.HTTPClient(), rpcBaseURL, connect.WithGRPC())
	return &PeerSync{peer: nodeID, client: client, outbox: outbox, inbox: inbox, db: db, topicsFn: topicsFn, id: id}
}

func (p *PeerSync) Run(ctx context.Context) (err error) {
	cursor, err := p.outbox.acquireCursor(p.db, p.peer)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, p.outbox.closeCursor(p.peer, cursor)) }()
	topics := slices.Clone(p.topicsFn())
	if err := p.catchUp(ctx, cursor, topics); err != nil {
		return err
	}
	streamCtx, cancel := context.WithCancel(ctx)
	stream := p.client.Sync(streamCtx)
	defer func() {
		cancel()
		_ = stream.CloseRequest()
		_ = stream.CloseResponse()
	}()
	return runSession(streamCtx, stream, p.peer, p.id, topics, p.outbox, p.inbox, cursor, p.onHello)
}

func (p *PeerSync) catchUp(ctx context.Context, cursor *receiveCursor, topics []string) error {
	allowed := topicSet(topics)
	from := cursor.last()
	for {
		stream, err := p.client.Pull(ctx, connect.NewRequest(&agorav1.PullRequest{FromSeq: from, Max: pullBatch, Topics: topics}))
		if err != nil {
			return fmt.Errorf("open pull from %q: %w", p.peer, err)
		}
		after, high, count, err := p.receivePull(ctx, stream, allowed, cursor, from)
		if err != nil {
			return fmt.Errorf("pull from %q after %d: %w", p.peer, from, err)
		}
		if count < pullBatch || after >= high {
			return nil
		}
		from = after
	}
}

func (p *PeerSync) receivePull(ctx context.Context, stream *connect.ServerStreamForClient[agorav1.PullResponse], topics map[string]struct{}, cursor *receiveCursor, from uint64) (after, high uint64, count int, err error) {
	defer stream.Close()
	after = from
	for stream.Receive() {
		msg := stream.Msg()
		high = max(high, msg.GetHighWatermark())
		env := msg.GetEnvelope()
		if env == nil {
			continue
		}
		if err := validateEnvelope(env, p.peer, p.id.NodeID(), topics); err != nil {
			return after, high, count, err
		}
		if env.GetSeq() <= after || env.GetSeq() > high || count == pullBatch {
			return after, high, count, protocolError("invalid pull envelope sequence %d (after %d, high %d)", env.GetSeq(), after, high)
		}
		if err := cursor.receive(ctx, p.inbox, env); err != nil {
			return after, high, count, err
		}
		after = env.GetSeq()
		count++
	}
	return after, high, count, stream.Err()
}
