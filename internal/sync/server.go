package sync

import (
	"context"
	"errors"
	"io"

	"connectrpc.com/connect"
	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/gen/agora/v1/agorav1connect"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/store"
)

type Server struct {
	outbox      *Outbox
	inbox       contracts.Inbox
	db          *store.DB
	topicsFn    func() []string
	id          contracts.Identity
	peerFromCtx func(context.Context) string
}

var _ agorav1connect.SyncServiceHandler = (*Server)(nil)

// NewServer takes the extractor for the peer identity authenticated by transport.
func NewServer(outbox *Outbox, inbox contracts.Inbox, db *store.DB, topicsFn func() []string, id contracts.Identity, peerFromCtx func(context.Context) string) *Server {
	return &Server{outbox: outbox, inbox: inbox, db: db, topicsFn: topicsFn, id: id, peerFromCtx: peerFromCtx}
}

func (s *Server) Sync(ctx context.Context, stream *connect.BidiStream[agorav1.SyncMessage, agorav1.SyncMessage]) (err error) {
	peer, err := s.peer(ctx)
	if err != nil {
		return err
	}
	cursor, err := s.outbox.acquireCursor(s.db, peer)
	if err != nil {
		return err
	}
	defer func() {
		if flushErr := s.outbox.closeCursor(peer, cursor); flushErr != nil {
			err = errors.Join(err, flushErr)
		}
	}()
	err = runSession(ctx, stream, peer, s.id, s.topicsFn(), s.outbox, s.inbox, cursor, nil)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func (s *Server) Pull(ctx context.Context, req *connect.Request[agorav1.PullRequest], stream *connect.ServerStream[agorav1.PullResponse]) error {
	peer, err := s.peer(ctx)
	if err != nil {
		return err
	}
	max := req.Msg.GetMax()
	if max == 0 || max > pullBatch {
		max = pullBatch
	}
	msgs, high, err := s.outbox.Pull(peer, req.Msg.GetFromSeq(), req.Msg.GetTopics(), max)
	if err != nil {
		return err
	}
	if len(msgs) == 0 {
		return stream.Send(&agorav1.PullResponse{HighWatermark: high})
	}
	for _, env := range msgs {
		if err := stream.Send(&agorav1.PullResponse{Envelope: env, HighWatermark: high}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) peer(ctx context.Context) (string, error) {
	peer := s.peerFromCtx(ctx)
	if peer == "" {
		return "", connect.NewError(connect.CodeUnauthenticated, errors.New("missing authenticated peer identity"))
	}
	return peer, nil
}
