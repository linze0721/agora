package sync

import (
	"context"
	"fmt"
	"time"

	"connectrpc.com/connect"
	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/contracts"
)

const (
	pushInterval  = 500 * time.Millisecond
	flushInterval = 2 * time.Second
)

// Both Connect stream adapters permit concurrent Send and Receive. The session
// itself owns every Send so acknowledgements and new pushes never race.
type bidi interface {
	Send(*agorav1.SyncMessage) error
	Receive() (*agorav1.SyncMessage, error)
}

// onHello（可空）在对端 hello 通过校验后调用一次。
func runSession(ctx context.Context, stream bidi, peer string, id contracts.Identity, topics []string, outbox *Outbox, inbox contracts.Inbox, cursor *receiveCursor, onHello func(*agorav1.SyncHello)) error {
	hello := &agorav1.SyncHello{
		Identity: &agorav1.NodeIdentity{
			NodeId:      id.NodeID(),
			DisplayName: id.DisplayName(),
			Ed25519Pub:  id.Ed25519Pub(),
			CertHash:    id.CertHash(),
		},
		LastReceivedSeq: cursor.last(),
		Topics:          topics,
	}
	if err := stream.Send(&agorav1.SyncMessage{Msg: &agorav1.SyncMessage_Hello{Hello: hello}}); err != nil {
		return fmt.Errorf("send hello to %q: %w", peer, err)
	}
	first, err := stream.Receive()
	if err != nil {
		return fmt.Errorf("receive hello from %q: %w", peer, err)
	}
	remote := first.GetHello()
	if remote.GetIdentity().GetNodeId() != peer {
		return protocolError("expected hello for %q", peer)
	}
	if onHello != nil {
		onHello(remote)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type reception struct {
		msg *agorav1.SyncMessage
		err error
	}
	incoming := make(chan reception, 1)
	go func() {
		for {
			msg, err := stream.Receive()
			select {
			case incoming <- reception{msg, err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()

	push := time.NewTicker(pushInterval)
	defer push.Stop()
	flush := time.NewTicker(flushInterval)
	defer flush.Stop()
	localTopics := topicSet(topics)
	sender := outbound{from: remote.GetLastReceivedSeq(), topics: topicSet(remote.GetTopics())}
	if err := sender.sendNext(stream, peer, outbox); err != nil {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-flush.C:
			if err := cursor.flush(); err != nil {
				return err
			}
		case <-push.C:
			if err := sender.sendNext(stream, peer, outbox); err != nil {
				return err
			}
		case input := <-incoming:
			if input.err != nil {
				return fmt.Errorf("receive from %q: %w", peer, input.err)
			}
			switch msg := input.msg.GetMsg().(type) {
			case *agorav1.SyncMessage_Push:
				env := msg.Push.GetEnvelope()
				if err := validateEnvelope(env, peer, id.NodeID(), localTopics); err != nil {
					return err
				}
				if err := cursor.receive(ctx, inbox, env); err != nil {
					return err
				}
				ack := &agorav1.PushAck{Seq: env.GetSeq(), MsgId: env.GetMsgId()}
				if err := stream.Send(&agorav1.SyncMessage{Msg: &agorav1.SyncMessage_Ack{Ack: ack}}); err != nil {
					return fmt.Errorf("acknowledge envelope %s to %q: %w", env.GetMsgId(), peer, err)
				}
			case *agorav1.SyncMessage_Ack:
				if err := sender.ack(msg.Ack); err != nil {
					return err
				}
				if err := sender.sendNext(stream, peer, outbox); err != nil {
					return err
				}
			default:
				return protocolError("expected push or acknowledgement from %q", peer)
			}
		}
	}
}

func validateEnvelope(env *agorav1.Envelope, peer, local string, topics map[string]struct{}) error {
	if env.GetSeq() == 0 || env.GetMsgId() == "" || env.GetFromNode() != peer {
		return protocolError("invalid envelope from %q", peer)
	}
	if !visible(env, local, topics) {
		return protocolError("envelope %q from %q does not address %q or a subscribed topic", env.GetMsgId(), peer, local)
	}
	return nil
}

func protocolError(format string, args ...any) error {
	return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf(format, args...))
}

type outbound struct {
	from     uint64
	scanHigh uint64
	topics   map[string]struct{}
	batch    []*agorav1.Envelope
	waiting  bool
}

func (o *outbound) sendNext(stream bidi, peer string, outbox *Outbox) error {
	if o.waiting {
		return nil
	}
	if len(o.batch) == 0 {
		o.from = max(o.from, o.scanHigh)
		batch, high, err := outbox.pull(peer, o.from, o.topics, pullBatch)
		if err != nil {
			return err
		}
		if len(batch) < pullBatch {
			// This page exhausted the visible range. Skip the unseen tail once
			// all pushes in this page have been acknowledged.
			o.scanHigh = high
		}
		if len(batch) == 0 {
			return nil
		}
		o.batch = batch
	}
	env := o.batch[0]
	msg := &agorav1.SyncMessage{Msg: &agorav1.SyncMessage_Push{Push: &agorav1.Push{Envelope: env}}}
	if err := stream.Send(msg); err != nil {
		return fmt.Errorf("push envelope %s to %q: %w", env.GetMsgId(), peer, err)
	}
	o.waiting = true
	return nil
}

func (o *outbound) ack(ack *agorav1.PushAck) error {
	seq := ack.GetSeq()
	if seq != 0 && seq <= o.from {
		return nil // Duplicate acknowledgement for an already advanced sequence.
	}
	if !o.waiting || seq != o.batch[0].GetSeq() || ack.GetMsgId() != o.batch[0].GetMsgId() {
		return protocolError("unexpected acknowledgement for sequence %d", seq)
	}
	o.from = seq
	o.waiting = false
	o.batch[0] = nil
	o.batch = o.batch[1:]
	return nil
}
