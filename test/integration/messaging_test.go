package integration

import (
	"context"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"connectrpc.com/connect"
	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/gen/agora/v1/agorav1connect"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/mbx"
	"google.golang.org/protobuf/proto"
)

func TestFanoutHasIndependentAgentCursors(t *testing.T) {
	for _, tc := range []struct {
		name     string
		forceTCP bool
	}{{name: "QUIC"}, {name: "TCPFallback", forceTCP: true}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := testContext(t)
			a := startTestNode(t, "A", nodeConfig{forceTCP: tc.forceTCP})
			b := startTestNode(t, "B", nodeConfig{})
			linkPeers(t, a, b)
			for _, agent := range []string{"claude", "codex"} {
				if _, err := b.tokens.Add(agent); err != nil {
					t.Fatalf("register %s: %v", agent, err)
				}
			}

			b.startSync(t, ctx)
			waitForSync(t, ctx, b, a)
			const text = "one message, two agent cursors"
			sent := appendText(t, ctx, a, b, text)
			// Do not advance either tested agent's cursor while waiting for delivery.
			requireIDs(t, waitMessages(t, ctx, b.inbox, "observer", 1), sent.GetMsgId())

			for _, agent := range []string{"claude", "codex"} {
				msgs := poll(t, b.inbox, agent, "")
				requireIDs(t, msgs, sent.GetMsgId())
				if got := string(msgs[0].GetContent().GetInline()); got != text {
					t.Fatalf("%s got text %q, want %q", agent, got, text)
				}
				requireIDs(t, poll(t, b.inbox, agent, ""))
			}
		})
	}
}

func TestSyncCatchesUpAfterDisconnectWithoutDuplicates(t *testing.T) {
	ctx := testContext(t)
	a, b := startTestPair(t)
	// Only B initiates sync, so stopping its manager cuts both directions.
	stop := b.startSync(t, ctx)
	waitForSync(t, ctx, b, a)
	before := appendText(t, ctx, a, b, "online before disconnect")
	const agent = "claude"
	requireIDs(t, waitMessages(t, ctx, b.inbox, agent, 1), before.GetMsgId())
	stop()

	var offlineIDs []string
	var last *agorav1.Envelope
	for _, text := range []string{"offline first", "offline second", "offline third"} {
		last = appendText(t, ctx, a, b, text)
		offlineIDs = append(offlineIDs, last.GetMsgId())
	}
	requireIDs(t, poll(t, b.inbox, agent, ""))

	b.startSync(t, ctx)
	requireIDs(t, waitMessages(t, ctx, b.inbox, agent, len(offlineIDs)), offlineIDs...)
	// Replay the same message ID at a new sequence. That prevents the peer
	// cursor from masking a broken message-ID deduplication check in the inbox.
	replayEnvelope(t, ctx, a, b, last)
	requireIDs(t, poll(t, b.inbox, agent, ""))
	requireIDs(t, poll(t, b.inbox, agent, "0"), append([]string{before.GetMsgId()}, offlineIDs...)...)
}

func TestQueueLeaseCanBeReclaimedAndAcknowledged(t *testing.T) {
	ctx := testContext(t)
	a, b := startTestPair(t)
	b.startSync(t, ctx)
	queued := appendMessage(t, ctx, a, contracts.SendRequest{
		ToNode: b.id.NodeID(), Mode: agorav1.DeliveryMode_DELIVERY_MODE_QUEUE,
		Mime: "text/plain", Inline: []byte("one job"),
	})
	marker := appendText(t, ctx, a, b, "queued message sent")
	requireIDs(t, waitMessages(t, ctx, b.inbox, "agent1", 1), marker.GetMsgId())

	// Real network I/O is already complete. Advance only the mailbox lease clock.
	synctest.Test(t, func(t *testing.T) {
		msg, token1, err := b.inbox.Claim("agent1")
		if err != nil || msg.GetMsgId() != queued.GetMsgId() || token1 == "" {
			t.Fatalf("agent1 claim: message %q, token issued=%t, err=%v", msg.GetMsgId(), token1 != "", err)
		}
		if msg, token, err := b.inbox.Claim("agent2"); err != nil || msg != nil || token != "" {
			t.Fatalf("agent2 claimed before lease expiry: message %q, token issued=%t, err=%v", msg.GetMsgId(), token != "", err)
		}
		time.Sleep(mbx.LeaseTTL)
		msg, token2, err := b.inbox.Claim("agent2")
		if err != nil || msg.GetMsgId() != queued.GetMsgId() || token2 == "" || token2 == token1 {
			t.Fatalf("agent2 reclaim: message %q, new token issued=%t, err=%v", msg.GetMsgId(), token2 != "" && token2 != token1, err)
		}
		if err := b.inbox.Ack("agent2", token2); err != nil {
			t.Fatalf("ack reclaimed message: %v", err)
		}
		for _, agent := range []string{"agent1", "agent2"} {
			if msg, token, err := b.inbox.Claim(agent); err != nil || msg != nil || token != "" {
				t.Fatalf("%s claimed acknowledged message: message %q, token issued=%t, err=%v", agent, msg.GetMsgId(), token != "", err)
			}
		}
	})
}

func TestBroadcastOnlyReachesSubscribedTopics(t *testing.T) {
	ctx := testContext(t)
	a := startTestNode(t, "A", nodeConfig{})
	b := startTestNode(t, "B", nodeConfig{topics: []string{"ops"}})
	linkPeers(t, a, b)
	b.startSync(t, ctx)
	waitForSync(t, ctx, b, a)

	broadcast := func(topic string) *agorav1.Envelope {
		return appendMessage(t, ctx, a, contracts.SendRequest{
			Topic: topic, Mode: agorav1.DeliveryMode_DELIVERY_MODE_FANOUT,
			Mime: "text/plain", Inline: []byte("broadcast to " + topic),
		})
	}
	ops := broadcast("ops")
	requireIDs(t, waitMessages(t, ctx, b.inbox, "claude", 1), ops.GetMsgId())
	broadcast("other")
	// The direct message proves sync progressed past the unsubscribed broadcast.
	marker := appendText(t, ctx, a, b, "after unsubscribed broadcast")
	requireIDs(t, waitMessages(t, ctx, b.inbox, "claude", 1), marker.GetMsgId())
	requireIDs(t, poll(t, b.inbox, "claude", "0"), ops.GetMsgId(), marker.GetMsgId())
}

// 发起 sync 的一方从对端 hello 记下其显示名，供 display_name 寻址。
func TestSyncRecordsPeerDisplayName(t *testing.T) {
	ctx := testContext(t)
	a, b := startTestPair(t)
	rec, err := b.peers.Get(a.id.NodeID())
	if err != nil {
		t.Fatal(err)
	}
	rec.DisplayName = ""
	if err := b.peers.Put(rec); err != nil {
		t.Fatal(err)
	}
	b.startSync(t, ctx)
	waitForSync(t, ctx, b, a)
	got, err := b.peers.Get(a.id.NodeID())
	if err != nil || got.DisplayName != "A" || !got.Trusted || len(got.Addrs) != 1 {
		t.Fatalf("peer record after sync = %+v: %v", got, err)
	}
}

func appendText(t *testing.T, ctx context.Context, from, to *testNode, text string) *agorav1.Envelope {
	t.Helper()
	return appendMessage(t, ctx, from, contracts.SendRequest{
		ToNode: to.id.NodeID(), Mode: agorav1.DeliveryMode_DELIVERY_MODE_FANOUT,
		Mime: "text/plain", Inline: []byte(text),
	})
}

func appendMessage(t *testing.T, ctx context.Context, from *testNode, req contracts.SendRequest) *agorav1.Envelope {
	t.Helper()
	env, err := from.outbox.Append(ctx, &req)
	if err != nil {
		t.Fatalf("append to %s outbox: %v", from.id.DisplayName(), err)
	}
	return env
}

func waitForSync(t *testing.T, ctx context.Context, initiator, responder *testNode) {
	t.Helper()
	// A message from the initiator to the responder can only arrive via the
	// live stream, not the initiator's catch-up pull.
	marker := appendText(t, ctx, initiator, responder, "sync stream ready")
	requireIDs(t, waitMessages(t, ctx, responder.inbox, "sync-observer", 1), marker.GetMsgId())
}

func waitMessages(t *testing.T, ctx context.Context, box *mbx.Box, agent string, n int) []*agorav1.Envelope {
	t.Helper()
	deadline, _ := ctx.Deadline()
	var msgs []*agorav1.Envelope
	for len(msgs) < n {
		batch, _, err := box.Wait(ctx, agent, "", time.Until(deadline))
		if err != nil || len(batch) == 0 {
			t.Fatalf("%s received %d of %d messages before wait ended: %v", agent, len(msgs), n, err)
		}
		msgs = append(msgs, batch...)
	}
	return msgs
}

func poll(t *testing.T, box *mbx.Box, agent, cursor string) []*agorav1.Envelope {
	t.Helper()
	msgs, _, err := box.Poll(agent, cursor, 0)
	if err != nil {
		t.Fatalf("poll %s from cursor %q: %v", agent, cursor, err)
	}
	return msgs
}

func requireIDs(t *testing.T, msgs []*agorav1.Envelope, want ...string) {
	t.Helper()
	got := make([]string, len(msgs))
	for i, msg := range msgs {
		got[i] = msg.GetMsgId()
	}
	if !slices.Equal(got, want) {
		t.Fatalf("received message IDs %v, want %v", got, want)
	}
}

func replayEnvelope(t *testing.T, ctx context.Context, from, to *testNode, original *agorav1.Envelope) {
	t.Helper()
	env := proto.CloneOf(original)
	env.Seq = from.outbox.High() + 1
	env.Sig = nil
	unsigned, err := (proto.MarshalOptions{Deterministic: true}).Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	env.Sig = from.id.Sign(unsigned)

	conn := from.dial(t, ctx, to)
	client := agorav1connect.NewSyncServiceClient(conn.HTTPClient(), "https://"+to.address, connect.WithGRPC())
	ctx, cancel := context.WithCancel(ctx)
	stream := client.Sync(ctx)
	defer func() {
		cancel()
		_ = stream.CloseRequest()
		_ = stream.CloseResponse()
	}()
	hello := &agorav1.SyncHello{
		Identity: &agorav1.NodeIdentity{
			NodeId: from.id.NodeID(), DisplayName: from.id.DisplayName(),
			Ed25519Pub: from.id.Ed25519Pub(), CertHash: from.id.CertHash(),
		},
		LastReceivedSeq: to.outbox.High(),
	}
	if err := stream.Send(&agorav1.SyncMessage{Msg: &agorav1.SyncMessage_Hello{Hello: hello}}); err != nil {
		t.Fatalf("send replay hello: %v", err)
	}
	if reply, err := stream.Receive(); err != nil || reply.GetHello().GetIdentity().GetNodeId() != to.id.NodeID() {
		t.Fatalf("receive replay hello: %v, %v", reply, err)
	}
	if err := stream.Send(&agorav1.SyncMessage{Msg: &agorav1.SyncMessage_Push{Push: &agorav1.Push{Envelope: env}}}); err != nil {
		t.Fatalf("send replay: %v", err)
	}
	reply, err := stream.Receive()
	ack := reply.GetAck()
	if err != nil || ack.GetSeq() != env.GetSeq() || ack.GetMsgId() != env.GetMsgId() {
		t.Fatalf("acknowledge replay of %s at seq %d: got %v, %v", env.GetMsgId(), env.GetSeq(), ack, err)
	}
}
