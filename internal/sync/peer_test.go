package sync_test

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"connectrpc.com/connect"
	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/gen/agora/v1/agorav1connect"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/store"
	"github.com/linze0721/agora/internal/sync"
	"go.etcd.io/bbolt"
)

type recordingInbox struct {
	contracts.Inbox
	messages chan *agorav1.Envelope
}

func (i *recordingInbox) Receive(ctx context.Context, env *agorav1.Envelope) error {
	select {
	case i.messages <- env:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (i *recordingInbox) expect(t *testing.T, want ...*agorav1.Envelope) {
	t.Helper()
	for _, env := range want {
		select {
		case got := <-i.messages:
			if got.GetMsgId() != env.GetMsgId() {
				t.Fatalf("received seq %d/%s, want %d/%s", got.GetSeq(), got.GetMsgId(), env.GetSeq(), env.GetMsgId())
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("did not receive seq %d", env.GetSeq())
		}
	}
}

func (i *recordingInbox) expectEmpty(t *testing.T) {
	t.Helper()
	select {
	case env := <-i.messages:
		t.Fatalf("unexpected envelope %v", env)
	default:
	}
}

type testConn struct {
	client *http.Client
	target *url.URL
}

func (c testConn) HTTPClient() connect.HTTPClient { return c }
func (c testConn) Close() error                   { return nil }
func (c testConn) OpenTunnel(context.Context, string, string, uint32) (net.Conn, error) {
	panic("sync used a tunnel")
}
func (c testConn) Do(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.URL.Scheme, clone.URL.Host = c.target.Scheme, c.target.Host
	return c.client.Do(clone)
}

func syncHTTPServer(t *testing.T, handler agorav1connect.SyncServiceHandler) testConn {
	t.Helper()
	_, h := agorav1connect.NewSyncServiceHandler(handler)
	srv := httptest.NewUnstartedServer(h)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	target, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return testConn{client: srv.Client(), target: target}
}

func TestPeerSyncCatchUpLivePushAndReconnect(t *testing.T) {
	aliceDB, alice, _, aliceOut := newTestOutbox(t, "alice")
	bobDB, bob, _, bobOut := newTestOutbox(t, "bob")
	aliceIn := &recordingInbox{messages: make(chan *agorav1.Envelope, 10)}
	bobIn := &recordingInbox{messages: make(chan *agorav1.Envelope, 10)}
	aliceTopics := func() []string { return []string{"news"} }
	bobTopics := func() []string { return []string{"tools"} }
	conn := syncHTTPServer(t, sync.NewServer(bobOut, bobIn, bobDB, bobTopics, bob, func(context.Context) string { return "alice" }))

	backlog := appendMessage(t, bobOut, contracts.SendRequest{ToNode: "alice"})
	appendMessage(t, bobOut, contracts.SendRequest{ToNode: "someone-else", Topic: "news"})
	news := appendMessage(t, bobOut, contracts.SendRequest{Topic: "news"})
	appendMessage(t, bobOut, contracts.SendRequest{Topic: "private"})
	want := []*agorav1.Envelope{backlog, news}
	for range 130 {
		want = append(want, appendMessage(t, bobOut, contracts.SendRequest{Topic: "news"}))
	}
	start := func() func() {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		peer := sync.NewPeerSync("bob", conn, aliceOut, aliceIn, aliceDB, aliceTopics, alice)
		go func() { done <- peer.Run(ctx) }()
		t.Cleanup(cancel)
		return func() {
			cancel()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("peer sync did not report disconnection")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("peer sync did not stop")
			}
		}
	}
	stop := start()
	aliceIn.expect(t, want...)
	tools := appendMessage(t, aliceOut, contracts.SendRequest{Topic: "tools"})
	bobIn.expect(t, tools)
	live := appendMessage(t, bobOut, contracts.SendRequest{Topic: "news"})
	aliceIn.expect(t, live)
	stop()

	missed := appendMessage(t, bobOut, contracts.SendRequest{ToNode: "alice"})
	stop = start()
	aliceIn.expect(t, missed)
	stop()
	aliceIn.expectEmpty(t)
	bobIn.expectEmpty(t)
}

func TestSyncServerAcknowledgesDuplicateAndPersistsCursor(t *testing.T) {
	db, bob, _, outbox := newTestOutbox(t, "bob")
	inbox := &recordingInbox{messages: make(chan *agorav1.Envelope, 40)}
	topics := func() []string { return nil }
	conn := syncHTTPServer(t, sync.NewServer(outbox, inbox, db, topics, bob, func(context.Context) string { return "alice" }))
	client := agorav1connect.NewSyncServiceClient(conn.HTTPClient(), conn.target.String(), connect.WithGRPC())
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	stream := client.Sync(ctx)
	hello := &agorav1.SyncHello{Identity: &agorav1.NodeIdentity{NodeId: "alice"}}
	if err := stream.Send(&agorav1.SyncMessage{Msg: &agorav1.SyncMessage_Hello{Hello: hello}}); err != nil {
		t.Fatal(err)
	}
	if msg, err := stream.Receive(); err != nil || msg.GetHello().GetLastReceivedSeq() != 0 {
		t.Fatalf("initial hello = (%v, %v)", msg, err)
	}
	persisted := func() uint64 {
		t.Helper()
		var seq uint64
		if err := db.View(func(tx *bbolt.Tx) error {
			if v := tx.Bucket(store.BucketPeerCursor).Get([]byte("alice")); v != nil {
				seq = binary.BigEndian.Uint64(v)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return seq
	}
	push := func(seq uint64) *agorav1.Envelope {
		t.Helper()
		env := &agorav1.Envelope{Seq: seq, MsgId: fmt.Sprintf("message-%d", seq), FromNode: "alice", ToNode: "bob"}
		if err := stream.Send(&agorav1.SyncMessage{Msg: &agorav1.SyncMessage_Push{Push: &agorav1.Push{Envelope: env}}}); err != nil {
			t.Fatal(err)
		}
		msg, err := stream.Receive()
		if ack := msg.GetAck(); err != nil || ack.GetSeq() != seq || ack.GetMsgId() != env.GetMsgId() {
			t.Fatalf("acknowledgement for %d = (%v, %v)", seq, msg, err)
		}
		return env
	}
	for seq := uint64(1); seq <= 32; seq++ {
		inbox.expect(t, push(seq))
		if seq == 1 {
			if got := persisted(); got != 0 {
				t.Fatalf("cursor already persisted a single push: %d", got)
			}
			push(seq)
		}
	}
	if got := persisted(); got != 32 {
		t.Fatalf("cursor after a full batch = %d", got)
	}
	inbox.expect(t, push(33))
	deadline := time.Now().Add(3 * time.Second)
	for persisted() != 33 {
		if time.Now().After(deadline) {
			t.Fatal("idle stream did not flush its cursor")
		}
		time.Sleep(10 * time.Millisecond)
	}
	inbox.expect(t, push(34))
	if err := stream.CloseRequest(); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Receive(); !errors.Is(err, io.EOF) {
		t.Fatalf("finish stream: %v", err)
	}
	if got := persisted(); got != 34 {
		t.Fatalf("cursor after disconnect = %d", got)
	}
	inbox.expectEmpty(t)
}
