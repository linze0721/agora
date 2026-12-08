package mbx

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/store"
)

func openDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "agora.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newBox(t *testing.T) (*Box, *clock) {
	t.Helper()
	b := New(openDB(t))
	clk := &clock{t: time.Unix(1_800_000_000, 0)}
	b.now = clk.Now
	return b, clk
}

func fanout(id, toAgent string) *agorav1.Envelope {
	return &agorav1.Envelope{
		MsgId: id, FromNode: "nodeA", ToAgent: toAgent, Mode: agorav1.DeliveryMode_DELIVERY_MODE_FANOUT,
		Content: &agorav1.Content{Mime: "text/plain", Body: &agorav1.Content_Inline{Inline: []byte("hi " + id)}},
	}
}

func queued(id, toAgent string) *agorav1.Envelope {
	e := fanout(id, toAgent)
	e.Mode = agorav1.DeliveryMode_DELIVERY_MODE_QUEUE
	return e
}

func receive(t *testing.T, b *Box, envs ...*agorav1.Envelope) {
	t.Helper()
	for _, e := range envs {
		if err := b.Receive(context.Background(), e); err != nil {
			t.Fatal(err)
		}
	}
}

func ids(envs []*agorav1.Envelope) []string {
	out := make([]string, len(envs))
	for i, e := range envs {
		out[i] = e.GetMsgId()
	}
	return out
}

func wantPoll(t *testing.T, b *Box, agent, after string, limit uint32, wantIDs []string, wantCur string) {
	t.Helper()
	msgs, cur, err := b.Poll(agent, after, limit)
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(msgs); !equal(got, wantIDs) || cur != wantCur {
		t.Fatalf("Poll(%q, %q, %d) = %v, %q; want %v, %q", agent, after, limit, got, cur, wantIDs, wantCur)
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestFanoutAgentsHaveIndependentPersistedCursors(t *testing.T) {
	b, _ := newBox(t)
	receive(t, b, fanout("m1", ""), fanout("m2", ""))

	wantPoll(t, b, "alice", "", 0, []string{"m1", "m2"}, "2")
	wantPoll(t, b, "alice", "", 0, []string{}, "2")
	wantPoll(t, b, "bob", "", 0, []string{"m1", "m2"}, "2")

	// 游标持久化在库里，换一个 Box 实例仍有效。
	b2 := New(b.db)
	receive(t, b2, fanout("m3", ""))
	wantPoll(t, b2, "alice", "", 0, []string{"m3"}, "3")
	// "0" 显式从头，不回落到持久化游标；也不会把持久化游标拉回。
	wantPoll(t, b2, "alice", "0", 0, []string{"m1", "m2", "m3"}, "3")
	wantPoll(t, b2, "alice", "", 0, []string{}, "3")
}

func TestPollLimitResumesFromReturnedCursor(t *testing.T) {
	b, _ := newBox(t)
	receive(t, b, fanout("m1", ""), fanout("m2", ""), fanout("m3", ""))

	wantPoll(t, b, "alice", "0", 2, []string{"m1", "m2"}, "2")
	wantPoll(t, b, "alice", "2", 2, []string{"m3"}, "3")
}

func TestPollRejectsMalformedCursor(t *testing.T) {
	b, _ := newBox(t)
	if _, _, err := b.Poll("alice", "abc", 0); !errors.Is(err, ErrBadCursor) {
		t.Fatalf("err = %v, want ErrBadCursor", err)
	}
}

func TestFanoutToAgentIsOnlyVisibleToThatAgent(t *testing.T) {
	b, _ := newBox(t)
	receive(t, b, fanout("m1", "alice"), fanout("m2", "bob"), fanout("m3", ""))

	wantPoll(t, b, "alice", "", 0, []string{"m1", "m3"}, "3")
	wantPoll(t, b, "bob", "", 0, []string{"m2", "m3"}, "3")
	wantPoll(t, b, "carol", "", 0, []string{"m3"}, "3")
}

func TestReceiveIsIdempotentByMsgID(t *testing.T) {
	b, _ := newBox(t)
	receive(t, b, fanout("m1", ""), fanout("m1", ""), queued("q1", ""), queued("q1", ""))

	wantPoll(t, b, "alice", "", 0, []string{"m1"}, "2")
	if env, _, err := b.Claim("alice"); err != nil || env.GetMsgId() != "q1" {
		t.Fatalf("first claim = %v, %v", env, err)
	}
	if env, tok, err := b.Claim("bob"); env != nil || tok != "" || err != nil {
		t.Fatalf("duplicate receive produced a second claimable copy: %v %q %v", env, tok, err)
	}
}

func TestQueueMessageGoesToExactlyOneClaimer(t *testing.T) {
	b, _ := newBox(t)
	receive(t, b, queued("q1", ""))

	wantPoll(t, b, "alice", "", 0, []string{}, "1") // queue 消息不走 Poll
	env, tok, err := b.Claim("alice")
	if err != nil || env.GetMsgId() != "q1" || tok == "" {
		t.Fatalf("alice claim = %v, %q, %v", env, tok, err)
	}
	if env, tok, err := b.Claim("bob"); env != nil || tok != "" || err != nil {
		t.Fatalf("bob claimed a leased message: %v %q %v", env, tok, err)
	}
}

func TestClaimTakesOldestAndRespectsToAgent(t *testing.T) {
	b, _ := newBox(t)
	// msg_id 字典序与到达顺序相反，确认按到达顺序领取。
	receive(t, b, queued("z-first", ""), queued("m-for-bob", "bob"), queued("a-third", ""))

	for _, want := range []string{"z-first", "a-third"} {
		env, _, err := b.Claim("alice")
		if err != nil || env.GetMsgId() != want {
			t.Fatalf("alice claim = %v, %v; want %s", env, err, want)
		}
	}
	if env, _, _ := b.Claim("alice"); env != nil {
		t.Fatalf("alice claimed bob's message %s", env.GetMsgId())
	}
	if env, _, err := b.Claim("bob"); err != nil || env.GetMsgId() != "m-for-bob" {
		t.Fatalf("bob claim = %v, %v", env, err)
	}
}

func TestExpiredLeaseCanBeReclaimedByAnotherAgent(t *testing.T) {
	b, clk := newBox(t)
	receive(t, b, queued("q1", ""))

	_, aliceTok, err := b.Claim("alice")
	if err != nil {
		t.Fatal(err)
	}
	clk.Advance(LeaseTTL - time.Second)
	if env, _, _ := b.Claim("bob"); env != nil {
		t.Fatal("bob claimed before lease expiry")
	}
	clk.Advance(2 * time.Second)
	env, bobTok, err := b.Claim("bob")
	if err != nil || env.GetMsgId() != "q1" || bobTok == aliceTok {
		t.Fatalf("bob reclaim = %v, %q, %v", env, bobTok, err)
	}
	if err := b.Ack("alice", aliceTok); !errors.Is(err, ErrLeaseInvalid) {
		t.Fatalf("stale ack err = %v, want ErrLeaseInvalid", err)
	}
	if err := b.Ack("bob", bobTok); err != nil {
		t.Fatal(err)
	}
}

func TestAckedMessageCannotBeClaimedAgain(t *testing.T) {
	b, clk := newBox(t)
	receive(t, b, queued("q1", ""))

	_, tok, err := b.Claim("alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Ack("bob", tok); !errors.Is(err, ErrLeaseInvalid) {
		t.Fatalf("ack by non-claimer err = %v, want ErrLeaseInvalid", err)
	}
	if err := b.Ack("alice", tok); err != nil {
		t.Fatal(err)
	}
	if err := b.Ack("alice", tok); !errors.Is(err, ErrLeaseInvalid) {
		t.Fatalf("double ack err = %v, want ErrLeaseInvalid", err)
	}
	clk.Advance(2 * LeaseTTL)
	receive(t, b, queued("q1", "")) // 节点间重推
	if env, _, err := b.Claim("bob"); env != nil || err != nil {
		t.Fatalf("acked message claimable again: %v, %v", env, err)
	}
}

func TestAckRejectsEmptyTokenOnUnclaimedMessage(t *testing.T) {
	b, _ := newBox(t)
	receive(t, b, queued("q1", ""))
	if err := b.Ack("", ""); !errors.Is(err, ErrLeaseInvalid) {
		t.Fatalf("err = %v, want ErrLeaseInvalid", err)
	}
	if env, _, _ := b.Claim("alice"); env.GetMsgId() != "q1" {
		t.Fatal("unclaimed message lost after empty-token ack")
	}
}

func TestWaitIsWokenByReceive(t *testing.T) {
	b, _ := newBox(t)
	type result struct {
		msgs []*agorav1.Envelope
		cur  string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		msgs, cur, err := b.Wait(context.Background(), "alice", "", 10*time.Second)
		done <- result{msgs, cur, err}
	}()

	time.Sleep(50 * time.Millisecond)
	receive(t, b, queued("q1", ""), fanout("m-bob", "bob")) // 不可见消息唤醒后继续等
	select {
	case r := <-done:
		t.Fatalf("Wait returned on invisible messages: %v", ids(r.msgs))
	case <-time.After(50 * time.Millisecond):
	}
	receive(t, b, fanout("m1", ""))

	select {
	case r := <-done:
		if r.err != nil || !equal(ids(r.msgs), []string{"m1"}) || r.cur != "3" {
			t.Fatalf("Wait = %v, %q, %v", ids(r.msgs), r.cur, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Wait not woken by Receive")
	}
}

func TestWaitTimesOutEmptyAndStopsOnCancel(t *testing.T) {
	b, _ := newBox(t)
	msgs, cur, err := b.Wait(context.Background(), "alice", "", 30*time.Millisecond)
	if err != nil || len(msgs) != 0 || cur != "0" {
		t.Fatalf("timeout Wait = %v, %q, %v", msgs, cur, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(30*time.Millisecond, cancel)
	if _, _, err := b.Wait(ctx, "alice", "", 10*time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel Wait err = %v, want context.Canceled", err)
	}
}
