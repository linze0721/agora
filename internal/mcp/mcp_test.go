package mcp_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/audit"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/identity"
	"github.com/linze0721/agora/internal/mbx"
	agora "github.com/linze0721/agora/internal/mcp"
	"github.com/linze0721/agora/internal/store"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func openStore(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "agora.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestAgentTokensCanBeRevokedIndividually(t *testing.T) {
	tokens := agora.NewTokenStore(openStore(t))
	first, err := tokens.Add("alice")
	if err != nil {
		t.Fatal(err)
	}
	second, err := tokens.Add("alice")
	if err != nil {
		t.Fatal(err)
	}
	if decoded, err := hex.DecodeString(first); err != nil || len(decoded) != 32 || first == second {
		t.Fatal("expected distinct 32-byte hexadecimal tokens")
	}
	if got, ok := tokens.Lookup(first); !ok || got != "alice" {
		t.Fatalf("Lookup = %q, %t", got, ok)
	}
	if err := tokens.Revoke(first); err != nil {
		t.Fatal(err)
	}
	if _, ok := tokens.Lookup(first); ok {
		t.Fatal("revoked token remains valid")
	}
	list, err := tokens.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[second] != "alice" {
		t.Fatalf("expected only the second token, found %d entries", len(list))
	}
}

func TestTokenForFindsAgentTokenByName(t *testing.T) {
	tokens := agora.NewTokenStore(openStore(t))
	if _, ok := tokens.TokenFor("cli"); ok {
		t.Fatal("TokenFor must miss before the agent is added")
	}
	if _, err := tokens.Add("alice"); err != nil {
		t.Fatal(err)
	}
	cli, err := tokens.Add("cli")
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := tokens.TokenFor("cli"); !ok || got != cli {
		t.Fatalf("TokenFor(cli) = %q, %t; want %q", got, ok, cli)
	}
	if err := tokens.Revoke(cli); err != nil {
		t.Fatal(err)
	}
	if got, ok := tokens.TokenFor("cli"); ok {
		t.Fatalf("TokenFor returned revoked token %q", got)
	}
}

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	t.Cleanup(cancel)
	return ctx
}

type loopbackOutbox struct{ inbox contracts.Inbox }

func (o loopbackOutbox) Append(ctx context.Context, in *contracts.SendRequest) (*agorav1.Envelope, error) {
	msg := &agorav1.Envelope{
		MsgId: "greeting", Seq: 7, FromNode: "local", FromAgent: in.FromAgent,
		ToNode: in.ToNode, ToAgent: in.ToAgent, Topic: in.Topic, Mode: in.Mode,
		Content: &agorav1.Content{Mime: in.Mime, Body: &agorav1.Content_Inline{Inline: in.Inline}},
	}
	return msg, o.inbox.Receive(ctx, msg)
}

func (loopbackOutbox) Pull(string, uint64, []string, uint32) ([]*agorav1.Envelope, uint64, error) {
	return nil, 0, fmt.Errorf("loopback transport does not support peer pulls")
}

func (loopbackOutbox) High() uint64 { return 0 }

func connectAgent(t *testing.T, svc *agora.Service, name string) *mcp.ClientSession {
	t.Helper()
	ctx := testContext(t)
	server, client := mcp.NewInMemoryTransports()
	ss, err := svc.ServerFor(name).Connect(ctx, server, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil).Connect(ctx, client, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func callTool[Out any](t *testing.T, c *mcp.ClientSession, name string, input any) Out {
	t.Helper()
	res, err := c.CallTool(testContext(t), &mcp.CallToolParams{Name: "agora_" + name, Arguments: input})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("%s failed: %+v", name, res.Content)
	}
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	var out Out
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSendToNamedAgentAppearsOnlyInTheirInbox(t *testing.T) {
	db := openStore(t)
	inbox := mbx.New(db)
	svc := agora.NewService(agora.Deps{DB: db, Inbox: inbox, Outbox: loopbackOutbox{inbox: inbox}})
	t.Cleanup(svc.Close)
	alice := connectAgent(t, svc, "alice")
	bob := connectAgent(t, svc, "bob")

	sent := callTool[agora.SendOutput](t, alice, "send", map[string]any{"to_node": "local", "to_agent": "bob", "text": "Hello!"})
	if sent.MsgID != "greeting" || sent.Seq != 7 {
		t.Fatalf("send returned %+v", sent)
	}
	if got := callTool[agora.InboxOutput](t, alice, "inbox", nil); len(got.Messages) != 0 {
		t.Fatalf("sender received a message addressed to another agent: %+v", got)
	}
	got := callTool[agora.InboxOutput](t, bob, "inbox", nil)
	if len(got.Messages) != 1 || got.Messages[0].MsgID != "greeting" || got.Messages[0].Text != "Hello!" || got.Messages[0].FromAgent != "alice" || got.Cursor != "1" {
		t.Fatalf("recipient inbox = %+v", got)
	}
}

func TestWaitReturnsEmptyPageOnTimeout(t *testing.T) {
	db := openStore(t)
	svc := agora.NewService(agora.Deps{Inbox: mbx.New(db)})
	t.Cleanup(svc.Close)
	bob := connectAgent(t, svc, "bob")

	start := time.Now()
	got := callTool[agora.InboxOutput](t, bob, "wait", map[string]any{"timeout_ms": 20})
	if len(got.Messages) != 0 || got.Cursor != "0" || time.Since(start) < 20*time.Millisecond {
		t.Fatalf("wait did not return an empty page after its timeout: %+v", got)
	}
}

func TestTopicSubscriptionsAreSharedByTheNode(t *testing.T) {
	svc := agora.NewService(agora.Deps{DB: openStore(t)})
	t.Cleanup(svc.Close)
	alice := connectAgent(t, svc, "alice")
	bob := connectAgent(t, svc, "bob")

	for _, topic := range []string{"news", "status"} {
		callTool[agora.SuccessOutput](t, alice, "topic_subscribe", map[string]any{"topic": topic})
	}
	callTool[agora.SuccessOutput](t, bob, "topic_unsubscribe", map[string]any{"topic": "news"})
	got := callTool[agora.TopicListOutput](t, alice, "topic_list", nil)
	if len(got.Topics) != 1 || got.Topics[0] != "status" {
		t.Fatalf("topic list = %v, want [status]", got.Topics)
	}
}

const inboxURI = "agora://inbox"

func subscribeInbox(t *testing.T, endpoint string) (*mcp.ClientSession, <-chan string) {
	t.Helper()
	ctx := testContext(t)
	ack := make(chan struct{}, 1)
	updates := make(chan string, 1)
	client := mcp.NewClient(&mcp.Implementation{Name: "test"}, &mcp.ClientOptions{
		ResourceUpdatedHandler: func(_ context.Context, req *mcp.ResourceUpdatedNotificationRequest) {
			select {
			case updates <- req.Params.URI:
			default:
			}
		},
	})
	client.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == "notifications/subscriptions/acknowledged" {
				ack <- struct{}{}
			}
			return next(ctx, method, req)
		}
	})
	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: endpoint}, &mcp.ClientSessionOptions{ProtocolVersion: "2026-07-28"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	if err := cs.Subscribe(ctx, &mcp.SubscribeParams{URI: inboxURI}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ack:
	case <-ctx.Done():
		t.Fatal("inbox subscription was not acknowledged")
	}
	return cs, updates
}

func TestStatelessInboxSubscriptionsDoNotConsumeTargetedMessages(t *testing.T) {
	db := openStore(t)
	inbox := mbx.New(db)
	svc := agora.NewService(agora.Deps{DB: db, Inbox: inbox, Outbox: loopbackOutbox{inbox: inbox}})
	t.Cleanup(svc.Close)
	tokens := agora.NewTokenStore(db)
	server := httptest.NewServer(agora.NewLocalMux(svc, tokens))
	t.Cleanup(server.Close)
	add := func(agent string) (string, string) {
		t.Helper()
		token, err := tokens.Add(agent)
		if err != nil {
			t.Fatal(err)
		}
		return token, server.URL + "/mcp/" + token
	}
	aliceToken, aliceURL := add("alice")
	_, bobURL := add("bob")
	alice, aliceUpdates := subscribeInbox(t, aliceURL)
	bob, bobUpdates := subscribeInbox(t, bobURL)
	callTool[agora.SendOutput](t, alice, "send", map[string]any{"to_node": "local", "to_agent": "bob", "text": "Targeted"})

	ctx := testContext(t)
	for _, updates := range []<-chan string{aliceUpdates, bobUpdates} {
		select {
		case uri := <-updates:
			if uri != inboxURI {
				t.Fatalf("unexpected resource update: %q", uri)
			}
		case <-ctx.Done():
			t.Fatal("missing inbox update")
		}
	}
	res, err := bob.ReadResource(ctx, &mcp.ReadResourceParams{URI: inboxURI})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Contents) != 1 {
		t.Fatalf("inbox returned %d resources", len(res.Contents))
	}
	var got agora.InboxOutput
	if err := json.Unmarshal([]byte(res.Contents[0].Text), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Messages) != 1 || got.Messages[0].Text != "Targeted" {
		t.Fatalf("observer consumed the targeted message: %+v", got)
	}
	if err := tokens.Revoke(aliceToken); err != nil {
		t.Fatal(err)
	}
	_, err = alice.ListTools(ctx, nil)
	if err == nil {
		t.Fatal("revoked token could still make requests to its cached agent server")
	}
	resp, err := server.Client().Get(aliceURL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("revoked token status = %d, want 404", resp.StatusCode)
	}
}

func TestAuditQueryReturnsDecryptedRecordsAndGapProofs(t *testing.T) {
	db := openStore(t)
	node, err := identity.LoadOrCreate(db, "test node")
	if err != nil {
		t.Fatal(err)
	}
	auditLog, err := audit.New(db, node)
	if err != nil {
		t.Fatal(err)
	}
	for _, grant := range []string{"other", "requested"} {
		if err := auditLog.Record(t.Context(), &contracts.AuditEvent{
			GrantID: grant, Actor: "alice", Action: "relay_http", Result: "ok",
			Detail: map[string]any{"http_status": "accepted"},
		}); err != nil {
			t.Fatal(err)
		}
	}
	svc := agora.NewService(agora.Deps{Audit: auditLog})
	t.Cleanup(svc.Close)
	client := connectAgent(t, svc, "alice")
	got := callTool[agora.AuditQueryOutput](t, client, "audit_query", map[string]any{"grant_id": "requested"})
	if len(got.Records) != 1 || got.Records[0].Record.GrantID != "requested" {
		t.Fatalf("audit records = %+v", got.Records)
	}
	if got.Records[0].Detail["http_status"] != "accepted" {
		t.Fatalf("missing decrypted details: %+v", got.Records[0].Detail)
	}
	if len(got.Gaps) != 1 || got.Gaps[0].FromSeq != 1 || got.Gaps[0].ToSeq != 1 || got.Head == nil || got.Head.Seq != 2 {
		t.Fatalf("unexpected audit proofs and head: %+v", got)
	}
}
