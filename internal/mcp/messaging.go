package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type SendInput struct {
	ToNode     string  `json:"to_node,omitempty"`
	ToAgent    string  `json:"to_agent,omitempty"`
	Topic      string  `json:"topic,omitempty"`
	Text       *string `json:"text,omitempty"`
	MIME       string  `json:"mime,omitempty"`
	BlobSHA256 string  `json:"blob_sha256,omitempty"`
	BlobSize   uint64  `json:"blob_size,omitempty"`
	BlobName   string  `json:"blob_name,omitempty"`
	Mode       string  `json:"mode,omitempty"`
}

type SendOutput struct {
	MsgID string `json:"msg_id"`
	Seq   uint64 `json:"seq"`
}

type InboxInput struct {
	AfterCursor string `json:"after_cursor,omitempty"`
	Max         uint32 `json:"max,omitempty"`
}

type WaitInput struct {
	TimeoutMS uint32 `json:"timeout_ms"`
}

type InboxOutput struct {
	Messages []Message `json:"messages"`
	Cursor   string    `json:"cursor"`
}

type ClaimOutput struct {
	Message    *Message `json:"message,omitempty"`
	LeaseToken string   `json:"lease_token,omitempty"`
}

type AckInput struct {
	LeaseToken string `json:"lease_token"`
}

// Message is an MCP-readable envelope without the wire signature.
type Message struct {
	MsgID      string   `json:"msg_id"`
	Seq        uint64   `json:"seq"`
	FromNode   string   `json:"from_node"`
	FromAgent  string   `json:"from_agent,omitempty"`
	ToNode     string   `json:"to_node,omitempty"`
	ToAgent    string   `json:"to_agent,omitempty"`
	Topic      string   `json:"topic,omitempty"`
	Mode       string   `json:"mode"`
	MIME       string   `json:"mime,omitempty"`
	Text       string   `json:"text,omitempty"`
	DataBase64 string   `json:"data_base64,omitempty"`
	Blob       *BlobRef `json:"blob,omitempty"`
	CreatedAt  int64    `json:"created_at"`
}

type BlobRef struct {
	SHA256 string `json:"sha256"`
	Size   uint64 `json:"size"`
	Name   string `json:"name,omitempty"`
}

func (s *Service) addMessagingTools(server *mcp.Server, agent string) {
	addTool(server, "send", "Send a message to a node ID (optionally to_agent) or broadcast to a topic. Supply exactly one of text and blob_sha256; for a blob, include its byte size and optional name. Mode is fanout (default) or queue; mime is optional.",
		func(ctx context.Context, in SendInput) (SendOutput, error) { return s.send(ctx, agent, in) })
	addTool(server, "inbox", "Read the agent's fanout inbox. Omit after_cursor to resume at the saved cursor, or pass a decimal cursor (0 from the start). Max limits the page size.",
		func(_ context.Context, in InboxInput) (InboxOutput, error) { return s.pollInbox(agent, in) })
	addTool(server, "wait", "Wait for unread fanout messages for up to timeout_ms milliseconds. Returns an empty page on timeout; 0 polls immediately.",
		func(ctx context.Context, in WaitInput) (InboxOutput, error) {
			msgs, cursor, err := s.deps.Inbox.Wait(ctx, agent, "", time.Duration(in.TimeoutMS)*time.Millisecond)
			if err != nil {
				return InboxOutput{}, fmt.Errorf("wait for inbox: %w", err)
			}
			return inboxPage(msgs, cursor), nil
		})
	addTool(server, "claim", "Claim the oldest available queue message for this agent. Use the returned lease_token to acknowledge it; no message is returned if none is available.",
		func(_ context.Context, _ EmptyInput) (ClaimOutput, error) {
			msg, token, err := s.deps.Inbox.Claim(agent)
			if err != nil {
				return ClaimOutput{}, fmt.Errorf("claim message: %w", err)
			}
			out := ClaimOutput{LeaseToken: token}
			if msg != nil {
				summary := messageSummary(msg)
				out.Message = &summary
			}
			return out, nil
		})
	addTool(server, "ack", "Acknowledge a queue message using the lease_token returned by agora_claim after processing it.",
		func(_ context.Context, in AckInput) (SuccessOutput, error) {
			if err := s.deps.Inbox.Ack(agent, in.LeaseToken); err != nil {
				return SuccessOutput{}, fmt.Errorf("acknowledge message: %w", err)
			}
			return SuccessOutput{OK: true}, nil
		})
}

func (s *Service) send(ctx context.Context, agent string, in SendInput) (SendOutput, error) {
	if (in.ToNode == "") == (in.Topic == "") || (in.ToAgent != "" && in.ToNode == "") {
		return SendOutput{}, fmt.Errorf("provide exactly one of to_node and topic; to_agent requires to_node")
	}
	if (in.Text == nil) == (in.BlobSHA256 == "") || (in.Text != nil && (in.BlobSize != 0 || in.BlobName != "")) {
		return SendOutput{}, fmt.Errorf("provide either text or blob_sha256 with blob metadata")
	}
	req := contracts.SendRequest{ToNode: in.ToNode, ToAgent: in.ToAgent, Topic: in.Topic, FromAgent: agent, Mime: in.MIME}
	switch in.Mode {
	case "", "fanout":
		req.Mode = agorav1.DeliveryMode_DELIVERY_MODE_FANOUT
	case "queue":
		req.Mode = agorav1.DeliveryMode_DELIVERY_MODE_QUEUE
	default:
		return SendOutput{}, fmt.Errorf("mode must be fanout or queue")
	}
	if in.Text != nil {
		req.Inline = []byte(*in.Text)
		if req.Mime == "" {
			req.Mime = "text/plain"
		}
	} else {
		if !validSHA256(in.BlobSHA256) {
			return SendOutput{}, fmt.Errorf("blob_sha256 must be a 64-character hexadecimal SHA-256 digest")
		}
		req.BlobRef = &agorav1.BlobRef{Sha256: strings.ToLower(in.BlobSHA256), Size: in.BlobSize, Name: in.BlobName}
	}
	msg, err := s.deps.Outbox.Append(ctx, &req)
	if err != nil {
		return SendOutput{}, fmt.Errorf("append outgoing message: %w", err)
	}
	return SendOutput{MsgID: msg.GetMsgId(), Seq: msg.GetSeq()}, nil
}

func validSHA256(digest string) bool {
	if len(digest) != hex.EncodedLen(sha256.Size) {
		return false
	}
	var buf [sha256.Size]byte
	_, err := hex.Decode(buf[:], []byte(digest))
	return err == nil
}

func (s *Service) pollInbox(agent string, in InboxInput) (InboxOutput, error) {
	msgs, cursor, err := s.deps.Inbox.Poll(agent, in.AfterCursor, in.Max)
	if err != nil {
		return InboxOutput{}, fmt.Errorf("poll inbox: %w", err)
	}
	return inboxPage(msgs, cursor), nil
}

func inboxPage(msgs []*agorav1.Envelope, cursor string) InboxOutput {
	page := InboxOutput{Messages: make([]Message, len(msgs)), Cursor: cursor}
	for i, msg := range msgs {
		page.Messages[i] = messageSummary(msg)
	}
	return page
}

func messageSummary(msg *agorav1.Envelope) Message {
	mode := "fanout"
	if msg.GetMode() == agorav1.DeliveryMode_DELIVERY_MODE_QUEUE {
		mode = "queue"
	}
	content := msg.GetContent()
	out := Message{
		MsgID: msg.GetMsgId(), Seq: msg.GetSeq(), FromNode: msg.GetFromNode(), FromAgent: msg.GetFromAgent(),
		ToNode: msg.GetToNode(), ToAgent: msg.GetToAgent(), Topic: msg.GetTopic(), Mode: mode,
		MIME: content.GetMime(), CreatedAt: msg.GetCreatedAt(),
	}
	if blob := content.GetBlob(); blob != nil {
		out.Blob = &BlobRef{SHA256: blob.GetSha256(), Size: blob.GetSize(), Name: blob.GetName()}
	} else if data := content.GetInline(); utf8.Valid(data) {
		out.Text = string(data)
	} else {
		out.DataBase64 = base64.StdEncoding.EncodeToString(data)
	}
	return out
}
