package relay

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"

	"connectrpc.com/connect"
	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/gen/agora/v1/agorav1connect"
	"github.com/linze0721/agora/internal/contracts"
)

// Client uses the HTTP adapter of a pinned, authenticated peer connection.
type Client struct {
	relay agorav1connect.RelayServiceClient
	admin agorav1connect.AdminServiceClient
}

func NewClient(conn contracts.Conn) *Client {
	return NewClientWithURL(conn, "https://agora")
}

// NewClientWithURL uses a specific authority for adapters that require one.
func NewClientWithURL(conn contracts.Conn, baseURL string) *Client {
	client := conn.HTTPClient()
	return &Client{relay: agorav1connect.NewRelayServiceClient(client, baseURL), admin: agorav1connect.NewAdminServiceClient(client, baseURL)}
}

func (c *Client) HTTP(ctx context.Context, req *agorav1.RelayHTTPRequest) (int, http.Header, []byte, error) {
	if len(req.Body) > inlineBodyLimit {
		if req.BodyBlob != nil {
			return 0, nil, nil, invalid("provide either an inline HTTP body or a blob reference")
		}
		ref, err := c.upload(ctx, req.Body)
		if err != nil {
			return 0, nil, nil, err
		}
		req = &agorav1.RelayHTTPRequest{
			GrantId: req.GrantId, Method: req.Method, Url: req.Url, Headers: req.Headers,
			BodyBlob: ref, TimeoutMs: req.TimeoutMs,
		}
	}
	stream, err := c.relay.RelayHTTP(ctx, connect.NewRequest(req))
	if err != nil {
		return 0, nil, nil, fmt.Errorf("relay HTTP: %w", err)
	}
	defer stream.Close()
	headers := make(http.Header)
	var body []byte
	var status int
	var final bool
	for stream.Receive() {
		msg := stream.Msg()
		if status == 0 {
			status = int(msg.Status)
			for k, v := range msg.Headers {
				headers.Set(k, v)
			}
		}
		if len(msg.BodyChunk) > httpBodyLimit-len(body) {
			return 0, nil, nil, rpcError(connect.CodeResourceExhausted, "relay response exceeds 8 MiB")
		}
		body = append(body, msg.BodyChunk...)
		final = msg.Final
	}
	if err := stream.Err(); err != nil {
		return 0, nil, nil, fmt.Errorf("read relay HTTP response: %w", err)
	}
	if status == 0 || !final {
		return 0, nil, nil, fmt.Errorf("incomplete relay HTTP response: %w", io.ErrUnexpectedEOF)
	}
	if v := stream.ResponseTrailer().Get(truncationHeader); v != "" {
		headers.Set(truncationHeader, v)
		headers.Del("Content-Length")
	}
	return status, headers, body, nil
}

func (c *Client) upload(ctx context.Context, body []byte) (*agorav1.BlobRef, error) {
	digest := sha256.Sum256(body)
	sum := hex.EncodeToString(digest[:])
	size := uint64(len(body))
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream := c.admin.BlobPut(ctx)
	for offset := 0; offset < len(body); {
		end := offset + min(fileChunkSize, len(body)-offset)
		frame := &agorav1.BlobPutRequest{Chunk: body[offset:end], Offset: uint64(offset), Final: end == len(body)}
		if offset == 0 {
			frame.Sha256, frame.Size, frame.Mime = sum, size, "application/octet-stream"
		}
		if err := stream.Send(frame); err != nil {
			if errors.Is(err, io.EOF) {
				break // CloseAndReceive retrieves the peer's actual status.
			}
			return nil, fmt.Errorf("send HTTP body blob: %w", err)
		}
		offset = end
	}
	res, err := stream.CloseAndReceive()
	if err != nil {
		return nil, fmt.Errorf("upload HTTP body blob: %w", err)
	}
	if res.Msg.Sha256 != sum {
		return nil, rpcError(connect.CodeDataLoss, "unexpected uploaded HTTP body digest")
	}
	return &agorav1.BlobRef{Sha256: sum, Size: size}, nil
}

func (c *Client) FSRead(ctx context.Context, req *agorav1.FSReadRequest) (*agorav1.FSReadResponse, error) {
	stream, err := c.relay.FSRead(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, fmt.Errorf("relay file read: %w", err)
	}
	defer stream.Close()
	res := new(agorav1.FSReadResponse)
	first := true
	for stream.Receive() {
		msg := stream.Msg()
		if first {
			res.Size = msg.Size
			first = false
		}
		if len(msg.Data) > fileChunkSize-len(res.Data) {
			return nil, rpcError(connect.CodeResourceExhausted, "relay file read exceeds 256 KiB")
		}
		res.Data = append(res.Data, msg.Data...)
		res.Eof = msg.Eof
	}
	if err := stream.Err(); err != nil {
		return nil, fmt.Errorf("receive file data: %w", err)
	}
	if first {
		return nil, fmt.Errorf("missing file metadata: %w", io.ErrUnexpectedEOF)
	}
	return res, nil
}

func (c *Client) FSWrite(ctx context.Context, req *agorav1.FSWriteRequest) (*agorav1.FSWriteResponse, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream := c.relay.FSWrite(ctx)
	for offset := 0; ; {
		end := offset + min(fileChunkSize, len(req.Data)-offset)
		frame := &agorav1.FSWriteRequest{Data: req.Data[offset:end], Final: end == len(req.Data)}
		if offset == 0 {
			frame.GrantId, frame.Path = req.GrantId, req.Path
		}
		if err := stream.Send(frame); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("send file data: %w", err)
		}
		if frame.Final {
			break
		}
		offset = end
	}
	res, err := stream.CloseAndReceive()
	if err != nil {
		return nil, fmt.Errorf("relay file write: %w", err)
	}
	return res.Msg, nil
}

func (c *Client) FSList(ctx context.Context, req *agorav1.FSListRequest) (*agorav1.FSListResponse, error) {
	res, err := c.relay.FSList(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, fmt.Errorf("relay directory list: %w", err)
	}
	return res.Msg, nil
}
