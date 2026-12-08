package relay

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"
	agorav1 "github.com/linze0721/agora/gen/agora/v1"
)

const truncationHeader = "Agora-Relay-Truncated"

func (h *Handler) RelayHTTP(ctx context.Context, req *connect.Request[agorav1.RelayHTTPRequest], stream *connect.ServerStream[agorav1.RelayHTTPResponse]) error {
	return h.handleHTTP(ctx, req.Msg, stream.Send, stream.ResponseTrailer())
}

func (h *Handler) handleHTTP(ctx context.Context, req *agorav1.RelayHTTPRequest, send func(*agorav1.RelayHTTPResponse) error, trailer http.Header) (err error) {
	event := auditEvent(ctx, "relay_http", req.GrantId, req.Url)
	defer h.finish(ctx, &event, &err)

	if req.TimeoutMs > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(req.TimeoutMs)*time.Millisecond)
		defer cancel()
	}
	out, err := http.NewRequestWithContext(ctx, req.Method, req.Url, bytes.NewReader(req.Body))
	if err != nil {
		return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("build HTTP request: %w", err))
	}
	u := out.URL
	if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return invalid("expected an absolute HTTP(S) URL without userinfo or fragment")
	}
	if err := h.authorize(&event, "http:"+u.Scheme+"://"+u.Host+u.EscapedPath()); err != nil {
		return err
	}
	if len(req.Body) > inlineBodyLimit || (len(req.Body) > 0 && req.BodyBlob != nil) {
		return invalid("provide either an inline HTTP body up to 1 MiB or a blob reference")
	}
	if req.BodyBlob != nil {
		if h.blobs == nil {
			return rpcError(connect.CodeFailedPrecondition, "relay HTTP body blobs are not configured")
		}
		body, ref, _, err := h.blobs.Open(ctx, req.BodyBlob.Sha256)
		if err != nil {
			return fmt.Errorf("open HTTP body blob: %w", err)
		}
		defer body.Close()
		if ref.Size > 1<<63-1 {
			return invalid("HTTP body blob is too large")
		}
		out.Body, out.ContentLength, out.GetBody = body, int64(ref.Size), nil
	}
	for k, v := range req.Headers {
		out.Header.Set(k, v)
	}
	stripHopHeaders(out.Header)
	response, err := h.http.Do(out)
	if err != nil {
		return fmt.Errorf("forward HTTP request: %w", err)
	}
	defer response.Body.Close()

	stripHopHeaders(response.Header)
	response.Header.Del(truncationHeader)
	if response.ContentLength > httpBodyLimit {
		response.Header.Del("Content-Length")
	}
	headers := make(map[string]string, len(response.Header))
	for k, values := range response.Header {
		headers[k] = strings.Join(values, ", ")
	}
	if err := send(&agorav1.RelayHTTPResponse{Status: uint32(response.StatusCode), Headers: headers}); err != nil {
		return fmt.Errorf("send HTTP response metadata: %w", err)
	}
	truncated, err := streamHTTPBody(response.Body, send, &event.Bytes)
	if err != nil {
		return err
	}
	if truncated {
		trailer.Set(truncationHeader, "true")
		event.Result = "truncated"
	}
	return send(&agorav1.RelayHTTPResponse{Final: true})
}

func streamHTTPBody(body io.Reader, send func(*agorav1.RelayHTTPResponse) error, sent *uint64) (bool, error) {
	buf := make([]byte, chunkSize)
	for *sent < httpBodyLimit {
		n, err := body.Read(buf[:min(uint64(len(buf)), httpBodyLimit-*sent)])
		if n > 0 {
			if sendErr := send(&agorav1.RelayHTTPResponse{BodyChunk: buf[:n]}); sendErr != nil {
				return false, fmt.Errorf("send HTTP response body: %w", sendErr)
			}
			*sent += uint64(n)
		}
		if errors.Is(err, io.EOF) {
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("read HTTP response body: %w", err)
		}
	}
	if n, err := io.ReadFull(body, buf[:1]); n != 0 || errors.Is(err, io.EOF) {
		return n != 0, nil
	} else {
		return false, fmt.Errorf("finish HTTP response body: %w", err)
	}
}

func stripHopHeaders(headers http.Header) {
	for _, value := range headers.Values("Connection") {
		for field := range strings.SplitSeq(value, ",") {
			headers.Del(strings.TrimSpace(field))
		}
	}
	for _, field := range []string{"Connection", "Keep-Alive", "Proxy-Connection", "Proxy-Authenticate", "Proxy-Authorization", "TE", "Trailer", "Transfer-Encoding", "Upgrade"} {
		headers.Del(field)
	}
}
