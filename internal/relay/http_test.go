package relay_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/gen/agora/v1/agorav1connect"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/relay"
)

func TestHTTPGrantAndRedirect(t *testing.T) {
	var redirected atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/permitted" {
			redirected.Store(true)
			return
		}
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(http.StatusTemporaryRedirect)
		_, _ = io.WriteString(w, "redirect body")
	}))
	t.Cleanup(target.Close)
	audit := new(recordedAudit)
	client := relay.NewClient(startRPC(t, relay.NewHandler(checkCap("http:"+target.URL+"/permitted"), audit), nil))
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	status, headers, body, err := client.HTTP(ctx, &agorav1.RelayHTTPRequest{GrantId: "grant", Url: target.URL + "/permitted"})
	if err != nil || status != 307 || headers.Get("Location") != "/elsewhere" || string(body) != "redirect body" || redirected.Load() {
		t.Fatalf("redirect = %d %v %q, %v; followed=%v", status, headers, body, err, redirected.Load())
	}
	_, _, _, err = client.HTTP(ctx, &agorav1.RelayHTTPRequest{GrantId: "grant", Url: target.URL + "/elsewhere"})
	if connect.CodeOf(err) != connect.CodePermissionDenied || redirected.Load() {
		t.Fatalf("denied HTTP request = %v; reached target=%v", err, redirected.Load())
	}
	assertEvent(t, audit,
		contracts.AuditEvent{GrantID: "grant", Actor: peer, Action: "relay_http", Target: target.URL + "/permitted", Bytes: 13, Result: "ok"},
		contracts.AuditEvent{GrantID: "grant", Actor: peer, Action: "relay_http", Target: target.URL + "/elsewhere", Result: "denied"},
	)
}

func TestHTTPChunkedResponseTruncatesAtEightMiB(t *testing.T) {
	const limit = 8 << 20
	chunk := bytes.Repeat([]byte("x"), 32<<10)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for range limit / len(chunk) {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
		_, _ = io.WriteString(w, "overflow")
	}))
	t.Cleanup(target.Close)
	audit := new(recordedAudit)
	client := relay.NewClient(startRPC(t, relay.NewHandler(checkCap("http:"+target.URL+"/"), audit), nil))
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	status, headers, body, err := client.HTTP(ctx, &agorav1.RelayHTTPRequest{GrantId: "grant", Url: target.URL + "/"})
	if err != nil || status != http.StatusOK || len(body) != limit || headers.Get("Agora-Relay-Truncated") != "true" {
		t.Fatalf("truncated response = %d %v (%d bytes), %v", status, headers, len(body), err)
	}
	assertEvent(t, audit, contracts.AuditEvent{GrantID: "grant", Actor: peer, Action: "relay_http", Target: target.URL + "/", Bytes: limit, Result: "truncated"})
}

func TestHTTPBodyLargerThanInlineLimitUsesBlob(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		digest := sha256.New()
		if _, err := io.Copy(digest, r.Body); err != nil {
			t.Error(err)
			http.Error(w, "cannot read request", http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprintf(w, "%x", digest.Sum(nil))
	}))
	t.Cleanup(target.Close)
	audit := new(recordedAudit)
	blob := new(blobFixture)
	h := relay.NewHandlerWithBlobs(checkCap("http:"+target.URL+"/digest"), audit, blob)
	client := relay.NewClient(startRPC(t, h, blob))
	body := bytes.Repeat([]byte("data!"), 220_000)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	status, _, res, err := client.HTTP(ctx, &agorav1.RelayHTTPRequest{GrantId: "grant", Method: http.MethodPost, Url: target.URL + "/digest", Body: body})
	if err != nil || status != http.StatusOK || string(res) != fmt.Sprintf("%x", sha256.Sum256(body)) {
		t.Fatalf("response digest = %d %q, %v", status, res, err)
	}
	assertEvent(t, audit, contracts.AuditEvent{GrantID: "grant", Actor: peer, Action: "relay_http", Target: target.URL + "/digest", Bytes: 64, Result: "ok"})
}

// A one-blob adapter for verifying the HTTP path across the upload seam.
type blobFixture struct {
	agorav1connect.UnimplementedAdminServiceHandler
	contracts.BlobStore
	stored atomic.Pointer[uploadedBlob]
}

type uploadedBlob struct {
	data []byte
	hash string
}

func (b *blobFixture) BlobPut(_ context.Context, stream *connect.ClientStream[agorav1.BlobPutRequest]) (*connect.Response[agorav1.BlobPutResponse], error) {
	loaded := new(uploadedBlob)
	var size uint64
	var final bool
	for stream.Receive() {
		frame := stream.Msg()
		if len(loaded.data) == 0 {
			loaded.hash, size = frame.Sha256, frame.Size
		}
		if final || int(frame.Offset) != len(loaded.data) || len(frame.Chunk) > 256<<10 {
			return nil, fmt.Errorf("invalid blob upload frame")
		}
		loaded.data = append(loaded.data, frame.Chunk...)
		final = frame.Final
	}
	if err := stream.Err(); err != nil {
		return nil, err
	}
	if !final || uint64(len(loaded.data)) != size || loaded.hash != fmt.Sprintf("%x", sha256.Sum256(loaded.data)) {
		return nil, fmt.Errorf("invalid blob upload")
	}
	b.stored.Store(loaded)
	return connect.NewResponse(&agorav1.BlobPutResponse{Sha256: loaded.hash}), nil
}

func (b *blobFixture) Open(_ context.Context, digest string) (io.ReadCloser, *agorav1.BlobRef, string, error) {
	loaded := b.stored.Load()
	if loaded == nil || digest != loaded.hash {
		return nil, nil, "", fmt.Errorf("blob %q not uploaded", digest)
	}
	return io.NopCloser(bytes.NewReader(loaded.data)), &agorav1.BlobRef{Sha256: digest, Size: uint64(len(loaded.data))}, "application/octet-stream", nil
}
