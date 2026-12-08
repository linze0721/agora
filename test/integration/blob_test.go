package integration

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"connectrpc.com/connect"
	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/gen/agora/v1/agorav1connect"
	"github.com/linze0721/agora/internal/contracts"
)

func TestBlobReferenceCanBeDownloadedFromSender(t *testing.T) {
	ctx := testContext(t)
	a, b := startTestPair(t)
	b.startSync(t, ctx)

	const size, mime, name = 1 << 20, "application/octet-stream", "random.bin"
	data := make([]byte, size)
	rand.Read(data)
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	if _, err := a.blobs.Put(ctx, bytes.NewReader(data), size, hash, mime, name); err != nil {
		t.Fatalf("store blob on sender: %v", err)
	}
	sent := appendMessage(t, ctx, a, contracts.SendRequest{
		ToNode: b.id.NodeID(), Mode: agorav1.DeliveryMode_DELIVERY_MODE_FANOUT, Mime: mime,
		BlobRef: &agorav1.BlobRef{Sha256: hash, Size: size, Name: name},
	})

	msgs := waitMessages(t, ctx, b.inbox, "claude", 1)
	requireIDs(t, msgs, sent.GetMsgId())
	content := msgs[0].GetContent()
	ref := content.GetBlob()
	if content.GetMime() != mime || ref.GetSha256() != hash || ref.GetSize() != size || ref.GetName() != name {
		t.Fatalf("received blob reference %v (MIME %q), want %s (%s, %d bytes, %s)", ref, content.GetMime(), name, mime, size, hash)
	}
	if b.blobs.Has(hash) {
		t.Fatal("receiver already has blob data before fetching its reference")
	}

	conn := b.dial(t, ctx, a)
	client := agorav1connect.NewAdminServiceClient(conn.HTTPClient(), "https://"+a.address)
	stream, err := client.BlobGet(ctx, connect.NewRequest(&agorav1.BlobGetRequest{Sha256: ref.GetSha256()}))
	if err != nil {
		t.Fatalf("open BlobGet: %v", err)
	}
	defer stream.Close()
	digest := sha256.New()
	total := 0
	eof := false
	for stream.Receive() {
		frame := stream.Msg()
		if eof {
			t.Fatal("BlobGet sent another frame after EOF")
		}
		_, _ = digest.Write(frame.GetChunk())
		total += len(frame.GetChunk())
		eof = frame.GetEof()
	}
	if err := stream.Err(); err != nil {
		t.Fatalf("read BlobGet: %v", err)
	}
	if got := hex.EncodeToString(digest.Sum(nil)); got != hash || total != size || !eof {
		t.Fatalf("BlobGet returned %d bytes, SHA-256 %s, EOF=%t; want %d bytes, SHA-256 %s and EOF", total, got, eof, size, hash)
	}
}
