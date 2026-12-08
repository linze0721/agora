package transport_test

import (
	"bytes"
	"io"
	"testing"

	"github.com/linze0721/agora/internal/transport"
)

func TestTunnelHeaderPreservesFirstPayloadBytes(t *testing.T) {
	var wire bytes.Buffer
	want := transport.TunnelMeta{GrantID: "grant-123", TargetHost: "db.internal", TargetPort: 5432}
	if err := transport.WriteTunnelHeader(&wire, want); err != nil {
		t.Fatal(err)
	}
	wire.WriteString("payload")
	got, err := transport.ReadTunnelHeader(&wire)
	if err != nil || got != want {
		t.Fatalf("header = %+v, %v; want %+v", got, err, want)
	}
	rest, err := io.ReadAll(&wire)
	if err != nil || string(rest) != "payload" {
		t.Fatalf("after header = %q, %v; want payload", rest, err)
	}
}
