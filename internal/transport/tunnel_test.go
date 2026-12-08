package transport_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"connectrpc.com/connect"
	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/gen/agora/v1/agorav1connect"
	"github.com/linze0721/agora/internal/identity"
	"github.com/linze0721/agora/internal/peerctx"
	"github.com/linze0721/agora/internal/transport"
)

func TestRawTunnelEchoAfterHalfClose(t *testing.T) {
	alice, bob := node(t, "alice"), node(t, "bob")
	observed := make(chan string, 1)
	server := startNode(t, bob, &peerStore{record(alice, "")}, http.NewServeMux(), func(c net.Conn, meta transport.TunnelMeta) {
		defer c.Close()
		observed <- fmt.Sprintf("%s:%s:%s:%d", transport.TunnelPeer(c), meta.GrantID, meta.TargetHost, meta.TargetPort)
		data, err := io.ReadAll(c)
		if err == nil {
			_, _ = c.Write(data)
			_ = c.(interface{ CloseWrite() error }).CloseWrite()
		}
	})
	d := newDialer(t, alice, server.UDPAddr().String(), bob)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	conn, err := d.Dial(ctx, bob.NodeID())
	if err != nil {
		t.Fatal(err)
	}
	s, err := conn.OpenTunnel(ctx, "grant-123", "db.internal", 5432)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	deadline, _ := ctx.Deadline()
	if err := s.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write([]byte("raw content")); err != nil {
		t.Fatal(err)
	}
	if err := s.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(s)
	if err != nil || string(data) != "raw content" {
		t.Fatalf("raw echo = %q, %v", data, err)
	}
	if got := <-observed; got != "alice:grant-123:db.internal:5432" {
		t.Fatalf("authenticated raw tunnel = %q", got)
	}
}

func TestTCPFallbackBidiTunnel(t *testing.T) {
	blackhole, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blackhole.Close()
	alice, bob := node(t, "alice"), node(t, "bob")
	closed := make(chan struct{})
	mux := http.NewServeMux()
	path, handler := agorav1connect.NewRelayServiceHandler(bidiEcho{closed: closed})
	mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			http.Error(w, "expected HTTP/2", http.StatusBadRequest)
			return
		}
		handler.ServeHTTP(w, r)
	})
	server, err := transport.New(transport.Config{UDPAddr: "127.0.0.1:0", TCPAddr: blackhole.LocalAddr().String(), ID: bob, Verify: identity.Verifier(&peerStore{record(alice, "")}), Mux: mux})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	d := newDialer(t, alice, server.TCPAddr().String(), bob)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	conn, err := d.Dial(ctx, bob.NodeID())
	if err != nil {
		t.Fatal(err)
	}
	s, err := conn.OpenTunnel(ctx, "grant-123", "db.internal", 5432)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	deadline, _ := ctx.Deadline()
	if err := s.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	want := bytes.Repeat([]byte("bidi content"), 3000)
	if n, err := s.Write(want); err != nil || n != len(want) {
		t.Fatalf("write count = %d, %v", n, err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(s, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("bidi echo differs: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
	case <-ctx.Done():
		t.Fatal("peer did not receive TunnelClose")
	}
}

type bidiEcho struct {
	agorav1connect.UnimplementedRelayServiceHandler
	closed chan<- struct{}
}

func (h bidiEcho) Tunnel(ctx context.Context, stream *connect.BidiStream[agorav1.TunnelFrame, agorav1.TunnelFrame]) error {
	first, err := stream.Receive()
	if err != nil {
		return err
	}
	open := first.GetOpen()
	if peerctx.PeerNode(ctx) != "alice" || open.GetGrantId() != "grant-123" || open.GetTargetHost() != "db.internal" || open.GetTargetPort() != 5432 {
		return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("incorrect peer or tunnel metadata"))
	}
	for {
		frame, err := stream.Receive()
		if err != nil {
			return err
		}
		if frame.GetClose() != nil {
			close(h.closed)
			return nil
		}
		if err := stream.Send(frame); err != nil {
			return err
		}
	}
}
