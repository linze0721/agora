package relay_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"connectrpc.com/connect"
	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/gen/agora/v1/agorav1connect"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/relay"
)

func TestTunnelRPC(t *testing.T) {
	_, port, target := startEcho(t)
	audit := new(recordedAudit)
	rpc := startRPC(t, relay.NewHandler(checkCap("tcp:"+target), audit), nil)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	stream := agorav1connect.NewRelayServiceClient(rpc, rpc.target.String()).Tunnel(ctx)
	if err := stream.Send(&agorav1.TunnelFrame{Frame: &agorav1.TunnelFrame_Open{Open: &agorav1.TunnelOpen{GrantId: "grant", TargetHost: "localhost", TargetPort: port}}}); err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&agorav1.TunnelFrame{Frame: &agorav1.TunnelFrame_Data{Data: &agorav1.TunnelData{Data: []byte("ping")}}}); err != nil {
		t.Fatal(err)
	}
	if err := stream.CloseRequest(); err != nil {
		t.Fatal(err)
	}
	var received []byte
	var closed bool
	for {
		frame, err := stream.Receive()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if close := frame.GetClose(); close != nil {
			closed = true
			if close.Error != "" {
				t.Fatal(close.Error)
			}
		}
		received = append(received, frame.GetData().GetData()...)
	}
	if string(received) != "ping" || !closed {
		t.Fatalf("tunnel response = %q; close = %v", received, closed)
	}
	assertEvent(t, audit, contracts.AuditEvent{GrantID: "grant", Actor: peer, Action: "tunnel_open", Target: net.JoinHostPort("localhost", strconv.Itoa(int(port))), Bytes: 8, Result: "ok"})
}

func TestTunnelRPCPropagatesTargetClose(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	addr := listener.Addr().(*net.TCPAddr)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, len("ping"))
		if _, err := io.ReadFull(conn, buf); err == nil {
			_, _ = conn.Write(buf)
		}
	}()
	audit := new(recordedAudit)
	rpc := startRPC(t, relay.NewHandler(checkCap("tcp:"+addr.String()), audit), nil)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	stream := agorav1connect.NewRelayServiceClient(rpc, rpc.target.String()).Tunnel(ctx)
	defer stream.CloseRequest()
	if err := stream.Send(&agorav1.TunnelFrame{Frame: &agorav1.TunnelFrame_Open{Open: &agorav1.TunnelOpen{GrantId: "grant", TargetHost: addr.IP.String(), TargetPort: uint32(addr.Port)}}}); err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&agorav1.TunnelFrame{Frame: &agorav1.TunnelFrame_Data{Data: &agorav1.TunnelData{Data: []byte("ping")}}}); err != nil {
		t.Fatal(err)
	}
	var echo []byte
	var closed bool
	for {
		frame, err := stream.Receive()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if e := frame.GetClose(); e != nil && e.Error == "" {
			closed = true
		}
		echo = append(echo, frame.GetData().GetData()...)
	}
	if !closed || string(echo) != "ping" {
		t.Fatalf("closed=%v echo=%q", closed, echo)
	}
	assertEvent(t, audit, contracts.AuditEvent{GrantID: "grant", Actor: peer, Action: "tunnel_open", Target: addr.String(), Bytes: 8, Result: "ok"})
}

func TestAcceptTunnel(t *testing.T) {
	host, port, target := startEcho(t)
	audit := new(recordedAudit)
	handler := relay.NewHandler(checkCap("tcp:"+target), audit)
	server, client := net.Pipe()
	t.Cleanup(func() { client.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		handler.AcceptTunnel(relay.WithPeer(ctx, peer), server, relay.TunnelMeta{GrantID: "grant", TargetHost: host, TargetPort: port})
	}()
	assertEcho(t, client, "raw tunnel")
	client.Close()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("raw tunnel did not close")
	}
	assertEvent(t, audit, contracts.AuditEvent{GrantID: "grant", Actor: peer, Action: "tunnel_open", Target: target, Bytes: 20, Result: "ok"})
}

func TestTunnelManager(t *testing.T) {
	host, port, target := startEcho(t)
	m := relay.NewTunnelManager(echoDialer{target: target})
	ctx, cancel := context.WithCancel(t.Context())
	addr, id, err := m.Open(ctx, "agent", peer, "grant", host, port)
	cancel() // The listener must outlive the request that opened it.
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close(id) })
	dial := func() net.Conn {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	first, second := dial(), dial()
	assertEcho(t, first, "first")
	assertEcho(t, second, "second")
	deadline := time.After(time.Second)
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		infos := m.List()
		if len(infos) == 1 && infos[0].BytesIn == 11 && infos[0].BytesOut == 11 {
			info := infos[0]
			if info.ID != id || info.Peer != peer || info.Target != target || info.LocalAddr != addr || info.GrantID != "grant" || info.ExpiresAt.Sub(info.OpenedAt) != 15*time.Minute {
				t.Fatalf("unexpected tunnel: %+v", info)
			}
			break
		}
		select {
		case <-deadline:
			t.Fatalf("tunnel totals never reached 11 bytes each: %+v", infos)
		case <-tick.C:
		}
	}
	if err := m.Close(id); err != nil {
		t.Fatal(err)
	}
	for _, conn := range []net.Conn{first, second} {
		_, err := conn.Read(make([]byte, 1))
		if !errors.Is(err, io.EOF) {
			t.Fatalf("active socket after closing listener: %v", err)
		}
	}
	if len(m.List()) != 0 {
		t.Fatalf("closed tunnel is still listed: %+v", m.List())
	}
}

type echoDialer struct{ target string }

var _ contracts.Dialer = echoDialer{}

func (d echoDialer) Dial(_ context.Context, p string) (contracts.Conn, error) {
	if p != peer {
		return nil, fmt.Errorf("wrong peer: %s", p)
	}
	return echoConn{target: d.target}, nil
}

func (echoDialer) Close(string) {}

type echoConn struct{ target string }

func (echoConn) HTTPClient() connect.HTTPClient { return nil }
func (echoConn) Close() error                   { return nil }
func (c echoConn) OpenTunnel(ctx context.Context, grant, host string, port uint32) (net.Conn, error) {
	if grant != "grant" || net.JoinHostPort(host, strconv.FormatUint(uint64(port), 10)) != c.target {
		return nil, fmt.Errorf("wrong tunnel target: %s:%d grant=%s", host, port, grant)
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", c.target)
}

func startEcho(t *testing.T) (string, uint32, string) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); _, _ = io.Copy(conn, conn) }()
		}
	}()
	addr := listener.Addr().(*net.TCPAddr)
	return addr.IP.String(), uint32(addr.Port), addr.String()
}

func assertEcho(t *testing.T, conn net.Conn, message string) {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, message); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(message))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != message {
		t.Fatalf("echo = %q, %v; want %q", buf, err, message)
	}
}
