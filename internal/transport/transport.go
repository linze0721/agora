package transport

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/linze0721/agora/internal/contracts"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const (
	headerTimeout   = 5 * time.Second
	shutdownTimeout = 3 * time.Second
)

// Config supplies the listener addresses, identity, and peer-authenticated handlers.
// OnTunnel owns the stream once called; it may retrieve its authenticated peer via TunnelPeer.
type Config struct {
	UDPAddr, TCPAddr string
	ID               contracts.Identity
	Verify           contracts.VerifyPeer
	Mux              *http.ServeMux
	OnTunnel         func(net.Conn, TunnelMeta)
}

// Transport serves the RPC and raw tunnel protocols on behalf of one node.
type Transport struct {
	udp       net.PacketConn
	quic      *quic.Transport
	listener  *quic.Listener
	tcp       net.Listener
	h3        *http3.Server
	h2        *http.Server
	acceptCtx context.Context
	stop      context.CancelFunc
	accepting chan struct{}
	closeOnce sync.Once
	closeErr  error
}

// New binds both listeners before returning and starts serving in the background.
func New(cfg Config) (*Transport, error) {
	if cfg.ID == nil || cfg.Verify == nil || cfg.Mux == nil {
		return nil, fmt.Errorf("transport requires an identity, a peer verifier, and an RPC mux")
	}
	udp, err := net.ListenPacket("udp", cfg.UDPAddr)
	if err != nil {
		return nil, fmt.Errorf("listen UDP: %w", err)
	}
	qt := &quic.Transport{Conn: udp}
	ql, err := qt.Listen(pinConfig(cfg.ID, cfg.Verify, "", alpnRPC, alpnTunnel), nil)
	if err != nil {
		_ = udp.Close()
		return nil, fmt.Errorf("listen QUIC: %w", err)
	}
	tcp, err := net.Listen("tcp", cfg.TCPAddr)
	if err != nil {
		_ = qt.Close()
		_ = udp.Close()
		return nil, fmt.Errorf("listen TCP: %w", err)
	}
	handler := RequireTrusted(cfg.Verify, cfg.Mux)
	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	ctx, stop := context.WithCancel(context.Background())
	t := &Transport{
		udp: udp, quic: qt, listener: ql, tcp: tcp,
		h3:        &http3.Server{Handler: handler},
		h2:        &http.Server{Handler: handler, TLSConfig: pinConfig(cfg.ID, cfg.Verify, "", alpnH2), Protocols: protocols, ReadHeaderTimeout: headerTimeout},
		acceptCtx: ctx, stop: stop, accepting: make(chan struct{}),
	}
	go t.acceptQUIC(cfg.Verify, cfg.OnTunnel)
	go func() { _ = t.h2.ServeTLS(tcp, "", "") }()
	return t, nil
}

// UDPAddr and TCPAddr report the actual local addresses, including ephemeral ports.
func (t *Transport) UDPAddr() net.Addr { return t.listener.Addr() }
func (t *Transport) TCPAddr() net.Addr { return t.tcp.Addr() }

func (t *Transport) acceptQUIC(verify contracts.VerifyPeer, onTunnel func(net.Conn, TunnelMeta)) {
	defer close(t.accepting)
	for {
		conn, err := t.listener.Accept(t.acceptCtx)
		if err != nil {
			return
		}
		state := conn.ConnectionState().TLS
		switch state.NegotiatedProtocol {
		case alpnRPC:
			go func() {
				_ = t.h3.ServeQUICConn(conn)
				_ = conn.CloseWithError(0, "")
			}()
		case alpnTunnel:
			if onTunnel == nil {
				_ = conn.CloseWithError(0, "tunnels are disabled")
				continue
			}
			cert := state.PeerCertificates[0]
			go t.acceptTunnels(conn, cert.Subject.CommonName, sha256.Sum256(cert.Raw), verify, onTunnel)
		}
	}
}

func (t *Transport) acceptTunnels(conn *quic.Conn, nodeID string, pin [sha256.Size]byte, verify contracts.VerifyPeer, onTunnel func(net.Conn, TunnelMeta)) {
	for {
		stream, err := conn.AcceptStream(t.acceptCtx)
		if err != nil {
			return
		}
		go func() {
			c := &rawTunnel{Stream: stream, local: conn.LocalAddr(), remote: conn.RemoteAddr(), peer: nodeID}
			_ = c.SetReadDeadline(time.Now().Add(headerTimeout))
			meta, err := ReadTunnelHeader(c)
			if err != nil || verify(nodeID, pin[:]) != nil {
				_ = c.Close()
				return
			}
			_ = c.SetReadDeadline(time.Time{})
			onTunnel(c, meta)
		}()
	}
}

// Close stops accepting and gives RPCs a bounded period to finish before closing the sockets.
func (t *Transport) Close() error {
	t.closeOnce.Do(func() {
		t.stop()
		listenerErr := t.listener.Close()
		<-t.accepting
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		h3Err := make(chan error, 1)
		go func() { h3Err <- t.h3.Shutdown(ctx) }()
		h2Err := t.h2.Shutdown(ctx)
		if h2Err != nil {
			h2Err = errors.Join(h2Err, t.h2.Close())
		}
		var h3CloseErr error
		select {
		case h3CloseErr = <-h3Err:
		case <-ctx.Done():
			h3CloseErr = ctx.Err()
		}
		quicErr := t.quic.Close()
		udpErr := t.udp.Close()
		// Shutdown may beat the initial ServeTLS call, before http.Server owns the listener.
		tcpErr := t.tcp.Close()
		if errors.Is(tcpErr, net.ErrClosed) {
			tcpErr = nil
		}
		t.closeErr = errors.Join(listenerErr, h2Err, h3CloseErr, quicErr, udpErr, tcpErr)
	})
	return t.closeErr
}

type rawTunnel struct {
	*quic.Stream
	local, remote net.Addr
	peer          string
	writeMu       sync.Mutex
	closeOnce     sync.Once
	closeErr      error
}

func (s *rawTunnel) LocalAddr() net.Addr  { return s.local }
func (s *rawTunnel) RemoteAddr() net.Addr { return s.remote }
func (s *rawTunnel) Write(p []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return s.Stream.Write(p)
}
func (s *rawTunnel) CloseWrite() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return s.Stream.Close()
}
func (s *rawTunnel) CloseRead() error { s.Stream.CancelRead(0); return nil }
func (s *rawTunnel) Close() error {
	s.closeOnce.Do(func() {
		s.Stream.CancelRead(0)
		if !s.writeMu.TryLock() {
			s.Stream.CancelWrite(0)
			return
		}
		defer s.writeMu.Unlock()
		if s.Stream.Context().Err() == nil {
			s.closeErr = s.Stream.Close()
		}
	})
	return s.closeErr
}

// TunnelPeer returns the authenticated NodeID of a raw tunnel received by Transport.
func TunnelPeer(conn net.Conn) string {
	if stream, ok := conn.(*rawTunnel); ok {
		return stream.peer
	}
	return ""
}
