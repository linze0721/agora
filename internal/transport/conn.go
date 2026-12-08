package transport

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/linze0721/agora/gen/agora/v1/agorav1connect"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type peerConn struct {
	client   *http.Client
	relay    agorav1connect.RelayServiceClient
	addr     string
	baseURL  string
	tls      *tls.Config
	ctx      context.Context
	cancel   context.CancelFunc
	once     sync.Once
	closeErr error

	mu            sync.Mutex
	h3            *http3.Transport
	rpc           *quic.Conn
	unusedRPC     bool
	tun           *quic.Conn
	h2            *http.Transport
	initialTCP    *tls.Conn
	tcpConns      map[*trackedTCP]struct{}
	local, remote net.Addr
}

var _ contracts.Conn = (*peerConn)(nil)

func dialPeer(ctx context.Context, id contracts.Identity, verify contracts.VerifyPeer, nodeID, addr string, useQUIC bool) (*peerConn, error) {
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return nil, fmt.Errorf("invalid peer address: %w", err)
	}
	p := &peerConn{addr: addr, baseURL: (&url.URL{Scheme: "https", Host: addr, Path: "/"}).String()}
	p.ctx, p.cancel = context.WithCancel(context.Background())
	if useQUIC {
		p.tls = pinConfig(id, verify, nodeID, alpnRPC)
		q, err := quic.DialAddr(ctx, addr, p.tls, nil)
		if err != nil {
			p.cancel()
			return nil, fmt.Errorf("QUIC handshake: %w", err)
		}
		p.rpc, p.unusedRPC = q, true
		p.h3 = &http3.Transport{TLSClientConfig: p.tls, Dial: p.dialHTTP3}
		p.client = newHTTPClient(p.h3)
		return p, nil
	}

	p.tls = pinConfig(id, verify, nodeID, alpnH2)
	p.tcpConns = make(map[*trackedTCP]struct{})
	c, err := p.dialTCP(ctx)
	if err != nil {
		p.cancel()
		return nil, fmt.Errorf("TLS HTTP/2 handshake: %w", err)
	}
	p.initialTCP, p.local, p.remote = c, c.LocalAddr(), c.RemoteAddr()
	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	p.h2 = &http.Transport{
		Protocols: protocols,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, fmt.Errorf("peer RPC requires HTTPS")
		},
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			p.mu.Lock()
			initial := p.initialTCP
			p.initialTCP = nil
			p.mu.Unlock()
			if initial != nil {
				return initial, nil
			}
			return p.dialTCP(ctx)
		},
	}
	p.client = newHTTPClient(p.h2)
	p.relay = agorav1connect.NewRelayServiceClient(p.client, p.baseURL)
	return p, nil
}

func newHTTPClient(rt http.RoundTripper) *http.Client {
	return &http.Client{Transport: rt, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (p *peerConn) HTTPClient() connect.HTTPClient { return p.client }

// BaseURL is the selected address; callers may also use a virtual HTTPS authority.
func (p *peerConn) BaseURL() string { return p.baseURL }

func (p *peerConn) alive() bool {
	if p.ctx.Err() != nil {
		return false
	}
	if p.h3 == nil {
		return true
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.rpc.Context().Err() == nil
}

func (p *peerConn) dialHTTP3(ctx context.Context, _ string, tlsConfig *tls.Config, conf *quic.Config) (*quic.Conn, error) {
	p.mu.Lock()
	if p.unusedRPC && p.rpc.Context().Err() == nil && p.ctx.Err() == nil {
		p.unusedRPC = false
		q := p.rpc
		p.mu.Unlock()
		return q, nil
	}
	p.unusedRPC = false
	p.mu.Unlock()
	ctx, cancel := contextWithCancelOn(ctx, p.ctx)
	defer cancel()
	// http3.Transport supplies its standard h3 ALPN; this listener uses agora/rpc.
	tlsConfig.NextProtos = p.tls.NextProtos
	conn, err := quic.DialAddr(ctx, p.addr, tlsConfig, conf)
	if err != nil {
		return nil, fmt.Errorf("dial QUIC RPC: %w", err)
	}
	p.mu.Lock()
	if p.ctx.Err() != nil {
		p.mu.Unlock()
		_ = conn.CloseWithError(0, "")
		return nil, net.ErrClosed
	}
	p.rpc = conn
	p.mu.Unlock()
	return conn, nil
}

func (p *peerConn) dialTCP(ctx context.Context) (*tls.Conn, error) {
	if p.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	ctx, cancel := contextWithCancelOn(ctx, p.ctx)
	defer cancel()
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", p.addr)
	if err != nil {
		return nil, err
	}
	tracked := &trackedTCP{Conn: raw, peer: p}
	p.mu.Lock()
	if p.ctx.Err() != nil {
		p.mu.Unlock()
		_ = raw.Close()
		return nil, net.ErrClosed
	}
	p.tcpConns[tracked] = struct{}{}
	p.mu.Unlock()
	conn := tls.Client(tracked, p.tls)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if conn.ConnectionState().NegotiatedProtocol != alpnH2 {
		_ = conn.Close()
		return nil, fmt.Errorf("peer did not negotiate HTTP/2")
	}
	return conn, nil
}

type trackedTCP struct {
	net.Conn
	peer *peerConn
}

func (c *trackedTCP) Close() error {
	c.peer.mu.Lock()
	delete(c.peer.tcpConns, c)
	c.peer.mu.Unlock()
	return c.Conn.Close()
}

func (p *peerConn) OpenTunnel(ctx context.Context, grantID, targetHost string, targetPort uint32) (net.Conn, error) {
	if p.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	meta := TunnelMeta{GrantID: grantID, TargetHost: targetHost, TargetPort: targetPort}
	if p.h3 == nil {
		return p.openBidi(ctx, meta)
	}
	return p.openRaw(ctx, meta)
}

func (p *peerConn) openRaw(ctx context.Context, meta TunnelMeta) (net.Conn, error) {
	ctx, cancel := contextWithCancelOn(ctx, p.ctx)
	defer cancel()
	q, err := p.tunnelQUIC(ctx)
	if err != nil {
		return nil, err
	}
	stream, err := q.OpenStreamSync(ctx)
	if err != nil {
		return nil, fmt.Errorf("open QUIC tunnel stream: %w", err)
	}
	s := &rawTunnel{Stream: stream, local: q.LocalAddr(), remote: q.RemoteAddr()}
	_ = s.SetWriteDeadline(timeDeadline(ctx, headerTimeout))
	stop := context.AfterFunc(ctx, func() { _ = s.SetWriteDeadline(time.Now()) })
	err = WriteTunnelHeader(s, meta)
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	_ = s.SetWriteDeadline(time.Time{})
	return s, nil
}

func timeDeadline(ctx context.Context, maxWait time.Duration) time.Time {
	deadline := time.Now().Add(maxWait)
	if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
		return limit
	}
	return deadline
}

func (p *peerConn) tunnelQUIC(ctx context.Context) (*quic.Conn, error) {
	p.mu.Lock()
	q := p.tun
	p.mu.Unlock()
	if q != nil && q.Context().Err() == nil {
		return q, nil
	}
	cfg := p.tls.Clone()
	cfg.NextProtos = []string{alpnTunnel}
	q, err := quic.DialAddr(ctx, p.addr, cfg, nil)
	if err != nil {
		return nil, fmt.Errorf("dial QUIC tunnel: %w", err)
	}
	p.mu.Lock()
	if p.ctx.Err() != nil {
		p.mu.Unlock()
		_ = q.CloseWithError(0, "")
		return nil, net.ErrClosed
	}
	if current := p.tun; current != nil && current.Context().Err() == nil {
		p.mu.Unlock()
		_ = q.CloseWithError(0, "")
		return current, nil
	}
	p.tun = q
	p.mu.Unlock()
	return q, nil
}

func (p *peerConn) Close() error {
	p.once.Do(func() {
		p.cancel()
		p.mu.Lock()
		rpc, tun, sockets := p.rpc, p.tun, p.tcpConns
		p.tcpConns = nil
		p.initialTCP = nil
		p.mu.Unlock()
		if p.h3 != nil {
			_ = rpc.CloseWithError(0, "")
			if tun != nil {
				_ = tun.CloseWithError(0, "")
			}
			p.closeErr = p.h3.Close()
		} else {
			for c := range sockets {
				_ = c.Conn.Close()
			}
			p.h2.CloseIdleConnections()
		}
	})
	return p.closeErr
}
