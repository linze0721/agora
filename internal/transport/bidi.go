package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"connectrpc.com/connect"
	agorav1 "github.com/linze0721/agora/gen/agora/v1"
)

const (
	tunnelChunk      = 32 << 10
	bidiCloseTimeout = 250 * time.Millisecond
)

type bidiTunnel struct {
	stream        *connect.BidiStreamForClient[agorav1.TunnelFrame, agorav1.TunnelFrame]
	ctx           context.Context
	cancel        context.CancelCauseFunc
	stopParent    func() bool
	local, remote net.Addr

	readMu                sync.Mutex
	buffer                []byte
	readErr               error
	writeMu               sync.Mutex
	writeClosed           bool
	deadlineMu            sync.Mutex
	readTimer, writeTimer *time.Timer
	closeOnce             sync.Once
	closeErr              error
}

var _ net.Conn = (*bidiTunnel)(nil)

func (p *peerConn) openBidi(ctx context.Context, meta TunnelMeta) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	streamCtx, cancel := context.WithCancelCause(context.WithoutCancel(ctx))
	stopParent := context.AfterFunc(p.ctx, func() { cancel(net.ErrClosed) })
	openCtx, stopOpen := context.WithDeadline(ctx, timeDeadline(ctx, headerTimeout))
	defer stopOpen()
	stop := context.AfterFunc(openCtx, func() { cancel(openCtx.Err()) })
	stream := p.relay.Tunnel(streamCtx)
	err := stream.Send(&agorav1.TunnelFrame{Frame: &agorav1.TunnelFrame_Open{Open: &agorav1.TunnelOpen{
		GrantId: meta.GrantID, TargetHost: meta.TargetHost, TargetPort: meta.TargetPort,
	}}})
	if !stop() && err == nil {
		err = openCtx.Err()
	}
	if err != nil {
		stopParent()
		cancel(err)
		_ = stream.CloseResponse()
		return nil, fmt.Errorf("open HTTP/2 tunnel: %w", err)
	}
	return &bidiTunnel{stream: stream, ctx: streamCtx, cancel: cancel, stopParent: stopParent, local: p.local, remote: p.remote}, nil
}

func (c *bidiTunnel) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if err := context.Cause(c.ctx); err != nil {
		return 0, err
	}
	if c.readErr != nil {
		return 0, c.readErr
	}
	for len(c.buffer) == 0 {
		frame, err := c.stream.Receive()
		if err != nil {
			if cause := context.Cause(c.ctx); cause != nil {
				err = cause
			} else if errors.Is(err, io.EOF) {
				err = io.EOF
			}
			c.readErr = err
			return 0, err
		}
		switch body := frame.GetFrame().(type) {
		case *agorav1.TunnelFrame_Data:
			c.buffer = body.Data.GetData()
		case *agorav1.TunnelFrame_Close:
			c.readErr = io.EOF
			if message := body.Close.GetError(); message != "" {
				c.readErr = fmt.Errorf("peer closed tunnel: %s", message)
			}
			return 0, c.readErr
		default:
			c.readErr = fmt.Errorf("unexpected HTTP/2 tunnel frame %T", body)
			return 0, c.readErr
		}
	}
	n := copy(p, c.buffer)
	c.buffer = c.buffer[n:]
	if len(c.buffer) == 0 {
		c.buffer = nil
	}
	return n, nil
}

func (c *bidiTunnel) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := context.Cause(c.ctx); err != nil {
		return 0, err
	}
	if c.writeClosed {
		return 0, net.ErrClosed
	}
	written := 0
	for len(p) != 0 {
		size := min(len(p), tunnelChunk)
		err := c.stream.Send(&agorav1.TunnelFrame{Frame: &agorav1.TunnelFrame_Data{Data: &agorav1.TunnelData{Data: p[:size]}}})
		if err != nil {
			if cause := context.Cause(c.ctx); cause != nil {
				err = cause
			}
			return written, fmt.Errorf("write HTTP/2 tunnel: %w", err)
		}
		written += size
		p = p[size:]
	}
	return written, nil
}

func (c *bidiTunnel) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeClosed {
		return nil
	}
	c.writeClosed = true
	return c.stream.CloseRequest()
}

func (c *bidiTunnel) Close() error {
	c.closeOnce.Do(func() {
		// Let the close frame reach the peer, but never wait indefinitely on I/O.
		timer := time.AfterFunc(bidiCloseTimeout, func() { c.cancel(net.ErrClosed) })
		defer timer.Stop()
		c.writeMu.Lock()
		if !c.writeClosed {
			c.writeClosed = true
			if c.ctx.Err() == nil {
				err := c.stream.Send(&agorav1.TunnelFrame{Frame: &agorav1.TunnelFrame_Close{Close: &agorav1.TunnelClose{}}})
				if err != nil && !errors.Is(err, io.EOF) && c.ctx.Err() == nil {
					c.closeErr = fmt.Errorf("send HTTP/2 tunnel close: %w", err)
				}
			}
			_ = c.stream.CloseRequest()
		}
		c.writeMu.Unlock()
		c.readMu.Lock()
		if c.readErr == nil {
			for c.ctx.Err() == nil {
				frame, err := c.stream.Receive()
				if err != nil || frame.GetClose() != nil {
					break
				}
			}
		}
		c.cancel(net.ErrClosed)
		_ = c.stream.CloseResponse()
		c.readMu.Unlock()
		c.stopParent()
		c.deadlineMu.Lock()
		stopTimer(c.readTimer)
		stopTimer(c.writeTimer)
		c.deadlineMu.Unlock()
	})
	return c.closeErr
}

func (c *bidiTunnel) LocalAddr() net.Addr  { return c.local }
func (c *bidiTunnel) RemoteAddr() net.Addr { return c.remote }

func (c *bidiTunnel) SetDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	c.setDeadline(&c.readTimer, t)
	c.setDeadline(&c.writeTimer, t)
	return nil
}

func (c *bidiTunnel) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	c.setDeadline(&c.readTimer, t)
	return nil
}

func (c *bidiTunnel) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	c.setDeadline(&c.writeTimer, t)
	return nil
}

// Connect cannot interrupt one half of a blocked stream; an expired deadline
// aborts the HTTP/2 stream rather than leaving a hidden Receive or Send running.
func (c *bidiTunnel) setDeadline(slot **time.Timer, t time.Time) {
	stopTimer(*slot)
	*slot = nil
	if t.IsZero() || c.ctx.Err() != nil {
		return
	}
	if !t.After(time.Now()) {
		c.cancel(os.ErrDeadlineExceeded)
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(time.Until(t), func() {
		c.deadlineMu.Lock()
		defer c.deadlineMu.Unlock()
		if *slot == timer {
			c.cancel(os.ErrDeadlineExceeded)
		}
	})
	*slot = timer
}

func stopTimer(timer *time.Timer) {
	if timer != nil {
		timer.Stop()
	}
}
