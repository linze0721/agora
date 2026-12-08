package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"sync/atomic"

	"connectrpc.com/connect"
	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/contracts"
)

// TunnelMeta describes the target requested on a raw tunnel stream.
type TunnelMeta = struct {
	GrantID, TargetHost string
	TargetPort          uint32
}

func (h *Handler) Tunnel(ctx context.Context, stream *connect.BidiStream[agorav1.TunnelFrame, agorav1.TunnelFrame]) (err error) {
	frame, err := stream.Receive()
	open := frame.GetOpen()
	meta := TunnelMeta{GrantID: open.GetGrantId(), TargetHost: open.GetTargetHost(), TargetPort: open.GetTargetPort()}
	event := auditEvent(ctx, "tunnel_open", meta.GrantID, tunnelAddress(meta.TargetHost, meta.TargetPort))
	defer h.finish(ctx, &event, &err)
	if errors.Is(err, io.EOF) || (err == nil && open == nil) {
		return invalid("first tunnel frame must open the tunnel")
	}
	if err != nil {
		return fmt.Errorf("receive tunnel open: %w", err)
	}
	netConn, err := h.dialTarget(ctx, &event, meta)
	if err != nil {
		return err
	}
	defer netConn.Close()
	stop := context.AfterFunc(ctx, func() { netConn.Close() })
	defer stop()

	var uploaded uint64
	var uploadMu sync.Mutex
	write := func(data []byte) error {
		uploadMu.Lock()
		defer uploadMu.Unlock()
		n, err := netConn.Write(data)
		uploaded += uint64(n)
		return err
	}
	uploadResult := make(chan error, 1)
	go func() {
		err := receiveTunnel(netConn, stream.Receive, write)
		uploadResult <- err
		if err != nil {
			netConn.Close()
		}
	}()
	var downloaded uint64
	buf := make([]byte, chunkSize)
	for {
		n, readErr := netConn.Read(buf)
		if n > 0 {
			msg := &agorav1.TunnelFrame{Frame: &agorav1.TunnelFrame_Data{Data: &agorav1.TunnelData{Data: buf[:n]}}}
			if err = stream.Send(msg); err != nil {
				break
			}
			downloaded += uint64(n)
		}
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) {
				err = fmt.Errorf("read tunnel target: %w", readErr)
			}
			break
		}
	}
	netConn.Close()
	select {
	case uploadErr := <-uploadResult:
		if uploadErr != nil {
			err = uploadErr
		}
	default:
		// Returning from the RPC tears down an otherwise idle Receive.
	}
	// Closing the socket wakes any in-flight write; wait for its byte count.
	uploadMu.Lock()
	event.Bytes = uploaded + downloaded
	uploadMu.Unlock()
	closed := &agorav1.TunnelClose{}
	if err != nil {
		closed.Error = err.Error()
	}
	if closeErr := stream.Send(&agorav1.TunnelFrame{Frame: &agorav1.TunnelFrame_Close{Close: closed}}); err == nil {
		err = closeErr
	}
	return err
}

func receiveTunnel(target *net.TCPConn, recv func() (*agorav1.TunnelFrame, error), write func([]byte) error) error {
	for {
		frame, err := recv()
		if errors.Is(err, io.EOF) {
			return target.CloseWrite()
		}
		if err != nil {
			return fmt.Errorf("receive tunnel data: %w", err)
		}
		if data := frame.GetData(); data != nil {
			if err := write(data.Data); err != nil {
				return fmt.Errorf("write tunnel target: %w", err)
			}
		} else if closed := frame.GetClose(); closed != nil {
			if closed.Error != "" {
				return fmt.Errorf("peer closed tunnel: %s", closed.Error)
			}
			return target.CloseWrite()
		} else {
			return invalid("expected tunnel data or close frame")
		}
	}
}

// AcceptTunnel owns conn and relays raw bytes after authorizing the resolved IP.
func (h *Handler) AcceptTunnel(ctx context.Context, conn net.Conn, meta TunnelMeta) {
	if err := h.acceptTunnel(ctx, conn, meta); err != nil {
		slog.DebugContext(ctx, "relay tunnel closed with error", "error", err)
	}
}

func (h *Handler) acceptTunnel(ctx context.Context, conn net.Conn, meta TunnelMeta) (err error) {
	defer conn.Close()
	event := auditEvent(ctx, "tunnel_open", meta.GrantID, tunnelAddress(meta.TargetHost, meta.TargetPort))
	defer h.finish(ctx, &event, &err)
	target, err := h.dialTarget(ctx, &event, meta)
	if err != nil {
		return err
	}
	var up, down atomic.Uint64
	err = pipe(ctx, conn, target, &up, &down)
	event.Bytes = up.Load() + down.Load()
	return err
}

func tunnelAddress(host string, port uint32) string {
	return net.JoinHostPort(host, strconv.FormatUint(uint64(port), 10))
}

func (h *Handler) dialTarget(ctx context.Context, event *contracts.AuditEvent, meta TunnelMeta) (*net.TCPConn, error) {
	if meta.TargetHost == "" || meta.TargetPort == 0 || meta.TargetPort > 65535 {
		return nil, invalid("invalid tunnel target")
	}
	if event.Actor == "" {
		return nil, rpcError(connect.CodeUnauthenticated, "authenticated relay peer required")
	}
	ctx, cancel := context.WithTimeout(ctx, defaultTimeout)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", meta.TargetHost)
	if err != nil {
		return nil, fmt.Errorf("resolve tunnel target: %w", err)
	}
	var denied, dialErr error
	var dialer net.Dialer
	for _, ip := range ips {
		addr := tunnelAddress(ip.Unmap().String(), meta.TargetPort)
		if err := h.authorize(event, "tcp:"+addr); err != nil {
			denied = err
			continue
		}
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		if err == nil {
			return conn.(*net.TCPConn), nil
		}
		dialErr = err
	}
	if dialErr != nil {
		return nil, fmt.Errorf("dial tunnel target: %w", dialErr)
	}
	return nil, denied
}

type countWriter struct {
	io.Writer
	count *atomic.Uint64
}

func (w countWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	w.count.Add(uint64(n))
	return n, err
}

// pipe closes both sockets on error or cancellation and propagates EOF as a
// half-close when the peer connection has that operation.
func pipe(ctx context.Context, left, right net.Conn, out, in *atomic.Uint64) error {
	shutdown := sync.OnceFunc(func() {
		left.Close()
		right.Close()
	})
	defer shutdown()
	stop := context.AfterFunc(ctx, shutdown)
	defer stop()
	copyHalf := func(dst, src net.Conn, count *atomic.Uint64) error {
		if _, err := io.Copy(countWriter{dst, count}, src); err != nil {
			shutdown()
			return err
		}
		if half, ok := dst.(interface{ CloseWrite() error }); ok {
			if err := half.CloseWrite(); err != nil {
				shutdown()
				return err
			}
		} else {
			shutdown()
		}
		return nil
	}
	result := make(chan error, 1)
	go func() { result <- copyHalf(right, left, out) }()
	a, b := copyHalf(left, right, in), <-result
	if ctx.Err() != nil {
		return ctx.Err()
	}
	for _, err := range []error{a, b} {
		if err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
			return fmt.Errorf("copy tunnel traffic: %w", err)
		}
	}
	return nil
}
