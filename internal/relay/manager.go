package relay

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/linze0721/agora/internal/contracts"
)

const tunnelTTL = 15 * time.Minute

// TunnelManager owns the requester-side listeners and all their live streams.
type TunnelManager struct {
	dialer contracts.Dialer
	mu     sync.Mutex
	open   map[string]*localTunnel
}

var _ contracts.TunnelManager = (*TunnelManager)(nil)

func NewTunnelManager(dialer contracts.Dialer) *TunnelManager {
	return &TunnelManager{dialer: dialer, open: make(map[string]*localTunnel)}
}

type localTunnel struct {
	info     contracts.TunnelInfo
	meta     TunnelMeta
	listener net.Listener
	ctx      context.Context
	cancel   context.CancelFunc
	in, out  atomic.Uint64

	mu     sync.Mutex
	active map[net.Conn]net.Conn // local socket to remote stream (nil until opened)
}

func (m *TunnelManager) Open(ctx context.Context, _ string, peerNodeID, grantID, targetHost string, targetPort uint32) (string, string, error) {
	if peerNodeID == "" || grantID == "" || targetHost == "" || targetPort == 0 || targetPort > 65535 {
		return "", "", invalid("tunnel requires peer, grant and valid target")
	}
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		return "", "", fmt.Errorf("listen for local tunnel: %w", err)
	}
	now := time.Now()
	t := &localTunnel{
		info: contracts.TunnelInfo{
			ID: rand.Text(), Peer: peerNodeID, Target: tunnelAddress(targetHost, targetPort),
			LocalAddr: listener.Addr().String(), GrantID: grantID,
			OpenedAt: now, ExpiresAt: now.Add(tunnelTTL),
		},
		meta:     TunnelMeta{GrantID: grantID, TargetHost: targetHost, TargetPort: targetPort},
		listener: listener,
		active:   make(map[net.Conn]net.Conn),
	}
	// A tunnel outlives the RPC that created it, but never its own lease.
	t.ctx, t.cancel = context.WithDeadline(context.WithoutCancel(ctx), t.info.ExpiresAt)
	m.mu.Lock()
	m.open[t.info.ID] = t
	m.mu.Unlock()
	context.AfterFunc(t.ctx, func() { _ = m.Close(t.info.ID) })
	go m.accept(t)
	return t.info.LocalAddr, t.info.ID, nil
}

func (m *TunnelManager) accept(t *localTunnel) {
	for {
		local, err := t.listener.Accept()
		if err != nil {
			_ = m.Close(t.info.ID)
			return
		}
		t.mu.Lock()
		if t.active == nil {
			t.mu.Unlock()
			local.Close()
			return
		}
		t.active[local] = nil
		t.mu.Unlock()
		go m.connect(t, local)
	}
}

func (m *TunnelManager) connect(t *localTunnel, local net.Conn) {
	defer func() {
		local.Close()
		t.mu.Lock()
		delete(t.active, local)
		t.mu.Unlock()
	}()
	conn, err := m.dialer.Dial(t.ctx, t.info.Peer)
	if err != nil {
		return
	}
	// Dialer owns the pooled connection; this tunnel owns only its stream.
	remote, err := conn.OpenTunnel(t.ctx, t.meta.GrantID, t.meta.TargetHost, t.meta.TargetPort)
	if err != nil {
		return
	}
	t.mu.Lock()
	if t.active == nil {
		t.mu.Unlock()
		remote.Close()
		return
	}
	t.active[local] = remote
	t.mu.Unlock()
	_ = pipe(t.ctx, local, remote, &t.out, &t.in)
}

func (m *TunnelManager) Close(tunnelID string) error {
	m.mu.Lock()
	t := m.open[tunnelID]
	delete(m.open, tunnelID)
	m.mu.Unlock()
	if t == nil {
		return fmt.Errorf("tunnel %q is not open", tunnelID)
	}
	t.mu.Lock()
	active := t.active
	t.active = nil
	t.mu.Unlock()
	t.cancel()
	err := t.listener.Close()
	for local, remote := range active {
		local.Close()
		if remote != nil {
			remote.Close()
		}
	}
	if err != nil {
		return fmt.Errorf("close tunnel listener: %w", err)
	}
	return nil
}

func (m *TunnelManager) List() []contracts.TunnelInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	infos := make([]contracts.TunnelInfo, 0, len(m.open))
	for _, t := range m.open {
		info := t.info
		info.BytesIn, info.BytesOut = t.in.Load(), t.out.Load()
		infos = append(infos, info)
	}
	return infos
}
