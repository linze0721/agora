package transport

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/linze0721/agora/internal/contracts"
)

const (
	quicPreference  = 300 * time.Millisecond
	upgradeInterval = 5 * time.Minute
	cacheTTL        = 10 * time.Minute
	dialTimeout     = 2 * time.Second
)

// Dialer selects and caches a mutually authenticated connection per NodeID.
type Dialer struct {
	id     contracts.Identity
	peers  contracts.PeerStore
	verify contracts.VerifyPeer
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	mu     sync.Mutex
	cache  map[string]*peerSlot
}

type peerSlot struct {
	ctx    context.Context
	cancel context.CancelFunc
	conn   *peerConn
	at     time.Time
}

var _ contracts.Dialer = (*Dialer)(nil)

// NewDialer starts the periodic QUIC upgrade loop. Call Shutdown when finished.
func NewDialer(id contracts.Identity, peerStore contracts.PeerStore, verify contracts.VerifyPeer) *Dialer {
	ctx, cancel := context.WithCancel(context.Background())
	d := &Dialer{id: id, peers: peerStore, verify: verify, ctx: ctx, cancel: cancel, done: make(chan struct{}), cache: make(map[string]*peerSlot)}
	go d.maintain()
	return d
}

func (d *Dialer) Dial(ctx context.Context, nodeID string) (contracts.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if d.id == nil || d.peers == nil || d.verify == nil {
		return nil, fmt.Errorf("dialer requires an identity, peer store, and peer verifier")
	}
	if nodeID == "" {
		return nil, fmt.Errorf("dial requires a peer NodeID")
	}
	peer, err := d.peer(nodeID)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	if err := d.ctx.Err(); err != nil {
		d.mu.Unlock()
		return nil, err
	}
	slot := d.cache[nodeID]
	var expired *peerConn
	if slot != nil && slot.conn != nil {
		if time.Since(slot.at) < cacheTTL && slot.conn.alive() {
			conn := slot.conn
			d.mu.Unlock()
			return conn, nil
		}
		expired = slot.conn
		slot.cancel()
		slot = nil
	}
	if slot == nil {
		slot = new(peerSlot)
		slot.ctx, slot.cancel = context.WithCancel(d.ctx)
		d.cache[nodeID] = slot
	}
	d.mu.Unlock()
	if expired != nil {
		_ = expired.Close()
	}

	ctx, cancel := contextWithCancelOn(ctx, slot.ctx)
	defer cancel()
	conn, err := d.race(ctx, peer)
	if err != nil {
		return nil, fmt.Errorf("dial peer %q: %w", nodeID, err)
	}
	d.mu.Lock()
	if d.cache[nodeID] != slot || ctx.Err() != nil || slot.ctx.Err() != nil {
		d.mu.Unlock()
		_ = conn.Close()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, context.Canceled
	}
	if slot.conn != nil {
		cached := slot.conn
		d.mu.Unlock()
		_ = conn.Close()
		return cached, nil
	}
	slot.conn, slot.at = conn, time.Now()
	d.mu.Unlock()
	return conn, nil
}

func (d *Dialer) peer(nodeID string) (*contracts.PeerRecord, error) {
	peer, err := d.peers.Get(nodeID)
	if err != nil {
		return nil, fmt.Errorf("load peer %q: %w", nodeID, err)
	}
	if peer.NodeID != nodeID {
		return nil, fmt.Errorf("peer record has NodeID %q, expected %q", peer.NodeID, nodeID)
	}
	if !peer.Trusted || peer.Revoked {
		d.Close(nodeID)
		return nil, fmt.Errorf("peer %q is not trusted", nodeID)
	}
	if len(peer.Addrs) == 0 {
		return nil, fmt.Errorf("peer %q has no addresses", nodeID)
	}
	return peer, nil
}

func (d *Dialer) race(ctx context.Context, peer *contracts.PeerRecord) (*peerConn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type outcome struct {
		conn *peerConn
		err  error
	}
	quicResult, tcpResult := make(chan outcome), make(chan outcome)
	for i, result := range []chan outcome{quicResult, tcpResult} {
		go func() {
			conn, err := d.dialAddresses(ctx, peer, i == 0)
			select {
			case result <- outcome{conn, err}:
			case <-ctx.Done():
				if conn != nil {
					_ = conn.Close()
				}
			}
		}()
	}
	timer := time.NewTimer(quicPreference)
	defer timer.Stop()
	var tcp *peerConn
	var quicErr, tcpErr error
	var elapsed bool
	defer func() {
		if tcp != nil {
			_ = tcp.Close()
		}
	}()
	for {
		select {
		case result := <-quicResult:
			if result.conn != nil {
				return result.conn, nil
			}
			quicResult, quicErr = nil, result.err
		case result := <-tcpResult:
			tcpResult, tcp, tcpErr = nil, result.conn, result.err
		case <-timer.C:
			elapsed = true
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if tcp != nil && (elapsed || quicResult == nil) {
			winner := tcp
			tcp = nil
			return winner, nil
		}
		if quicResult == nil && tcpResult == nil {
			return nil, errors.Join(quicErr, tcpErr)
		}
	}
}

func (d *Dialer) dialAddresses(ctx context.Context, peer *contracts.PeerRecord, tryQUIC bool) (*peerConn, error) {
	var result error
	for _, addr := range peer.Addrs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		attempt, cancel := context.WithTimeout(ctx, dialTimeout)
		conn, err := dialPeer(attempt, d.id, d.verify, peer.NodeID, addr, tryQUIC)
		cancel()
		if err == nil {
			return conn, nil
		}
		result = errors.Join(result, fmt.Errorf("dial %s: %w", addr, err))
	}
	return nil, result
}

// Close evicts a peer and closes its connection, including in-flight dials.
func (d *Dialer) Close(nodeID string) {
	d.mu.Lock()
	slot := d.cache[nodeID]
	delete(d.cache, nodeID)
	d.mu.Unlock()
	if slot != nil {
		slot.cancel()
		if slot.conn != nil {
			_ = slot.conn.Close()
		}
	}
}

// Shutdown stops upgrades and closes all cached connections.
func (d *Dialer) Shutdown() {
	d.cancel()
	<-d.done
	d.mu.Lock()
	cache := d.cache
	d.cache = nil
	d.mu.Unlock()
	for _, slot := range cache {
		if slot.conn != nil {
			_ = slot.conn.Close()
		}
	}
}

func (d *Dialer) maintain() {
	defer close(d.done)
	ticker := time.NewTicker(upgradeInterval)
	defer ticker.Stop()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-ticker.C:
			d.mu.Lock()
			fallback := make(map[string]*peerSlot)
			for nodeID, slot := range d.cache {
				if slot.conn != nil && slot.conn.h3 == nil {
					fallback[nodeID] = slot
				}
			}
			d.mu.Unlock()
			var attempts sync.WaitGroup
			for nodeID, slot := range fallback {
				attempts.Go(func() { d.upgrade(nodeID, slot) })
			}
			attempts.Wait()
		}
	}
}

func (d *Dialer) upgrade(nodeID string, slot *peerSlot) {
	peer, err := d.peer(nodeID)
	if err != nil {
		return
	}
	conn, err := d.dialAddresses(slot.ctx, peer, true)
	if err != nil {
		return
	}
	d.mu.Lock()
	if d.cache[nodeID] != slot || slot.ctx.Err() != nil {
		d.mu.Unlock()
		_ = conn.Close()
		return
	}
	old := slot.conn
	slot.conn, slot.at = conn, time.Now()
	d.mu.Unlock()
	_ = old.Close()
}
