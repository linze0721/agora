package mdns

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/grandcat/zeroconf"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/identity"
	"github.com/quic-go/quic-go"
)

const (
	service      = "_agora._tcp"
	domain       = "local."
	probeTimeout = time.Second
	browsePeriod = 5 * time.Minute
)

// Discovery advertises the local node and records verified peer addresses.
type Discovery struct {
	id   contracts.Identity
	ps   *identity.PeerStore
	port int

	mu    sync.Mutex
	seeds []string
	added chan struct{}
}

var _ contracts.Discovery = (*Discovery)(nil)

func New(id contracts.Identity, ps *identity.PeerStore, rpcPort int) *Discovery {
	return &Discovery{id: id, ps: ps, port: rpcPort, added: make(chan struct{}, 1)}
}

// AddSeed schedules a static host:port for discovery without assigning it trust.
// It can be called before or during Run.
func (d *Discovery) AddSeed(hostport string) error {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return fmt.Errorf("invalid seed address: %w", err)
	}
	if host == "" {
		return fmt.Errorf("seed address requires a host")
	}
	value, err := parsePort(port)
	if err != nil {
		return err
	}
	addr := net.JoinHostPort(host, strconv.Itoa(value))
	d.mu.Lock()
	defer d.mu.Unlock()
	if !slices.Contains(d.seeds, addr) {
		d.seeds = append(d.seeds, addr)
		select {
		case d.added <- struct{}{}:
		default:
		}
	}
	return nil
}

// Run broadcasts and browses until ctx is canceled. Static seeds also work
// without multicast support, such as across subnets or on restricted networks.
func (d *Discovery) Run(ctx context.Context) error {
	if d.id == nil || d.ps == nil || d.port < 1 || d.port > 65535 {
		return fmt.Errorf("discovery requires an identity, peer store, and valid RPC port")
	}
	id, hash := d.id.NodeID(), d.id.CertHash()
	if !validNodeID(id) || len(hash) != sha256.Size {
		return fmt.Errorf("invalid local discovery identity")
	}
	if ctx.Err() != nil {
		return nil
	}
	server, err := zeroconf.Register(id, service, domain, d.port, encodeTXT(id, d.port, hash, d.id.DisplayName()), nil)
	if err != nil {
		slog.WarnContext(ctx, "mDNS advertisement unavailable", "error", err)
	} else {
		defer server.Shutdown()
	}
	// Zeroconf remembers each reported instance for the resolver's lifetime.
	// Renew the browser so a peer that changed addresses without a goodbye is seen again.
	entries, stopBrowse := browse(ctx)
	defer func() { stopBrowse() }()
	renew := time.NewTicker(browsePeriod)
	defer renew.Stop()
	seenSeeds := 0
	for {
		if ctx.Err() != nil {
			return nil
		}
		d.mu.Lock()
		pending := d.seeds[seenSeeds:]
		seenSeeds = len(d.seeds)
		d.mu.Unlock()
		for _, addr := range pending {
			if err := d.observe(ctx, nil, []string{addr}); err != nil && ctx.Err() == nil {
				slog.WarnContext(ctx, "static seed discovery failed", "addr", addr, "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-d.added:
		case <-renew.C:
			stopBrowse()
			entries, stopBrowse = browse(ctx)
		case entry, ok := <-entries:
			if !ok {
				entries = nil
				if ctx.Err() == nil {
					slog.WarnContext(ctx, "mDNS browse stopped")
				}
				continue
			}
			d.advertised(ctx, entry)
		}
	}
}

func browse(ctx context.Context) (<-chan *zeroconf.ServiceEntry, func()) {
	resolver, err := zeroconf.NewResolver()
	if err != nil {
		slog.WarnContext(ctx, "mDNS resolver unavailable", "error", err)
		return nil, func() {}
	}
	ctx, cancel := context.WithCancel(ctx)
	entries := make(chan *zeroconf.ServiceEntry, 16)
	stop := func() {
		cancel()
		// The resolver can block sending an entry while it is being canceled.
		for range entries {
		}
	}
	if err := resolver.Browse(ctx, service, domain, entries); err != nil {
		slog.WarnContext(ctx, "mDNS browse unavailable", "error", err)
		return nil, stop
	}
	return entries, stop
}

func (d *Discovery) advertised(ctx context.Context, entry *zeroconf.ServiceEntry) {
	advert, err := decodeTXT(entry.Text)
	if err != nil || entry.Instance != advert.nodeID || entry.Port != advert.port || advert.nodeID == d.id.NodeID() || entry.TTL == 0 {
		return
	}
	port := strconv.Itoa(advert.port)
	addrs := make([]string, 0, len(entry.AddrIPv4)+len(entry.AddrIPv6))
	for _, ip := range entry.AddrIPv4 {
		addrs = append(addrs, net.JoinHostPort(ip.String(), port))
	}
	for _, ip := range entry.AddrIPv6 {
		if !ip.IsLinkLocalUnicast() { // Zeroconf supplies no interface zone.
			addrs = append(addrs, net.JoinHostPort(ip.String(), port))
		}
	}
	if err := d.observe(ctx, &advert, addrs); err != nil && ctx.Err() == nil {
		slog.DebugContext(ctx, "mDNS peer not recorded", "peer", advert.nodeID, "error", err)
	}
}

func (d *Discovery) observe(ctx context.Context, advertised *advertisement, candidates []string) error {
	var resolved discoveredPeer
	var verified []string
	var failure error
	for _, addr := range candidates {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if slices.Contains(verified, addr) {
			continue
		}
		peer, err := d.probe(ctx, addr)
		if err != nil {
			failure = errors.Join(failure, fmt.Errorf("probe %s: %w", addr, err))
			continue
		}
		if peer.nodeID == d.id.NodeID() {
			continue
		}
		if advertised != nil && (peer.nodeID != advertised.nodeID || subtle.ConstantTimeCompare(peer.pin[:pinPrefixLength], advertised.pin[:]) != 1) {
			failure = errors.Join(failure, fmt.Errorf("certificate at %s does not match its advertisement", addr))
			continue
		}
		if len(verified) != 0 && peer != resolved {
			failure = errors.Join(failure, fmt.Errorf("inconsistent certificates at discovery addresses"))
			continue
		}
		resolved = peer
		verified = append(verified, addr)
	}
	if len(verified) == 0 {
		return failure
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var name string
	if advertised != nil {
		name = advertised.name
	}
	return d.upsert(resolved, verified, name)
}

type discoveredPeer struct {
	nodeID string
	pin    [sha256.Size]byte
}

func (d *Discovery) probe(ctx context.Context, addr string) (discoveredPeer, error) {
	cfg := d.id.TLSConfig("h2")
	cfg.MinVersion = tls.VersionTLS13
	// Discovery checks proof of possession, not authorization. It never sends RPCs
	// or trusts this certificate; observe checks the hint and upsert checks any existing pin.
	cfg.InsecureSkipVerify = true
	attempt, cancel := context.WithTimeout(ctx, probeTimeout)
	dialer := &tls.Dialer{Config: cfg}
	conn, tcpErr := dialer.DialContext(attempt, "tcp", addr)
	cancel()
	if tcpErr == nil {
		defer conn.Close()
		state := conn.(*tls.Conn).ConnectionState()
		if state.NegotiatedProtocol == "h2" {
			return discoveredCertificate(state)
		}
		tcpErr = fmt.Errorf("no HTTP/2 ALPN")
	}
	cfg = cfg.Clone()
	cfg.NextProtos = []string{"agora/rpc"}
	attempt, cancel = context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	q, err := quic.DialAddr(attempt, addr, cfg, nil)
	if err != nil {
		return discoveredPeer{}, errors.Join(tcpErr, err)
	}
	defer q.CloseWithError(0, "")
	return discoveredCertificate(q.ConnectionState().TLS)
}

func discoveredCertificate(state tls.ConnectionState) (discoveredPeer, error) {
	if len(state.PeerCertificates) == 0 || !validNodeID(state.PeerCertificates[0].Subject.CommonName) {
		return discoveredPeer{}, fmt.Errorf("discovery endpoint did not present a valid NodeID certificate")
	}
	cert := state.PeerCertificates[0]
	return discoveredPeer{nodeID: cert.Subject.CommonName, pin: sha256.Sum256(cert.Raw)}, nil
}

// upsert 记录发现到的地址与自报显示名（name 为空时保留已存名字），信任、吊销与 pin 保持不变。
// 读改写在同一事务内，不会覆盖并发的 Join 信任写入。地址取并集：已存地址（含 Join 记下的、
// mDNS 不一定能发现的地址）保持原序在前，新发现的地址排序后追加；记录不区分地址来源，
// 故失效的旧地址会保留，由 Dialer 逐个尝试时跳过。
func (d *Discovery) upsert(peer discoveredPeer, addrs []string, name string) error {
	slices.Sort(addrs)
	err := d.ps.Update(peer.nodeID, func(rec *contracts.PeerRecord, found bool) (*contracts.PeerRecord, error) {
		if !found {
			rec.CertHash = peer.pin[:]
		} else if subtle.ConstantTimeCompare(rec.CertHash, peer.pin[:]) != 1 {
			return nil, fmt.Errorf("discovered peer certificate differs from stored pin: %w", identity.ErrCertMismatch)
		}
		changed := !found
		for _, addr := range addrs {
			if !slices.Contains(rec.Addrs, addr) {
				rec.Addrs = append(rec.Addrs, addr)
				changed = true
			}
		}
		if name != "" && name != rec.DisplayName {
			rec.DisplayName, changed = name, true
		}
		if !changed {
			return nil, nil
		}
		return rec, nil
	})
	if err != nil {
		return fmt.Errorf("store discovered peer: %w", err)
	}
	return nil
}
