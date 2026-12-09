package trust

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"net"
	"slices"
	"strconv"
	"time"

	"connectrpc.com/connect"
	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/gen/agora/v1/agorav1connect"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/identity"
	"github.com/linze0721/agora/internal/peerctx"
	"github.com/linze0721/agora/internal/store"
	"go.etcd.io/bbolt"
)

// Server establishes trust in a peer that proves possession of an invite.
type Server struct {
	id    contracts.Identity
	peers *identity.PeerStore
	db    *store.DB
}

var _ agorav1connect.TrustServiceHandler = (*Server)(nil)

// NewServer uses the same DB for the supplied peer store and invites.
func NewServer(id contracts.Identity, ps *identity.PeerStore, db *store.DB) *Server {
	return &Server{id: id, peers: ps, db: db}
}

func (s *Server) Join(ctx context.Context, req *connect.Request[agorav1.JoinRequest]) (*connect.Response[agorav1.JoinResponse], error) {
	msg := req.Msg
	nodeID := msg.GetNodeId()
	if nodeID == "" || nodeID != peerctx.PeerNode(ctx) || nodeID == s.id.NodeID() {
		return reject("invalid TLS peer identity"), nil
	}
	pub := ed25519.PublicKey(msg.GetEd25519Pub())
	if len(pub) != ed25519.PublicKeySize || identity.NodeIDFromPub(pub) != nodeID {
		return reject("public key does not match NodeID"), nil
	}
	// Join pins the supplied hash authenticated by the invite MAC. The transport
	// independently checks the actual TLS certificate for all non-Join RPCs.
	certHash, mac := msg.GetCertHash(), msg.GetMac()
	if len(certHash) != sha256.Size || len(mac) != sha256.Size {
		return reject("invalid certificate hash or invite MAC"), nil
	}
	for _, addr := range msg.GetAddrs() {
		host, port, err := net.SplitHostPort(addr)
		if err != nil || host == "" {
			return reject("invalid peer address"), nil
		}
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return reject("invalid peer address"), nil
		}
	}
	peer := &contracts.PeerRecord{NodeID: nodeID, Ed25519Pub: pub, CertHash: certHash, Addrs: msg.GetAddrs(), Trusted: true}
	code, err := s.accept(peer, mac)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("persist invite acceptance: %w", err))
	}
	if code == "" {
		return reject("invalid or expired invite"), nil
	}
	// Merge in one transaction: mDNS may have stored this peer's name and
	// addresses meanwhile, and must not race the trust write either.
	if err := s.peers.Update(nodeID, func(rec *contracts.PeerRecord, _ bool) (*contracts.PeerRecord, error) {
		rec.Ed25519Pub, rec.CertHash = peer.Ed25519Pub, peer.CertHash
		rec.Trusted, rec.Revoked, rec.TrustedAt = true, false, peer.TrustedAt
		for _, addr := range peer.Addrs {
			if !slices.Contains(rec.Addrs, addr) {
				rec.Addrs = append(rec.Addrs, addr)
			}
		}
		return rec, nil
	}); err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("persist trusted peer: %w", err))
	}
	hostID, hostHash := s.id.NodeID(), s.id.CertHash()
	return connect.NewResponse(&agorav1.JoinResponse{
		Accepted: true, HostNodeId: hostID, HostEd25519Pub: s.id.Ed25519Pub(), HostCertHash: hostHash,
		HostMac: identity.InviteMAC(code, hostID, hostHash),
	}), nil
}

func (s *Server) accept(peer *contracts.PeerRecord, mac []byte) (string, error) {
	var code string
	err := s.db.Update(func(tx *bbolt.Tx) error {
		now := time.Now()
		bucket := tx.Bucket(store.BucketConfig)
		cursor := bucket.Cursor()
		for key, value := cursor.Seek([]byte(invitePrefix)); bytes.HasPrefix(key, []byte(invitePrefix)); key, value = cursor.Next() {
			expiry, err := inviteExpiry(value)
			if err != nil {
				return err
			}
			if now.UnixNano() >= expiry {
				continue
			}
			candidate := string(key[len(invitePrefix):])
			if !identity.VerifyInviteMAC(candidate, peer.NodeID, peer.CertHash, mac) {
				continue
			}
			peer.TrustedAt = now
			code = candidate
			return bucket.Delete(key)
		}
		return nil
	})
	return code, err
}

func reject(reason string) *connect.Response[agorav1.JoinResponse] {
	return connect.NewResponse(&agorav1.JoinResponse{Reason: reason})
}
