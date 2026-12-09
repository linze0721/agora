package mcp

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/identity"
	"github.com/linze0721/agora/internal/trust"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"google.golang.org/protobuf/encoding/protojson"
)

// AdminAgent is the local agent whose loopback token unlocks the admin tools.
// serve bootstraps its token for the CLI; remote agents never get admin tools.
const AdminAgent = "cli"

type NodeInput struct {
	NodeID string `json:"node_id"`
}

type InviteOutput struct {
	Code       string `json:"code"`
	TTLSeconds int64  `json:"ttl_seconds"`
}

type GrantNewInput struct {
	Peer     string   `json:"peer"`
	Caps     []string `json:"caps"`
	TTLHours float64  `json:"ttl_hours,omitempty"`
	Purpose  string   `json:"purpose,omitempty"`
}

type GrantNewOutput struct {
	GrantID string `json:"grant_id"`
	// GrantJSON is the signed grant in the CLI's grant file format.
	GrantJSON string `json:"grant_json"`
}

type GrantIDInput struct {
	GrantID string `json:"grant_id"`
}

type AgentInput struct {
	Name string `json:"name"`
}

type AgentAddOutput struct {
	Token string `json:"token"`
}

type AgentSummary struct {
	Name        string `json:"name"`
	TokenPrefix string `json:"token_prefix"`
}

type AgentListOutput struct {
	Agents []AgentSummary `json:"agents"`
}

// PeerImportInput carries a peer record verified by the caller's Join
// handshake. Byte fields are standard base64.
type PeerImportInput struct {
	NodeID      string   `json:"node_id"`
	DisplayName string   `json:"display_name,omitempty"`
	Ed25519Pub  string   `json:"ed25519_pub"`
	CertHash    string   `json:"cert_hash"`
	Addrs       []string `json:"addrs,omitempty"`
	Trusted     bool     `json:"trusted"`
}

type GrantImportInput struct {
	GrantJSON string `json:"grant_json"`
}

const (
	defaultGrantTTL = 24 * time.Hour
	tokenPrefixLen  = 8
)

var grantJSON = protojson.MarshalOptions{Multiline: true, UseProtoNames: true}

func (s *Service) addAdminTools(server *mcp.Server) {
	addTool(server, "trust", "Trust a known peer by node_id. The peer record must already carry its identity public key; otherwise establish trust with an invite code (agora join).", s.trustPeer)
	addTool(server, "untrust", "Revoke trust in a known peer by node_id. The record is kept so later connections from it are refused.",
		func(_ context.Context, in NodeInput) (SuccessOutput, error) {
			if err := s.deps.Peers.Revoke(in.NodeID); err != nil {
				return SuccessOutput{}, err
			}
			return SuccessOutput{OK: true}, nil
		})
	addTool(server, "invite", "Create a single-use 8-character invite code that another node can redeem with agora join within ttl_seconds.",
		func(context.Context, EmptyInput) (InviteOutput, error) {
			code, err := trust.GenerateInvite(s.deps.DB)
			if err != nil {
				return InviteOutput{}, err
			}
			return InviteOutput{Code: code, TTLSeconds: int64(identity.InviteTTL / time.Second)}, nil
		})
	addTool(server, "grant_new", "Issue and sign a grant to peer (a node ID, or node_id/agent) for capabilities such as tcp:<CIDR>:<port>, http:<URL>, fs:<read|write>:<glob>, or agent:<node>:<name>. ttl_hours defaults to 24. Returns the grant file JSON to hand to the grantee.", s.newGrant)
	addTool(server, "grant_revoke", "Revoke a grant issued by this node by grant_id.",
		func(_ context.Context, in GrantIDInput) (SuccessOutput, error) {
			if err := s.deps.Grants.Revoke(in.GrantID); err != nil {
				return SuccessOutput{}, err
			}
			return SuccessOutput{OK: true}, nil
		})
	addTool(server, "agent_add", "Register a local agent by name and return its new MCP token for http://127.0.0.1:<port>/mcp/<token>.", s.addAgent)
	addTool(server, "agent_rm", "Revoke every MCP token of the local agent with this name.", s.removeAgent)
	addTool(server, "agent_list", "List local agents with the first characters of each MCP token.", s.listAgents)
	addTool(server, "peer_import", "Store a peer record that the caller verified through an invite Join handshake. node_id must match ed25519_pub; a different pinned certificate is refused.", s.importPeer)
	addTool(server, "grant_import", "Store a grant held by this node, given the grant file JSON accepted by its issuer.",
		func(_ context.Context, in GrantImportInput) (SuccessOutput, error) {
			var g agorav1.Grant
			if err := protojson.Unmarshal([]byte(in.GrantJSON), &g); err != nil {
				return SuccessOutput{}, fmt.Errorf("parse grant_json: %w", err)
			}
			if err := s.deps.Grants.ImportHeld(&g); err != nil {
				return SuccessOutput{}, err
			}
			return SuccessOutput{OK: true}, nil
		})
}

func (s *Service) trustPeer(_ context.Context, in NodeInput) (SuccessOutput, error) {
	err := s.deps.Peers.Update(in.NodeID, func(p *contracts.PeerRecord, found bool) (*contracts.PeerRecord, error) {
		switch {
		case !found:
			return nil, fmt.Errorf("peer %q is unknown; discover it via mDNS or a seed, or use agora join <host:port> <code>", in.NodeID)
		case p.Trusted && !p.Revoked:
			return nil, nil
		case len(p.Ed25519Pub) != ed25519.PublicKeySize || identity.NodeIDFromPub(p.Ed25519Pub) != p.NodeID:
			return nil, fmt.Errorf("peer %q has no verified identity public key; use agora join <host:port> <code> to establish trust", p.NodeID)
		}
		p.Trusted, p.Revoked, p.TrustedAt = true, false, time.Now()
		return p, nil
	})
	if err != nil {
		return SuccessOutput{}, err
	}
	return SuccessOutput{OK: true}, nil
}

func (s *Service) newGrant(_ context.Context, in GrantNewInput) (GrantNewOutput, error) {
	ttl := defaultGrantTTL
	if in.TTLHours != 0 {
		ttl = time.Duration(in.TTLHours * float64(time.Hour))
		if ttl < time.Second {
			return GrantNewOutput{}, fmt.Errorf("ttl_hours must be at least one second")
		}
	}
	g, err := s.deps.Grants.Issue(in.Peer, in.Caps, ttl, in.Purpose)
	if err != nil {
		return GrantNewOutput{}, err
	}
	data, err := grantJSON.Marshal(g)
	if err != nil {
		return GrantNewOutput{}, fmt.Errorf("grant %s was issued but cannot be encoded: %w", g.Id, err)
	}
	return GrantNewOutput{GrantID: g.Id, GrantJSON: string(data)}, nil
}

func (s *Service) addAgent(_ context.Context, in AgentInput) (AgentAddOutput, error) {
	if in.Name == AdminAgent {
		return AgentAddOutput{}, fmt.Errorf("agent name %q is reserved for the CLI", AdminAgent)
	}
	token, err := NewTokenStore(s.deps.DB).Add(in.Name)
	if err != nil {
		return AgentAddOutput{}, err
	}
	return AgentAddOutput{Token: token}, nil
}

func (s *Service) removeAgent(_ context.Context, in AgentInput) (SuccessOutput, error) {
	if in.Name == AdminAgent {
		return SuccessOutput{}, fmt.Errorf("agent %q is managed by agora serve", AdminAgent)
	}
	tokens := NewTokenStore(s.deps.DB)
	all, err := tokens.List()
	if err != nil {
		return SuccessOutput{}, err
	}
	found := false
	for token, agent := range all {
		if agent != in.Name {
			continue
		}
		if err := tokens.Revoke(token); err != nil {
			return SuccessOutput{}, err
		}
		found = true
	}
	if !found {
		return SuccessOutput{}, fmt.Errorf("agent %q does not exist", in.Name)
	}
	return SuccessOutput{OK: true}, nil
}

func (s *Service) listAgents(context.Context, EmptyInput) (AgentListOutput, error) {
	all, err := NewTokenStore(s.deps.DB).List()
	if err != nil {
		return AgentListOutput{}, err
	}
	out := AgentListOutput{Agents: make([]AgentSummary, 0, len(all))}
	for token, agent := range all {
		out.Agents = append(out.Agents, AgentSummary{Name: agent, TokenPrefix: token[:tokenPrefixLen]})
	}
	slices.SortFunc(out.Agents, func(a, b AgentSummary) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.TokenPrefix, b.TokenPrefix))
	})
	return out, nil
}

// importPeer merges a Join result into the stored record the way agora join
// does offline: an existing pin must match, known addresses and name are kept.
func (s *Service) importPeer(_ context.Context, in PeerImportInput) (SuccessOutput, error) {
	pub, err := base64.StdEncoding.DecodeString(in.Ed25519Pub)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return SuccessOutput{}, fmt.Errorf("ed25519_pub must be a base64 %d-byte Ed25519 public key", ed25519.PublicKeySize)
	}
	if in.NodeID == "" || identity.NodeIDFromPub(pub) != in.NodeID {
		return SuccessOutput{}, fmt.Errorf("node_id does not match ed25519_pub")
	}
	certHash, err := base64.StdEncoding.DecodeString(in.CertHash)
	if err != nil || len(certHash) != sha256.Size {
		return SuccessOutput{}, fmt.Errorf("cert_hash must be a base64 SHA-256 digest")
	}
	for _, addr := range in.Addrs {
		host, port, err := net.SplitHostPort(addr)
		if n, perr := strconv.ParseUint(port, 10, 16); err != nil || host == "" || perr != nil || n == 0 {
			return SuccessOutput{}, fmt.Errorf("invalid peer address %q", addr)
		}
	}
	err = s.deps.Peers.Update(in.NodeID, func(p *contracts.PeerRecord, found bool) (*contracts.PeerRecord, error) {
		if found && len(p.CertHash) != 0 && !bytes.Equal(p.CertHash, certHash) {
			return nil, fmt.Errorf("peer %q: %w", in.NodeID, identity.ErrCertMismatch)
		}
		p.Ed25519Pub, p.CertHash = pub, certHash
		if in.DisplayName != "" {
			p.DisplayName = in.DisplayName
		}
		for _, addr := range in.Addrs {
			if !slices.Contains(p.Addrs, addr) {
				p.Addrs = append(p.Addrs, addr)
			}
		}
		if in.Trusted {
			p.Trusted, p.Revoked, p.TrustedAt = true, false, time.Now()
		} else {
			p.Trusted = false
		}
		return p, nil
	})
	if err != nil {
		return SuccessOutput{}, err
	}
	return SuccessOutput{OK: true}, nil
}
