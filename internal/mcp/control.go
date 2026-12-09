package mcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// PeerSummary byte fields are standard base64; cert_hash is the TLS pin.
type PeerSummary struct {
	NodeID      string   `json:"node_id"`
	DisplayName string   `json:"display_name"`
	Addrs       []string `json:"addrs,omitempty"`
	Trusted     bool     `json:"trusted"`
	Revoked     bool     `json:"revoked"`
	CertHash    string   `json:"cert_hash,omitempty"`
	Ed25519Pub  string   `json:"ed25519_pub,omitempty"`
}

type PeersOutput struct {
	Peers []PeerSummary `json:"peers"`
}

type GrantSummary struct {
	ID        string   `json:"id"`
	Issuer    string   `json:"issuer"`
	Grantee   string   `json:"grantee"`
	Caps      []string `json:"caps,omitempty"`
	NotBefore int64    `json:"not_before"`
	NotAfter  int64    `json:"not_after"`
	Purpose   string   `json:"purpose,omitempty"`
}

type GrantsOutput struct {
	Mine []GrantSummary `json:"mine"`
	Held []GrantSummary `json:"held"`
}

type AuditQueryInput struct {
	GrantID string `json:"grant_id"`
}

// AuditRecord retains the signed fields, with bytes encoded as standard base64.
type AuditRecord struct {
	PrevHash   string            `json:"prev_hash"`
	Seq        uint64            `json:"seq"`
	TS         int64             `json:"ts"`
	GrantID    string            `json:"grant_id"`
	Actor      string            `json:"actor"`
	Action     string            `json:"action"`
	Target     string            `json:"target"`
	Bytes      uint64            `json:"bytes"`
	Result     string            `json:"result"`
	Ciphertext string            `json:"ciphertext"`
	WrappedDEK map[string]string `json:"wrapped_dek"`
	Sig        string            `json:"sig"`
}

type AuditEntry struct {
	Record AuditRecord    `json:"record"`
	Detail map[string]any `json:"detail,omitempty"`
}

type AuditGap struct {
	FromSeq  uint64 `json:"from_seq"`
	ToSeq    uint64 `json:"to_seq"`
	HashAtTo string `json:"hash_at_to"`
}

type AuditHead struct {
	NodeID string `json:"node_id"`
	Seq    uint64 `json:"seq"`
	Hash   string `json:"hash"`
	TS     int64  `json:"ts"`
	Sig    string `json:"sig"`
}

type AuditQueryOutput struct {
	Records []AuditEntry `json:"records"`
	Gaps    []AuditGap   `json:"gaps"`
	Head    *AuditHead   `json:"head,omitempty"`
}

func (s *Service) addPeerTools(server *mcp.Server) {
	addTool(server, "peers", "List known peers with node IDs, advertised addresses, and trust and revocation status. Use a node ID as the peer or to_node in other tools.",
		func(context.Context, EmptyInput) (PeersOutput, error) {
			peers, err := s.deps.Peers.List()
			if err != nil {
				return PeersOutput{}, fmt.Errorf("list peers: %w", err)
			}
			out := PeersOutput{Peers: make([]PeerSummary, len(peers))}
			for i, peer := range peers {
				out.Peers[i] = PeerSummary{NodeID: peer.NodeID, DisplayName: peer.DisplayName, Addrs: peer.Addrs, Trusted: peer.Trusted, Revoked: peer.Revoked,
					CertHash: base64.StdEncoding.EncodeToString(peer.CertHash), Ed25519Pub: base64.StdEncoding.EncodeToString(peer.Ed25519Pub)}
			}
			return out, nil
		})
	addTool(server, "grants", "List grants issued by this node (mine) and grants held by this node (held). Find a matching grant ID before opening a tunnel or relaying HTTP or file operations.",
		func(context.Context, EmptyInput) (GrantsOutput, error) {
			mine, err := s.deps.Grants.ListMine()
			if err != nil {
				return GrantsOutput{}, fmt.Errorf("list issued grants: %w", err)
			}
			held, err := s.deps.Grants.ListHeld()
			if err != nil {
				return GrantsOutput{}, fmt.Errorf("list held grants: %w", err)
			}
			return GrantsOutput{Mine: summarizeGrants(mine), Held: summarizeGrants(held)}, nil
		})
	addTool(server, "audit_query", "Read this node's audit trail for an exact grant_id, with decrypted details, gap proofs, and the signed chain head.", s.queryAudit)
}

func summarizeGrants(grants []*agorav1.Grant) []GrantSummary {
	out := make([]GrantSummary, len(grants))
	for i, grant := range grants {
		out[i] = GrantSummary{ID: grant.GetId(), Issuer: grant.GetIssuer(), Grantee: grant.GetGrantee(),
			Caps: grant.GetCaps(), NotBefore: grant.GetNotBefore(), NotAfter: grant.GetNotAfter(), Purpose: grant.GetPurpose()}
	}
	return out
}

func (s *Service) queryAudit(_ context.Context, in AuditQueryInput) (AuditQueryOutput, error) {
	if in.GrantID == "" {
		return AuditQueryOutput{}, fmt.Errorf("grant_id is required")
	}
	records, gaps, head, err := s.deps.Audit.Query(in.GrantID, 0)
	if err != nil {
		return AuditQueryOutput{}, fmt.Errorf("query audit trail: %w", err)
	}
	encode := base64.StdEncoding.EncodeToString
	out := AuditQueryOutput{Records: make([]AuditEntry, len(records)), Gaps: make([]AuditGap, len(gaps))}
	for i, gap := range gaps {
		out.Gaps[i] = AuditGap{FromSeq: gap.GetFromSeq(), ToSeq: gap.GetToSeq(), HashAtTo: encode(gap.GetHashAtTo())}
	}
	if head != nil {
		out.Head = &AuditHead{NodeID: head.GetNodeId(), Seq: head.GetSeq(), Hash: encode(head.GetHash()), TS: head.GetTs(), Sig: encode(head.GetSig())}
	}
	for i, record := range records {
		plain, err := s.deps.Audit.DecryptFor(record)
		if err != nil {
			return AuditQueryOutput{}, fmt.Errorf("decrypt audit record %d: %w", record.GetSeq(), err)
		}
		var plainRecord struct {
			Detail map[string]any `json:"detail"`
		}
		decoder := json.NewDecoder(bytes.NewReader(plain))
		decoder.UseNumber()
		if err := decoder.Decode(&plainRecord); err != nil {
			return AuditQueryOutput{}, fmt.Errorf("decode audit record %d: %w", record.GetSeq(), err)
		}
		wrapped := make(map[string]string, len(record.GetWrappedDek()))
		for owner, key := range record.GetWrappedDek() {
			wrapped[owner] = encode(key)
		}
		out.Records[i] = AuditEntry{Detail: plainRecord.Detail, Record: AuditRecord{
			PrevHash: encode(record.GetPrevHash()), Seq: record.GetSeq(), TS: record.GetTs(), GrantID: record.GetGrantId(),
			Actor: record.GetActor(), Action: record.GetAction(), Target: record.GetTarget(), Bytes: record.GetBytes(), Result: record.GetResult(),
			Ciphertext: encode(record.GetCiphertext()), WrappedDEK: wrapped, Sig: encode(record.GetSig()),
		}}
	}
	return out, nil
}

type TunnelOpenInput struct {
	Peer       string `json:"peer"`
	GrantID    string `json:"grant_id"`
	TargetHost string `json:"target_host"`
	TargetPort uint32 `json:"target_port"`
}

type TunnelOpenOutput struct {
	TunnelID  string `json:"tunnel_id"`
	LocalAddr string `json:"local_addr"`
}

type TunnelCloseInput struct {
	TunnelID string `json:"tunnel_id"`
}

type TunnelSummary struct {
	TunnelOpenOutput
	Peer      string    `json:"peer"`
	Target    string    `json:"target"`
	GrantID   string    `json:"grant_id"`
	OpenedAt  time.Time `json:"opened_at"`
	ExpiresAt time.Time `json:"expires_at"`
	BytesIn   uint64    `json:"bytes_in"`
	BytesOut  uint64    `json:"bytes_out"`
}

type TunnelsOutput struct {
	Tunnels []TunnelSummary `json:"tunnels"`
}

func (s *Service) addTunnelTools(server *mcp.Server, agent string) {
	addTool(server, "tunnel_open", "Open a TCP tunnel via a peer node ID and a grant_id authorizing target_host and integer target_port. Connect to the returned local_addr and save tunnel_id to close it.",
		func(ctx context.Context, in TunnelOpenInput) (TunnelOpenOutput, error) {
			if in.TargetPort == 0 || in.TargetPort > 65535 {
				return TunnelOpenOutput{}, fmt.Errorf("target_port must be between 1 and 65535")
			}
			addr, id, err := s.deps.Tunnels.Open(ctx, agent, in.Peer, in.GrantID, in.TargetHost, in.TargetPort)
			if err != nil {
				return TunnelOpenOutput{}, fmt.Errorf("open tunnel: %w", err)
			}
			return TunnelOpenOutput{TunnelID: id, LocalAddr: addr}, nil
		})
	addTool(server, "tunnel_close", "Close an open local TCP tunnel by its tunnel_id from agora_tunnel_open or agora_tunnels.",
		func(_ context.Context, in TunnelCloseInput) (SuccessOutput, error) {
			if err := s.deps.Tunnels.Close(in.TunnelID); err != nil {
				return SuccessOutput{}, fmt.Errorf("close tunnel: %w", err)
			}
			return SuccessOutput{OK: true}, nil
		})
	addTool(server, "tunnels", "List open local TCP tunnels, including their tunnel IDs, peer nodes, loopback addresses, and expiry times.",
		func(context.Context, EmptyInput) (TunnelsOutput, error) {
			tunnels := s.deps.Tunnels.List()
			out := TunnelsOutput{Tunnels: make([]TunnelSummary, len(tunnels))}
			for i, t := range tunnels {
				out.Tunnels[i] = TunnelSummary{TunnelOpenOutput: TunnelOpenOutput{TunnelID: t.ID, LocalAddr: t.LocalAddr}, Peer: t.Peer,
					Target: t.Target, GrantID: t.GrantID, OpenedAt: t.OpenedAt, ExpiresAt: t.ExpiresAt, BytesIn: t.BytesIn, BytesOut: t.BytesOut}
			}
			return out, nil
		})
}
