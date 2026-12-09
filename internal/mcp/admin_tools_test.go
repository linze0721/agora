package mcp_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/grants"
	"github.com/linze0721/agora/internal/identity"
	agora "github.com/linze0721/agora/internal/mcp"
	"github.com/linze0721/agora/internal/peerctx"
	"github.com/linze0721/agora/internal/store"
	"github.com/linze0721/agora/internal/trust"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"google.golang.org/protobuf/encoding/protojson"
)

type adminNode struct {
	db     *store.DB
	id     *identity.Identity
	peers  *identity.PeerStore
	svc    *agora.Service
	tokens *agora.TokenStore
	local  *httptest.Server
}

func newAdminNode(t *testing.T) *adminNode {
	t.Helper()
	db := openStore(t)
	id, err := identity.LoadOrCreate(db, "host")
	if err != nil {
		t.Fatal(err)
	}
	peers := identity.NewPeerStore(db)
	svc := agora.NewService(agora.Deps{DB: db, Peers: peers, Grants: grants.New(db, id)})
	t.Cleanup(svc.Close)
	tokens := agora.NewTokenStore(db)
	local := httptest.NewServer(agora.NewLocalMux(svc, tokens))
	t.Cleanup(local.Close)
	return &adminNode{db: db, id: id, peers: peers, svc: svc, tokens: tokens, local: local}
}

// connect opens a loopback MCP session with a fresh token for agent.
func (n *adminNode) connect(t *testing.T, agent string) *mcp.ClientSession {
	t.Helper()
	token, err := n.tokens.Add(agent)
	if err != nil {
		t.Fatal(err)
	}
	return connectHTTP(t, n.local.URL+"/mcp/"+token, nil)
}

func connectHTTP(t *testing.T, endpoint string, client *http.Client) *mcp.ClientSession {
	t.Helper()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil).Connect(testContext(t),
		&mcp.StreamableClientTransport{Endpoint: endpoint, HTTPClient: client, DisableStandaloneSSE: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func toolNames(t *testing.T, cs *mcp.ClientSession) []string {
	t.Helper()
	res, err := cs.ListTools(testContext(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, len(res.Tools))
	for i, tool := range res.Tools {
		names[i] = tool.Name
	}
	return names
}

// callToolError calls a tool that must fail and returns its error text.
func callToolError(t *testing.T, c *mcp.ClientSession, name string, input any) string {
	t.Helper()
	res, err := c.CallTool(testContext(t), &mcp.CallToolParams{Name: "agora_" + name, Arguments: input})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("%s succeeded, want an error", name)
	}
	return res.Content[0].(*mcp.TextContent).Text
}

func newPeerKey(t *testing.T) (nodeID string, pub ed25519.PublicKey, certHash []byte) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(pub)
	return identity.NodeIDFromPub(pub), pub, hash[:]
}

func TestAdminToolsAreOnlyServedToTheLoopbackCLIAgent(t *testing.T) {
	n := newAdminNode(t)
	if names := toolNames(t, n.connect(t, agora.AdminAgent)); !slices.Contains(names, "agora_trust") || !slices.Contains(names, "agora_send") {
		t.Fatalf("loopback cli tools = %v, want admin and agent tools", names)
	}
	if names := toolNames(t, n.connect(t, "alice")); slices.Contains(names, "agora_trust") {
		t.Fatal("a regular local agent can see admin tools")
	}

	// A remote bridge agent is named by its certificate CN, which its holder chooses.
	remoteMux := agora.NewRemoteMux(n.svc, nil, nil)
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Subject: pkix.Name{CommonName: agora.AdminAgent}}}}
		remoteMux.ServeHTTP(w, req)
	}))
	t.Cleanup(remote.Close)
	if names := toolNames(t, connectHTTP(t, remote.URL+"/mcp", nil)); slices.Contains(names, "agora_trust") || !slices.Contains(names, "agora_send") {
		t.Fatalf("remote agent with CN %q tools = %v, want agent tools only", agora.AdminAgent, names)
	}
}

func peerState(t *testing.T, cli *mcp.ClientSession, nodeID string) agora.PeerSummary {
	t.Helper()
	for _, p := range callTool[agora.PeersOutput](t, cli, "peers", nil).Peers {
		if p.NodeID == nodeID {
			return p
		}
	}
	t.Fatalf("peer %s is not listed", nodeID)
	return agora.PeerSummary{}
}

func TestTrustNeedsAVerifiedPublicKeyAndUntrustRevokes(t *testing.T) {
	n := newAdminNode(t)
	cli := n.connect(t, agora.AdminAgent)
	nodeID, pub, certHash := newPeerKey(t)

	// mDNS discovery stores only the certificate pin.
	if err := n.peers.Put(&contracts.PeerRecord{NodeID: nodeID, CertHash: certHash}); err != nil {
		t.Fatal(err)
	}
	if msg := callToolError(t, cli, "trust", map[string]any{"node_id": nodeID}); !strings.Contains(msg, "agora join") {
		t.Fatalf("trust without a public key: %q, want a pointer to agora join", msg)
	}
	if msg := callToolError(t, cli, "trust", map[string]any{"node_id": "unknown"}); !strings.Contains(msg, "unknown") {
		t.Fatalf("trust of an unknown peer: %q", msg)
	}

	encode := base64.StdEncoding.EncodeToString
	callTool[agora.SuccessOutput](t, cli, "peer_import", map[string]any{
		"node_id": nodeID, "display_name": "laptop", "ed25519_pub": encode(pub), "cert_hash": encode(certHash),
		"addrs": []string{"10.0.0.2:7400"}, "trusted": false,
	})
	if p := peerState(t, cli, nodeID); p.Trusted || p.DisplayName != "laptop" || !slices.Equal(p.Addrs, []string{"10.0.0.2:7400"}) {
		t.Fatalf("imported peer = %+v", p)
	}
	callTool[agora.SuccessOutput](t, cli, "trust", map[string]any{"node_id": nodeID})
	if p := peerState(t, cli, nodeID); !p.Trusted || p.Revoked {
		t.Fatalf("trusted peer = %+v", p)
	}
	callTool[agora.SuccessOutput](t, cli, "untrust", map[string]any{"node_id": nodeID})
	if p := peerState(t, cli, nodeID); p.Trusted || !p.Revoked {
		t.Fatalf("untrusted peer = %+v", p)
	}
}

func TestPeerImportRejectsInconsistentIdentities(t *testing.T) {
	n := newAdminNode(t)
	cli := n.connect(t, agora.AdminAgent)
	nodeID, pub, certHash := newPeerKey(t)
	otherID, _, otherHash := newPeerKey(t)
	encode := base64.StdEncoding.EncodeToString

	callToolError(t, cli, "peer_import", map[string]any{"node_id": otherID, "ed25519_pub": encode(pub), "cert_hash": encode(certHash), "trusted": true})
	if err := n.peers.Put(&contracts.PeerRecord{NodeID: nodeID, CertHash: certHash}); err != nil {
		t.Fatal(err)
	}
	if msg := callToolError(t, cli, "peer_import", map[string]any{"node_id": nodeID, "ed25519_pub": encode(pub), "cert_hash": encode(otherHash), "trusted": true}); !strings.Contains(msg, "mismatch") {
		t.Fatalf("import over a different pin: %q", msg)
	}
	if peers, err := n.peers.List(); err != nil || len(peers) != 1 || peers[0].Trusted {
		t.Fatalf("rejected imports changed the peer store: %+v, %v", peers, err)
	}
}

func TestInviteCodeIsRedeemableOnceByJoin(t *testing.T) {
	n := newAdminNode(t)
	cli := n.connect(t, agora.AdminAgent)
	invite := callTool[agora.InviteOutput](t, cli, "invite", nil)
	if len(invite.Code) != 8 || invite.TTLSeconds != 600 {
		t.Fatalf("invite = %+v", invite)
	}

	joinerID, joinerPub, joinerHash := newPeerKey(t)
	join := func() *agorav1.JoinResponse {
		res, err := trust.NewServer(n.id, n.peers, n.db).Join(peerctx.WithPeerNode(t.Context(), joinerID), connect.NewRequest(&agorav1.JoinRequest{
			NodeId: joinerID, Ed25519Pub: joinerPub, CertHash: joinerHash,
			Mac: identity.InviteMAC(invite.Code, joinerID, joinerHash),
		}))
		if err != nil {
			t.Fatal(err)
		}
		return res.Msg
	}
	if res := join(); !res.Accepted || !identity.VerifyInviteMAC(invite.Code, n.id.NodeID(), n.id.CertHash(), res.HostMac) {
		t.Fatalf("Join with the MCP invite = %+v", res)
	}
	if p := peerState(t, cli, joinerID); !p.Trusted {
		t.Fatalf("joined peer = %+v", p)
	}
	if res := join(); res.Accepted {
		t.Fatal("an invite code was accepted twice")
	}
}

func TestIssuedGrantsAreListedExportedAndRevocable(t *testing.T) {
	n := newAdminNode(t)
	cli := n.connect(t, agora.AdminAgent)
	grantee, _, _ := newPeerKey(t)

	issued := callTool[agora.GrantNewOutput](t, cli, "grant_new", map[string]any{
		"peer": grantee, "caps": []string{"tcp:10.0.0.0/8:22"}, "ttl_hours": 2, "purpose": "ssh",
	})
	var g agorav1.Grant
	if err := protojson.Unmarshal([]byte(issued.GrantJSON), &g); err != nil {
		t.Fatal(err)
	}
	if g.Id != issued.GrantID || g.Issuer != n.id.NodeID() || g.Grantee != grantee || g.NotAfter-g.NotBefore != 7200 || len(g.Sig) != ed25519.SignatureSize {
		t.Fatalf("exported grant = %+v", &g)
	}
	// The issuer accepts the exported file when the grantee presents it.
	if err := grants.New(n.db, n.id).Register(t.Context(), &g); err != nil {
		t.Fatalf("exported grant does not verify: %v", err)
	}
	mine := callTool[agora.GrantsOutput](t, cli, "grants", nil).Mine
	if len(mine) != 1 || mine[0].ID != issued.GrantID || mine[0].Purpose != "ssh" {
		t.Fatalf("issued grants = %+v", mine)
	}
	callToolError(t, cli, "grant_new", map[string]any{"peer": grantee, "caps": []string{"ssh"}})

	callTool[agora.SuccessOutput](t, cli, "grant_revoke", map[string]any{"grant_id": issued.GrantID})
	if _, err := grants.New(n.db, n.id).Check(issued.GrantID, "tcp:10.1.2.3:22", grantee); err == nil {
		t.Fatal("a revoked grant still authorizes requests")
	}
}

func TestGrantImportStoresHeldGrant(t *testing.T) {
	n := newAdminNode(t)
	cli := n.connect(t, agora.AdminAgent)
	issuer, _, _ := newPeerKey(t)
	data, err := protojson.Marshal(&agorav1.Grant{
		Id: "held-1", Issuer: issuer, Grantee: n.id.NodeID(), Caps: []string{"http:https://example.com/api/*"},
		NotBefore: 1, NotAfter: 4102444800, Sig: []byte("issuer signature"),
	})
	if err != nil {
		t.Fatal(err)
	}
	callTool[agora.SuccessOutput](t, cli, "grant_import", map[string]any{"grant_json": string(data)})
	held := callTool[agora.GrantsOutput](t, cli, "grants", nil).Held
	if len(held) != 1 || held[0].ID != "held-1" || held[0].Issuer != issuer {
		t.Fatalf("held grants = %+v", held)
	}
	callToolError(t, cli, "grant_import", map[string]any{"grant_json": "{"})
}

func TestAgentTokensAreManagedThroughAdminTools(t *testing.T) {
	n := newAdminNode(t)
	cli := n.connect(t, agora.AdminAgent)

	added := callTool[agora.AgentAddOutput](t, cli, "agent_add", map[string]any{"name": "bob"})
	bob := connectHTTP(t, n.local.URL+"/mcp/"+added.Token, nil)
	if names := toolNames(t, bob); !slices.Contains(names, "agora_send") {
		t.Fatalf("new agent token does not reach the agent tools: %v", names)
	}
	agents := callTool[agora.AgentListOutput](t, cli, "agent_list", nil).Agents
	if !slices.Contains(agents, agora.AgentSummary{Name: "bob", TokenPrefix: added.Token[:8]}) {
		t.Fatalf("agent list = %+v", agents)
	}

	callToolError(t, cli, "agent_add", map[string]any{"name": agora.AdminAgent})
	callToolError(t, cli, "agent_rm", map[string]any{"name": agora.AdminAgent})
	callToolError(t, cli, "agent_rm", map[string]any{"name": "nobody"})
	callTool[agora.SuccessOutput](t, cli, "agent_rm", map[string]any{"name": "bob"})
	if _, ok := n.tokens.Lookup(added.Token); ok {
		t.Fatal("removed agent's token still authenticates")
	}
}
