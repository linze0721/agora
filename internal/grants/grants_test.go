package grants_test

import (
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/grants"
	"github.com/linze0721/agora/internal/identity"
	"github.com/linze0721/agora/internal/store"
	"google.golang.org/protobuf/proto"
)

func newChecker(t *testing.T) (*store.DB, contracts.Identity, *grants.Checker) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "agora.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	id, err := identity.LoadOrCreate(db, "issuer")
	if err != nil {
		t.Fatal(err)
	}
	return db, id, grants.New(db, id)
}

func TestGrantIssuedToNodeCoversItsAgentsUntilRevoked(t *testing.T) {
	db, id, c := newChecker(t)
	grant, err := c.Issue("node", []string{"tcp:192.0.2.0/24:443", "agent:node:worker"}, time.Hour, "maintenance")
	if err != nil {
		t.Fatal(err)
	}
	checks := []struct {
		grantee, cap string
		allowed      bool
	}{
		{"node", "tcp:192.0.2.1:443", true},
		{"node/worker", "tcp:192.0.2.1:443", true},
		{"node/other", "agent:node:worker", true},
		{"node/", "tcp:192.0.2.1:443", false},
		{"node/worker/extra", "tcp:192.0.2.1:443", false},
		{"node2/worker", "tcp:192.0.2.1:443", false},
		{"node/worker", "tcp:192.0.2.1:80", false},
	}
	for _, tt := range checks {
		got, err := c.Check(grant.Id, tt.cap, tt.grantee)
		if tt.allowed {
			if err != nil || got.GetPurpose() != "maintenance" {
				t.Errorf("Check(%q, %q) = %v, %v; want the maintenance grant", tt.cap, tt.grantee, got, err)
			}
		} else if err == nil {
			t.Errorf("Check(%q, %q) approved the request", tt.cap, tt.grantee)
		}
	}
	if err := c.Revoke(grant.Id); err != nil {
		t.Fatal(err)
	}
	if _, err := grants.New(db, id).Check(grant.Id, "tcp:192.0.2.1:443", "node/worker"); err == nil {
		t.Fatal("Check approved a revoked grant")
	}
}

func TestGrantIssuedToAgentExpiresWithoutDelegating(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, _, c := newChecker(t)
		grant, err := c.Issue("node/worker", []string{"fs:read:/data/**"}, time.Minute, "")
		if err != nil {
			t.Fatal(err)
		}
		cap := "fs:read:/data/a/file"
		if _, err := c.Check(grant.Id, cap, "node/worker"); err != nil {
			t.Fatalf("Check denied the exact grantee: %v", err)
		}
		for _, grantee := range []string{"node", "node/other"} {
			if _, err := c.Check(grant.Id, cap, grantee); err == nil {
				t.Errorf("Check approved agent grant for %q", grantee)
			}
		}
		time.Sleep(time.Minute)
		if _, err := c.Check(grant.Id, cap, "node/worker"); err == nil {
			t.Fatal("Check approved grant at its expiry")
		}
		if err := c.Register(t.Context(), grant); err == nil {
			t.Fatal("Register accepted an expired grant")
		}
	})
}

func TestRegisterVerifiesGrantAndCannotRestoreRevokedGrant(t *testing.T) {
	_, id, c := newChecker(t)
	now := time.Now().Unix()
	grant := signedGrant(t, id, &agorav1.Grant{
		Id: "external-file", Issuer: id.NodeID(), Grantee: "node",
		Caps: []string{"agent:node:worker"}, NotBefore: now, NotAfter: now + 600,
	})
	wrongIssuer := proto.CloneOf(grant)
	wrongIssuer.Issuer, wrongIssuer.Sig = "foreign-node", nil
	if err := c.Register(t.Context(), signedGrant(t, id, wrongIssuer)); err == nil {
		t.Fatal("Register accepted a foreign issuer even though signed with the local key")
	}
	forged := proto.CloneOf(grant)
	forged.Grantee = "intruder"
	if err := c.Register(t.Context(), forged); err == nil {
		t.Fatal("Register accepted a grant modified after signing")
	}
	if _, err := c.Check(grant.Id, "agent:node:worker", "intruder"); err == nil {
		t.Fatal("the forged grant could be used after Register rejected it")
	}
	if err := c.Register(t.Context(), grant); err != nil {
		t.Fatalf("Register rejected a correctly signed grant: %v", err)
	}
	if _, err := c.Check(grant.Id, "agent:node:worker", "node"); err != nil {
		t.Fatalf("the correctly registered grant could not be used: %v", err)
	}
	if err := c.Revoke(grant.Id); err != nil {
		t.Fatal(err)
	}
	if err := c.Register(t.Context(), grant); err == nil {
		t.Fatal("Register accepted a replay of the revoked grant")
	}
	if _, err := c.Check(grant.Id, "agent:node:worker", "node"); err == nil {
		t.Fatal("the revoked grant could be used after replay")
	}
}

func TestCheckRejectsGrantBeforeItsStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, id, c := newChecker(t)
		now := time.Now().Unix()
		const cap = "agent:node:worker"
		grant := signedGrant(t, id, &agorav1.Grant{
			Id: "scheduled", Issuer: id.NodeID(), Grantee: "node",
			Caps: []string{cap}, NotBefore: now + 60, NotAfter: now + 120,
		})
		if err := c.Register(t.Context(), grant); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Check(grant.Id, cap, "node"); err == nil {
			t.Fatal("Check approved a grant before its start")
		}
		time.Sleep(time.Minute)
		if _, err := c.Check(grant.Id, cap, "node"); err != nil {
			t.Fatalf("Check denied a grant at its start: %v", err)
		}
	})
}

func TestHeldGrantsCanBePresentedButCannotAuthorizeLocally(t *testing.T) {
	_, id, c := newChecker(t)
	_, _, issuer := newChecker(t)
	const cap = "agent:node:worker"
	held, err := issuer.Issue(id.NodeID(), []string{cap}, time.Hour, "held grant")
	if err != nil {
		t.Fatal(err)
	}
	mine, err := c.Issue("node", []string{cap}, time.Hour, "issued grant")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Register(t.Context(), held); err == nil {
		t.Fatal("Register accepted a grant from another issuer")
	}
	if err := c.ImportHeld(held); err != nil {
		t.Fatalf("ImportHeld rejected a foreign grant: %v", err)
	}
	if _, err := c.Check(held.Id, cap, id.NodeID()); err == nil {
		t.Fatal("Check authorized a locally held grant")
	}
	gotHeld, err := c.ListHeld()
	if err != nil || len(gotHeld) != 1 || !proto.Equal(gotHeld[0], held) {
		t.Fatalf("ListHeld = %v, %v; want only the original foreign grant", gotHeld, err)
	}
	gotMine, err := c.ListMine()
	if err != nil || len(gotMine) != 1 || !proto.Equal(gotMine[0], mine) {
		t.Fatalf("ListMine = %v, %v; want only the locally issued grant", gotMine, err)
	}
	if err := issuer.Register(t.Context(), gotHeld[0]); err != nil {
		t.Fatalf("the holder could not present the grant to its issuer: %v", err)
	}
}

func signedGrant(t *testing.T, id contracts.Identity, g *agorav1.Grant) *agorav1.Grant {
	t.Helper()
	unsigned, err := (proto.MarshalOptions{Deterministic: true}).Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	g.Sig = id.Sign(unsigned)
	return g
}
