package grants

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/store"
	"go.etcd.io/bbolt"
	"google.golang.org/protobuf/proto"
)

const (
	mine = "mine"
	held = "held"
)

var grantMarshal = proto.MarshalOptions{Deterministic: true}

type grantRecord struct {
	Direction string `json:"direction"`
	Revoked   bool   `json:"revoked"`
	Grant     []byte `json:"grant"`
}

// Checker manages grants and authorizes requests on the issuer node.
// Grant validity uses Unix seconds, with an inclusive start and exclusive end.
type Checker struct {
	db *store.DB
	id contracts.Identity
}

var _ contracts.GrantChecker = (*Checker)(nil)

func New(db *store.DB, id contracts.Identity) *Checker {
	return &Checker{db: db, id: id}
}

func (c *Checker) Issue(grantee string, caps []string, ttl time.Duration, purpose string) (*agorav1.Grant, error) {
	now := time.Now()
	g := &agorav1.Grant{
		Id: newGrantID(), Issuer: c.id.NodeID(), Grantee: grantee, Caps: slices.Clone(caps),
		NotBefore: now.Unix(), NotAfter: now.Add(ttl).Unix(), Purpose: purpose,
	}
	if err := validateGrant(g); err != nil {
		return nil, fmt.Errorf("issue grant: %w", err)
	}
	unsigned, err := grantMarshal.Marshal(g)
	if err != nil {
		return nil, fmt.Errorf("sign grant: %w", err)
	}
	g.Sig = c.id.Sign(unsigned)
	if err := c.save(g, mine); err != nil {
		return nil, err
	}
	return g, nil
}

func (c *Checker) Register(ctx context.Context, g *agorav1.Grant) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if g.GetIssuer() != c.id.NodeID() {
		return errors.New("register grant: issuer is not this node")
	}
	if err := validateGrant(g); err != nil {
		return fmt.Errorf("register grant: %w", err)
	}
	unsigned := proto.CloneOf(g)
	unsigned.Sig = nil
	data, err := grantMarshal.Marshal(unsigned)
	if err != nil {
		return fmt.Errorf("verify grant: %w", err)
	}
	if !ed25519.Verify(c.id.Ed25519Pub(), data, g.Sig) {
		return errors.New("register grant: invalid signature")
	}
	return c.save(g, mine)
}

// ImportHeld stores a grant from another issuer without verifying its signature.
// The signature is verified by the issuer when the holder presents the grant.
func (c *Checker) ImportHeld(g *agorav1.Grant) error {
	if err := validateGrant(g); err != nil {
		return fmt.Errorf("import held grant: %w", err)
	}
	if g.Issuer == c.id.NodeID() {
		return errors.New("import held grant: issuer is this node")
	}
	return c.save(g, held)
}

func (c *Checker) Check(grantID, cap, grantee string) (*agorav1.Grant, error) {
	node := granteeNode(grantee)
	if node == "" {
		return nil, fmt.Errorf("check grant %q: invalid grantee %q", grantID, grantee)
	}
	var grant *agorav1.Grant
	err := c.db.View(func(tx *bbolt.Tx) error {
		r, err := readRecord(tx.Bucket(store.BucketGrants).Get([]byte(grantID)))
		if err != nil {
			return err
		}
		if r == nil || r.Direction != mine {
			return errors.New("no locally issued grant")
		}
		if r.Revoked {
			return errors.New("grant is revoked")
		}
		g, err := r.decodeGrant()
		if err != nil {
			return err
		}
		if now := time.Now().Unix(); now < g.NotBefore || now >= g.NotAfter {
			return errors.New("outside grant validity window")
		}
		if g.Grantee != grantee && g.Grantee != node {
			return errors.New("grant does not match grantee")
		}
		if !coversAny(g.Caps, cap) {
			return errors.New("grant does not cover requested capability")
		}
		grant = g
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("check grant %q: %w", grantID, err)
	}
	return grant, nil
}

func (c *Checker) Revoke(grantID string) error {
	err := c.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(store.BucketGrants)
		key := []byte(grantID)
		r, err := readRecord(b.Get(key))
		if err != nil {
			return err
		}
		if r == nil || r.Direction != mine {
			return errors.New("no locally issued grant")
		}
		if r.Revoked {
			return nil
		}
		r.Revoked = true
		return r.write(b, key)
	})
	if err != nil {
		return fmt.Errorf("revoke grant %q: %w", grantID, err)
	}
	return nil
}

func (c *Checker) ListMine() ([]*agorav1.Grant, error) { return c.list(mine) }
func (c *Checker) ListHeld() ([]*agorav1.Grant, error) { return c.list(held) }

func (c *Checker) list(direction string) ([]*agorav1.Grant, error) {
	var grants []*agorav1.Grant
	err := c.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(store.BucketGrants).ForEach(func(key, data []byte) error {
			r, err := readRecord(data)
			if err != nil {
				return fmt.Errorf("grant %q: %w", key, err)
			}
			if r == nil || r.Direction != direction {
				return nil
			}
			g, err := r.decodeGrant()
			if err != nil {
				return fmt.Errorf("grant %q: %w", key, err)
			}
			grants = append(grants, g)
			return nil
		})
	})
	if err != nil {
		return nil, fmt.Errorf("list %s grants: %w", direction, err)
	}
	return grants, nil
}

func (c *Checker) save(g *agorav1.Grant, direction string) error {
	data, err := grantMarshal.Marshal(g)
	if err != nil {
		return fmt.Errorf("encode grant %q: %w", g.Id, err)
	}
	err = c.db.Update(func(tx *bbolt.Tx) error {
		if direction == mine && time.Now().Unix() >= g.NotAfter {
			return errors.New("grant is expired")
		}
		b := tx.Bucket(store.BucketGrants)
		key := []byte(g.Id)
		r, err := readRecord(b.Get(key))
		if err != nil {
			return err
		}
		if r != nil {
			if r.Revoked {
				return errors.New("grant is revoked")
			}
			if r.Direction == direction && bytes.Equal(r.Grant, data) {
				return nil
			}
			return errors.New("grant ID already exists")
		}
		return (&grantRecord{Direction: direction, Grant: data}).write(b, key)
	})
	if err != nil {
		return fmt.Errorf("store grant %q: %w", g.Id, err)
	}
	return nil
}

func readRecord(data []byte) (*grantRecord, error) {
	if data == nil {
		return nil, nil
	}
	var r grantRecord
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("decode grant record: %w", err)
	}
	return &r, nil
}

func (r *grantRecord) write(b *bbolt.Bucket, key []byte) error {
	data, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("encode grant record: %w", err)
	}
	return b.Put(key, data)
}

func (r *grantRecord) decodeGrant() (*agorav1.Grant, error) {
	g := new(agorav1.Grant)
	if err := proto.Unmarshal(r.Grant, g); err != nil {
		return nil, fmt.Errorf("decode grant: %w", err)
	}
	return g, nil
}

func validateGrant(g *agorav1.Grant) error {
	if g.GetId() == "" || g.Issuer == "" || granteeNode(g.Grantee) == "" {
		return errors.New("invalid grant ID, issuer, or grantee")
	}
	if g.NotBefore >= g.NotAfter {
		return errors.New("grant validity window is empty")
	}
	if len(g.Caps) == 0 {
		return errors.New("grant must contain at least one capability")
	}
	for _, cap := range g.Caps {
		if _, err := parse(cap, false); err != nil {
			return err
		}
	}
	return nil
}

func granteeNode(grantee string) string {
	node, agent, scoped := strings.Cut(grantee, "/")
	if scoped && (agent == "" || strings.Contains(agent, "/")) {
		return ""
	}
	return node
}

func newGrantID() string {
	var u [16]byte
	rand.Read(u[:])
	u[6] = u[6]&0x0f | 0x40
	u[8] = u[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[:4], u[4:6], u[6:8], u[8:10], u[10:])
}
