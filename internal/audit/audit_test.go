package audit_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"testing"

	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/audit"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/identity"
	"github.com/linze0721/agora/internal/store"
	"go.etcd.io/bbolt"
	"google.golang.org/protobuf/proto"
)

func newLog(t *testing.T) (*audit.Log, *identity.Identity, *store.DB) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	id, err := identity.LoadOrCreate(db, "audit test")
	if err != nil {
		t.Fatal(err)
	}
	log, err := audit.New(db, id)
	if err != nil {
		t.Fatal(err)
	}
	return log, id, db
}

func TestHeadFromGenesis(t *testing.T) {
	log, id, _ := newLog(t)
	if head, err := log.Head(); err != nil || head != nil {
		t.Fatalf("empty Head() = %v, %v; want nil, nil", head, err)
	}
	if err := log.Record(t.Context(), &contracts.AuditEvent{Action: "grant_new"}); err != nil {
		t.Fatal(err)
	}
	head, err := log.Head()
	if err != nil {
		t.Fatal(err)
	}
	if head.GetNodeId() != id.NodeID() || head.GetSeq() != 1 || !ed25519.Verify(id.Ed25519Pub(), head.GetHash(), head.GetSig()) {
		t.Fatalf("genesis head does not carry the node's signed first hash: %v", head)
	}
	signed, err := log.SignedHead()
	if err != nil || !proto.Equal(signed, head) {
		t.Fatalf("SignedHead() = %v, %v; want %v", signed, err, head)
	}
}

func TestQueryMergesGapsWithinRequestedRange(t *testing.T) {
	log, _, _ := newLog(t)
	for _, grant := range []string{"other", "other", "selected", "other", "other", "selected", "other", "other"} {
		if err := log.Record(t.Context(), &contracts.AuditEvent{GrantID: grant}); err != nil {
			t.Fatal(err)
		}
	}
	other, _, _, err := log.Query("other", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(other) != 6 || other[0].Seq != 1 || !bytes.Equal(other[0].PrevHash, make([]byte, sha256.Size)) {
		t.Fatalf("Query from zero missed genesis or its zero parent: %v", other)
	}
	records, gaps, head, err := log.Query("selected", 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 || records[0].Seq != 3 || records[1].Seq != 6 || records[0].GrantId != "selected" || records[1].GrantId != "selected" {
		t.Fatalf("Query leaked or omitted records for selected grant: %v", records)
	}
	if head.GetSeq() != 8 || !bytes.Equal(head.GetHash(), signedRecordHash(t, other[5])) {
		t.Fatalf("Query did not return the chain head at sequence 8: %v", head)
	}
	wantGaps := []*agorav1.AuditGap{
		{FromSeq: 2, ToSeq: 2, HashAtTo: signedRecordHash(t, other[1])},
		{FromSeq: 4, ToSeq: 5, HashAtTo: signedRecordHash(t, other[3])},
		{FromSeq: 7, ToSeq: 8, HashAtTo: head.Hash},
	}
	if !proto.Equal(&agorav1.AuditQueryResponse{Gaps: gaps}, &agorav1.AuditQueryResponse{Gaps: wantGaps}) {
		t.Fatalf("Query gaps = %v; want %v", gaps, wantGaps)
	}
	records, gaps, nextHead, err := log.Query("selected", 9)
	if err != nil || len(records) != 0 || len(gaps) != 0 || !proto.Equal(nextHead, head) {
		t.Fatalf("Query past head = %v, %v, %v, %v", records, gaps, nextHead, err)
	}
}

func signedRecordHash(t *testing.T, rec *agorav1.AuditRecord) []byte {
	t.Helper()
	unsigned := proto.CloneOf(rec)
	unsigned.Sig = nil
	raw, err := (proto.MarshalOptions{Deterministic: true}).Marshal(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(raw)
	return hash[:]
}

func TestOwnerAndGranteeCanDecryptAuditDetails(t *testing.T) {
	owner, ownerID, _ := newLog(t)
	grantee, granteeID, _ := newLog(t)
	thirdParty, _, _ := newLog(t)
	const secret = "only intended readers can see this detail"
	event := &contracts.AuditEvent{
		GrantID: "selected", Actor: "actor", Action: "fs_read", Target: "/target", Bytes: 41, Result: "ok",
		Detail: map[string]any{"secret": secret}, GranteePubKey: &granteeID.RSAKey().PublicKey,
		GranteeKeyID: "not-a-public-key-fingerprint",
	}
	if err := owner.Record(t.Context(), event); err != nil {
		t.Fatal(err)
	}
	records, _, _, err := owner.Query("selected", 0)
	if err != nil || len(records) != 1 {
		t.Fatalf("Query = %v, %v; want one record", records, err)
	}
	rec := records[0]
	if rec.Actor != "actor" || rec.Action != "fs_read" || rec.Target != "/target" || rec.Bytes != 41 || rec.Result != "ok" || rec.Ts == 0 {
		t.Fatalf("clear protobuf metadata was not preserved: %v", rec)
	}
	wire, err := proto.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(wire, []byte(secret)) {
		t.Fatal("plaintext detail was exposed on the wire")
	}
	if len(rec.WrappedDek) != 2 {
		t.Fatalf("have %d key wraps; want two recipients", len(rec.WrappedDek))
	}
	for _, key := range []*rsa.PublicKey{&ownerID.RSAKey().PublicKey, &granteeID.RSAKey().PublicKey} {
		der, err := x509.MarshalPKIXPublicKey(key)
		if err != nil {
			t.Fatal(err)
		}
		if len(rec.WrappedDek[fmt.Sprintf("%x", sha256.Sum256(der))]) == 0 {
			t.Fatal("missing key wrap under recipient's PKIX fingerprint")
		}
	}
	want := map[string]any{
		"grant_id": "selected", "actor": "actor", "action": "fs_read", "target": "/target",
		"bytes": json.Number("41"), "result": "ok", "ts": json.Number(fmt.Sprint(rec.Ts)),
		"detail": map[string]any{"secret": secret},
	}
	for name, log := range map[string]*audit.Log{"owner": owner, "grantee": grantee} {
		plain, err := log.DecryptFor(rec)
		if err != nil {
			t.Fatalf("%s cannot decrypt: %v", name, err)
		}
		var payload map[string]any
		decoder := json.NewDecoder(bytes.NewReader(plain))
		decoder.UseNumber()
		if err := decoder.Decode(&payload); err != nil || !reflect.DeepEqual(payload, want) {
			t.Fatalf("%s decrypted %s, %v; want %v", name, plain, err, want)
		}
	}
	if plain, err := thirdParty.DecryptFor(rec); err == nil || plain != nil {
		t.Fatal("unaddressed third party decrypted the record")
	}
}

func TestVerifyChainRejectsTamperedTailCiphertext(t *testing.T) {
	log, _, db := newLog(t)
	if err := log.VerifyChain(t.Context()); err != nil {
		t.Fatalf("empty chain did not verify: %v", err)
	}
	for _, action := range []string{"grant_new", "fs_read", "grant_revoke"} {
		if err := log.Record(t.Context(), &contracts.AuditEvent{Action: action}); err != nil {
			t.Fatal(err)
		}
	}
	if err := log.VerifyChain(t.Context()); err != nil {
		t.Fatalf("valid chain did not verify: %v", err)
	}
	// Alter the last record: there is no successor whose link hash could detect it.
	err := db.Update(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(store.BucketAudit)
		key := binary.BigEndian.AppendUint64(nil, 3)
		var rec agorav1.AuditRecord
		if err := proto.Unmarshal(bucket.Get(key), &rec); err != nil {
			return err
		}
		if len(rec.Ciphertext) == 0 {
			return fmt.Errorf("tail record does not have ciphertext")
		}
		rec.Ciphertext[len(rec.Ciphertext)-1] ^= 1
		raw, err := proto.Marshal(&rec)
		if err != nil {
			return err
		}
		return bucket.Put(key, raw)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := log.VerifyChain(t.Context()); err == nil {
		t.Fatal("chain verification accepted tampered tail ciphertext")
	}
}

func TestRecordDoesNotAppendFromMismatchedTail(t *testing.T) {
	log, _, db := newLog(t)
	for range 2 {
		if err := log.Record(t.Context(), &contracts.AuditEvent{Action: "fs_read"}); err != nil {
			t.Fatal(err)
		}
	}
	// Store the first record under the second key; the next append must not
	// rederive sequence two and replace the evidence of corruption.
	err := db.Update(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(store.BucketAudit)
		raw := bucket.Get(binary.BigEndian.AppendUint64(nil, 1))
		return bucket.Put(binary.BigEndian.AppendUint64(nil, 2), raw)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Record(t.Context(), &contracts.AuditEvent{Action: "fs_write"}); err == nil {
		t.Fatal("appended from a tail whose sequence did not match its storage key")
	}
}
