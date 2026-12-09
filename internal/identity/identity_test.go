package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/store"
)

func openDB(t *testing.T, path string) *store.DB {
	t.Helper()
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func TestNodeIDFromPubVector(t *testing.T) {
	pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
	for i := range pub {
		pub[i] = byte(i)
	}
	// python: base64.b32encode(hashlib.sha256(bytes(range(32))).digest()).decode().lower()[:32]
	if got, want := NodeIDFromPub(pub), "mmg42klgyqzwneiskrelxms3j72bfje4"; got != want {
		t.Fatalf("NodeIDFromPub = %q, want %q", got, want)
	}
}

func TestLoadOrCreatePersistsAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agora.db")
	db := openDB(t, path)
	id1, err := LoadOrCreate(db, "alice")
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("hello")
	sig := id1.Sign(msg)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	db = openDB(t, path)
	defer db.Close()
	id2, err := LoadOrCreate(db, "")
	if err != nil {
		t.Fatal(err)
	}
	if id2.NodeID() != id1.NodeID() || len(id2.NodeID()) != 32 {
		t.Fatalf("node id changed: %q -> %q", id1.NodeID(), id2.NodeID())
	}
	if id2.NodeID() != NodeIDFromPub(id2.Ed25519Pub()) {
		t.Fatal("node id not derived from ed25519 pub")
	}
	if !bytes.Equal(id2.CertHash(), id1.CertHash()) {
		t.Fatal("cert hash changed across reload")
	}
	if id2.DisplayName() != "alice" {
		t.Fatalf("display name = %q, want alice", id2.DisplayName())
	}
	if !ed25519.Verify(id2.Ed25519Pub(), msg, sig) {
		t.Fatal("signature from first load does not verify under reloaded key")
	}

	if err := id2.UpdateDisplayName("alice2"); err != nil {
		t.Fatal(err)
	}
	id3, err := LoadOrCreate(db, "")
	if err != nil {
		t.Fatal(err)
	}
	if id3.DisplayName() != "alice2" || id3.NodeID() != id1.NodeID() {
		t.Fatalf("after rename: name=%q id=%q", id3.DisplayName(), id3.NodeID())
	}
}

func TestCertificateShape(t *testing.T) {
	db := openDB(t, filepath.Join(t.TempDir(), "agora.db"))
	defer db.Close()
	id, err := LoadOrCreate(db, "")
	if err != nil {
		t.Fatal(err)
	}
	cfg := id.TLSConfig("agora/rpc", "agora/tun")
	if got := cfg.NextProtos; len(got) != 2 || got[0] != "agora/rpc" || got[1] != "agora/tun" {
		t.Fatalf("NextProtos = %v", got)
	}
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion = %x", cfg.MinVersion)
	}
	c := cfg.Certificates[0]
	key, ok := c.PrivateKey.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() != 3072 {
		t.Fatalf("private key %T, want *rsa.PrivateKey 3072", c.PrivateKey)
	}
	sum := sha256.Sum256(c.Certificate[0])
	if !bytes.Equal(sum[:], id.CertHash()) {
		t.Fatal("CertHash != sha256(der)")
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.DNSNames)+len(leaf.IPAddresses)+len(leaf.URIs)+len(leaf.EmailAddresses) != 0 {
		t.Fatal("certificate must carry no SAN")
	}
	if life := leaf.NotAfter.Sub(leaf.NotBefore); life < 10*365*24*time.Hour {
		t.Fatalf("validity %v < 10y", life)
	}
	if leaf.KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment {
		t.Fatalf("KeyUsage = %v", leaf.KeyUsage)
	}
	if len(leaf.ExtKeyUsage) != 2 {
		t.Fatalf("ExtKeyUsage = %v", leaf.ExtKeyUsage)
	}
	if !leaf.PublicKey.(*rsa.PublicKey).Equal(&key.PublicKey) {
		t.Fatal("cert public key does not match private key")
	}
}

// 两个身份用 TLSConfig + VerifyPeerCert 完成 mTLS 握手，且双方都能 pin 住对端证书。
func TestMutualTLSWithPinning(t *testing.T) {
	dir := t.TempDir()
	dbA, dbB := openDB(t, filepath.Join(dir, "a.db")), openDB(t, filepath.Join(dir, "b.db"))
	defer dbA.Close()
	defer dbB.Close()
	a, err := LoadOrCreate(dbA, "a")
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadOrCreate(dbB, "b")
	if err != nil {
		t.Fatal(err)
	}
	psA, psB := NewPeerStore(dbA), NewPeerStore(dbB)
	if err := psA.Put(&contracts.PeerRecord{NodeID: b.NodeID(), Ed25519Pub: b.Ed25519Pub(), CertHash: b.CertHash(), Trusted: true}); err != nil {
		t.Fatal(err)
	}
	if err := psB.Put(&contracts.PeerRecord{NodeID: a.NodeID(), Ed25519Pub: a.Ed25519Pub(), CertHash: a.CertHash(), Trusted: true}); err != nil {
		t.Fatal(err)
	}
	pin := func(ps contracts.PeerStore, nodeID string) func([][]byte, [][]*x509.Certificate) error {
		return func(raw [][]byte, _ [][]*x509.Certificate) error {
			sum := sha256.Sum256(raw[0])
			return VerifyPeerCert(ps, nodeID, sum[:])
		}
	}

	srvCfg := b.TLSConfig("agora/rpc")
	srvCfg.VerifyPeerCertificate = pin(psB, a.NodeID())
	cliCfg := a.TLSConfig("agora/rpc")
	cliCfg.InsecureSkipVerify = true
	cliCfg.VerifyPeerCertificate = pin(psA, b.NodeID())

	c1, c2 := net.Pipe()
	srv, cli := tls.Server(c1, srvCfg), tls.Client(c2, cliCfg)
	errc := make(chan error, 1)
	go func() { errc <- srv.Handshake() }()
	if err := cli.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-errc; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	if p := cli.ConnectionState().NegotiatedProtocol; p != "agora/rpc" {
		t.Fatalf("negotiated %q", p)
	}
	cli.Close()
	srv.Close()
}

func TestPeerStoreCRUD(t *testing.T) {
	db := openDB(t, filepath.Join(t.TempDir(), "agora.db"))
	defer db.Close()
	ps := NewPeerStore(db)

	if _, err := ps.Get("nope"); !errors.Is(err, ErrPeerNotFound) {
		t.Fatalf("Get unknown: %v", err)
	}
	pub, _, _ := ed25519.GenerateKey(nil)
	bob := NodeIDFromPub(pub)
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	rec := &contracts.PeerRecord{
		NodeID: bob, DisplayName: "bob", Ed25519Pub: pub,
		CertHash: bytes.Repeat([]byte{7}, 32), Addrs: []string{"10.0.0.2:7443"},
		Trusted: true, TrustedAt: at,
	}
	if err := ps.Put(rec); err != nil {
		t.Fatal(err)
	}
	// pending 记录（如 mDNS 刚发现）可以没有公钥；'0' 不在 base32 字母表内且排在最前。
	if err := ps.Put(&contracts.PeerRecord{NodeID: "0pending"}); err != nil {
		t.Fatal(err)
	}
	got, err := ps.Get(bob)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Ed25519Pub.Equal(pub) || !bytes.Equal(got.CertHash, rec.CertHash) || got.DisplayName != "bob" ||
		len(got.Addrs) != 1 || got.Addrs[0] != "10.0.0.2:7443" || !got.Trusted || !got.TrustedAt.Equal(at) {
		t.Fatalf("round trip mismatch: %+v", got)
	}

	list, err := ps.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].NodeID != "0pending" || list[1].NodeID != bob {
		t.Fatalf("List = %+v", list)
	}

	got.Addrs = []string{"10.0.0.3:7443"}
	if err := ps.Put(got); err != nil {
		t.Fatal(err)
	}
	if got, _ := ps.Get(bob); got.Addrs[0] != "10.0.0.3:7443" {
		t.Fatalf("update lost: %v", got.Addrs)
	}

	if err := ps.Revoke(bob); err != nil {
		t.Fatal(err)
	}
	if got, _ := ps.Get(bob); !got.Revoked || got.Trusted {
		t.Fatalf("after revoke: %+v", got)
	}
	if err := ps.Revoke("zzzz"); !errors.Is(err, ErrPeerNotFound) {
		t.Fatalf("Revoke unknown: %v", err)
	}
	if err := ps.Put(&contracts.PeerRecord{}); err == nil {
		t.Fatal("Put with empty NodeID succeeded")
	}
}

// sync 等下游直接用受信记录的 Ed25519Pub 验签，所以受信记录的公钥必须存在且与 NodeID 对应。
func TestPeerStoreRejectsTrustedWithoutMatchingPub(t *testing.T) {
	db := openDB(t, filepath.Join(t.TempDir(), "agora.db"))
	defer db.Close()
	ps := NewPeerStore(db)
	pub, _, _ := ed25519.GenerateKey(nil)
	other, _, _ := ed25519.GenerateKey(nil)
	id := NodeIDFromPub(pub)
	for name, rec := range map[string]*contracts.PeerRecord{
		"no pub":    {NodeID: id, Trusted: true},
		"short pub": {NodeID: id, Ed25519Pub: pub[:31], Trusted: true},
		"other pub": {NodeID: id, Ed25519Pub: other, Trusted: true},
		"forged id": {NodeID: "forgedforgedforgedforgedforgedfo", Ed25519Pub: pub, Trusted: true},
	} {
		if err := ps.Put(rec); err == nil {
			t.Errorf("%s: trusted record accepted", name)
		}
	}
	if _, err := ps.Get(id); !errors.Is(err, ErrPeerNotFound) {
		t.Fatalf("rejected record was stored: %v", err)
	}
}

// 自报显示名只改名字，信任、吊销、pin、地址都保持不变。
func TestPeerStoreSetDisplayNameKeepsTrustState(t *testing.T) {
	db := openDB(t, filepath.Join(t.TempDir(), "agora.db"))
	defer db.Close()
	ps := NewPeerStore(db)
	pub, _, _ := ed25519.GenerateKey(nil)
	id := NodeIDFromPub(pub)
	want := contracts.PeerRecord{NodeID: id, Ed25519Pub: pub, CertHash: []byte{1, 2}, Addrs: []string{"10.0.0.1:7400"}, Trusted: true}
	if err := ps.Put(&want); err != nil {
		t.Fatal(err)
	}
	if err := ps.SetDisplayName(id, "alpha"); err != nil {
		t.Fatal(err)
	}
	if err := ps.SetDisplayName(id, "bad\x00name"); err == nil {
		t.Error("control characters must be refused")
	}
	got, err := ps.Get(id)
	want.DisplayName = "alpha"
	if err != nil || got.DisplayName != want.DisplayName || !got.Trusted || got.Revoked || !bytes.Equal(got.CertHash, want.CertHash) || len(got.Addrs) != 1 {
		t.Fatalf("got %+v, want %+v: %v", got, want, err)
	}
	if err := ps.SetDisplayName("unknownunknownunknownunknownunkn", "x"); !errors.Is(err, ErrPeerNotFound) {
		t.Fatalf("unknown peer: %v", err)
	}
}

func TestVerifyPeerCert(t *testing.T) {
	db := openDB(t, filepath.Join(t.TempDir(), "agora.db"))
	defer db.Close()
	ps := NewPeerStore(db)
	hash := bytes.Repeat([]byte{1}, 32)
	trusted := func() *contracts.PeerRecord {
		pub, _, _ := ed25519.GenerateKey(nil)
		return &contracts.PeerRecord{NodeID: NodeIDFromPub(pub), Ed25519Pub: pub, CertHash: hash, Trusted: true}
	}
	good, revoked := trusted(), trusted()
	for _, r := range []*contracts.PeerRecord{good, revoked, {NodeID: "pending", CertHash: hash}} {
		if err := ps.Put(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := ps.Revoke(revoked.NodeID); err != nil {
		t.Fatal(err)
	}
	other := bytes.Repeat([]byte{2}, 32)

	cases := []struct {
		node string
		hash []byte
		want error
	}{
		{good.NodeID, hash, nil},
		{good.NodeID, other, ErrCertMismatch},
		{good.NodeID, nil, ErrCertMismatch},
		{"unknown", hash, ErrUntrusted},
		{"pending", hash, ErrUntrusted},
		{revoked.NodeID, hash, ErrUntrusted},
	}
	verify := Verifier(ps)
	for _, c := range cases {
		err := verify(c.node, c.hash)
		if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("verify(%s): %v, want %v", c.node, err, c.want)
		}
	}
	if errors.Is(ErrCertMismatch, ErrUntrusted) || errors.Is(ErrUntrusted, ErrCertMismatch) {
		t.Fatal("ErrCertMismatch and ErrUntrusted must be distinct")
	}
}

func TestInviteMACVector(t *testing.T) {
	// python: hmac.new(b"ABCD2345", b"mmg42klgyqzwneiskrelxms3j72bfje4|" + b"\xaa"*32, hashlib.sha256).hexdigest()
	want := "c4c5a01900262d2a4a8583f3cf790e80a954ae0a61f007a2f54330ba68edb041"
	if got := hex.EncodeToString(InviteMAC("abcd2345", "mmg42klgyqzwneiskrelxms3j72bfje4", bytes.Repeat([]byte{0xaa}, 32))); got != want {
		t.Fatalf("InviteMAC = %s, want %s", got, want)
	}
}
