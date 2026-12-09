package identity

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestLoadOrCreateFilePersistsAcrossLoads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data", "identity.json")
	id1, err := LoadOrCreateFile(path, "alice")
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("identity file mode = %o, want 600", perm)
	}
	msg := []byte("hello")
	sig := id1.Sign(msg)

	id2, err := LoadOrCreateFile(path, "")
	if err != nil {
		t.Fatal(err)
	}
	if id2.NodeID() != id1.NodeID() || !bytes.Equal(id2.CertHash(), id1.CertHash()) || id2.DisplayName() != "alice" {
		t.Fatalf("reload changed identity: %q/%q name=%q", id1.NodeID(), id2.NodeID(), id2.DisplayName())
	}
	if !ed25519.Verify(id2.Ed25519Pub(), msg, sig) {
		t.Fatal("signature from first load does not verify under reloaded key")
	}

	if _, err := LoadOrCreateFile(path, "bob"); err != nil {
		t.Fatal(err)
	}
	ro, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if ro.DisplayName() != "bob" || ro.NodeID() != id1.NodeID() {
		t.Fatalf("after rename via load: name=%q id=%q", ro.DisplayName(), ro.NodeID())
	}
	if err := ro.UpdateDisplayName("carol"); err != nil {
		t.Fatal(err)
	}
	id3, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if id3.DisplayName() != "carol" || id3.NodeID() != id1.NodeID() {
		t.Fatalf("after UpdateDisplayName: name=%q id=%q", id3.DisplayName(), id3.NodeID())
	}
	if leftovers, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".identity-*")); len(leftovers) != 0 {
		t.Fatalf("temporary files left behind: %v", leftovers)
	}
}

func TestLoadFileDoesNotCreate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.json")
	if _, err := LoadFile(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("LoadFile on missing file: %v, want fs.ErrNotExist", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("LoadFile must not create the identity file")
	}
}

func TestLoadFileRejectsUnknownVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.json")
	if err := os.WriteFile(path, []byte(`{"version":2,"seed":"","rsa_key":"","cert":"","name":""}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateFile(path, ""); err == nil {
		t.Fatal("unknown version must be rejected, not overwritten")
	}
}

// 并发首启只能有一份身份落盘，所有进程拿到的都是它。
func TestLoadOrCreateFileConcurrentCreateAgrees(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.json")
	ids := make([]*Identity, 4)
	var wg sync.WaitGroup
	for i := range ids {
		wg.Go(func() {
			id, err := LoadOrCreateFile(path, "")
			if err != nil {
				t.Error(err)
				return
			}
			ids[i] = id
		})
	}
	wg.Wait()
	if t.Failed() {
		return
	}
	disk, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if id.NodeID() != disk.NodeID() {
			t.Fatalf("concurrent creator got %q, disk has %q", id.NodeID(), disk.NodeID())
		}
	}
}

func TestExportToFileMigratesDBIdentity(t *testing.T) {
	dir := t.TempDir()
	db := openDB(t, filepath.Join(dir, "agora.db"))
	defer db.Close()
	legacy, err := LoadOrCreate(db, "legacy")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "identity.json")
	if err := legacy.ExportToFile(path); err != nil {
		t.Fatal(err)
	}
	migrated, err := LoadOrCreateFile(path, "")
	if err != nil {
		t.Fatal(err)
	}
	if migrated.NodeID() != legacy.NodeID() || !bytes.Equal(migrated.CertHash(), legacy.CertHash()) || migrated.DisplayName() != "legacy" {
		t.Fatalf("migrated identity differs: %q/%q name=%q", legacy.NodeID(), migrated.NodeID(), migrated.DisplayName())
	}
	if !migrated.RSAKey().Equal(legacy.RSAKey()) {
		t.Fatal("migrated RSA key differs")
	}
	msg := []byte("migrate")
	if !ed25519.Verify(legacy.Ed25519Pub(), msg, migrated.Sign(msg)) {
		t.Fatal("migrated signing key differs")
	}

	other, err := LoadOrCreateFile(filepath.Join(dir, "other.json"), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := other.ExportToFile(path); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("export over existing identity: %v, want fs.ErrExist", err)
	}
	kept, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if kept.NodeID() != legacy.NodeID() {
		t.Fatal("export must not overwrite an existing identity file")
	}
}
