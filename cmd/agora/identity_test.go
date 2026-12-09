package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/linze0721/agora/internal/config"
	"github.com/linze0721/agora/internal/identity"
	"github.com/linze0721/agora/internal/store"
)

// 升级前只有 db 身份的节点，升级后 serve 必须沿用同一 NodeID，CLI 不开 db 也能读到它。
func TestServeMigratesDBIdentityToFile(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	cfg := &config.Config{DisplayName: "renamed", DataDir: filepath.Join(dir, "data")}
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(filepath.Join(cfg.DataDir, "agora.db"))
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := identity.LoadOrCreate(db, "legacy")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	n, err := loadNode(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer n.db.Close()
	if n.id.NodeID() != legacy.NodeID() || n.id.DisplayName() != "renamed" {
		t.Fatalf("serve identity = %q name=%q, want migrated %q", n.id.NodeID(), n.id.DisplayName(), legacy.NodeID())
	}

	// db 仍被持锁：CLI 只读文件。
	id, gotCfg, err := loadCLIIdentity(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if id.NodeID() != legacy.NodeID() || id.DisplayName() != "renamed" || gotCfg.DataDir != cfg.DataDir {
		t.Fatalf("cli identity = %q name=%q data_dir=%q", id.NodeID(), id.DisplayName(), gotCfg.DataDir)
	}
}

func TestLoadCLIIdentityWithoutIdentityFile(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := (&config.Config{DataDir: dir}).Save(cfgPath); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadCLIIdentity(cfgPath); err == nil {
		t.Fatal("missing identity file must be an error")
	}
	if _, err := os.Stat(filepath.Join(dir, "identity.json")); !os.IsNotExist(err) {
		t.Fatal("loadCLIIdentity must not create an identity")
	}
}
