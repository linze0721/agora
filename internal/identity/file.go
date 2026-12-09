package identity

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// identityFileVersion 是身份文件格式版本；格式变化时递增并在 decode 中兼容旧版。
const identityFileVersion = 1

// identityFile 是身份文件的 JSON 形式（CONTROLPLANE §1）。[]byte 字段由 encoding/json 编为标准 base64。
type identityFile struct {
	Version int    `json:"version"`
	Seed    []byte `json:"seed"`    // ed25519 seed
	RSAKey  []byte `json:"rsa_key"` // PKCS#8 DER
	Cert    []byte `json:"cert"`    // x509 DER
	Name    string `json:"name"`
}

// LoadFile 只读加载身份文件，不创建也不改写。文件不存在时返回的错误满足 errors.Is(err, fs.ErrNotExist)。
// 返回的身份 UpdateDisplayName 写回该文件。
func LoadFile(path string) (*Identity, error) {
	s, err := readIdentityFile(path)
	if err != nil {
		return nil, err
	}
	return fileIdentity(path, s)
}

// LoadOrCreateFile 从身份文件加载身份；不存在则生成并原子写入（0600）。文件无锁，任何进程随时可读。
// displayName 非空且与已存值不同时覆盖并持久化；为空则沿用已存值。
// 并发创建时只有一个进程的身份落盘，其余进程读回落盘的那份。
func LoadOrCreateFile(path, displayName string) (*Identity, error) {
	s, err := readIdentityFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		if s, err = generate(); err != nil {
			return nil, fmt.Errorf("create identity: %w", err)
		}
		s.name = displayName
		if err = writeIdentityFile(path, s, false); errors.Is(err, fs.ErrExist) {
			s, err = readIdentityFile(path)
		} else if err != nil {
			err = fmt.Errorf("create identity: %w", err)
		}
	}
	if err != nil {
		return nil, err
	}
	if displayName != "" && displayName != s.name {
		s.name = displayName
		if err := writeIdentityFile(path, s, true); err != nil {
			return nil, fmt.Errorf("update display name: %w", err)
		}
	}
	return fileIdentity(path, s)
}

// ExportToFile 把身份原子写到 path（0600），供从 db 迁移。path 已存在时不覆盖，返回满足
// errors.Is(err, fs.ErrExist) 的错误，避免覆盖掉另一份私钥。
func (id *Identity) ExportToFile(path string) error {
	id.mu.RLock()
	s := id.keys
	id.mu.RUnlock()
	if err := writeIdentityFile(path, s, false); err != nil {
		return fmt.Errorf("export identity: %w", err)
	}
	return nil
}

func fileIdentity(path string, s stored) (*Identity, error) {
	id, err := s.identity(func(s stored) error { return writeIdentityFile(path, s, true) })
	if err != nil {
		return nil, fmt.Errorf("load identity %s: %w", path, err)
	}
	return id, nil
}

func readIdentityFile(path string) (stored, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return stored{}, fmt.Errorf("read identity: %w", err)
	}
	var f identityFile
	if err := json.Unmarshal(data, &f); err != nil {
		return stored{}, fmt.Errorf("parse identity %s: %w", path, err)
	}
	if f.Version != identityFileVersion {
		return stored{}, fmt.Errorf("identity %s: unsupported version %d", path, f.Version)
	}
	return stored{seed: f.Seed, rsaKey: f.RSAKey, cert: f.Cert, name: f.Name}, nil
}

// writeIdentityFile 先写同目录临时文件再发布，读者永远看不到半截文件。
// replace 为 false 时用 link 发布：目标已存在则失败（fs.ErrExist），不会覆盖。
func writeIdentityFile(path string, s stored, replace bool) error {
	data, err := json.Marshal(identityFile{Version: identityFileVersion, Seed: s.seed, RSAKey: s.rsaKey, Cert: s.cert, Name: s.name})
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".identity-*") // CreateTemp 以 0600 创建
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if replace {
		return os.Rename(file.Name(), path)
	}
	return os.Link(file.Name(), path)
}
