// Package config 节点配置加载（~/.agora/config.yaml）。
package config

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

type Config struct {
	DisplayName   string   `yaml:"display_name"`
	RPCPort       int      `yaml:"rpc_port"`        // QUIC+降级TCP 同端口
	MCPLocalPort  int      `yaml:"mcp_local_port"`  // 127.0.0.1 agent 入口
	MCPRemotePort int      `yaml:"mcp_remote_port"` // bridge TLS 入口
	RetentionDays int      `yaml:"retention_days"`
	Seeds         []string `yaml:"seeds"`
	Topics        []string `yaml:"topics"`
	DataDir       string   `yaml:"data_dir"` // 默认 ~/.agora
}

func Default() *Config {
	home, _ := os.UserHomeDir()
	return &Config{
		DisplayName:   "anon",
		RPCPort:       7400,
		MCPLocalPort:  7410,
		MCPRemotePort: 7411,
		RetentionDays: 7,
		Topics:        []string{"general"},
		DataDir:       filepath.Join(home, ".agora"),
	}
}

// Load 读 yaml；文件不存在返回 Default。
func Load(path string) (*Config, error) {
	cfg := Default()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return cfg, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if cfg.DataDir == "" {
		cfg.DataDir = Default().DataDir
	}
	return cfg, nil
}

func (c *Config) Save(path string) error {
	data, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}
