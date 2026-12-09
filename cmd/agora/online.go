package main

// 在线控制面（docs/CONTROLPLANE.md §3–§5）：节点在线时 db 被 serve 独占锁住，
// CLI 改走 loopback MCP 调工具；离线时才直接打开 db。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/linze0721/agora/internal/config"
	agmcp "github.com/linze0721/agora/internal/mcp"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.etcd.io/bbolt"
)

const (
	cliAgent     = "cli"
	onlineProbe  = 250 * time.Millisecond
	dbProbeLimit = 200 * time.Millisecond
)

func mcpLocalAddr(cfg *config.Config) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.MCPLocalPort))
}

// cliTokenPath 是 serve 自举写入的 cli agent token 文件。
func cliTokenPath(cfg *config.Config) string {
	return filepath.Join(cfg.DataDir, "cli-token")
}

// nodeOnline 报告本机 serve 的 loopback MCP 入口是否在监听。
func nodeOnline(cfg *config.Config) bool {
	conn, err := net.DialTimeout("tcp", mcpLocalAddr(cfg), onlineProbe)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// canOpenDB 报告 db 能否读写打开（即没有 serve 持锁）。
func canOpenDB(cfgPath string) bool {
	cfg, err := config.Load(cfgPath)
	if err != nil || ensureDir(cfg.DataDir) != nil {
		return false
	}
	db, err := bbolt.Open(filepath.Join(cfg.DataDir, "agora.db"), 0o600, &bbolt.Options{Timeout: dbProbeLimit})
	if err != nil {
		return false
	}
	db.Close()
	return true
}

// onlineClient 是以 cli agent 身份连到本机 serve 的 MCP 会话。
type onlineClient struct {
	session *mcp.ClientSession
}

func dialMCP(ctx context.Context, cfg *config.Config) (*onlineClient, error) {
	raw, err := os.ReadFile(cliTokenPath(cfg))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("节点在线但缺少 %s：serve 版本过旧或尚未完成启动", cliTokenPath(cfg))
	}
	if err != nil {
		return nil, fmt.Errorf("read cli token: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return nil, fmt.Errorf("%s 为空", cliTokenPath(cfg))
	}
	transport := &mcp.StreamableClientTransport{
		Endpoint: "http://" + mcpLocalAddr(cfg) + "/mcp/" + token,
		// serve 的本机入口是无状态 handler，不推送服务端消息。
		DisableStandaloneSSE: true,
	}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "agora-cli", Version: version}, nil).Connect(ctx, transport, nil)
	if err != nil {
		return nil, fmt.Errorf("connect local MCP: %w", err)
	}
	return &onlineClient{session: session}, nil
}

// onlineSession 在本机 serve 在线时返回连到它的 MCP 会话，离线时返回 nil（调用方走 db）。
func onlineSession(ctx context.Context) (*onlineClient, error) {
	cfg, err := config.Load(configPath())
	if err != nil {
		return nil, err
	}
	if !nodeOnline(cfg) {
		return nil, nil
	}
	return dialMCP(ctx, cfg)
}

// callInto 调用工具并把结构化输出解码为 T。
func callInto[T any](ctx context.Context, oc *onlineClient, tool string, args any) (T, error) {
	var out T
	raw, err := oc.call(ctx, tool, args)
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, fmt.Errorf("decode %s: %w", tool, err)
	}
	return out, nil
}

// call 调用工具并返回其结构化输出 JSON。工具报错（IsError）转为 error。
func (oc *onlineClient) call(ctx context.Context, tool string, args any) (json.RawMessage, error) {
	if args == nil {
		args = struct{}{}
	}
	res, err := oc.session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", tool, err)
	}
	text := ""
	if len(res.Content) > 0 {
		if tc, ok := res.Content[0].(*mcp.TextContent); ok {
			text = tc.Text
		}
	}
	if res.IsError {
		return nil, fmt.Errorf("%s: %s", tool, text)
	}
	if res.StructuredContent != nil {
		out, err := json.Marshal(res.StructuredContent)
		if err != nil {
			return nil, fmt.Errorf("%s: encode structured output: %w", tool, err)
		}
		return out, nil
	}
	if !json.Valid([]byte(text)) {
		return nil, fmt.Errorf("%s: no structured output", tool)
	}
	return json.RawMessage(text), nil
}

func (oc *onlineClient) close() error { return oc.session.Close() }

// errUnknownPeer 表示目标节点不在已知 peer 中；调用方据此决定是报错还是按字面 NodeID 处理。
var errUnknownPeer = errors.New("未知节点")

// onlinePeers 经 agora_peers 列出 serve 已知的 peer。
func onlinePeers(ctx context.Context, oc *onlineClient) ([]agmcp.PeerSummary, error) {
	raw, err := oc.call(ctx, "agora_peers", nil)
	if err != nil {
		return nil, err
	}
	var out agmcp.PeersOutput
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode agora_peers: %w", err)
	}
	return out.Peers, nil
}

// resolvePeer 把 `node` 或 `node/agent` 解析为完整 NodeID 和 agent（可空），规则见 matchPeer。
func resolvePeer(ctx context.Context, oc *onlineClient, target string) (nodeID, agent string, err error) {
	peers, err := onlinePeers(ctx, oc)
	if err != nil {
		return "", "", err
	}
	return matchPeer(peers, target)
}

// matchPeer 在 peers 中解析 `node` 或 `node/agent`，在线（agora_peers）与离线（peerStore）共用。
// node 的优先级：精确 NodeID > 精确 display_name > 唯一 NodeID 前缀。
// 无匹配返回包装 errUnknownPeer 的错误，歧义返回列出候选的错误。
func matchPeer(peers []agmcp.PeerSummary, target string) (nodeID, agent string, err error) {
	node, agent, _ := strings.Cut(target, "/")
	if node == "" {
		return "", "", fmt.Errorf("目标 %q 缺少节点", target)
	}
	var byName, byPrefix []agmcp.PeerSummary
	for _, p := range peers {
		switch {
		case p.NodeID == node:
			return p.NodeID, agent, nil
		case p.DisplayName == node:
			byName = append(byName, p)
		case strings.HasPrefix(p.NodeID, node):
			byPrefix = append(byPrefix, p)
		}
	}
	candidates := byName
	if len(candidates) == 0 {
		candidates = byPrefix
	}
	switch len(candidates) {
	case 0:
		return "", "", fmt.Errorf("%w %q；用 agora peers 查看已知节点", errUnknownPeer, node)
	case 1:
		return candidates[0].NodeID, agent, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "节点 %q 有歧义，候选：", node)
	for _, p := range candidates {
		fmt.Fprintf(&b, "\n  %s %q", p.NodeID, p.DisplayName)
	}
	return "", "", errors.New(b.String())
}
