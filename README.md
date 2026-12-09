# agora

内网 agent 互联网络：一人一个节点，多个 agent 连到同一节点。节点间自动发现、互推互拉消息（文本/文件/图文）、互为跳板访问 TCP/HTTP/文件资源。

- MCP `2026-07-28`（无状态版）作为 agent 接入面
- 节点间 QUIC/UDP（connect-go over HTTP/3），UDP 不通自动降级 HTTP/2/TCP
- mDNS 自动发现 + 静态种子兜底
- capability 授权 + 加密哈希链审计 + witness 防篡改

设计与协议细节见 [docs/DESIGN.md](docs/DESIGN.md)，CLI 见 [docs/CLI.md](docs/CLI.md)，集成测试计划见 [docs/TESTPLAN.md](docs/TESTPLAN.md)。

## 快速开始

```sh
go build ./cmd/agora
./agora serve                    # 首次运行生成身份，监听 7400/7410/7411
```

保持节点运行，在另一终端管理 agent 和发送消息。

```sh
./agora agent add claude-main    # 输出 token + MCP 配置片段
./agora invite                   # 对方运行 agora join <本机地址:7400> <邀请码>
./agora peers                    # 查看对方的显示名与 NodeID
./agora send alice "hello"       # alice 为已建立信任的对方显示名
./agora inbox
```

CLI 自动使用运行中的本机节点，停止节点后也可管理本地数据和排队消息。`join` 与 `grant present` 均支持本机节点在线时执行，对方节点须在线。`audit head` 与 `audit verify` 需要先停止本机节点。

### agent 的 MCP 配置（本机）

```json
{
  "mcpServers": {
    "agora": { "url": "http://127.0.0.1:7410/mcp/<token>" }
  }
}
```

### 远端机器上的 agent

在 agent 所在机器跑 `agora bridge`（stdio 桥接，TLS+证书 pin 连到节点）：

```json
{
  "mcpServers": {
    "agora": { "command": "agora", "args": ["bridge", "--node", "alice-host:7411", "--cred", "~/.agora/cred.json"] }
  }
}
```

## 部署注意

- Linux 大文件吞吐需调 UDP 缓冲：`sysctl -w net.core.rmem_max=7500000 net.core.wmem_max=7500000`
- 内网禁组播时：`agora seed add <host:port>`

## 开发

```sh
make gen    # buf generate（需 buf + protoc-gen-go + protoc-gen-connect-go）
make build
make test
```
