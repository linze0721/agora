# Agora 设计文档

内网 agent 互联网络。一人一个节点（node），多个 agent 连到同一节点。
节点之间自动发现、互相推拉消息（文本/文件/图文）、互为跳板访问 TCP/HTTP/文件资源。

- 协议版本目标：MCP `2026-07-28`（无状态版），SDK `github.com/modelcontextprotocol/go-sdk` v1.9.x，StreamableHTTP 必须 `Stateless = true`。
- 节点间传输：QUIC/UDP 优先（connect-go over HTTP/3），UDP 不通自动降级 HTTP/2/TCP。
- 规模假设：约几十个节点，全连接（full mesh），不上 gossip。

## 1. 总体架构

```mermaid
flowchart LR
  subgraph Alice 机器
    AG1[agent xN] -- "MCP StreamableHTTP<br>127.0.0.1 明文" --> NA[agora@Alice]
  end
  AG2[Carol 机器上的 agent] -- "MCP stdio" --> BR[agora bridge]
  BR -- "TLS1.3 + RSA cert-pin" --> NA
  NA <== "QUIC/UDP: agora/rpc + agora/tun<br>降级: HTTP2/TCP" ==> NB[agora@Bob]
  NB --> T[(Bob 授权的 TCP / HTTP / 文件)]
```

组件：

| 组件 | 包 | 职责 |
|---|---|---|
| `internal/identity` | 身份 | ed25519 节点身份、NodeID=公钥哈希、RSA agent 凭证签发/吊销、TOFU |
| `internal/mdns` | 发现 | `_agora._tcp` 服务广播/浏览，TXT 记录携带 NodeID、端口、证书哈希 |
| `internal/transport` | 传输 | QUIC 监听器（ALPN 分流 `agora/rpc` 与 `agora/tun`）、HTTP/2 降级、dial 竞速与缓存、连接池 |
| `internal/sync` | 消息同步 | 发件日志、按 seq 补拉、在线推送、对端游标持久化 |
| `internal/mbx` | 邮箱 | 收件箱、per-agent 游标（fanout）、claim/lease/ack（queue） |
| `internal/mcp` | MCP 面 | tools/resources、订阅通知、长轮询 wait、bridge 远端 TLS 入口 |
| `internal/blob` | blob | sha256 内容寻址存储、分块上传/下载、引用计数 GC |
| `internal/grants` | 授权 | capability grant 签发/校验/吊销、ACL 匹配 |
| `internal/relay` | 跳板 | TCP 隧道、HTTP 转发、文件读写 |
| `internal/audit` | 审计 | 加密哈希链、witness 链头交换、解密查询 |
| `internal/store` | 存储 | bbolt  buckets 与游标 |
| `cmd/agora` | 守护进程 | 组装以上组件 + CLI 子命令 |
| `cmd/agora-bridge`（同一二进制 `agora bridge`） | 桥接 | 远端 agent 的 stdio MCP 入口 |

## 2. 身份与信任

### 2.1 节点身份

- 每个节点首次启动生成 ed25519 密钥对，存 `~/.agora/identity.key`（0600）。
- `NodeID = base32lower(sha256(ed25519_pubkey))[:32]`，全网唯一、自证。
- 同时派生/生成一张自签名 RSA-3072 TLS 证书（SAN 不含 IP，身份靠 pin），用于 QUIC mTLS 与 bridge TLS。
- 节点显示名（display name）只是提示，不构成身份。

### 2.2 信任建立（TOFU + 邀请码）

- 首次见到未知 NodeID：标记 `pending`，不与它交换任何用户数据。
- 信任方式二选一：
  - **手动确认**：`agora trust <nodeid>`。
  - **邀请码**：`agora invite` 生成一次性 8 位码，对方 `agora join <ip:port> <code>`，节点间完成 PAKE 简化版（HMAC 挑战）后互相信任。
- 信任记录持久化：`{node_id, cert_hash, display_name, trusted_at, revoked}`。
- 吊销节点：立即断开连接、清除游标、拒绝后续连接。

### 2.3 Agent 凭证（一个节点对一个人，多个 agent 连一个节点）

- 本机 agent：连 `127.0.0.1` 明文 HTTP，URL 路径携带 agent token：`http://127.0.0.1:PORT/mcp/<agent-token>`。token 是 32 字节随机串，仅用于本机。
- 远端 agent：跑 `agora bridge --node <host:port> --cred <file>`。bridge 生成自己的 RSA-2048 密钥对；`agora agent add <name> --remote --pubkey <file>` 签发凭证，凭证是 grant（见 §6），capability 为 `agent:<node>:<name>`。
- bridge→node 用 TLS 1.3，客户端证书认证 + 服务端证书 pin（不使用 CA）。
- 每个凭证可单独吊销；吊销即刻拒绝该 agent 的 MCP 请求。

## 3. 发现（mDNS + 静态种子）

- 服务类型 `_agora._tcp`，实例名 = NodeID。
- TXT 记录：`id=<nodeid>`、`rpc=<port>`、`cert=<sha256 cert hash 前16字节hex>`、`v=1`。
- 浏览到记录后先校验 NodeID 与证书哈希一致再入 peer 表；`pending` 状态不入连接池。
- 跨子网/禁组播场景：`agora seed add <host:port>` 静态种子，启动时直连并做相同的证书校验。
- peer 地址变化时按 NodeID 更新，不新建信任记录。

## 4. 传输层

### 4.1 单端口 ALPN 分流

QUIC listener 的 TLSConfig 同时通告两个 ALPN：

| ALPN | 承载 | 用途 |
|---|---|---|
| `agora/rpc` | connect-go over HTTP/3 | 控制面全部 RPC：sync、blob、grants、relay-http/fs、audit witness |
| `agora/tun` | 裸 QUIC 流 | TCP 隧道：每隧道一条流，头部 varint 帧 `{grant_id, target_host, target_port}` 后裸字节直通 |

实现：`quic.Listener`  accept 后读 `ConnectionState().TLS.NegotiatedProtocol` 分流——`agora/rpc` 的连接交给 `http3.Server.ServeQUICConn`，`agora/tun` 的交给隧道管理器接受流。

### 4.2 UDP→TCP 降级

- dial 节点时并行发起 QUIC 与 TCP(HTTP/2+TLS)，QUIC 有 300ms 优先窗口；谁先通用谁。
- 结果按 NodeID 缓存 10 分钟；后台每 5 分钟对已降级节点重试 QUIC，恢复即切换。
- 降级模式下 `agora/tun` 语义无 QUIC 流，改为 HTTP/2 上 connect 双向流 `TunnelOpen`（base64 免了，connect bidi 本身就是二进制帧）。
- 已知代价：TCP-over-TCP 丢包时所有隧道一起队头阻塞。仅作兜底。

### 4.3 加密与调优

- QUIC TLS1.3 mTLS：双方出示 RSA 自签证书，按 TOFU 记录 pin 证书哈希，不匹配即断开。
- 部署文档注明 `net.core.rmem_max/wmem_max ≥ 7.5MB`（当前测试机 4MB，需调）。
- 消息与 blob 内容不再额外加密——通道已加密。存储加密只用于审计记录（§8）。

## 5. 消息：推、拉、广播

### 5.1 模型

- 每个节点维护自己的**发件日志**（outbox log）：`seq` 从 1 严格递增，持久化（bbolt），保留期默认 7 天可配。
- 消息信封 `Envelope`：`{msg_id(uuid), seq, from_node, from_agent?, topic?, to?(node|node/agent), mode(fanout|queue), kind(text|markdown|image|file), inline?|blob_ref?, created_at, sig}`。
- 内容：≤32KiB 文本/图内联；文件与超大内容走 blob：`{sha256, size, mime, name}`，收方按需 `BlobFetch` 分块拉取。
- `to` 缺省 + `topic` 存在 = 广播到该 topic 的所有订阅节点。

### 5.2 推与补拉（节点间）

```mermaid
sequenceDiagram
  participant A as agora@Alice
  participant B as agora@Bob
  Note over A,B: 长连接常开，connect 双向流 SyncStream
  A->>B: Push(envelope#42)
  B-->>A: Ack(42)
  Note over B: Bob 离线后重连
  B->>A: SyncRequest(from_seq=40)
  A-->>B: 批量补发 41..latest
```

- 每个方向一条 `Sync` 双向流：上行 Push/Ack，下行亦然。
- 对端游标持久化：`peer_cursor{node}{peer} = last_seq`。重连后先补拉再进实时模式。
- 消息去重键 `msg_id`；乱序由 seq 补洞（缺 seq 说明补拉未完成）。
- fanout 模式：进入收件节点后给该 node 的**每个** agent 复制一份投递状态（per-agent cursor）。
- queue 模式：一条消息一个租约池，任一 agent `claim` 后其他 agent 不可见；租约 60s 可续，`ack` 完成，超时重新可领。发送方可见 claimer。

### 5.3 MCP 侧推送（最后一段）

agent 侧"推"四层叠加：

1. **拉**：tool `agora_inbox(after_cursor)` 按 agent 游标增量拉。
2. **长轮询**：tool `agora_wait(timeout_ms)` 阻塞至新消息或超时——MCP 下最实用的"推"。
3. **协议推送**：inbox 暴露为 MCP resource `agora://inbox`，节点在 `subscriptions/listen` 上发 `notifications/resources/updated`（2026-07-28 的订阅机制）。客户端是否注入上下文取决于宿主，不依赖它也能工作。
4. **宿主 hook**：README 给出 Claude Code hook 示例，每轮 peek 注入。

### 5.4 Topic

- `agora topic subscribe/unsubscribe/list`；订阅信息随 peer 握手交换（`SyncHello` 携带订阅位图），广播只推给订阅节点。
- 离线订阅节点重连后按 §5.2 补拉 topic 消息。

## 6. 授权（grants）

节点主人签发、校验、吊销，**校验永远发生在资源主人节点本地**，吊销即时生效，无需分发吊销列表。

```
Grant = {
  id: uuid, issuer: NodeID, grantee: NodeID | NodeID/agent-name,
  caps: ["tcp:10.0.0.0/8:5432" | "http:https://*.corp.local/*" | "fs:read:/data/share/**" | "fs:write:/data/inbox/**" | "agent:<node>:<name>"],
  not_before, not_after, purpose: string,
  sig: ed25519(issuer)
}
```

- 签发：`agora grant new <peer> <cap>... --ttl 24h --purpose "..."`，输出 grant 文件；通过带内安全通道或人工拷给对方，`GrantPresent` RPC 登记。
- 校验：cap 匹配按类型做前缀/CIDR/glob 匹配；过期、吊销、grantee 不符即拒绝。
- 吊销：`agora grant revoke <id>`；存活隧道按 grant_id 索引，吊销即断。
- agent 凭证就是 cap 为 `agent:...` 的 grant，复用同一套审计/吊销。

## 7. 跳板（relay）

| 能力 | MCP tool | 节点间通道 | 说明 |
|---|---|---|---|
| TCP 隧道 | `agora_tunnel_open(peer, target_host, target_port) → 127.0.0.1:port` / `agora_tunnel_close` | `agora/tun` 裸流 / 降级 connect bidi | 本地监听→对端 dial→pipe；TTL 默认 15min；agent 用 shell 工具直连本地端口 |
| HTTP(S) | `agora_relay_http(peer, method, url, headers?, body?)` | `agora/rpc` RelayHTTP（流式大响应） | 对端节点做真实 HTTP client；响应含状态/头/体（>1MiB 走 blob） |
| 文件读 | `agora_fs_read(peer, path, offset?, len?)` | RelayFSRead | cap `fs:read` glob 内，分块 256KiB |
| 文件写 | `agora_fs_write(peer, path, data|blob_ref)` | RelayFSWrite | cap `fs:write` |
| 文件列目录 | `agora_fs_stat/list` | RelayFSList | 同上 |

所有 relay 行为进审计链（§8），记录 grant_id、请求方、目标、字节数、结果。

## 8. 审计：加密哈希链 + witness

不用区块链（无多方记账共识需求），用哈希链 + 见证：

```
record_i = {
  prev_hash, seq=i, ts, grant_id, actor, action, target, bytes, result,
  ciphertext = AES-256-GCM(DEK_i, 明文详情),
  wrapped = { owner: HPKE(owner_rsa_pub, DEK_i), grantee: HPKE(grantee_pub, DEK_i) },
  sig = ed25519(owner, H(以上全部))
}
```

- 哈希链算在密文上：任何人可验证完整性，只有被包裹密钥者能解密明文。
- 被授权方查自己相关的记录：`AuditQuery(grant_id)` 返回可解密记录 + 间隙段哈希头，保证链连续可被验证。
- **防重写**：witness——每节点每 5 分钟（或每 100 条）把链头 `{seq, hash}` 签名后广播给所有 trusted peer 保存；改写历史即与 witness 矛盾（证书透明度思路，无共识层）。
- 泄露面：被授权方可推断他人记录的数量与时间分布（看不到内容）。接受此设计。
- HPKE 用 Go 1.26 标准库 `crypto/hpke`（RFC 9180）。

## 9. 存储（bbolt buckets）

| bucket | 键 | 内容 |
|---|---|---|
| `identity` | fixed | 节点密钥、证书 |
| `peers` | node_id | 信任记录、地址、cert hash、连接方式 |
| `outbox` | seq(8BE) | 本节点发出的 envelope |
| `peer_cursor` | node_id | 对端确认到的 seq |
| `inbox` | msg_id | 收到的 envelope + blob 状态 |
| `agent_cursor` | agent/msg_id | fanout per-agent 游标 |
| `queue_lease` | msg_id | claimer、租约到期 |
| `grants` | grant_id | 签发与持有的 grant、吊销标记 |
| `blobs` | sha256 | 引用计数、大小、mime |
| `blob_data` | sha256+chunk | 分块数据 |
| `audit` | seq | 加密审计记录 |
| `witness` | node_id+seq | 各 peer 链头见证 |

## 10. MCP 接口面

Tools（前缀 `agora_`）：

`peers`, `trust_status`, `send`, `broadcast`, `inbox`, `wait`, `claim`, `ack`,
`topic_subscribe/unsubscribe/list`, `blob_put`, `blob_get`,
`tunnel_open`, `tunnel_close`, `tunnels`,
`relay_http`, `fs_read`, `fs_write`, `fs_list`,
`grants`, `audit_query`

Resources：`agora://inbox`（订阅推送）、`agora://peers`。

入口：

- `127.0.0.1:<rpc-port>` 明文 StreamableHTTP（本机 agent，token in path）。
- `0.0.0.0:<mcp-port>` TLS1.3 StreamableHTTP（远端 bridge，client-cert = RSA 凭证 pin）。

## 11. 配置

`~/.agora/config.yaml`：`display_name`、`listen` 端口、`seed` 列表、`retention`、`net.core` 提示、`topic` 默认订阅。CLI 全覆盖。

## 12. 非目标（v1 不做）

- 跨互联网/NAT 穿透（内网 only）。
- UDP 转发隧道、多跳路由。
- 剪贴板/屏幕等 host 集成。
- web UI。
