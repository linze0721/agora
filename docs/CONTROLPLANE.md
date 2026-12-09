# CLI 在线控制面设计（方案 b 实现契约，实测修正版）

## 实测确认的核心约束（非假设）

bbolt 用 flock 独占锁。**写进程持锁时，连 ReadOnly 共享锁都拿不到**（已实测：`readonly FAILED: timeout`）。
推论：节点在线时 CLI **完全无法打开 db，连读自己的 NodeID 都不行**（身份存在 bbolt BucketIdentity）。

## 最终架构

### 1. 身份迁移到文件（无锁）
`~/.agora/identity.json`（0600）：`{seed, rsa_key, cert, name}` 全部 base64/hex。
- identity 包新增 `LoadOrCreateFile(path, displayName)`，与 db 版并存（db 版保留用于测试/兼容）。
- serve 和 CLI 都改用文件版。文件无锁，任何进程随时可读 NodeID/证书/私钥。
- 迁移：serve 启动时若 db 有身份而文件没有，从 db 导出到文件（一次性）。

### 2. cli token 自举到文件
serve 启动时确保 agent `cli` 的 token 存在，并把 token 写到 `~/.agora/cli-token`（0600，纯 token 字符串）。
CLI 读这个文件拿 token，不需要开 db。

### 3. CLI 在线操作全部走 MCP over loopback HTTP
- 检测在线：尝试连接 `127.0.0.1:<mcp_local_port>`，连得上=在线。
- 在线：所有写/读操作走 MCP `tools/call`，零 db 访问。
- 需要新增的 MCP 管理工具（serve 进程内，直接操作 db 无锁冲突）：
  - `agora_trust{node_id}` / `agora_untrust{node_id}`
  - `agora_invite{}` → {code}（serve 内生成+存 db invite:<code>）
  - `agora_grant_new{peer,caps,ttl_hours,purpose}` / `agora_grant_revoke{grant_id}`（grant ls 已有 agora_grants）
  - `agora_agent_add{name}` / `agora_agent_rm{name}` / `agora_agent_list`（cli token 也在此体系，但 cli token 由 serve 自举不走工具）
- 已有的 send/topic/inbox/grants 工具直接复用。

### 4. display_name 寻址（在线也走 MCP）
- 在线：调 `agora_peers` 拿列表，CLI 本地解析 display_name→NodeID。
- 解析优先级：精确 NodeID > 精确 display_name > 唯一 NodeID 前缀。歧义报错列候选。

### 5. 离线兼容
- 节点离线时 CLI 可读写打开 db 走老路（离线 send 排队、离线 trust）。
- 检测：先连 loopback MCP；连不上再试 db 读写打开。

### 6. join / grant present 特例
出站 TLS 握手必须在 CLI 侧做（验证 host_mac）。CLI 用文件身份 + Dialer。
- join 结果写 peers db——在线时冲突。决策：join 仍在 CLI 侧握手，但最终的 peers.Put 通过 MCP（新增 `agora_peer_import{record}` 工具）落库，使 join 在线也能用。
- grant present 同理：握手在 CLI，held 落库走 MCP（`agora_grant_import`）。

## 兼容性 / 非目标
- db 版 LoadOrCreate 保留（测试用）。
- 不做远程管理其他节点。
- 文件身份权限 0600，data_dir 0700。
