# CLI 命令迁移映射（CONTROLPLANE 实施细目）

每命令三态：在线走 MCP / 离线走 db / 不变。`★` = 需新增 MCP 工具。

| 命令 | 在线（MCP 工具） | 离线（db 直写） | 说明 |
|---|---|---|---|
| `send` | `send`（已存在） | outbox.Append | display_name 寻址在线用 agora_peers；离线读 peerStore |
| `broadcast` | `send`（topic 变体） | 同上 | 同上 |
| `topic sub/unsub` | `topic_subscribe`/`unsubscribe` | b.Put/Delete | |
| `topic ls` | `topic_list` | 读 bucket | |
| `inbox` | `inbox`（agent=cli） | mbx.Poll | |
| `trust` | `agora_trust` ★ | peers.Put(Trusted) | 校验完整 pub |
| `untrust` | `agora_untrust` ★ | peers.Revoke | |
| `invite` | `agora_invite` ★ | 生成并保存邀请码 | 须在有效期内启动邀请方节点才能 join |
| `peers` | `agora_peers` | peerStore.List | |
| `status` | `agora_peers`+本地文件 | 读 db | 身份读文件永远可用 |
| `grant new` | `agora_grant_new` ★ | Issue+写文件 | |
| `grant ls` | `grants`（已存在） | ListMine/Held | |
| `grant revoke` | `agora_grant_revoke` ★ | Revoke | |
| `agent add` | `agora_agent_add` ★ | tokens.Add | |
| `agent rm` | `agora_agent_rm` ★ | tokens.Revoke | |
| `agent list` | `agora_agent_list` ★ | tokens.List | |
| `seed add/ls` | config.yaml | config.yaml | **不走 db**，本就不变 |
| `audit` | `agora_audit_query` | query/head/verify 读 db | head/verify 仅离线 |
| `join` | CLI 握手 + `agora_peer_import` ★ 落库 | 握手 + peers.Put | TLS 握手必须 CLI 侧 |
| `grant present` | CLI 握手 + `agora_grant_import` ★ | 握手 + ImportHeld | 同上 |
| `serve` | — | — | 不变 |
| `bridge` | — | — | 不变 |

## 关键实现原则
1. 命令先 `nodeOnline()` 检测：在线走 MCP 路径，离线走 db 路径。两条路径并存，用户无感。
2. 在线路径零 db 访问（身份+token+peers 全走文件/MCP）。
3. 离线路径保持现有 db 逻辑（已测试）。
4. display_name 寻址统一在 `matchPeer`（在线用 agora_peers，离线用 peerStore.List）。

sync 显示名回填依赖本机主动连接对端；单向可达且 mDNS 未发现对端时，被动方记录的对端显示名可能不更新，此时可使用完整 NodeID 或唯一前缀寻址。
