# 集成测试计划（cmd/agora 组装后执行）

目标：证明两节点端到端链路全通。全部用 127.0.0.1 随机端口，bbolt 在 t.TempDir()。

## 场景 1：信任建立与发现
1. 起节点 A、B（内存 peerStore 或真实 bbolt）。
2. A 生成 invite，B join → 双方 peerStore 出现对方且 trusted。
3. 错误证书 hash 连接被拒。

## 场景 2：消息 fanout
1. A 的 agent "claude" 注册 token；调 agora_send(to=B, text)。
2. B 的两个 agent 各自 agora_inbox 都收到同一条（per-agent 游标独立）。
3. B 离线（停 PeerSync）后 A 再发 2 条；重连后补拉收全、无重复。

## 场景 3：queue 模式
1. A 发 queue 消息给 B。
2. B 的 agent1 claim 成功，agent2 claim 空。
3. 不 ack，租约过期后 agent2 可 claim；ack 后无人可再领。

## 场景 4：广播 + topic
1. B 订阅 topic "ops"；未订阅节点 C（可省略第三节点，用 B 的未订阅 topic 代替）收不到。
2. A broadcast ops → B 收到。

## 场景 5：blob
1. A 发 1MiB 随机文件（消息带 blob_ref）。
2. B 收到消息体只有引用；BlobGet 拉回后 sha256 一致。

## 场景 6：跳板
1. B 签发 grant：tcp:127.0.0.1/32:<echo 端口>。
2. B 侧起 echo server。
3. A agora_tunnel_open → 本地端口写读 echo 一致。
4. 吊销 grant → 隧道断开、新打开被拒。
5. agora_relay_http 经 B 访问 B 本地 httptest server，状态/body 正确。
6. fs_write + fs_read roundtrip；`..` 路径被拒。

## 场景 7：审计链
1. 场景 6 操作后 B 的链非空、VerifyChain 通过。
2. A 作为被授权方 AuditQuery 能解密涉及自己的记录。
3. 篡改一条记录 → verify 失败。
4. witness 交换后链头一致。

## 场景 8：降级
1. 强制 TCP 模式（配置项或环境变量 AGORA_FORCE_TCP=1）重复场景 2、6 关键路径。

## 场景 9：远端 agent（bridge）
1. 第三进程模拟 bridge：TLS client-cert 连 B 的 mcp_remote_port。
2. 调 agora_inbox 成功；吊销 agent 凭证后 401/403。

## 性能冒烟（非门禁）
- 单条隧道吞吐 ≥ 100MiB/s（QUIC，loopback）。
- 消息 push 端到端延迟 p50 < 20ms。
