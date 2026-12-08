# agora CLI 草案（cmd/agora 组装后实现）

## 守护进程
```
agora serve [--config ~/.agora/config.yaml]   # 跑节点：mDNS + QUIC/TCP + MCP + sync
```

## 节点与信任
```
agora status                    # 节点 ID、地址、在线 peer、链头
agora trust <node-id>           # 手动信任 pending 节点
agora untrust <node-id>         # 吊销信任
agora invite                    # 生成一次性邀请码（10min 有效）
agora join <host:port> <code>   # 用邀请码加入
agora seed add <host:port>      # 静态种子
agora peers                     # 列表
```

## agent 管理
```
agora agent add <name>                  # 本机 agent，输出 token + MCP 配置片段
agora agent add <name> --remote         # 输出凭证签发流程指引（对方 bridge pubkey）
agora agent rm <name>                   # 吊销
agora agent list
```

## 授权
```
agora grant new <peer> tcp:10.0.0.0/8:5432 --ttl 24h --purpose "db 排查"  # 输出 grant 文件
agora grant present <file>              # 把持有的 grant 呈递给签发节点登记
agora grant ls [--mine|--held]
agora grant revoke <id>
```

## 消息（CLI 调试用，agent 正常走 MCP）
```
agora send <node|node/agent> <text>
agora broadcast <topic> <text>
agora inbox [--agent name]
agora topic subscribe <t> / unsubscribe / ls
```

## 审计
```
agora audit head                        # 链头
agora audit query <grant-id>            # 解密可见记录
agora audit verify                      # 全链校验
agora audit witness <node-id>           # 对端链头见证对比
```

## 桥接（远端 agent 机器上）
```
agora bridge --node <host:port> --cred <file>   # stdio MCP 桥接，供远端 agent 的宿主配置
```

## 配置文件 ~/.agora/config.yaml
```yaml
display_name: alice
rpc_port: 7400        # QUIC+降级TCP 同端口
mcp_local_port: 7410  # 127.0.0.1 agent 入口
mcp_remote_port: 7411 # bridge TLS 入口
retention_days: 7
seeds: []
topics: [general]
```
