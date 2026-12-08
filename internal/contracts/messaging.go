package contracts

import (
	"context"
	"io"
	"time"

	agorav1 "github.com/linze0721/agora/gen/agora/v1"
)

// SendRequest MCP 层提交的发送请求。
type SendRequest struct {
	ToNode    string // 空 + Topic 非空 = 广播
	ToAgent   string
	Topic     string
	Mode      agorav1.DeliveryMode
	Mime      string
	Inline    []byte
	BlobRef   *agorav1.BlobRef
	FromAgent string
}

// Outbox 本节点发件日志。
type Outbox interface {
	// Append 分配 seq、签名、持久化，返回完整信封；异步触发在线推送。
	Append(ctx context.Context, req *SendRequest) (*agorav1.Envelope, error)
	// Pull 返回 fromSeq（exclusive）之后、有权给 peer 看的信封：
	// 单播仅 to_node==peer；广播仅 topic ∈ topics（对端订阅列表）。第二返回值为 high watermark。
	Pull(peer string, fromSeq uint64, topics []string, max uint32) ([]*agorav1.Envelope, uint64, error)
	High() uint64
}

// Inbox 收件与消费。
type Inbox interface {
	// Receive 节点间推入的信封落盘并唤醒等待者。幂等（msg_id 去重）。
	Receive(ctx context.Context, env *agorav1.Envelope) error
	// Poll 按 agent 游标增量拉（fanout）。cursor 空串 = 从头。
	Poll(agent string, afterCursor string, max uint32) (msgs []*agorav1.Envelope, cursor string, err error)
	// Wait 阻塞至 agent 有新消息或超时；返回同 Poll。
	Wait(ctx context.Context, agent string, afterCursor string, timeout time.Duration) ([]*agorav1.Envelope, string, error)
	// Claim queue 模式领取。
	Claim(agent string) (*agorav1.Envelope, string /*leaseToken*/, error)
	Ack(agent, leaseToken string) error
}

// BlobStore 内容寻址存储。
type BlobStore interface {
	// Put 流式写入，sha256 校验不符报错；幂等。
	Put(ctx context.Context, r io.Reader, size uint64, sha256, mime, name string) (alreadyHad bool, err error)
	// Open 读出。
	Open(ctx context.Context, sha256 string) (io.ReadCloser, *agorav1.BlobRef, string /*mime*/, error)
	Has(sha256 string) bool
	// GC 回收无引用 blob（消息删除或过期后）。
	GC(ctx context.Context) error
}
