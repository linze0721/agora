// Package mbx 收件箱：fanout 读时过滤 + per-agent 游标，queue 租约领取，Wait 唤醒。
//
// 存储布局：
//
//	inbox/msg     msg_id → seq(8BE) | recv_at(8BE unix nano) | mode(1) | flags(1) | Envelope proto
//	inbox/seq     seq(8BE) → msg_id；seq 是本节点收件序号（inbox/seq 的 NextSequence），从 1 递增
//	agent_cursor  agent → seq(8BE)，该 agent 已读到的最高 seq，只增不减
//	queue_lease   msg_id → seq(8BE) | expire(8BE unix nano，0 = 未被领) | token | claimer | to_agent（uvarint 长度前缀）
//
// inbox/msg、inbox/seq 是 BucketInbox 下的子 bucket，首次 Receive 时创建。
// 对外游标 = 本地收件 seq 的十进制串："0" = 从头；"" = 用该 agent 持久化的游标。
package mbx

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"go.etcd.io/bbolt"
	"google.golang.org/protobuf/proto"

	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/store"
)

// LeaseTTL queue 租约时长；过期后任一 agent 可重新领取。
const LeaseTTL = 60 * time.Second

// defaultLimit Poll limit=0 与 Wait 的单批上限。
const defaultLimit = 100

var (
	ErrBadCursor    = errors.New("mbx: bad cursor")
	ErrLeaseInvalid = errors.New("mbx: lease token invalid")
	errCorrupt      = errors.New("mbx: corrupt lease record")
)

var (
	subMsg = []byte("msg")
	subSeq = []byte("seq")
)

const (
	recHdr       = 18 // inbox/msg 记录头长度
	recMode      = 16
	recFlags     = 17
	flagConsumed = 1
)

var _ contracts.Inbox = (*Box)(nil)

// Box 实现 contracts.Inbox。agent 名由 MCP 层管理，这里对任意 agent 惰性建游标。
type Box struct {
	db  *store.DB
	now func() time.Time

	mu   sync.Mutex
	wake chan struct{} // 每次落盘新消息后 close 并换新，唤醒所有 Wait
}

func New(db *store.DB) *Box {
	return &Box{db: db, now: time.Now, wake: make(chan struct{})}
}

// Receive 落盘信封；msg_id 已存在则忽略。queue 消息同时进入待领池。
func (b *Box) Receive(_ context.Context, env *agorav1.Envelope) error {
	id := env.GetMsgId()
	if id == "" {
		return errors.New("mbx: receive: empty msg_id")
	}
	fresh := false
	err := b.db.Update(func(tx *bbolt.Tx) error {
		inbox := tx.Bucket(store.BucketInbox)
		msgB, err := inbox.CreateBucketIfNotExists(subMsg)
		if err != nil {
			return err
		}
		if msgB.Get([]byte(id)) != nil {
			return nil
		}
		seqB, err := inbox.CreateBucketIfNotExists(subSeq)
		if err != nil {
			return err
		}
		seq, err := seqB.NextSequence()
		if err != nil {
			return err
		}
		rec := make([]byte, recHdr, recHdr+proto.Size(env))
		binary.BigEndian.PutUint64(rec, seq)
		binary.BigEndian.PutUint64(rec[8:], uint64(b.now().UnixNano()))
		rec[recMode] = byte(env.GetMode())
		if rec, err = (proto.MarshalOptions{}).MarshalAppend(rec, env); err != nil {
			return err
		}
		if err := msgB.Put([]byte(id), rec); err != nil {
			return err
		}
		if err := seqB.Put(be64(seq), []byte(id)); err != nil {
			return err
		}
		if env.GetMode() == agorav1.DeliveryMode_DELIVERY_MODE_QUEUE {
			l := lease{seq: seq, toAgent: env.GetToAgent()}
			if err := tx.Bucket(store.BucketQueueLease).Put([]byte(id), l.encode()); err != nil {
				return err
			}
		}
		fresh = true
		return nil
	})
	if err != nil {
		return fmt.Errorf("mbx: receive %s: %w", id, err)
	}
	if fresh {
		b.mu.Lock()
		close(b.wake)
		b.wake = make(chan struct{})
		b.mu.Unlock()
	}
	return nil
}

// Poll 返回 seq > 游标、agent 可见的 fanout 消息（mode 非 QUEUE，to_agent 为空或等于 agent）。
// 返回的游标越过不可见消息；持久化游标取 max(已存, 返回值)。limit=0 取 defaultLimit。
func (b *Box) Poll(agent, afterCursor string, limit uint32) ([]*agorav1.Envelope, string, error) {
	if limit == 0 {
		limit = defaultLimit
	}
	explicit := afterCursor != ""
	var cur uint64
	if explicit {
		n, err := strconv.ParseUint(afterCursor, 10, 64)
		if err != nil {
			return nil, "", fmt.Errorf("%w %q", ErrBadCursor, afterCursor)
		}
		cur = n
	}
	var (
		msgs   []*agorav1.Envelope
		stored uint64
	)
	err := b.db.View(func(tx *bbolt.Tx) error {
		if v := tx.Bucket(store.BucketAgentCursor).Get([]byte(agent)); v != nil {
			stored = binary.BigEndian.Uint64(v)
		}
		if !explicit {
			cur = stored
		}
		inbox := tx.Bucket(store.BucketInbox)
		seqB, msgB := inbox.Bucket(subSeq), inbox.Bucket(subMsg)
		if seqB == nil {
			cur = 0
			return nil
		}
		// 外来游标超过本地最高 seq（如库被重建）时拉回，避免跳过之后的新消息。
		cur = min(cur, seqB.Sequence())
		c := seqB.Cursor()
		for k, id := c.Seek(be64(cur + 1)); k != nil && uint32(len(msgs)) < limit; k, id = c.Next() {
			cur = binary.BigEndian.Uint64(k)
			rec := msgB.Get(id)
			if agorav1.DeliveryMode(rec[recMode]) == agorav1.DeliveryMode_DELIVERY_MODE_QUEUE {
				continue
			}
			env := new(agorav1.Envelope)
			if err := proto.Unmarshal(rec[recHdr:], env); err != nil {
				return fmt.Errorf("decode %s: %w", id, err)
			}
			if to := env.GetToAgent(); to != "" && to != agent {
				continue
			}
			msgs = append(msgs, env)
		}
		return nil
	})
	if err != nil {
		return nil, "", fmt.Errorf("mbx: poll %s: %w", agent, err)
	}
	if cur > stored {
		if err := b.advance(agent, cur); err != nil {
			return nil, "", err
		}
	}
	return msgs, strconv.FormatUint(cur, 10), nil
}

func (b *Box) advance(agent string, cur uint64) error {
	err := b.db.Update(func(tx *bbolt.Tx) error {
		bk := tx.Bucket(store.BucketAgentCursor)
		if v := bk.Get([]byte(agent)); v != nil && binary.BigEndian.Uint64(v) >= cur {
			return nil
		}
		return bk.Put([]byte(agent), be64(cur))
	})
	if err != nil {
		return fmt.Errorf("mbx: save cursor %s: %w", agent, err)
	}
	return nil
}

// Wait 先 Poll，空则阻塞到下一次 Receive 再查，直到有消息、超时（返回空、nil）或 ctx 取消。
// timeout <= 0 只 Poll 一次。
func (b *Box) Wait(ctx context.Context, agent, afterCursor string, timeout time.Duration) ([]*agorav1.Envelope, string, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		// 先取 wake 再 Poll：Poll 之后到达的消息必然 close 这个 channel，不会漏唤醒。
		b.mu.Lock()
		wake := b.wake
		b.mu.Unlock()
		msgs, cur, err := b.Poll(agent, afterCursor, defaultLimit)
		if err != nil || len(msgs) > 0 || timeout <= 0 {
			return msgs, cur, err
		}
		afterCursor = cur
		select {
		case <-wake:
		case <-timer.C:
			return nil, cur, nil
		case <-ctx.Done():
			return nil, cur, ctx.Err()
		}
	}
}

// Claim 领取待领池中 agent 可领的最旧消息（未被领或租约已过期，to_agent 为空或等于 agent）。
// 无可领消息返回 (nil, "", nil)。
func (b *Box) Claim(agent string) (*agorav1.Envelope, string, error) {
	var (
		env   *agorav1.Envelope
		token string
	)
	err := b.db.Update(func(tx *bbolt.Tx) error {
		now := b.now()
		leases := tx.Bucket(store.BucketQueueLease)
		var (
			pickID []byte
			pick   lease
		)
		c := leases.Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			l, err := decodeLease(v)
			if err != nil {
				return fmt.Errorf("lease %s: %w", k, err)
			}
			if l.expire > now.UnixNano() || (l.toAgent != "" && l.toAgent != agent) {
				continue
			}
			if pickID == nil || l.seq < pick.seq {
				pickID, pick = bytes.Clone(k), l
			}
		}
		if pickID == nil {
			return nil
		}
		env = new(agorav1.Envelope)
		if err := proto.Unmarshal(tx.Bucket(store.BucketInbox).Bucket(subMsg).Get(pickID)[recHdr:], env); err != nil {
			return fmt.Errorf("decode %s: %w", pickID, err)
		}
		token = newUUID()
		pick.expire, pick.token, pick.claimer = now.Add(LeaseTTL).UnixNano(), token, agent
		return leases.Put(pickID, pick.encode())
	})
	if err != nil {
		return nil, "", fmt.Errorf("mbx: claim %s: %w", agent, err)
	}
	return env, token, nil
}

// Ack 完成租约：移出待领池并给 inbox 记录打 consumed 标记。
// token 须是 agent 自己持有的；已过期但尚未被他人重领的租约仍可 ack。
func (b *Box) Ack(agent, leaseToken string) error {
	if leaseToken == "" { // 未被领的条目 token 为空，不能让空串命中
		return fmt.Errorf("mbx: ack %s: %w", agent, ErrLeaseInvalid)
	}
	err := b.db.Update(func(tx *bbolt.Tx) error {
		c := tx.Bucket(store.BucketQueueLease).Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			l, err := decodeLease(v)
			if err != nil {
				return fmt.Errorf("lease %s: %w", k, err)
			}
			if l.token != leaseToken {
				continue
			}
			if l.claimer != agent {
				return ErrLeaseInvalid
			}
			msgB := tx.Bucket(store.BucketInbox).Bucket(subMsg)
			rec := bytes.Clone(msgB.Get(k)) // bbolt 返回的 value 只读
			rec[recFlags] |= flagConsumed
			if err := msgB.Put(k, rec); err != nil {
				return err
			}
			return c.Delete()
		}
		return ErrLeaseInvalid
	})
	if err != nil {
		return fmt.Errorf("mbx: ack %s: %w", agent, err)
	}
	return nil
}

type lease struct {
	seq     uint64 // 本地收件 seq，Claim 按它取最旧
	expire  int64  // unix nano；0 = 未被领
	token   string
	claimer string
	toAgent string // 非空 = 只许该 agent 领
}

func (l *lease) encode() []byte {
	out := make([]byte, 16, 16+3+len(l.token)+len(l.claimer)+len(l.toAgent))
	binary.BigEndian.PutUint64(out, l.seq)
	binary.BigEndian.PutUint64(out[8:], uint64(l.expire))
	for _, s := range [...]string{l.token, l.claimer, l.toAgent} {
		out = binary.AppendUvarint(out, uint64(len(s)))
		out = append(out, s...)
	}
	return out
}

func decodeLease(v []byte) (lease, error) {
	if len(v) < 16 {
		return lease{}, errCorrupt
	}
	l := lease{seq: binary.BigEndian.Uint64(v), expire: int64(binary.BigEndian.Uint64(v[8:]))}
	v = v[16:]
	for _, p := range [...]*string{&l.token, &l.claimer, &l.toAgent} {
		n, k := binary.Uvarint(v)
		if k <= 0 || n > uint64(len(v)-k) {
			return lease{}, errCorrupt
		}
		*p = string(v[k : k+int(n)])
		v = v[k+int(n):]
	}
	return l, nil
}

func be64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }

// newUUID 随机 v4 UUID。crypto/rand.Read 自 Go 1.24 起不会返回错误。
func newUUID() string {
	var u [16]byte
	rand.Read(u[:])
	u[6] = u[6]&0x0f | 0x40
	u[8] = u[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[:4], u[4:6], u[6:8], u[8:10], u[10:])
}
