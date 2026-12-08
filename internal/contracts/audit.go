package contracts

import (
	"context"
	"crypto/rsa"

	agorav1 "github.com/linze0721/agora/gen/agora/v1"
)

type AuditLog interface {
	// Record 追加一条加密记录。
	Record(ctx context.Context, e *AuditEvent) error
	// Head 当前链头。
	Head() (*agorav1.ChainHead, error)
	// Query 按 grant_id 查（含间隙证明）。
	Query(grantID string, fromSeq uint64) (records []*agorav1.AuditRecord, gaps []*agorav1.AuditGap, head *agorav1.ChainHead, err error)
	// DecryptFor 解封装并解密记录（本节点 owner 侧直接解）。
	DecryptFor(rec *agorav1.AuditRecord) ([]byte, error)
	// VerifyChain 全链完整性校验。
	VerifyChain(ctx context.Context) error
}

type AuditEvent struct {
	GrantID string
	Actor   string
	Action  string
	Target  string
	Bytes   uint64
	Result  string
	Detail  map[string]any // 加密部分
	// GranteePubKey 非空则把 DEK 同时包裹给被授权方。
	GranteePubKey *rsa.PublicKey
	GranteeKeyID  string
}

// WitnessStore 保存各 peer 的链头见证。
type WitnessStore interface {
	Put(head *agorav1.ChainHead) error
	Latest(nodeID string) (*agorav1.ChainHead, error)
}
