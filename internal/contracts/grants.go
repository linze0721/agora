package contracts

import (
	"context"
	"time"

	agorav1 "github.com/linze0721/agora/gen/agora/v1"
)

type GrantChecker interface {
	// Check 校验 grant 是否覆盖 cap，返回错误即拒绝。校验在签发者本地。
	Check(grantID, cap string, grantee string) (*agorav1.Grant, error)
	// Register 登记他人呈递的 grant（校验签名+issuer=本节点）。
	Register(ctx context.Context, g *agorav1.Grant) error
	// Issue 本节点签发新 grant。
	Issue(grantee string, caps []string, ttl time.Duration, purpose string) (*agorav1.Grant, error)
	Revoke(grantID string) error
	// ListMine 我签发的；ListHeld 我持有的。
	ListMine() ([]*agorav1.Grant, error)
	ListHeld() ([]*agorav1.Grant, error)
}
