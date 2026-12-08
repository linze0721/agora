package identity

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"strings"
	"sync"
	"time"
)

// 邀请码信任交换（DESIGN §2.2），RPC 接线由 transport 负责：
//
//	host:   code := GenerateInvite()，人工把 code 告诉对方
//	joiner: 发送 InviteMAC(code, joinerNodeID, joinerCertHash)
//	host:   code, ok := MatchInvite(joinerNodeID, joinerCertHash, mac)；ok 才回 InviteMAC(code, hostNodeID, hostCertHash)
//	joiner: VerifyInviteMAC(code, hostNodeID, hostCertHash, mac)
//
// 双方校验通过后各自 PeerStore.Put 对端 Trusted 记录。certHash 必须取自本次 TLS 握手中对端实际出示的证书，
// 以把 MAC 绑定到通道。joiner 必须先发：码只有 40 bit，先暴露 MAC 的一方给了对方离线穷举的机会，
// 而 host 要在连接超时内回出正确 MAC，冒充者来不及。

const (
	inviteAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ" // 去掉 0O1I，恰 32 个
	inviteLen      = 8
	InviteTTL      = 10 * time.Minute
)

var (
	nowFunc = time.Now // 测试替换时钟

	inviteMu sync.Mutex
	invites  = map[string]time.Time{} // code -> 过期时刻
)

// GenerateInvite 生成一次性 8 位邀请码，InviteTTL 内有效。
func GenerateInvite() (string, error) {
	var b [inviteLen]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate invite: %w", err)
	}
	for i := range b {
		b[i] = inviteAlphabet[b[i]&31] // 256 是 32 的倍数，无取模偏差
	}
	code := string(b[:])
	now := nowFunc()
	inviteMu.Lock()
	defer inviteMu.Unlock()
	pruneLocked(now)
	invites[code] = now.Add(InviteTTL)
	return code, nil
}

// ConfirmInvite 校验并消费邀请码：有效且未过期返回 true，之后同一码再次确认返回 false。大小写不敏感。
func ConfirmInvite(code string) bool {
	code = normalizeInvite(code)
	now := nowFunc()
	inviteMu.Lock()
	defer inviteMu.Unlock()
	exp, ok := invites[code]
	if !ok {
		return false
	}
	delete(invites, code)
	return now.Before(exp)
}

// MatchInvite host 侧：在未过期的邀请码中找出与 joiner MAC 匹配的一个并消费，返回该码供回应 MAC 用。
func MatchInvite(joinerNodeID string, certHash, mac []byte) (code string, ok bool) {
	now := nowFunc()
	inviteMu.Lock()
	defer inviteMu.Unlock()
	pruneLocked(now)
	for c := range invites {
		if VerifyInviteMAC(c, joinerNodeID, certHash, mac) {
			delete(invites, c)
			return c, true
		}
	}
	return "", false
}

// InviteMAC = HMAC-SHA256(key=code, nodeID|certHash)。nodeID 为定长 base32，不含 '|'，拼接无歧义。
func InviteMAC(code, nodeID string, certHash []byte) []byte {
	m := hmac.New(sha256.New, []byte(normalizeInvite(code)))
	m.Write([]byte(nodeID))
	m.Write([]byte{'|'})
	m.Write(certHash)
	return m.Sum(nil)
}

func VerifyInviteMAC(code, nodeID string, certHash, mac []byte) bool {
	return hmac.Equal(InviteMAC(code, nodeID, certHash), mac)
}

func normalizeInvite(code string) string { return strings.ToUpper(strings.TrimSpace(code)) }

func pruneLocked(now time.Time) {
	for c, exp := range invites {
		if !now.Before(exp) {
			delete(invites, c)
		}
	}
}
