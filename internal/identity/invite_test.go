package identity

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// fakeClock 替换包级时钟并清空邀请状态；测试结束后恢复。
func fakeClock(t *testing.T) *time.Time {
	t.Helper()
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	inviteMu.Lock()
	invites = map[string]time.Time{}
	inviteMu.Unlock()
	nowFunc = func() time.Time { return now }
	t.Cleanup(func() { nowFunc = time.Now })
	return &now
}

func TestGenerateInviteFormat(t *testing.T) {
	fakeClock(t)
	seen := map[string]bool{}
	for range 200 {
		code, err := GenerateInvite()
		if err != nil {
			t.Fatal(err)
		}
		if len(code) != 8 {
			t.Fatalf("code %q len %d", code, len(code))
		}
		if i := strings.IndexFunc(code, func(r rune) bool { return !strings.ContainsRune(inviteAlphabet, r) }); i >= 0 {
			t.Fatalf("code %q has char outside alphabet", code)
		}
		if strings.ContainsAny(code, "0O1I") {
			t.Fatalf("code %q has confusable char", code)
		}
		seen[code] = true
	}
	if len(seen) < 199 {
		t.Fatalf("only %d distinct codes out of 200", len(seen))
	}
}

func TestConfirmInviteOneShot(t *testing.T) {
	fakeClock(t)
	code, err := GenerateInvite()
	if err != nil {
		t.Fatal(err)
	}
	if ConfirmInvite("WRONG234") {
		t.Fatal("unknown code confirmed")
	}
	if !ConfirmInvite(" " + strings.ToLower(code) + "\n") {
		t.Fatal("valid code (case/space-insensitive) rejected")
	}
	if ConfirmInvite(code) {
		t.Fatal("code confirmed twice")
	}
}

func TestConfirmInviteExpiry(t *testing.T) {
	now := fakeClock(t)
	fresh, _ := GenerateInvite()
	stale, _ := GenerateInvite()

	*now = now.Add(InviteTTL - time.Second)
	if !ConfirmInvite(fresh) {
		t.Fatal("code rejected just before expiry")
	}
	*now = now.Add(time.Second)
	if ConfirmInvite(stale) {
		t.Fatal("code accepted at TTL")
	}
}

func TestInviteHandshake(t *testing.T) {
	now := fakeClock(t)
	decoy, _ := GenerateInvite()
	code, _ := GenerateInvite()

	joinerID, joinerHash := "joinerjoinerjoinerjoinerjoinerjo", bytes.Repeat([]byte{1}, 32)
	hostID, hostHash := "hosthosthosthosthosthosthosthost", bytes.Repeat([]byte{2}, 32)

	joinerMAC := InviteMAC(code, joinerID, joinerHash)
	if _, ok := MatchInvite(joinerID, bytes.Repeat([]byte{3}, 32), joinerMAC); ok {
		t.Fatal("MAC accepted for a different cert hash")
	}
	got, ok := MatchInvite(joinerID, joinerHash, joinerMAC)
	if !ok || got != code {
		t.Fatalf("MatchInvite = %q,%v want %q,true", got, ok, code)
	}
	if !VerifyInviteMAC(code, hostID, hostHash, InviteMAC(got, hostID, hostHash)) {
		t.Fatal("joiner rejects host MAC")
	}
	if VerifyInviteMAC(code, hostID, hostHash, InviteMAC(decoy, hostID, hostHash)) {
		t.Fatal("joiner accepts MAC keyed by a different code")
	}
	if _, ok := MatchInvite(joinerID, joinerHash, joinerMAC); ok {
		t.Fatal("consumed code matched again")
	}

	// 过期的码不能再被 MAC 匹配。
	*now = now.Add(InviteTTL)
	if _, ok := MatchInvite(joinerID, joinerHash, InviteMAC(decoy, joinerID, joinerHash)); ok {
		t.Fatal("expired code matched")
	}
}
