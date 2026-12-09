package mdns

import (
	"encoding/hex"
	"testing"
)

func TestTXTCodecUsesVersionedCertificatePrefix(t *testing.T) {
	const node = "abcdefghijklmnopqrstuvwxyz234567"
	hash, err := hex.DecodeString("00112233445566778899aabbccddeeffffeeddccbbaa99887766554433221100")
	if err != nil {
		t.Fatal(err)
	}
	txt := encodeTXT(node, 7400, hash, "")
	if len(txt) != 4 || txt[2] != "cert=00112233445566778899aabbccddeeff" {
		t.Fatalf("unexpected advertisement: %q", txt)
	}
	got, err := decodeTXT(txt)
	if err != nil || got.nodeID != node || got.port != 7400 || hex.EncodeToString(got.pin[:]) != "00112233445566778899aabbccddeeff" {
		t.Fatalf("decoded advertisement %+v: %v", got, err)
	}
}

func TestTXTCodecCarriesDisplayName(t *testing.T) {
	const node = "abcdefghijklmnopqrstuvwxyz234567"
	hash := make([]byte, 32)
	got, err := decodeTXT(encodeTXT(node, 7400, hash, "研发-机房 A"))
	if err != nil || got.name != "研发-机房 A" {
		t.Fatalf("display name must round-trip: %+v %v", got, err)
	}
	for _, bad := range []string{"a\nb", string(make([]byte, 65))} {
		if txt := encodeTXT(node, 7400, hash, bad); len(txt) != 4 {
			t.Errorf("invalid name %q must not be advertised: %q", bad, txt)
		}
		if got, err := decodeTXT(append(encodeTXT(node, 7400, hash, ""), "name="+bad)); err != nil || got.name != "" {
			t.Errorf("invalid advertised name %q must be dropped: %+v %v", bad, got, err)
		}
	}
}

func TestTXTCodecRejectsUnsupportedVersionAndDuplicateIdentity(t *testing.T) {
	valid := []string{"id=abcdefghijklmnopqrstuvwxyz234567", "rpc=7400", "cert=00112233445566778899aabbccddeeff"}
	for _, records := range [][]string{
		append(valid, "v=2"),
		append(valid, "v=1", "id=bcdefghijklmnopqrstuvwxyz234567a"),
	} {
		if _, err := decodeTXT(records); err == nil {
			t.Errorf("decoded invalid advertisement %q", records)
		}
	}
}
