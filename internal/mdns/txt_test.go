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
	txt := encodeTXT(node, 7400, hash)
	if len(txt) != 4 || txt[2] != "cert=00112233445566778899aabbccddeeff" {
		t.Fatalf("unexpected advertisement: %q", txt)
	}
	got, err := decodeTXT(txt)
	if err != nil || got.nodeID != node || got.port != 7400 || hex.EncodeToString(got.pin[:]) != "00112233445566778899aabbccddeeff" {
		t.Fatalf("decoded advertisement %+v: %v", got, err)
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
