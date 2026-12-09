package mdns

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/linze0721/agora/internal/identity"
)

const pinPrefixLength = 16

type advertisement struct {
	nodeID string
	port   int
	pin    [pinPrefixLength]byte
	name   string // 自报显示名，可空
}

// encodeTXT 只在显示名可被对端接受时才附带 name=，旧解码器忽略该字段。
func encodeTXT(nodeID string, port int, certHash []byte, name string) []string {
	txt := []string{"id=" + nodeID, "rpc=" + strconv.Itoa(port), "cert=" + hex.EncodeToString(certHash[:pinPrefixLength]), "v=1"}
	if identity.ValidDisplayName(name) {
		txt = append(txt, "name="+name)
	}
	return txt
}

func decodeTXT(txt []string) (advertisement, error) {
	var result advertisement
	var id, port, pin, version, name string
	for _, field := range txt {
		key, value, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		var slot *string
		switch key {
		case "id":
			slot = &id
		case "rpc":
			slot = &port
		case "cert":
			slot = &pin
		case "v":
			slot = &version
		case "name":
			slot = &name
		default:
			continue
		}
		if *slot != "" || value == "" {
			return result, fmt.Errorf("empty or duplicate discovery TXT field %s", key)
		}
		*slot = value
	}
	if version != "1" {
		return result, fmt.Errorf("unsupported discovery version %q", version)
	}
	if !validNodeID(id) {
		return result, fmt.Errorf("invalid advertised NodeID")
	}
	rpc, err := parsePort(port)
	if err != nil {
		return result, err
	}
	if len(pin) != hex.EncodedLen(len(result.pin)) {
		return result, fmt.Errorf("invalid certificate pin prefix length")
	}
	if _, err := hex.Decode(result.pin[:], []byte(pin)); err != nil {
		return result, fmt.Errorf("invalid certificate pin prefix: %w", err)
	}
	result.nodeID, result.port = id, rpc
	if identity.ValidDisplayName(name) {
		result.name = name
	}
	return result, nil
}

func validNodeID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= '2' && c <= '7') {
			return false
		}
	}
	return true
}

func parsePort(port string) (int, error) {
	value, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return 0, fmt.Errorf("invalid RPC port %q: %w", port, err)
	}
	if value == 0 {
		return 0, fmt.Errorf("RPC port cannot be zero")
	}
	return int(value), nil
}
