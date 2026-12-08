package transport

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
)

const maxTunnelHeader = 4096

// TunnelMeta identifies the grant and destination of a raw tunnel.
type TunnelMeta struct {
	GrantID    string `json:"grant_id"`
	TargetHost string `json:"target_host"`
	TargetPort uint32 `json:"target_port"`
}

// WriteTunnelHeader writes the length-prefixed JSON preceding the raw payload.
func WriteTunnelHeader(w io.Writer, meta TunnelMeta) error {
	frame, err := json.Marshal(meta)
	if err != nil {
		return fmt.Errorf("encode tunnel header: %w", err)
	}
	if len(frame) > maxTunnelHeader {
		return fmt.Errorf("tunnel header exceeds %d bytes", maxTunnelHeader)
	}
	var prefix [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(prefix[:], uint64(len(frame)))
	if _, err := w.Write(prefix[:n]); err != nil {
		return fmt.Errorf("write tunnel header length: %w", err)
	}
	if _, err := w.Write(frame); err != nil {
		return fmt.Errorf("write tunnel header: %w", err)
	}
	return nil
}

type headerByteReader struct{ io.Reader }

func (r headerByteReader) ReadByte() (byte, error) {
	var b [1]byte
	_, err := io.ReadFull(r.Reader, b[:])
	return b[0], err
}

// ReadTunnelHeader leaves the underlying reader immediately before the raw payload.
func ReadTunnelHeader(r io.Reader) (TunnelMeta, error) {
	var meta TunnelMeta
	length, err := binary.ReadUvarint(headerByteReader{r})
	if err != nil {
		return meta, fmt.Errorf("read tunnel header length: %w", err)
	}
	if length == 0 || length > maxTunnelHeader {
		return meta, fmt.Errorf("invalid tunnel header length %d", length)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return meta, fmt.Errorf("read tunnel header: %w", err)
	}
	if err := json.Unmarshal(body, &meta); err != nil {
		return meta, fmt.Errorf("decode tunnel header: %w", err)
	}
	return meta, nil
}
