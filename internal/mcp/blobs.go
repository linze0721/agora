package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type BlobPutInput struct {
	DataBase64 string `json:"data_base64"`
	MIME       string `json:"mime"`
	Name       string `json:"name"`
}

type BlobPutOutput struct {
	SHA256 string `json:"sha256"`
}

type BlobGetInput struct {
	SHA256 string `json:"sha256"`
}

type BlobGetOutput struct {
	BlobRef
	MIME       string `json:"mime"`
	DataBase64 string `json:"data_base64"`
}

func (s *Service) addBlobTools(server *mcp.Server) {
	addTool(server, "blob_put", "Store bytes using standard base64 in data_base64, with a MIME type and file name. Use the returned SHA-256 digest to reference the blob in a message.", s.putBlob)
	addTool(server, "blob_get", "Fetch a local blob by its 64-character hexadecimal SHA-256 digest, returning standard base64 data and file metadata.", s.getBlob)
}

func (s *Service) putBlob(ctx context.Context, in BlobPutInput) (BlobPutOutput, error) {
	data, err := base64.StdEncoding.DecodeString(in.DataBase64)
	if err != nil {
		return BlobPutOutput{}, fmt.Errorf("decode data_base64: %w", err)
	}
	digest := sha256.Sum256(data)
	id := hex.EncodeToString(digest[:])
	if _, err := s.deps.Blobs.Put(ctx, bytes.NewReader(data), uint64(len(data)), id, in.MIME, in.Name); err != nil {
		return BlobPutOutput{}, fmt.Errorf("store blob: %w", err)
	}
	return BlobPutOutput{SHA256: id}, nil
}

func (s *Service) getBlob(ctx context.Context, in BlobGetInput) (BlobGetOutput, error) {
	if !validSHA256(in.SHA256) {
		return BlobGetOutput{}, fmt.Errorf("sha256 must be a 64-character hexadecimal SHA-256 digest")
	}
	r, ref, mime, err := s.deps.Blobs.Open(ctx, strings.ToLower(in.SHA256))
	if err != nil {
		return BlobGetOutput{}, fmt.Errorf("open blob: %w", err)
	}
	defer r.Close()
	var encoded strings.Builder
	encoder := base64.NewEncoder(base64.StdEncoding, &encoded)
	if _, err := io.Copy(encoder, r); err != nil {
		return BlobGetOutput{}, fmt.Errorf("read blob: %w", err)
	}
	if err := encoder.Close(); err != nil {
		return BlobGetOutput{}, fmt.Errorf("encode blob: %w", err)
	}
	return BlobGetOutput{
		BlobRef: BlobRef{SHA256: ref.GetSha256(), Size: ref.GetSize(), Name: ref.GetName()},
		MIME:    mime, DataBase64: encoded.String(),
	}, nil
}
