package relay_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"
	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/relay"
)

func TestRelayFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "data")
	audit := new(recordedAudit)
	h := relay.NewHandler(checker{allows: func(cap string) bool {
		return cap == "fs:write:"+path || cap == "fs:read:"+path || cap == "fs:read:"+dir
	}}, audit)
	client := relay.NewClient(startRPC(t, h, nil))
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	data := bytes.Repeat([]byte("0123456789"), 30_000) // Spans multiple write frames.
	write, err := client.FSWrite(ctx, &agorav1.FSWriteRequest{GrantId: "grant", Path: path, Data: data})
	if err != nil || write.Written != 300_000 || write.Sha256 != fmt.Sprintf("%x", sha256.Sum256(data)) {
		t.Fatalf("write result = %v, %v", write, err)
	}
	read, err := client.FSRead(ctx, &agorav1.FSReadRequest{GrantId: "grant", Path: path, Offset: 3, Len: 400_000})
	if err != nil || read.Size != 300_000 || read.Eof || !bytes.Equal(read.Data, data[3:3+(256<<10)]) {
		t.Fatalf("bounded read size = %d, EOF = %v, received %d bytes, %v", read.GetSize(), read.GetEof(), len(read.GetData()), err)
	}
	read, err = client.FSRead(ctx, &agorav1.FSReadRequest{GrantId: "grant", Path: path, Offset: 299_996})
	if err != nil || read.Size != 300_000 || !read.Eof || string(read.Data) != "6789" {
		t.Fatalf("tail read = %v, %v", read, err)
	}
	list, err := client.FSList(ctx, &agorav1.FSListRequest{GrantId: "grant", Path: dir})
	if err != nil || len(list.Entries) != 1 || list.Entries[0].Name != "data" || list.Entries[0].IsDir || list.Entries[0].Size != 300_000 {
		t.Fatalf("directory listing = %v, %v", list, err)
	}
	parentSegment := dir + string(filepath.Separator) + "missing" + string(filepath.Separator) + ".." + string(filepath.Separator) + "data"
	_, err = client.FSRead(ctx, &agorav1.FSReadRequest{GrantId: "grant", Path: parentSegment})
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("unclean parent path: %v", err)
	}
	_, err = client.FSRead(ctx, &agorav1.FSReadRequest{GrantId: "grant", Path: path, Offset: 300_001})
	if connect.CodeOf(err) != connect.CodeOutOfRange {
		t.Fatalf("out-of-range offset: %v", err)
	}
	assertEvent(t, audit,
		contracts.AuditEvent{GrantID: "grant", Actor: peer, Action: "fs_write", Target: path, Bytes: 300_000, Result: "ok"},
		contracts.AuditEvent{GrantID: "grant", Actor: peer, Action: "fs_read", Target: path, Bytes: 256 << 10, Result: "ok"},
		contracts.AuditEvent{GrantID: "grant", Actor: peer, Action: "fs_read", Target: path, Bytes: 4, Result: "ok"},
		contracts.AuditEvent{GrantID: "grant", Actor: peer, Action: "fs_list", Target: dir, Result: "ok"},
		contracts.AuditEvent{GrantID: "grant", Actor: peer, Action: "fs_read", Target: parentSegment, Result: "error"},
		contracts.AuditEvent{GrantID: "grant", Actor: peer, Action: "fs_read", Target: path, Result: "error"},
	)
}

func TestFileGrantCannotFollowSymlink(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(root, "secret")
	alias := filepath.Join(root, "allowed")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, alias); err != nil {
		t.Fatal(err)
	}
	audit := new(recordedAudit)
	client := relay.NewClient(startRPC(t, relay.NewHandler(checkCap("fs:read:"+alias), audit), nil))
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	response, err := client.FSRead(ctx, &agorav1.FSReadRequest{GrantId: "grant", Path: alias})
	if connect.CodeOf(err) != connect.CodeInvalidArgument || response != nil {
		t.Fatalf("reading through a symlink returned %v, %v", response, err)
	}
	assertEvent(t, audit, contracts.AuditEvent{GrantID: "grant", Actor: peer, Action: "fs_read", Target: alias, Result: "error"})
}
