package relay

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"connectrpc.com/connect"
	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/contracts"
)

func (h *Handler) FSRead(ctx context.Context, req *connect.Request[agorav1.FSReadRequest], stream *connect.ServerStream[agorav1.FSReadResponse]) error {
	return h.handleFSRead(ctx, req.Msg, stream.Send)
}

func (h *Handler) handleFSRead(ctx context.Context, req *agorav1.FSReadRequest, send func(*agorav1.FSReadResponse) error) (err error) {
	event := auditEvent(ctx, "fs_read", req.GrantId, req.Path)
	defer h.finish(ctx, &event, &err)
	root, name, err := h.fileTarget(&event, "read")
	if err != nil {
		return err
	}
	defer root.Close()
	file, info, err := openFile(root, name)
	if err != nil {
		return fileError("open file", err)
	}
	defer file.Close()

	size := uint64(info.Size())
	if req.Offset > size {
		return rpcError(connect.CodeOutOfRange, "file offset exceeds size")
	}
	length := uint64(req.Len)
	if length == 0 || length > fileChunkSize {
		length = fileChunkSize
	}
	remaining := min(length, size-req.Offset)
	if remaining == 0 {
		return send(&agorav1.FSReadResponse{Size: size, Eof: true})
	}
	buf := make([]byte, min(uint64(chunkSize), remaining))
	offset := req.Offset
	for remaining > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := file.ReadAt(buf[:min(uint64(len(buf)), remaining)], int64(offset))
		if err != nil {
			return fmt.Errorf("read file range: %w", err)
		}
		offset += uint64(n)
		remaining -= uint64(n)
		msg := &agorav1.FSReadResponse{Data: buf[:n], Eof: offset == size}
		if event.Bytes == 0 {
			msg.Size = size
		}
		if err := send(msg); err != nil {
			return fmt.Errorf("send file range: %w", err)
		}
		event.Bytes += uint64(n)
	}
	return nil
}

func (h *Handler) FSWrite(ctx context.Context, stream *connect.ClientStream[agorav1.FSWriteRequest]) (*connect.Response[agorav1.FSWriteResponse], error) {
	res, err := h.handleFSWrite(ctx, func() (*agorav1.FSWriteRequest, error) {
		if stream.Receive() {
			return stream.Msg(), nil
		}
		if err := stream.Err(); err != nil {
			return nil, err
		}
		return nil, io.EOF
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(res), nil
}

func (h *Handler) handleFSWrite(ctx context.Context, recv func() (*agorav1.FSWriteRequest, error)) (_ *agorav1.FSWriteResponse, err error) {
	first, err := recv()
	event := auditEvent(ctx, "fs_write", first.GetGrantId(), first.GetPath())
	defer h.finish(ctx, &event, &err)
	if errors.Is(err, io.EOF) {
		return nil, invalid("missing file write metadata")
	}
	if err != nil {
		return nil, fmt.Errorf("receive file write metadata: %w", err)
	}
	root, name, err := h.fileTarget(&event, "write")
	if err != nil {
		return nil, err
	}
	defer root.Close()
	mode := os.FileMode(0o600)
	if info, err := root.Lstat(name); err == nil {
		if !info.Mode().IsRegular() {
			return nil, invalid("file write target must be a regular file")
		}
		mode = info.Mode().Perm()
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fileError("stat write target", err)
	}
	temp := ".agora-relay-" + rand.Text()
	file, err := root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return nil, fileError("create temporary file", err)
	}
	defer root.Remove(temp)
	defer file.Close()
	hash := sha256.New()
	for frame := first; ; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, err := file.Write(frame.Data)
		event.Bytes += uint64(n)
		if err != nil {
			return nil, fileError("write file", err)
		}
		_, _ = hash.Write(frame.Data)
		next, err := recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("receive file data: %w", err)
		}
		if frame.Final || next.GrantId != "" || next.Path != "" {
			return nil, invalid("unexpected file write frame")
		}
		frame = next
	}
	if err := file.Close(); err != nil {
		return nil, fileError("close file", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := root.Rename(temp, name); err != nil {
		return nil, fileError("replace file", err)
	}
	return &agorav1.FSWriteResponse{Written: event.Bytes, Sha256: hex.EncodeToString(hash.Sum(nil))}, nil
}

func (h *Handler) FSList(ctx context.Context, req *connect.Request[agorav1.FSListRequest]) (*connect.Response[agorav1.FSListResponse], error) {
	res, err := h.handleFSList(ctx, req.Msg)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(res), nil
}

func (h *Handler) handleFSList(ctx context.Context, req *agorav1.FSListRequest) (_ *agorav1.FSListResponse, err error) {
	event := auditEvent(ctx, "fs_list", req.GrantId, req.Path)
	defer h.finish(ctx, &event, &err)
	root, name, err := h.fileTarget(&event, "read")
	if err != nil {
		return nil, err
	}
	defer root.Close()
	dir, err := openDirectory(root, name)
	if err != nil {
		return nil, fileError("open directory", err)
	}
	defer dir.Close()
	entries, err := fs.ReadDir(dir.FS(), ".")
	if err != nil {
		return nil, fileError("list directory", err)
	}
	res := &agorav1.FSListResponse{Entries: make([]*agorav1.FSEntry, 0, len(entries))}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			return nil, fileError("stat directory entry", err)
		}
		res.Entries = append(res.Entries, &agorav1.FSEntry{Name: entry.Name(), Size: uint64(info.Size()), IsDir: entry.IsDir(), ModTime: info.ModTime().Unix()})
	}
	return res, nil
}

func (h *Handler) fileTarget(event *contracts.AuditEvent, mode string) (*os.Root, string, error) {
	for part := range strings.FieldsFuncSeq(event.Target, pathSeparator) {
		if part == ".." {
			return nil, "", invalid("parent path segments are not allowed")
		}
	}
	path := filepath.Clean(event.Target)
	if !filepath.IsAbs(path) {
		return nil, "", invalid("expected an absolute file path")
	}
	if err := h.authorize(event, "fs:"+mode+":"+path); err != nil {
		return nil, "", err
	}
	volume := filepath.VolumeName(path)
	rootPath := volume + string(filepath.Separator)
	path = strings.TrimPrefix(path, rootPath)
	if path == "" {
		path = "."
	}
	dir, name := filepath.Split(path)
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return nil, "", fileError("open filesystem root", err)
	}
	// Pin each authorized directory by handle; neither the request nor a symlink
	// may redirect an authorized path to another directory or file.
	for part := range strings.FieldsFuncSeq(dir, pathSeparator) {
		next, err := openDirectory(root, part)
		root.Close()
		if err != nil {
			return nil, "", fileError("open file parent", err)
		}
		root = next
	}
	return root, name, nil
}

func pathSeparator(r rune) bool { return r == '/' || r == filepath.Separator }

func openDirectory(root *os.Root, name string) (*os.Root, error) {
	before, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.IsDir() {
		return nil, invalid("expected a directory without symbolic links")
	}
	dir, err := root.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	after, err := dir.Stat(".")
	if err != nil || !os.SameFile(before, after) {
		dir.Close()
		if err != nil {
			return nil, err
		}
		return nil, invalid("directory changed while opening it")
	}
	return dir, nil
}

func openFile(root *os.Root, name string) (*os.File, os.FileInfo, error) {
	before, err := root.Lstat(name)
	if err != nil {
		return nil, nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, nil, invalid("read target must be a regular file")
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err != nil || !os.SameFile(before, info) {
		file.Close()
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, invalid("file changed while opening it")
	}
	return file, info, nil
}

func fileError(action string, err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return connect.NewError(connect.CodeNotFound, fmt.Errorf("%s: %w", action, err))
	}
	return fmt.Errorf("%s: %w", action, err)
}
