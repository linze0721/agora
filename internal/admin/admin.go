// Package admin 实现 AdminService 服务端：grant 登记、blob 传输、witness、审计查询、peer 信息。
package admin

import (
	"context"
	"io"

	"connectrpc.com/connect"
	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/gen/agora/v1/agorav1connect"
	"github.com/linze0721/agora/internal/audit"
	"github.com/linze0721/agora/internal/blob"
	"github.com/linze0721/agora/internal/contracts"
	"github.com/linze0721/agora/internal/grants"
)

const blobChunk = 256 * 1024

type Server struct {
	agorav1connect.UnimplementedAdminServiceHandler
	grants     *grants.Checker
	blobs      *blob.Store
	audit      contracts.AuditLog
	witness    *audit.Witness
	id         contracts.Identity
	topicsFn   func() []string
	outboxHigh func() uint64
	version    string
}

func NewServer(g *grants.Checker, b *blob.Store, a contracts.AuditLog, w *audit.Witness,
	id contracts.Identity, topicsFn func() []string, outboxHigh func() uint64, version string) *Server {
	return &Server{grants: g, blobs: b, audit: a, witness: w, id: id,
		topicsFn: topicsFn, outboxHigh: outboxHigh, version: version}
}

func (s *Server) GrantPresent(ctx context.Context, req *connect.Request[agorav1.GrantPresentRequest]) (*connect.Response[agorav1.GrantPresentResponse], error) {
	g := req.Msg.Grant
	if g == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errStr("nil grant"))
	}
	if err := s.grants.Register(ctx, g); err != nil {
		return connect.NewResponse(&agorav1.GrantPresentResponse{Accepted: false, Reason: err.Error()}), nil
	}
	return connect.NewResponse(&agorav1.GrantPresentResponse{Accepted: true}), nil
}

func (s *Server) BlobPut(ctx context.Context, stream *connect.ClientStream[agorav1.BlobPutRequest]) (*connect.Response[agorav1.BlobPutResponse], error) {
	if !stream.Receive() {
		return nil, connect.NewError(connect.CodeInvalidArgument, errStr("empty blob stream"))
	}
	first := stream.Msg()
	pr, pw := io.Pipe()
	type result struct {
		already bool
		err     error
	}
	resCh := make(chan result, 1)
	go func() {
		already, err := s.blobs.Put(ctx, pr, first.Size, first.Sha256, first.Mime, first.Name)
		resCh <- result{already, err}
	}()

	writeChunk := func(c []byte) error {
		if len(c) == 0 {
			return nil
		}
		_, err := pw.Write(c)
		return err
	}
	var pipeErr error
	if err := writeChunk(first.Chunk); err != nil {
		pipeErr = err
	}
	for pipeErr == nil && stream.Receive() {
		if err := writeChunk(stream.Msg().Chunk); err != nil {
			pipeErr = err
		}
	}
	pw.Close()
	res := <-resCh
	if pipeErr != nil {
		return nil, connect.NewError(connect.CodeInternal, pipeErr)
	}
	if res.err != nil {
		return nil, connect.NewError(connect.CodeInternal, res.err)
	}
	return connect.NewResponse(&agorav1.BlobPutResponse{Sha256: first.Sha256, AlreadyHad: res.already}), nil
}

func (s *Server) BlobGet(ctx context.Context, req *connect.Request[agorav1.BlobGetRequest], stream *connect.ServerStream[agorav1.BlobGetResponse]) error {
	rc, ref, mime, err := s.blobs.Open(ctx, req.Msg.Sha256)
	if err != nil {
		return connect.NewError(connect.CodeNotFound, err)
	}
	defer rc.Close()
	if off := req.Msg.Offset; off > 0 {
		if _, err := io.CopyN(io.Discard, rc, int64(off)); err != nil && err != io.EOF {
			return connect.NewError(connect.CodeInternal, err)
		}
	}
	buf := make([]byte, blobChunk)
	sent := uint64(0)
	firstFrame := true
	for {
		n, rerr := rc.Read(buf)
		if n > 0 {
			resp := &agorav1.BlobGetResponse{Chunk: buf[:n]}
			if firstFrame {
				resp.Size = ref.Size
				resp.Mime = mime
				resp.Name = ref.Name
				firstFrame = false
			}
			sent += uint64(n)
			resp.Eof = sent+req.Msg.Offset >= ref.Size
			if err := stream.Send(resp); err != nil {
				return err
			}
		}
		if rerr == io.EOF {
			if firstFrame { // 空 blob 或 offset 越界也要给一帧元数据
				if err := stream.Send(&agorav1.BlobGetResponse{Size: ref.Size, Mime: mime, Name: ref.Name, Eof: true}); err != nil {
					return err
				}
			}
			return nil
		}
		if rerr != nil {
			return connect.NewError(connect.CodeInternal, rerr)
		}
	}
}

func (s *Server) WitnessPublish(ctx context.Context, req *connect.Request[agorav1.WitnessPublishRequest]) (*connect.Response[agorav1.WitnessPublishResponse], error) {
	head := req.Msg.Head
	if head == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errStr("nil head"))
	}
	// TODO(集成): 用 peer ed25519 验签 head.Sig 后再存。
	if err := s.witness.Put(head); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&agorav1.WitnessPublishResponse{}), nil
}

func (s *Server) AuditQuery(ctx context.Context, req *connect.Request[agorav1.AuditQueryRequest]) (*connect.Response[agorav1.AuditQueryResponse], error) {
	records, gaps, head, err := s.audit.Query(req.Msg.GrantId, req.Msg.FromSeq)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&agorav1.AuditQueryResponse{Records: records, Gaps: gaps, Head: head}), nil
}

func (s *Server) PeerInfo(ctx context.Context, _ *connect.Request[agorav1.PeerInfoRequest]) (*connect.Response[agorav1.PeerInfoResponse], error) {
	topics := []string{}
	if s.topicsFn != nil {
		topics = s.topicsFn()
	}
	var high uint64
	if s.outboxHigh != nil {
		high = s.outboxHigh()
	}
	return connect.NewResponse(&agorav1.PeerInfoResponse{
		Identity: &agorav1.NodeIdentity{
			NodeId:      s.id.NodeID(),
			DisplayName: s.id.DisplayName(),
			Ed25519Pub:  s.id.Ed25519Pub(),
			CertHash:    s.id.CertHash(),
		},
		Topics:     topics,
		OutboxHigh: high,
		Version:    s.version,
	}), nil
}

type errStr string

func (e errStr) Error() string { return string(e) }
