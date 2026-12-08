package mcp

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"

	agorav1 "github.com/linze0721/agora/gen/agora/v1"
	"github.com/linze0721/agora/internal/relay"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type RelayHTTPInput struct {
	Peer       string `json:"peer"`
	GrantID    string `json:"grant_id"`
	Method     string `json:"method"`
	URL        string `json:"url"`
	BodyBase64 string `json:"body_base64,omitempty"`
}

type RelayHTTPOutput struct {
	Status     int         `json:"status"`
	Headers    http.Header `json:"headers"`
	BodyBase64 string      `json:"body_base64"`
}

type FSReadInput struct {
	Peer    string `json:"peer"`
	GrantID string `json:"grant_id"`
	Path    string `json:"path"`
	Offset  uint64 `json:"offset,omitempty"`
	Len     uint32 `json:"len,omitempty"`
}

type FSReadOutput struct {
	DataBase64 string `json:"data_base64"`
	Size       uint64 `json:"size"`
	EOF        bool   `json:"eof"`
}

type FSWriteInput struct {
	Peer       string `json:"peer"`
	GrantID    string `json:"grant_id"`
	Path       string `json:"path"`
	DataBase64 string `json:"data_base64"`
}

type FSWriteOutput struct {
	Written uint64 `json:"written"`
	SHA256  string `json:"sha256"`
}

type FSListInput struct {
	Peer    string `json:"peer"`
	GrantID string `json:"grant_id"`
	Path    string `json:"path"`
}

type FSListOutput struct {
	Entries []*agorav1.FSEntry `json:"entries"`
}

func (s *Service) addRelayTools(server *mcp.Server) {
	addTool(server, "relay_http", "Make an HTTP request through a peer node ID using a grant_id covering the absolute HTTP(S) URL. Supply an HTTP method such as GET or POST and optional standard base64 body. Returns status, headers, and standard base64 response body.", s.relayHTTP)
	addTool(server, "fs_read", "Read a file via a peer node ID and a read grant_id. Supply the remote path and optional byte offset and len. Returns standard base64 data, full file size in bytes, and whether the returned range reaches EOF.", s.fsRead)
	addTool(server, "fs_write", "Write a remote file via a peer node ID and a write grant_id. Supply the remote path and complete file bytes encoded as standard base64. Returns bytes written and their SHA-256 digest.", s.fsWrite)
	addTool(server, "fs_list", "List direct entries of a remote directory. Supply a peer node ID, grant_id covering the path, and the remote directory path.", s.fsList)
}

func (s *Service) relayClient(ctx context.Context, peer string) (*relay.Client, error) {
	if peer == "" {
		return nil, fmt.Errorf("peer node ID is required")
	}
	conn, err := s.deps.Dialer.Dial(ctx, peer)
	if err != nil {
		return nil, fmt.Errorf("dial peer %q: %w", peer, err)
	}
	var addr string
	if s.deps.PeerAddr != nil {
		addr = s.deps.PeerAddr(peer)
	} else {
		record, err := s.deps.Peers.Get(peer)
		if err != nil {
			return nil, fmt.Errorf("resolve peer %q: %w", peer, err)
		}
		if len(record.Addrs) > 0 {
			addr = record.Addrs[0]
		}
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || port == "" {
		return nil, fmt.Errorf("peer %q has no valid host:port address", peer)
	}
	// Conn does not expose the authority of the selected address. Use a
	// real peer address rather than assuming all HTTP adapters ignore it.
	baseURL := url.URL{Scheme: "https", Host: addr}
	return relay.NewClientWithURL(conn, baseURL.String()), nil
}

func (s *Service) relayHTTP(ctx context.Context, in RelayHTTPInput) (RelayHTTPOutput, error) {
	body, err := base64.StdEncoding.DecodeString(in.BodyBase64)
	if err != nil {
		return RelayHTTPOutput{}, fmt.Errorf("decode body_base64: %w", err)
	}
	client, err := s.relayClient(ctx, in.Peer)
	if err != nil {
		return RelayHTTPOutput{}, err
	}
	status, headers, data, err := client.HTTP(ctx, &agorav1.RelayHTTPRequest{GrantId: in.GrantID, Method: in.Method, Url: in.URL, Body: body})
	if err != nil {
		return RelayHTTPOutput{}, err
	}
	return RelayHTTPOutput{Status: status, Headers: headers, BodyBase64: base64.StdEncoding.EncodeToString(data)}, nil
}

func (s *Service) fsRead(ctx context.Context, in FSReadInput) (FSReadOutput, error) {
	client, err := s.relayClient(ctx, in.Peer)
	if err != nil {
		return FSReadOutput{}, err
	}
	res, err := client.FSRead(ctx, &agorav1.FSReadRequest{GrantId: in.GrantID, Path: in.Path, Offset: in.Offset, Len: in.Len})
	if err != nil {
		return FSReadOutput{}, err
	}
	return FSReadOutput{DataBase64: base64.StdEncoding.EncodeToString(res.GetData()), Size: res.GetSize(), EOF: res.GetEof()}, nil
}

func (s *Service) fsWrite(ctx context.Context, in FSWriteInput) (FSWriteOutput, error) {
	data, err := base64.StdEncoding.DecodeString(in.DataBase64)
	if err != nil {
		return FSWriteOutput{}, fmt.Errorf("decode data_base64: %w", err)
	}
	client, err := s.relayClient(ctx, in.Peer)
	if err != nil {
		return FSWriteOutput{}, err
	}
	res, err := client.FSWrite(ctx, &agorav1.FSWriteRequest{GrantId: in.GrantID, Path: in.Path, Data: data})
	if err != nil {
		return FSWriteOutput{}, err
	}
	return FSWriteOutput{Written: res.GetWritten(), SHA256: res.GetSha256()}, nil
}

func (s *Service) fsList(ctx context.Context, in FSListInput) (FSListOutput, error) {
	client, err := s.relayClient(ctx, in.Peer)
	if err != nil {
		return FSListOutput{}, err
	}
	res, err := client.FSList(ctx, &agorav1.FSListRequest{GrantId: in.GrantID, Path: in.Path})
	if err != nil {
		return FSListOutput{}, err
	}
	entries := res.GetEntries()
	if entries == nil {
		entries = []*agorav1.FSEntry{}
	}
	return FSListOutput{Entries: entries}, nil
}
