package contracts

import (
	"context"
	"net"
	"time"

	agorav1 "github.com/linze0721/agora/gen/agora/v1"
)

type RelayHandler interface {
	// 以下为服务端（资源主人）侧实现，校验 grant 后执行并写审计。
	HandleHTTP(ctx context.Context, req *agorav1.RelayHTTPRequest, send func(*agorav1.RelayHTTPResponse) error) error
	HandleFSRead(ctx context.Context, req *agorav1.FSReadRequest, send func(*agorav1.FSReadResponse) error) error
	HandleFSWrite(ctx context.Context, recv func() (*agorav1.FSWriteRequest, error)) (*agorav1.FSWriteResponse, error)
	HandleFSList(ctx context.Context, req *agorav1.FSListRequest) (*agorav1.FSListResponse, error)
	// AcceptTunnel 处理对端打开的隧道（QUIC 流或降级 bidi 统一抽象为 net.Conn + 头部）。
	AcceptTunnel(ctx context.Context, grantID, targetHost string, targetPort uint32, conn net.Conn) error
}

// TunnelManager 本节点作为请求方：本地端口监听→远端。
type TunnelManager interface {
	Open(ctx context.Context, agent, peerNodeID, grantID, targetHost string, targetPort uint32) (localAddr string, tunnelID string, err error)
	Close(tunnelID string) error
	List() []TunnelInfo
}

type TunnelInfo struct {
	ID         string
	Peer       string
	Target     string
	LocalAddr  string
	GrantID    string
	OpenedAt   time.Time
	ExpiresAt  time.Time
	BytesIn    uint64
	BytesOut   uint64
}
