package contracts

import (
	"context"
	"net"

	"connectrpc.com/connect"
)

// Conn 抽象一条到对端节点的连接（QUIC 或降级 H2）。
type Conn interface {
	// HTTPClient 返回跑在该连接上的 connect HTTP client。
	HTTPClient() connect.HTTPClient
	// OpenTunnel 打开一条 TCP 隧道流（QUIC agora/tun 或降级 bidi）。
	OpenTunnel(ctx context.Context, grantID, targetHost string, targetPort uint32) (net.Conn, error)
	Close() error
}

// Dialer 按 NodeID 拨号，内部做 QUIC/TCP 竞速、缓存与后台重试。
type Dialer interface {
	Dial(ctx context.Context, nodeID string) (Conn, error)
	Close(nodeID string)
}

// Discovery mDNS 广播/浏览。
type Discovery interface {
	// Run 启动广播+浏览，阻塞到 ctx 取消。发现变化回调 peerStore 更新。
	Run(ctx context.Context) error
}
