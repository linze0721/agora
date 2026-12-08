package grants

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
)

// ErrInvalidCap indicates that a capability does not follow the grant syntax.
var ErrInvalidCap = errors.New("invalid capability")

// Kind cap 类型。cap 串统一为 "<kind>:<spec>"。
//
// 授权侧（grant 里写的）与请求侧（Check/Covers 的 requestCap）语法：
//
//	tcp:<CIDR|IP>:<port|*>        请求侧：tcp:<IP>:<port>。不接受主机名：调用方先解析再按解析出的 IP 拨号。
//	http:<URL>                    scheme 仅 http/https 且精确匹配；host 精确或 "*.suffix"（任意深度子域，不含 suffix 本身）；
//	                              端口缺省按 scheme 补 80/443；path："/api" 或 "/api/" 或 "/api/*" 按段前缀，"/api*" 按字符串前缀。
//	                              请求侧：具体 URL，含 "."/".." 段、%2F/%5C、反斜杠或控制字符的路径一律拒绝。
//	fs:<read|write>:<GLOB>        绝对且已 Clean 的路径；段内 path.Match 语义，整段 "**" 匹配零或多段。write 不蕴含 read。
//	                              请求侧：绝对且已 Clean 的具体路径（调用方须先规范化再打开同一路径）。
//	agent:<node>:<name>           精确匹配。
//
// IPv4-mapped IPv6 地址按 IPv4 处理。
type Kind string

const (
	KindTCP   Kind = "tcp"
	KindHTTP  Kind = "http"
	KindFS    Kind = "fs"
	KindAgent Kind = "agent"
)

// Parse 按授权侧语法校验 cap，返回类型与 spec（kind 之后的部分）。
func Parse(cap string) (Kind, string, error) {
	if _, err := parse(cap, false); err != nil {
		return "", "", err
	}
	kind, spec, _ := strings.Cut(cap, ":")
	return Kind(kind), spec, nil
}

// Covers 报告授权侧 grantCap 是否覆盖请求侧 requestCap。任一方非法即 false。
func Covers(grantCap, requestCap string) bool {
	return coversAny([]string{grantCap}, requestCap)
}

func coversAny(grantCaps []string, requestCap string) bool {
	r, err := parse(requestCap, true)
	if err != nil {
		return false
	}
	for _, cap := range grantCaps {
		g, err := parse(cap, false)
		if err == nil && g.covers(r) {
			return true
		}
	}
	return false
}

// capability 已解析的 cap；covers 的接收者是授权侧，参数是请求侧。
type capability interface {
	covers(req capability) bool
}

func parse(s string, request bool) (capability, error) {
	kind, spec, ok := strings.Cut(s, ":")
	if !ok {
		return nil, fmt.Errorf("%w %q: missing kind", ErrInvalidCap, s)
	}
	var c capability
	var err error
	switch Kind(kind) {
	case KindTCP:
		c, err = parseTCP(spec, request)
	case KindHTTP:
		c, err = parseHTTP(spec, request)
	case KindFS:
		c, err = parseFS(spec, request)
	case KindAgent:
		c, err = parseAgent(spec)
	default:
		err = errors.New("unknown kind")
	}
	if err != nil {
		return nil, fmt.Errorf("%w %q: %v", ErrInvalidCap, s, err)
	}
	return c, nil
}

type tcpCap struct {
	prefix netip.Prefix // 请求侧为单地址全长前缀
	port   uint16       // 0 = 任意端口（授权侧 "*"）
}

func parseTCP(spec string, request bool) (*tcpCap, error) {
	i := strings.LastIndexByte(spec, ':')
	if i < 0 {
		return nil, errors.New("want <cidr>:<port>")
	}
	host, port := spec[:i], spec[i+1:]
	if len(host) >= 2 && host[0] == '[' && host[len(host)-1] == ']' {
		host = host[1 : len(host)-1]
	}
	c := &tcpCap{}
	if port != "*" || request {
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil || p == 0 {
			return nil, fmt.Errorf("bad port %q", port)
		}
		c.port = uint16(p)
	}
	if strings.Contains(host, "/") {
		if request {
			return nil, errors.New("request target must be a single IP")
		}
		p, err := netip.ParsePrefix(host)
		if err != nil {
			return nil, err
		}
		p = p.Masked()
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		c.prefix = p
		return c, nil
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return nil, err
	}
	if a.Zone() != "" {
		return nil, errors.New("zoned address not allowed")
	}
	a = a.Unmap()
	c.prefix = netip.PrefixFrom(a, a.BitLen())
	return c, nil
}

func (g *tcpCap) covers(req capability) bool {
	r, ok := req.(*tcpCap)
	return ok && g.prefix.Contains(r.prefix.Addr()) && (g.port == 0 || g.port == r.port)
}

type httpCap struct {
	scheme string
	host   string // 小写、去尾点；wildcard 时为 ".suffix"
	wild   bool
	port   uint16 // 已补 scheme 默认端口
	path   string // 授权侧按段前缀时已去尾 "/"（根为 ""）
	raw    bool   // 授权侧 "/api*"：字符串前缀
}

func parseHTTP(spec string, request bool) (*httpCap, error) {
	u, err := url.Parse(spec)
	if err != nil {
		return nil, err
	}
	c := &httpCap{scheme: u.Scheme}
	switch u.Scheme {
	case "http":
		c.port = 80
	case "https":
		c.port = 443
	default:
		return nil, fmt.Errorf("scheme %q not allowed", u.Scheme)
	}
	if u.Opaque != "" || u.Host == "" {
		return nil, errors.New("missing host")
	}
	if !request && (u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "") {
		return nil, errors.New("userinfo/query/fragment not allowed in grant")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if !request {
		if rest, ok := strings.CutPrefix(host, "*."); ok {
			c.wild, host = true, rest
		}
	}
	if host == "" || host[0] == '.' || strings.Contains(host, "..") || strings.Contains(host, "*") {
		return nil, fmt.Errorf("bad host %q", u.Hostname())
	}
	c.host = host
	if c.wild {
		c.host = "." + host
	}
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("bad port %q", p)
		}
		c.port = uint16(n)
	}
	if err := checkURLPath(u); err != nil {
		return nil, err
	}
	p := u.Path
	if p == "" {
		p = "/"
	}
	if request {
		c.path = p
		return c, nil
	}
	if s, ok := strings.CutSuffix(p, "*"); ok {
		p, c.raw = s, !strings.HasSuffix(s, "/")
	}
	if strings.Contains(p, "*") {
		return nil, errors.New("only a trailing * is allowed in path")
	}
	if !c.raw {
		p = strings.TrimSuffix(p, "/")
	}
	c.path = p
	return c, nil
}

// checkURLPath 拒绝目标服务器可能与字面前缀判断不一致的路径。
func checkURLPath(u *url.URL) error {
	esc := strings.ToLower(u.EscapedPath())
	if strings.Contains(esc, "%2f") || strings.Contains(esc, "%5c") {
		return errors.New("encoded slash in path")
	}
	for _, r := range u.Path {
		if r == '\\' || r < 0x20 || r == 0x7f {
			return errors.New("backslash or control character in path")
		}
	}
	for seg := range strings.SplitSeq(u.Path, "/") {
		if seg == "." || seg == ".." {
			return errors.New("dot segment in path")
		}
	}
	return nil
}

func (g *httpCap) covers(req capability) bool {
	r, ok := req.(*httpCap)
	if !ok || r.scheme != g.scheme || r.port != g.port {
		return false
	}
	if g.wild {
		if !strings.HasSuffix(r.host, g.host) {
			return false
		}
	} else if r.host != g.host {
		return false
	}
	if !strings.HasPrefix(r.path, g.path) {
		return false
	}
	return g.raw || len(r.path) == len(g.path) || r.path[len(g.path)] == '/'
}

type fsCap struct {
	write bool
	segs  []string // 去掉前导 "/" 后按 "/" 切分；"/" 为空
}

func parseFS(spec string, request bool) (*fsCap, error) {
	mode, p, ok := strings.Cut(spec, ":")
	if !ok {
		return nil, errors.New("want <read|write>:<path>")
	}
	c := &fsCap{}
	switch mode {
	case "read":
	case "write":
		c.write = true
	default:
		return nil, fmt.Errorf("bad fs mode %q", mode)
	}
	if !strings.HasPrefix(p, "/") || path.Clean(p) != p || strings.IndexByte(p, 0) >= 0 {
		return nil, fmt.Errorf("path %q must be absolute and clean", p)
	}
	if p != "/" {
		c.segs = strings.Split(p[1:], "/")
	}
	if request {
		return c, nil
	}
	for _, s := range c.segs {
		if s == "**" {
			continue
		}
		if strings.Contains(s, "**") {
			return nil, fmt.Errorf("** must be a whole segment in %q", p)
		}
		if _, err := path.Match(s, ""); err != nil {
			return nil, fmt.Errorf("segment %q: %w", s, err)
		}
	}
	return c, nil
}

func (g *fsCap) covers(req capability) bool {
	r, ok := req.(*fsCap)
	return ok && g.write == r.write && matchSegs(g.segs, r.segs)
}

// matchSegs 逐段 path.Match，"**" 匹配零或多段。DP 避免多个 ** 时指数回溯。
func matchSegs(pat, name []string) bool {
	dp := make([]bool, len(name)+1) // dp[j]：已处理的 pat 前缀匹配 name[:j]
	dp[0] = true
	for _, p := range pat {
		if p == "**" {
			for j := 1; j <= len(name); j++ {
				dp[j] = dp[j] || dp[j-1]
			}
			continue
		}
		for j := len(name); j >= 1; j-- {
			dp[j] = dp[j-1] && segMatch(p, name[j-1])
		}
		dp[0] = false
	}
	return dp[len(name)]
}

func segMatch(pat, seg string) bool {
	ok, _ := path.Match(pat, seg) // 模式已在 parseFS 校验
	return ok
}

type agentCap struct{ node, name string }

func parseAgent(spec string) (*agentCap, error) {
	node, name, _ := strings.Cut(spec, ":")
	if node == "" || name == "" || strings.Contains(node, "/") || strings.ContainsAny(name, ":/") {
		return nil, errors.New("want <node>:<name>")
	}
	return &agentCap{node: node, name: name}, nil
}

func (g *agentCap) covers(req capability) bool {
	r, ok := req.(*agentCap)
	return ok && *r == *g
}
