package grants_test

import (
	"errors"
	"testing"

	"github.com/linze0721/agora/internal/grants"
)

func TestParseCapabilities(t *testing.T) {
	for _, tt := range []struct {
		kind grants.Kind
		spec string
	}{
		{grants.KindTCP, "192.0.2.0/24:443"},
		{grants.KindHTTP, "https://*.example.test/api/*"},
		{grants.KindFS, "read:/data/**/report?.txt"},
		{grants.KindAgent, "node:worker"},
	} {
		t.Run(string(tt.kind), func(t *testing.T) {
			kind, spec, err := grants.Parse(string(tt.kind) + ":" + tt.spec)
			if err != nil || kind != tt.kind || spec != tt.spec {
				t.Fatalf("Parse = (%q, %q, %v), want (%q, %q, nil)", kind, spec, err, tt.kind, tt.spec)
			}
		})
	}
	for _, cap := range []string{
		"tcp", "unknown:cap", "tcp:192.0.2.0/33:443", "tcp:192.0.2.1:65536",
		"http:ftp://example.test/", "http:https://*example.test/api", "http:https://example.test/api/../admin",
		"fs:delete:/data/**", "fs:read:data/**", "fs:read:/data/[", "fs:read:/data/foo**",
		"agent:node:", "agent:node:worker:extra",
	} {
		if _, _, err := grants.Parse(cap); !errors.Is(err, grants.ErrInvalidCap) {
			t.Errorf("Parse(%q) error = %v, want ErrInvalidCap", cap, err)
		}
	}
}

func TestCapabilityCoverage(t *testing.T) {
	for _, tt := range []struct {
		name, grant, request string
		want                 bool
	}{
		{"TCP network address", "tcp:192.0.2.64/26:443", "tcp:192.0.2.64:443", true},
		{"TCP broadcast address", "tcp:192.0.2.64/26:443", "tcp:192.0.2.127:443", true},
		{"TCP below network", "tcp:192.0.2.64/26:443", "tcp:192.0.2.63:443", false},
		{"TCP above broadcast", "tcp:192.0.2.64/26:443", "tcp:192.0.2.128:443", false},
		{"TCP wrong port", "tcp:192.0.2.64/26:443", "tcp:192.0.2.64:80", false},
		{"TCP wildcard port", "tcp:192.0.2.64/26:*", "tcp:192.0.2.64:65535", true},
		{"TCP wildcard request", "tcp:192.0.2.64/26:*", "tcp:192.0.2.64:*", false},
		{"TCP IPv6 prefix", "tcp:[2001:db8::/32]:443", "tcp:[2001:db8::1]:443", true},
		{"HTTP subdomain and path", "http:https://*.example.test/api/*", "http:https://deep.sub.example.test:443/api/v1", true},
		{"HTTP prefix itself", "http:https://example.test/api", "http:https://example.test/api", true},
		{"HTTP scheme differs", "http:https://*.example.test/api/*", "http:http://sub.example.test/api/v1", false},
		{"HTTP port differs", "http:https://example.test/api", "http:https://example.test:8443/api/v1", false},
		{"HTTP wildcard excludes apex", "http:https://*.example.test/api/*", "http:https://example.test/api/v1", false},
		{"HTTP label boundary", "http:https://*.example.test/api/*", "http:https://notexample.test/api/v1", false},
		{"HTTP segment boundary", "http:https://example.test/api", "http:https://example.test/api-private/v1", false},
		{"HTTP encoded separators", "http:https://example.test/api", "http:https://example.test/api/x%2f..%2f..%2fadmin", false},
		{"HTTP encoded dot segments", "http:https://example.test/api", "http:https://example.test/api/%2e%2e/admin", false},
		{"FS zero recursive segments", "fs:read:/data/**/report?.txt", "fs:read:/data/report1.txt", true},
		{"FS many recursive segments", "fs:read:/data/**/report?.txt", "fs:read:/data/a/b/report2.txt", true},
		{"FS literal directory boundary", "fs:read:/data/**", "fs:read:/database/report1.txt", false},
		{"FS root recursive glob", "fs:read:/**", "fs:read:/", true},
		{"FS ordinary star cannot recurse", "fs:read:/data/*/report?.txt", "fs:read:/data/a/b/report2.txt", false},
		{"FS read and write distinct", "fs:write:/data/**", "fs:read:/data/report1.txt", false},
		{"agent exact", "agent:node:worker", "agent:node:worker", true},
		{"agent wrong node", "agent:node:worker", "agent:other:worker", false},
		{"agent wrong name", "agent:node:worker", "agent:node:worker-2", false},
		{"different kinds", "agent:node:worker", "fs:read:/data/worker", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := grants.Covers(tt.grant, tt.request); got != tt.want {
				t.Errorf("Covers(%q, %q) = %t, want %t", tt.grant, tt.request, got, tt.want)
			}
		})
	}
}
