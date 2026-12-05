package gatewayd

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/aerol-ai/microvm/internal/egress/proxy"
)

func TestProxyConnCapFitsTheMemoryLimit(t *testing.T) {
	const mib = 1 << 20
	for _, tc := range []struct {
		name  string
		limit int64
		want  int
	}{
		{"no limit keeps the default", 0, proxy.DefaultMaxConns},
		{"the chart's 128 MiB", 128 * mib, (128*mib - gatewayBaseBytes) / proxyConnBytes},
		{"256 MiB", 256 * mib, (256*mib - gatewayBaseBytes) / proxyConnBytes},
		{"a limit below the base keeps the floor", 32 * mib, minProxyConns},
		{"a large limit stops at the default", 4096 * mib, proxy.DefaultMaxConns},
	} {
		got := proxyConnCap(tc.limit)
		if got != tc.want {
			t.Errorf("%s: proxyConnCap(%d) = %d, want %d", tc.name, tc.limit, got, tc.want)
		}
		// What the cap allows must fit in the limit it was made for.
		if tc.limit > 0 && got > minProxyConns && gatewayBaseBytes+int64(got)*proxyConnBytes > tc.limit {
			t.Errorf("%s: %d connections need %d bytes, over the %d limit", tc.name, got, gatewayBaseBytes+int64(got)*proxyConnBytes, tc.limit)
		}
	}
}

// cgroupTree writes memory.max files under a fake cgroup root: group ->
// its memory.max ("" writes no file).
func cgroupTree(t *testing.T, limits map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for g, v := range limits {
		dir := filepath.Join(root, filepath.FromSlash(g))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if v != "" {
			if err := os.WriteFile(filepath.Join(dir, "memory.max"), []byte(v+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	return root
}

func TestOwnMemoryLimit(t *testing.T) {
	for _, tc := range []struct {
		name   string
		limits map[string]string
		self   string
		want   int64
	}{
		{"a pod's container (own cgroup namespace)", map[string]string{"/": "134217728"}, "0::/\n", 134217728},
		{"a systemd unit under a limited slice", map[string]string{"/": "", "/system.slice": "536870912", "/system.slice/aerolvm-egress-gateway.service": "max"}, "0::/system.slice/aerolvm-egress-gateway.service\n", 536870912},
		{"the tightest level wins", map[string]string{"/": "", "/a": "268435456", "/a/b": "134217728"}, "0::/a/b\n", 134217728},
		{"no limit anywhere", map[string]string{"/": "max"}, "0::/\n", 0},
		{"no cgroup v2 line", map[string]string{"/": "134217728"}, "1:name=systemd:/\n", 0},
		{"an unreadable limit", map[string]string{"/": "lots"}, "0::/\n", 0},
	} {
		root := cgroupTree(t, tc.limits)
		if got := ownMemoryLimit(root, []byte(tc.self)); got != tc.want {
			t.Errorf("%s: ownMemoryLimit = %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestFitProxyConns(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	root := cgroupTree(t, map[string]string{"/": "134217728"})
	self := filepath.Join(t.TempDir(), "cgroup")
	if err := os.WriteFile(self, []byte("0::/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := Config{}
	fitProxyConns(&cfg, root, self, log)
	if want := proxyConnCap(134217728); cfg.ProxyMaxConns != want {
		t.Fatalf("unset cap on a 128 MiB limit = %d, want %d", cfg.ProxyMaxConns, want)
	}
	cfg = Config{ProxyMaxConns: 9000}
	fitProxyConns(&cfg, root, self, log)
	if cfg.ProxyMaxConns != 9000 {
		t.Fatalf("an operator's cap was replaced: %d", cfg.ProxyMaxConns)
	}
	cfg = Config{}
	fitProxyConns(&cfg, root, filepath.Join(t.TempDir(), "missing"), log)
	if cfg.ProxyMaxConns != proxy.DefaultMaxConns {
		t.Fatalf("no cgroup file = %d, want the default", cfg.ProxyMaxConns)
	}
}
