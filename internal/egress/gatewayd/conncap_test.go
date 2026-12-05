package gatewayd

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/egress"
)

const mib = 1 << 20

// The expected caps are literal numbers, not worked out from the
// constants, so a change to the cost per connection or the base shows up
// here as a changed cap.
func TestProxyConnCapFitsTheMemoryLimit(t *testing.T) {
	for _, tc := range []struct {
		name  string
		limit int64
		want  int
	}{
		{"no limit keeps the default", 0, 16384},
		{"the chart's 128 MiB", 128 * mib, 1024},
		{"96 MiB", 96 * mib, 512},
		{"256 MiB", 256 * mib, 3072},
		{"1 GiB", 1024 * mib, 15360},
		{"a limit below the base keeps the floor", 32 * mib, 256},
		{"a large limit stops at the default", 4096 * mib, 16384},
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

func TestPerSandboxConnCap(t *testing.T) {
	for _, tc := range []struct {
		name    string
		nodeCap int
		want    int
	}{
		{"the floor node cap keeps a usable share", 256, 32},
		{"96 MiB", 512, 32},
		{"the chart's 128 MiB", 1024, 64},
		{"256 MiB", 3072, 192},
		{"a share at the default", 8192, 512},
		{"no limit keeps the default", 16384, 512},
	} {
		got := perSandboxConnCap(tc.nodeCap)
		if got != tc.want {
			t.Errorf("%s: perSandboxConnCap(%d) = %d, want %d", tc.name, tc.nodeCap, got, tc.want)
		}
		// Above the floor, 16 sandboxes at their cap fit under the node cap.
		if tc.nodeCap >= minPerSandboxConns*perSandboxShare && got*perSandboxShare > tc.nodeCap {
			t.Errorf("%s: %d per sandbox lets %d sandboxes fill %d", tc.name, got, tc.nodeCap/got, tc.nodeCap)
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

// levelCounter counts the records logged at each level.
type levelCounter struct {
	mu sync.Mutex
	n  map[slog.Level]int
}

func (c *levelCounter) Enabled(context.Context, slog.Level) bool { return true }
func (c *levelCounter) Handle(_ context.Context, r slog.Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n == nil {
		c.n = map[slog.Level]int{}
	}
	c.n[r.Level]++
	return nil
}
func (c *levelCounter) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *levelCounter) WithGroup(string) slog.Handler      { return c }

func (c *levelCounter) count(l slog.Level) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n[l]
}

// fakeSelfCgroup is a /proc/self/cgroup naming the root group of a fake
// tree whose memory.max is limit ("" for none).
func fakeSelfCgroup(t *testing.T, limit string) (root, self string) {
	t.Helper()
	root = cgroupTree(t, map[string]string{"/": limit})
	self = filepath.Join(t.TempDir(), "cgroup")
	if err := os.WriteFile(self, []byte("0::/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root, self
}

func TestFitProxyConns(t *testing.T) {
	for _, tc := range []struct {
		name        string
		limit       string // the container's memory.max; "" none
		noCgroup    bool   // no /proc/self/cgroup to read
		node, per   int    // what the operator set; 0 unset
		wantNode    int
		wantPer     int
		wantWarning bool
	}{
		{name: "nothing set, the chart's 128 MiB", limit: "134217728", wantNode: 1024, wantPer: 64},
		{name: "nothing set, 256 MiB", limit: "268435456", wantNode: 3072, wantPer: 192},
		{name: "nothing set, a tiny limit", limit: "33554432", wantNode: 256, wantPer: 32},
		{name: "nothing set, no limit", limit: "max", wantNode: 16384, wantPer: 512},
		{name: "nothing set, no cgroup file", noCgroup: true, wantNode: 16384, wantPer: 512},
		{name: "the operator's node cap keeps the default per sandbox", limit: "134217728", node: 9000, wantNode: 9000, wantPer: 512},
		{name: "the operator's per-sandbox cap beside a fitted node cap", limit: "134217728", per: 100, wantNode: 1024, wantPer: 100},
		{name: "the operator's per-sandbox cap over a fitted node cap is kept", limit: "134217728", per: 2000, wantNode: 1024, wantPer: 2000, wantWarning: true},
		{name: "both the operator's, per sandbox over the node", node: 300, per: 400, wantNode: 300, wantPer: 400, wantWarning: true},
		{name: "both the operator's, per sandbox under the node", node: 4000, per: 100, wantNode: 4000, wantPer: 100},
		{name: "the operator's node cap under the default per sandbox", node: 300, wantNode: 300, wantPer: 512, wantWarning: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, self := fakeSelfCgroup(t, tc.limit)
			if tc.noCgroup {
				self = filepath.Join(t.TempDir(), "missing")
			}
			h := &levelCounter{}
			cfg := Config{ProxyMaxConns: tc.node, ProxyMaxPerSandbox: tc.per}
			fitProxyConns(&cfg, root, self, slog.New(h))
			if cfg.ProxyMaxConns != tc.wantNode || cfg.ProxyMaxPerSandbox != tc.wantPer {
				t.Fatalf("caps = %d per node, %d per sandbox; want %d, %d", cfg.ProxyMaxConns, cfg.ProxyMaxPerSandbox, tc.wantNode, tc.wantPer)
			}
			warnings := 0
			if tc.wantWarning {
				warnings = 1
			}
			if got := h.count(slog.LevelWarn); got != warnings {
				t.Fatalf("%d warnings, want %d", got, warnings)
			}
		})
	}
}

// Run, from the environment as RunCLI reads it, hands New the caps that
// fit the memory limit. This fails if FromEnv sets a node cap again (the
// fixed 16384 would be kept as the operator's) or Run stops calling
// fitProxyConns (New would get 0, and the proxy its fixed defaults).
func TestRunFitsTheProxyCaps(t *testing.T) {
	origKernel, origNew := productionKernel, newDaemon
	origRoot, origSelf := cgroupRoot, procSelfCgroup
	t.Cleanup(func() {
		productionKernel, newDaemon = origKernel, origNew
		cgroupRoot, procSelfCgroup = origRoot, origSelf
	})
	productionKernel = func() (egress.Backend, egress.ConntrackFlusher) { return egress.NewMemBackend(), nil }
	cgroupRoot, procSelfCgroup = fakeSelfCgroup(t, "134217728")
	stop := errors.New("stop before serving")
	var got Config
	newDaemon = func(cfg Config, _ Deps, _ *slog.Logger) (*Daemon, error) {
		got = cfg
		return nil, stop
	}
	for _, env := range []string{"SB_EGRESS_OPERATOR_FILE", "SB_EGRESS_GATEWAY_MODE", "SB_OTEL_TRACES_ENABLED", "SB_OTEL_TRACES_ENDPOINT", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"} {
		t.Setenv(env, "")
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, tc := range []struct {
		name              string
		node, per         string
		wantNode, wantPer int
	}{
		{"nothing set", "", "", 1024, 64},
		{"the operator's node cap", "9000", "", 9000, 512},
		{"the operator's per-sandbox cap", "", "100", 1024, 100},
	} {
		t.Setenv("SB_EGRESS_PROXY_MAX_CONNS", tc.node)
		t.Setenv("SB_EGRESS_PROXY_MAX_CONNS_PER_SANDBOX", tc.per)
		got = Config{}
		if err := RunCLI(context.Background(), log); !errors.Is(err, stop) {
			t.Fatalf("%s: RunCLI = %v, want it to reach New", tc.name, err)
		}
		if got.ProxyMaxConns != tc.wantNode || got.ProxyMaxPerSandbox != tc.wantPer {
			t.Fatalf("%s: New got %d per node, %d per sandbox; want %d, %d", tc.name, got.ProxyMaxConns, got.ProxyMaxPerSandbox, tc.wantNode, tc.wantPer)
		}
	}
}
