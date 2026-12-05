package gatewayd

import (
	"log/slog"
	"os"
	"path"
	"strings"

	"github.com/aerol-ai/microvm/internal/egress/proxy"
	"github.com/aerol-ai/microvm/pkg/capacity"
)

// The proxy's node-wide connection cap, when SB_EGRESS_PROXY_MAX_CONNS is
// not set, is as many connections as the gateway's memory limit holds.
// The fixed default (proxy.DefaultMaxConns, 16384) was sized for the
// fleet, not for the container, and does not fit the chart's egress
// container. A cap that fits turns a new connection away (429, or a TLS
// alert) while the gateway keeps serving the ones it holds.
const (
	// proxyConnBytes is one proxied connection's cost to the gateway's
	// cgroup, with room. Measured on Linux with held CONNECT tunnels (raw,
	// and TLS), counting the kernel memory the cgroup charges too: three
	// goroutines' stacks, the heap, the rest of the Go runtime's share, and
	// the two sockets and two splice pipes in the kernel. The room is for
	// garbage: between collections Go lets the heap grow by its live size
	// plus the goroutine stacks.
	proxyConnBytes = 64 << 10
	// gatewayBaseBytes is the gateway with no connection, with room for
	// what fills as it runs: the DNS filter, the audit ring, learned names.
	gatewayBaseBytes = 64 << 20
	// minProxyConns keeps a gateway on a very small limit usable at all.
	minProxyConns = 256
	// perSandboxShare: with a fitted node cap, one sandbox holds at most
	// this share of it (1/16). The limiter only caps each sandbox; it does
	// not share the node cap out fairly, so the per-sandbox cap must be
	// well under the node cap for a few busy sandboxes to leave room for
	// the rest of the node.
	perSandboxShare = 16
	// minPerSandboxConns keeps a sandbox behind a small gateway usable: a
	// package install or a browser opens tens of connections at once.
	minPerSandboxConns = 32
)

// proxyConnCap is the cap for a gateway whose memory limit is limit bytes;
// 0 is no limit, which keeps the fixed default.
func proxyConnCap(limit int64) int {
	if limit <= 0 {
		return proxy.DefaultMaxConns
	}
	n := (limit - gatewayBaseBytes) / proxyConnBytes
	return int(min(max(n, minProxyConns), int64(proxy.DefaultMaxConns)))
}

// perSandboxConnCap is the per-sandbox cap under a fitted node cap of
// nodeCap: a 16th of it, at least minPerSandboxConns and at most the
// fixed default (proxy.DefaultMaxConnsPerSandbox). A gateway with no
// memory limit (node cap 16384) keeps that default.
func perSandboxConnCap(nodeCap int) int {
	return min(max(nodeCap/perSandboxShare, minPerSandboxConns), proxy.DefaultMaxConnsPerSandbox)
}

// ownMemoryLimit is the memory limit the kernel holds this process to: the
// tightest memory.max on its cgroup v2 group and every group above it, as
// /proc/self/cgroup names the group (in a container with its own cgroup
// namespace, a Kubernetes pod's, that is "/", the container's own group).
// 0 when there is none, or no cgroup v2 to read.
func ownMemoryLimit(root string, procSelfCgroup []byte) int64 {
	group, ok := "", false
	for _, line := range strings.Split(string(procSelfCgroup), "\n") {
		if g, found := strings.CutPrefix(line, "0::"); found {
			group, ok = path.Clean("/"+strings.TrimSpace(g)), true
			break
		}
	}
	if !ok {
		return 0
	}
	l, err := capacity.ReadCgroupLimit(root, group)
	if err != nil {
		return 0
	}
	return l.MemoryBytes
}

// fitProxyConns fills in the proxy's caps the operator left unset (0).
// The node cap fits the memory limit. The per-sandbox cap is a share of
// a fitted node cap, and the fixed default beside an operator's node cap.
// An operator's value is never replaced: a per-sandbox cap above the node
// cap is kept, with a warning, since one sandbox can then hold them all.
func fitProxyConns(cfg *Config, root, procSelfCgroupFile string, log *slog.Logger) {
	fitted := cfg.ProxyMaxConns <= 0
	if fitted {
		b, _ := os.ReadFile(procSelfCgroupFile)
		limit := ownMemoryLimit(root, b)
		cfg.ProxyMaxConns = proxyConnCap(limit)
		if cfg.ProxyMaxPerSandbox <= 0 {
			cfg.ProxyMaxPerSandbox = perSandboxConnCap(cfg.ProxyMaxConns)
		}
		log.Info("egress gateway: proxy connection cap fits the memory limit", "memory_limit_bytes", limit,
			"max_conns", cfg.ProxyMaxConns, "max_conns_per_sandbox", cfg.ProxyMaxPerSandbox)
	}
	if cfg.ProxyMaxPerSandbox <= 0 {
		cfg.ProxyMaxPerSandbox = proxy.DefaultMaxConnsPerSandbox
	}
	if cfg.ProxyMaxPerSandbox > cfg.ProxyMaxConns {
		log.Warn("egress gateway: the per-sandbox proxy connection cap is above the node cap; one sandbox can hold every proxy connection on the node",
			"max_conns", cfg.ProxyMaxConns, "max_conns_per_sandbox", cfg.ProxyMaxPerSandbox)
	}
}
