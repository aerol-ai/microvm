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
// fleet, not for the container: at the cost below it needs about 1 GiB,
// and the chart gives the egress container 128 MiB. A cap that does not
// fit lets the kernel end the gateway, and with it every sandbox's egress
// on the node, before the cap turns anyone away.
const (
	// proxyConnBytes is one proxied connection's cost to the gateway's
	// cgroup, with room. Measured on Linux with 4000 held CONNECT tunnels
	// (raw, and TLS): 37.4 KiB each, counting the kernel memory the cgroup
	// charges too. That is three goroutines' stacks (16 KiB), the heap
	// (4 KiB), the rest of the Go runtime's share, and the two sockets and
	// two splice pipes in the kernel (14.5 KiB). The room is for garbage:
	// between collections Go lets the heap grow by its live size plus the
	// goroutine stacks.
	proxyConnBytes = 64 << 10
	// gatewayBaseBytes is the gateway with no connection, with room: the
	// pod-mode gateway idles at 44 MB resident, and the DNS filter, the
	// audit ring and learned names fill as it runs.
	gatewayBaseBytes = 64 << 20
	// minProxyConns keeps a gateway on a very small limit usable at all.
	minProxyConns = 256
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

// fitProxyConns sets cfg.ProxyMaxConns from the memory limit when the
// operator set none, and says what it chose.
func fitProxyConns(cfg *Config, root, procSelfCgroupFile string, log *slog.Logger) {
	if cfg.ProxyMaxConns > 0 {
		return
	}
	b, _ := os.ReadFile(procSelfCgroupFile)
	limit := ownMemoryLimit(root, b)
	cfg.ProxyMaxConns = proxyConnCap(limit)
	log.Info("egress gateway: proxy connection cap fits the memory limit", "memory_limit_bytes", limit, "max_conns", cfg.ProxyMaxConns)
}
