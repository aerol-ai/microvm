package daemon

import (
	"log/slog"

	"github.com/aerol-ai/microvm/internal/runtime/resolvconf"
)

// logSandboxDNS tells the operator at start which DNS servers containerd
// and Firecracker sandboxes, and image builds, are handed, read as each
// create reads them (resolvconf.Read). When the host names none a sandbox
// can use (only loopback or IPv6 servers, and no systemd-resolved upstream
// list), they get 8.8.8.8, and a network that blocks public DNS leaves
// them with none (#1945). A create does not need DNS, so this is a warning
// and not a refusal to start. Docker sandboxes take theirs from dockerd,
// which applies the same rules on its default bridge.
func logSandboxDNS(logger *slog.Logger, src resolvconf.Sources) {
	c, rep, err := resolvconf.Read(src)
	switch {
	case err != nil:
		logger.Warn("sandbox DNS: the host's resolver file cannot be read: containerd creates and image builds fail until it can, and Firecracker guests get 8.8.8.8",
			"file", src.Host, "err", err)
	case rep.Fallback:
		logger.Warn("sandbox DNS: the host names no DNS server a sandbox can reach, so containerd and Firecracker sandboxes and image builds get 8.8.8.8; "+
			"where public DNS is blocked they resolve no names. Put a reachable IPv4 server in the host's resolver file",
			"file", src.Host, "upstream_file", src.Upstream, "left_out", rep.Dropped)
	default:
		logger.Info("sandbox DNS: containerd and Firecracker sandboxes and image builds get the host's DNS servers",
			"nameservers", c.Nameservers, "from", rep.From, "left_out", rep.Dropped)
	}
}
