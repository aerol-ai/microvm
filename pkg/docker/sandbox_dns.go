package docker

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/aerol-ai/microvm/internal/runtime/resolvconf"
)

// On a user-defined SB_DOCKER_NETWORK a container's resolver is dockerd's
// embedded one (127.0.0.11). It sends a query on from the host's own
// network namespace for the servers it read from the host's resolver file
// (from Docker 28 on, every one; before 28, a loopback one), and from the
// container's namespace for servers the container was given
// (HostConfig.Dns, or the dns list in dockerd's config file). From
// the host, the query passes no rule keyed by the sandbox's address: not
// its egress rules, not a block-all, not the egress gateway's DNS filter.
// So every container that owns a sandbox's namespace on such a network is
// given its servers, the ones a sandbox on the default bridge gets (and a
// containerd or Firecracker sandbox): the embedded resolver then sends
// each query from the sandbox's own address, through all of those rules
// (#2415). Names of other containers on the network still resolve: dockerd
// answers those itself.

// dockerDaemonConfigPath is the one dockerd config file read for its dns
// list: dockerd's default. A --dns flag, a --config-file elsewhere and a
// rootless daemon's own file are not read.
const dockerDaemonConfigPath = "/etc/docker/daemon.json"

// userDefinedNetwork reports whether network is one an operator made
// (docker network create): the only kind on which dockerd answers a
// container's DNS with its embedded resolver. The default bridge
// ("bridge", or "default" on Linux) hands a container the host's servers
// to send to itself, the host network is the host's own, and "none" has
// no network.
func userDefinedNetwork(network string) bool {
	switch network {
	case "", "bridge", "default", "host", "none":
		return false
	}
	return !strings.HasPrefix(network, "container:")
}

// sandboxDNS is the DNS servers a container that owns a sandbox's network
// namespace gets. The zero value sets none: the default bridge, the host
// network, and every Client a test builds by hand.
type sandboxDNS struct {
	// on: SB_DOCKER_NETWORK is a user-defined network.
	on bool
	// fixed is the usable part of the dns list in dockerd's config file,
	// read once at start: dockerd reads that file only when it starts.
	// An operator who set it chose those servers, so they win.
	fixed []string
	// host are the files read at each create when fixed is empty, as
	// dockerd reads them for each container on the default bridge.
	host resolvconf.Sources
}

// servers returns the list for HostConfig.Dns, or nil to set none.
func (d sandboxDNS) servers() []string {
	if !d.on {
		return nil
	}
	if len(d.fixed) > 0 {
		return slices.Clone(d.fixed)
	}
	c, _, err := resolvconf.Read(d.host)
	if err != nil || len(c.Nameservers) == 0 {
		// An unreadable host file must not put the old path back: with no
		// servers, dockerd would send the queries from the host again.
		// The start line warned about the file (newSandboxDNS).
		return []string{resolvconf.FallbackNameserver}
	}
	return c.Nameservers
}

// setSandboxDNS sets HostConfig.Dns on a container that owns a sandbox's
// network namespace: the sandbox's own container on Docker's path, a
// pause (pool slot or a restricted create's own), or a warm-pool park.
// Never on a container: workload, which Docker refuses it on; it shares
// the resolver of the namespace it joins. On any network but a
// user-defined one the host config is left as it was.
func (c *Client) setSandboxDNS(hostConfig map[string]any) {
	if servers := c.dns.servers(); len(servers) > 0 {
		hostConfig["Dns"] = servers
	}
}

// newSandboxDNS reads the dns list in dockerd's config file at configPath
// once and tells the operator, in one line, which servers Docker sandboxes
// on a user-defined network get and where they come from. A config file
// that cannot be read or parsed does not stop the daemon: it is logged,
// and the host's resolver files are used, as when it names no dns list.
func newSandboxDNS(logger *slog.Logger, network, configPath string, host resolvconf.Sources) sandboxDNS {
	d := sandboxDNS{on: userDefinedNetwork(network), host: host}
	if !d.on {
		return d
	}
	fixed, dropped, err := readDaemonDNS(configPath)
	switch {
	case err != nil:
		logger.Warn("sandbox DNS: dockerd's config file cannot be read, so its dns list is not used; Docker sandboxes on the user-defined network get the host's DNS servers",
			"network", network, "file", configPath, "err", err)
	case len(fixed) > 0:
		d.fixed = fixed
		logger.Info("sandbox DNS: Docker sandboxes on the user-defined network get the dns list in dockerd's config file",
			"network", network, "nameservers", fixed, "from", configPath, "left_out", dropped)
		return d
	case len(dropped) > 0:
		logger.Warn("sandbox DNS: the dns list in dockerd's config file names no server a sandbox can reach (loopback, IPv6 and cloud metadata servers are left out); Docker sandboxes on the user-defined network get the host's DNS servers",
			"network", network, "file", configPath, "left_out", dropped)
	}
	c, rep, err := resolvconf.Read(host)
	switch {
	case err != nil:
		logger.Warn("sandbox DNS: the host's resolver file cannot be read, so Docker sandboxes on the user-defined network get 8.8.8.8 until it can",
			"network", network, "file", host.Host, "err", err)
	case rep.Fallback:
		logger.Warn("sandbox DNS: the host names no DNS server a sandbox can reach, so Docker sandboxes on the user-defined network get 8.8.8.8, as on the default bridge; "+
			"where public DNS is blocked they resolve no names. Loopback, IPv6 and cloud metadata servers are left out; "+
			"put a reachable IPv4 server in the host's resolver file, or in the dns list in dockerd's config file",
			"network", network, "file", host.Host, "upstream_file", host.Upstream, "left_out", rep.Dropped)
	default:
		logger.Info("sandbox DNS: Docker sandboxes on the user-defined network get the host's DNS servers, read at each create",
			"network", network, "nameservers", c.Nameservers, "from", rep.From, "left_out", rep.Dropped)
	}
	return d
}

// utf8BOM may start a config file a Windows editor wrote; dockerd skips it.
var utf8BOM = []byte{0xef, 0xbb, 0xbf}

// readDaemonDNS returns the dns list in dockerd's config file at path, split
// by resolvconf.Filter into the servers a sandbox can use and the ones left
// out; an entry that is not an address is left out too. A missing file, an
// empty one, or one with no dns list has none.
func readDaemonDNS(path string) (kept, dropped []string, err error) {
	body, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	body = bytes.TrimPrefix(body, utf8BOM)
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, nil, nil
	}
	var cfg struct {
		DNS []string `json:"dns"`
	}
	if err := json.Unmarshal(body, &cfg); err != nil {
		return nil, nil, fmt.Errorf("parse %s: %w", path, err)
	}
	var addrs []netip.Addr
	for _, s := range cfg.DNS {
		a, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			dropped = append(dropped, s)
			continue
		}
		addrs = append(addrs, a)
	}
	kept, left := resolvconf.Filter(addrs)
	return kept, append(dropped, left...), nil
}
