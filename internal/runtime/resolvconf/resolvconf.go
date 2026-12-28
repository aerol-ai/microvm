// Package resolvconf builds the resolv.conf a sandbox gets: the host's
// upstream resolvers, without the ones a sandbox can't reach. Both a
// container (containerd bind-mounts it) and a Firecracker guest (toolboxd-init
// installs it) need one, since stock images such as alpine ship none.
package resolvconf

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/aerol-ai/microvm/pkg/egresspolicy"
)

// HostPath is the host's resolver configuration.
const HostPath = "/etc/resolv.conf"

// SystemdUpstreamPath is where systemd-resolved lists its upstream
// resolvers. dockerd hands those to containers on the default bridge when
// HostPath holds only the 127.0.0.53 stub, and Read does the same.
const SystemdUpstreamPath = "/run/systemd/resolve/resolv.conf"

// Sources are the host files a sandbox's resolver settings are read from.
type Sources struct {
	// Host is the host's resolver file, usually HostPath.
	Host string
	// Upstream is systemd-resolved's list of the servers it forwards to,
	// usually SystemdUpstreamPath. It is read only when Host names
	// systemd-resolved's stub (127.0.0.53) and no other server, dockerd's
	// rule too: the stub is on the host's loopback, where no sandbox can
	// reach it (#1945). Empty: there is none to read.
	Upstream string
}

// HostSources are this host's files: what every sandbox runtime reads.
var HostSources = Sources{Host: HostPath, Upstream: SystemdUpstreamPath}

// Fallback is what a sandbox gets when the host names no usable resolver.
const Fallback = "nameserver " + FallbackNameserver + "\n"

// FallbackNameserver is the one server in Fallback.
const FallbackNameserver = "8.8.8.8"

// Config is a sandbox's resolver settings: what Render writes, in the
// order Generate has always written it. The root helper takes these as
// typed values from the agent and renders the file itself
// (internal/rootd), so both sides share this one renderer.
type Config struct {
	Nameservers []string
	Search      []string
	Options     []string
}

// Render writes c as a resolv.conf: search, then options, then one line
// per nameserver. It adds nothing: an empty Config renders as "". A search
// or options word with a byte that is not printable ASCII is left out: the
// confidential guest refuses the whole file for one such word
// (cmd/aerolvm-guest-init checkResolvConf), and no DNS name has one (an
// international name is written in its xn-- form).
func (c Config) Render() string {
	var b strings.Builder
	if s := printableWords(c.Search); len(s) > 0 {
		fmt.Fprintf(&b, "search %s\n", strings.Join(s, " "))
	}
	if o := printableWords(c.Options); len(o) > 0 {
		fmt.Fprintf(&b, "options %s\n", strings.Join(o, " "))
	}
	for _, ns := range c.Nameservers {
		fmt.Fprintf(&b, "nameserver %s\n", ns)
	}
	return b.String()
}

// printableWords returns the words that are all printable ASCII (0x21 to
// 0x7e), the guest's resolvConfLineRE.
func printableWords(words []string) []string {
	var out []string
	for _, w := range words {
		if w != "" && !strings.ContainsFunc(w, func(r rune) bool { return r < 0x21 || r > 0x7e }) {
			out = append(out, w)
		}
	}
	return out
}

// Generate renders Parse: the resolv.conf a sandbox gets.
func Generate(src Sources) (string, error) {
	c, err := Parse(src)
	if err != nil {
		return "", err
	}
	return c.Render(), nil
}

// Parse is Read without the report.
func Parse(src Sources) (Config, error) {
	c, _, err := Read(src)
	return c, err
}

// Report says where Read found a sandbox's resolvers, for the daemon's
// start log.
type Report struct {
	// From is the file the nameservers came from: Sources.Host, or
	// Sources.Upstream on a systemd-resolved host. Empty with Fallback.
	From string
	// Dropped are the nameservers left out, as read: loopback ones, which
	// a sandbox cannot reach; IPv6 ones, since every sandbox runs with
	// IPv6 off (internal/network/hostnet); and ones on the fixed egress
	// floor, which the host firewall drops for every sandbox. GCP's
	// resolver is the metadata address 169.254.169.254, and Azure's is
	// 168.63.129.16, both on the floor (egresspolicy.MetadataPrefixes).
	Dropped []string
	// Fallback: no usable nameserver was left, or Host is missing, so the
	// sandbox gets 8.8.8.8. A network that blocks public DNS drops it.
	Fallback bool
}

// Read reads the resolver settings a sandbox gets:
//   - Host's nameservers, search domains and options;
//   - when Host names systemd-resolved's stub and no other server,
//     Upstream's instead, all three: Upstream's search domains and options
//     are for the real servers, and the stub's "search ." and "trust-ad"
//     are not;
//   - without loopback, unspecified and IPv6 nameservers (an IPv4-mapped
//     one is written as IPv4), and without ones on the fixed egress floor
//     (egresspolicy.WithFixedFloor, the list the host firewall drops):
//     a sandbox that names one resolves nothing, even where 8.8.8.8 works;
//   - 8.8.8.8 when no nameserver is left, or when Host is missing, as
//     before. It is not an error: a create does not need DNS to start, and
//     the daemon says so at start instead (pkg/daemon).
//
// A file that opens but cannot be read is an error.
func Read(src Sources) (Config, Report, error) {
	f, found, err := readFile(src.Host)
	if err != nil {
		return Config{}, Report{}, err
	}
	from := src.Host
	var dropped []string
	if found && onlySystemdStub(f.servers) && src.Upstream != "" {
		// An Upstream that is missing, unreadable or empty leaves Host's
		// settings, and with them the fallback: as before #1945.
		if u, ok, err := readFile(src.Upstream); err == nil && ok && len(u.servers) > 0 {
			dropped = addrStrings(f.servers)
			f, from = u, src.Upstream
		}
	}
	c := Config{Search: f.search, Options: f.options}
	kept, left := Filter(f.servers)
	c.Nameservers, dropped = kept, append(dropped, left...)
	if len(c.Nameservers) == 0 {
		c.Nameservers = []string{FallbackNameserver}
		return c, Report{Dropped: dropped, Fallback: true}, nil
	}
	return c, Report{From: from, Dropped: dropped}, nil
}

// Filter splits servers into the ones a sandbox can use and the ones Read
// leaves out (see Report.Dropped), each in order and as text (an
// IPv4-mapped one as IPv4). Docker's daemon.json servers go through it
// too (pkg/docker), so every source gets the same rule.
func Filter(servers []netip.Addr) (kept, dropped []string) {
	// Read at each call, not once: the node's extra floor is set at start
	// (pkg/daemon configureEgressRanges), after this package is loaded.
	floor := egresspolicy.WithFixedFloor(nil)
	for _, a := range servers {
		a = a.Unmap()
		onFloor := slices.ContainsFunc(floor, func(p netip.Prefix) bool { return p.Contains(a) })
		if a.Is4() && !a.IsLoopback() && !a.IsUnspecified() && !onFloor {
			kept = append(kept, a.String())
		} else {
			dropped = append(dropped, a.String())
		}
	}
	return kept, dropped
}

// hostFile is one resolv.conf as read: every nameserver that parses as an
// address, in order (an IPv4-mapped one as IPv4), its search domains and
// its options.
type hostFile struct {
	servers []netip.Addr
	search  []string
	options []string
}

// readFile reads path. found is false when it cannot be opened (missing,
// most often), which Read treats as a file with nothing in it.
func readFile(path string) (f hostFile, found bool, err error) {
	fh, err := os.Open(path)
	if err != nil {
		return hostFile{}, false, nil
	}
	defer fh.Close()
	sc := bufio.NewScanner(fh)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "nameserver":
			if a, err := netip.ParseAddr(fields[1]); err == nil {
				f.servers = append(f.servers, a.Unmap())
			}
		case "search":
			f.search = append(f.search, fields[1:]...)
		case "options":
			f.options = append(f.options, fields[1:]...)
		}
	}
	if err := sc.Err(); err != nil {
		return hostFile{}, true, err
	}
	return f, true, nil
}

// systemdStub is the address systemd-resolved's stub listens on.
var systemdStub = netip.AddrFrom4([4]byte{127, 0, 0, 53})

// onlySystemdStub: servers names systemd-resolved's stub and no other
// server. Another loopback server (a local dnsmasq on 127.0.0.1) is not
// systemd-resolved's, so its upstream list says nothing about it.
func onlySystemdStub(servers []netip.Addr) bool {
	for _, a := range servers {
		if a != systemdStub {
			return false
		}
	}
	return len(servers) > 0
}

func addrStrings(addrs []netip.Addr) []string {
	out := make([]string, len(addrs))
	for i, a := range addrs {
		out[i] = a.String()
	}
	return out
}

// Nameservers returns the non-loopback nameserver addresses path lists,
// IPv6 ones included. The host-side DNS allowances read it for both
// HostPath and SystemdUpstreamPath, so they cover every server Read can
// hand a sandbox. A missing or unreadable file has none.
func Nameservers(path string) []netip.Addr {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || strings.ToLower(fields[0]) != "nameserver" {
			continue
		}
		ip, err := netip.ParseAddr(fields[1])
		if err != nil || ip.Unmap().IsLoopback() {
			continue
		}
		out = append(out, ip.Unmap())
	}
	return out
}
