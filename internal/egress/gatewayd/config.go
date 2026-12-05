// Package gatewayd is the `sandboxd egress-gateway` process (plans/
// egress-domain-filtering.md §5.3, D9): it owns the nft table, the filtering
// DNS resolver and the SNI/Host proxy, and takes orders from sandboxd over a
// UDS. It runs as its own systemd unit, so sandboxd restarts never interrupt
// gateway-mode egress.
package gatewayd

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/internal/egress/dnsfilter"
	"github.com/aerol-ai/microvm/internal/egress/procid"
	"github.com/aerol-ai/microvm/internal/egress/proxy"
	"github.com/aerol-ai/microvm/internal/observability"
)

// Config is the gateway process configuration (rows in setup/config-defaults.md).
type Config struct {
	SocketPath         string
	StateDir           string
	DNSPort            uint16
	ProxyPort          uint16
	DNSUpstreams       []string
	DNSQPS             float64
	LearnedMax         int
	LearnMax           int
	ProxyMaxConns      int
	ProxyMaxPerSandbox int
	AuditBuffer        int
	// InspectMaxBody caps an inspected request body (P3-1).
	InspectMaxBody int64
	// PeerUIDs and PeerCgroup gate the UDS (CEO D22). PeerUIDs is root
	// unless SB_EGRESS_PEER_UIDS names others (peerUIDsFromEnv); PeerCgroup
	// is empty with SB_EGRESS_PEER_CGROUP=none (peerCgroupFromEnv).
	PeerUIDs   []uint32
	PeerCgroup string
	// HeartbeatInterval paces table-loss checks and heartbeat events (D17).
	HeartbeatInterval time.Duration
	// FlowReadInterval paces reads of the dynamic flow sets (F3, C9).
	FlowReadInterval time.Duration
	// SnapshotDebounce batches snapshot writes after changes.
	SnapshotDebounce time.Duration
	// OperatorFile is the private-cloud operator policy (§5.10).
	OperatorFile string
	// ProcidSocket is sandboxd's executable-lookup socket for per-binary
	// rules (P3-3, review finding 16); empty refuses them.
	ProcidSocket string
	// Traces reads sandboxd's SB_OTEL_TRACES_* settings, so one env file
	// turns tracing on for both processes and gateway spans join sandboxd's
	// traces (P1-15).
	Traces observability.OTELTracesConfig
	// Explicit runs the gateway with no kernel table, for pod mode
	// (plans/security-gaps-m1-m4.md §6.3, SB_EGRESS_GATEWAY_MODE=explicit).
	// There no firewall redirects anything: each sandbox pod names the
	// proxy itself (toolboxd sets HTTP_PROXY) and the sandbox namespace's
	// NetworkPolicy lets it reach nothing else, so the proxy and the DNS
	// filter, deciding in memory, are the whole of the enforcement. The
	// gateway then needs no rights at all: no NET_ADMIN, no low port.
	Explicit bool
	// ListenAddr is where an explicit gateway's proxy and DNS filter
	// listen (SB_EGRESS_LISTEN_ADDR): every IPv4 address by default, since
	// sandbox pods reach it through a Service.
	ListenAddr netip.Addr
}

// Gateway modes (SB_EGRESS_GATEWAY_MODE).
const (
	ModeTransparent = "transparent"
	ModeExplicit    = "explicit"
)

// Defaults.
const (
	DefaultSocketPath = "/run/aerolvm/egress-gateway.sock"
	DefaultStateDir   = "/var/lib/aerolvm-egress"
	DefaultDNSPort    = 53054
	DefaultProxyPort  = 15080
)

// FromEnv reads the SB_EGRESS_* environment.
func FromEnv() (Config, error) {
	cfg := Config{
		SocketPath:   envOr("SB_EGRESS_GATEWAY_SOCKET", DefaultSocketPath),
		StateDir:     envOr("SB_EGRESS_STATE_DIR", DefaultStateDir),
		ProcidSocket: envOr("SB_EGRESS_PROCID_SOCKET", procid.DefaultSocket),
		DNSPort:      DefaultDNSPort,
		ProxyPort:    DefaultProxyPort,
		DNSQPS:       dnsfilter.DefaultQPS,
		LearnedMax:   egress.DefaultLearnedMax,
		LearnMax:     1024,
		// 0: Run fills both caps in (fitProxyConns): the node cap fits
		// the memory limit, and the per-sandbox one is a share of it.
		ProxyMaxConns:      0,
		ProxyMaxPerSandbox: 0,
		AuditBuffer:        egress.DefaultAuditBuffer,
		InspectMaxBody:     proxy.DefaultInspectMaxBody,
		PeerUIDs:           []uint32{0},
		PeerCgroup:         peerCgroupFromEnv(),
		HeartbeatInterval:  5 * time.Second,
		FlowReadInterval:   2 * time.Second,
		SnapshotDebounce:   500 * time.Millisecond,
		OperatorFile:       strings.TrimSpace(os.Getenv("SB_EGRESS_OPERATOR_FILE")),
	}
	var err error
	if cfg.PeerUIDs, err = peerUIDsFromEnv(); err != nil {
		return cfg, err
	}
	if cfg.DNSPort, err = envPort("SB_EGRESS_DNS_PORT", cfg.DNSPort); err != nil {
		return cfg, err
	}
	if cfg.ProxyPort, err = envPort("SB_EGRESS_PROXY_PORT", cfg.ProxyPort); err != nil {
		return cfg, err
	}
	if v := strings.TrimSpace(os.Getenv("SB_EGRESS_DNS_UPSTREAMS")); v != "" {
		for _, u := range strings.Split(v, ",") {
			if u = strings.TrimSpace(u); u != "" {
				if !strings.Contains(u, ":") || strings.Count(u, ":") > 1 && !strings.HasPrefix(u, "[") {
					u += ":53"
				}
				cfg.DNSUpstreams = append(cfg.DNSUpstreams, u)
			}
		}
	}
	for name, dst := range map[string]*int{
		"SB_EGRESS_LEARNED_MAX":                 &cfg.LearnedMax,
		"SB_EGRESS_LEARN_MAX":                   &cfg.LearnMax,
		"SB_EGRESS_PROXY_MAX_CONNS":             &cfg.ProxyMaxConns,
		"SB_EGRESS_PROXY_MAX_CONNS_PER_SANDBOX": &cfg.ProxyMaxPerSandbox,
		"SB_EGRESS_AUDIT_BUFFER":                &cfg.AuditBuffer,
	} {
		if v := strings.TrimSpace(os.Getenv(name)); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				return cfg, fmt.Errorf("%s: want a positive integer, got %q", name, v)
			}
			*dst = n
		}
	}
	if v := strings.TrimSpace(os.Getenv("SB_EGRESS_INSPECT_MAX_BODY_BYTES")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			return cfg, fmt.Errorf("SB_EGRESS_INSPECT_MAX_BODY_BYTES: want a positive integer, got %q", v)
		}
		cfg.InspectMaxBody = n
	}
	if v := strings.TrimSpace(os.Getenv("SB_EGRESS_DNS_QPS")); v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f <= 0 {
			return cfg, fmt.Errorf("SB_EGRESS_DNS_QPS: want a positive number, got %q", v)
		}
		cfg.DNSQPS = f
	}
	cfg.Traces = observability.OTELTracesConfig{
		Endpoint:    firstNonEmpty(os.Getenv("SB_OTEL_TRACES_ENDPOINT"), os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")),
		SampleRatio: 0.05,
		ServiceName: "aerolvm-egress-gateway",
	}
	cfg.Traces.Enabled = cfg.Traces.Endpoint != ""
	if v := strings.TrimSpace(os.Getenv("SB_OTEL_TRACES_ENABLED")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return cfg, fmt.Errorf("SB_OTEL_TRACES_ENABLED: want a boolean, got %q", v)
		}
		cfg.Traces.Enabled = b
	}
	if v := strings.TrimSpace(os.Getenv("SB_OTEL_TRACES_SAMPLE_RATIO")); v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f < 0 || f > 1 {
			return cfg, fmt.Errorf("SB_OTEL_TRACES_SAMPLE_RATIO: want 0..1, got %q", v)
		}
		cfg.Traces.SampleRatio = f
	}
	if cfg.DNSPort == cfg.ProxyPort {
		return cfg, fmt.Errorf("SB_EGRESS_DNS_PORT and SB_EGRESS_PROXY_PORT must differ")
	}
	switch mode := strings.ToLower(strings.TrimSpace(os.Getenv("SB_EGRESS_GATEWAY_MODE"))); mode {
	case "", ModeTransparent:
	case ModeExplicit:
		cfg.Explicit = true
		// No per-binary rules: the gateway cannot see a pod's processes,
		// and a flow such a rule covers is refused instead.
		cfg.ProcidSocket = ""
		cfg.ListenAddr = netip.IPv4Unspecified()
		if v := strings.TrimSpace(os.Getenv("SB_EGRESS_LISTEN_ADDR")); v != "" {
			a, err := netip.ParseAddr(v)
			if err != nil || !a.Is4() {
				return cfg, fmt.Errorf("SB_EGRESS_LISTEN_ADDR: want an IPv4 address, got %q", v)
			}
			cfg.ListenAddr = a
		}
	default:
		return cfg, fmt.Errorf("SB_EGRESS_GATEWAY_MODE: want %s or %s, got %q", ModeTransparent, ModeExplicit, mode)
	}
	return cfg, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

// peerUIDsFromEnv is who may use the control socket: root, sandboxd's user
// in privilege mode single. In privilege mode split sandboxd runs as a user
// with no rights (plans/security-gaps-m1-m4.md M1 PR 10), and install.sh
// names that user's uid here instead (SB_EGRESS_PEER_UIDS, a comma
// separated list). Root is then left out on purpose: no other root process
// is sandboxd, and the cgroup check still names sandboxd's unit.
func peerUIDsFromEnv() ([]uint32, error) {
	v := strings.TrimSpace(os.Getenv("SB_EGRESS_PEER_UIDS"))
	if v == "" {
		return []uint32{0}, nil
	}
	var uids []uint32
	for _, part := range strings.Split(v, ",") {
		n, err := strconv.ParseUint(strings.TrimSpace(part), 10, 32)
		if err != nil {
			return nil, fmt.Errorf("SB_EGRESS_PEER_UIDS: want uids separated by commas, got %q", v)
		}
		uids = append(uids, uint32(n))
	}
	return uids, nil
}

// peerCgroupFromEnv is the cgroup the control socket's peer must run in:
// sandboxd's systemd unit by default. "none" turns the check off, for a
// gateway in a container of its own (C6): there sandboxd runs in another
// container's PID namespace, so its /proc entry cannot be read, and no
// systemd unit names it. The uid check stays, and the socket sits on a
// volume only the pod's own containers mount. (An empty value keeps the
// default, as every SB_EGRESS_* setting does, so "none" is spelled out.)
func peerCgroupFromEnv() string {
	v := envOr("SB_EGRESS_PEER_CGROUP", "sandboxd.service")
	if strings.EqualFold(v, "none") {
		return ""
	}
	return v
}

func envOr(name, def string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return def
}

func envPort(name string, def uint16) (uint16, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseUint(v, 10, 16)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("%s: want a port, got %q", name, v)
	}
	return uint16(n), nil
}
