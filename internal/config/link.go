package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// BYOC link settings (plans/managed-sandbox-plane.md Phase 2 item 1).
//
// In BYOC Aerol runs the orchestrator and the customer's cloud runs the
// gateways and workers, which may only open connections out on 443. The
// orchestrator nodes listen for links; gateways dial them and carry the
// workers' calls (internal/cluster/link.go).
//
//	orchestrator node   SB_CLUSTER_LINK_LISTEN=0.0.0.0:7443
//	                    SB_CLUSTER_LINK_ENDPOINTS=link.example:443 (optional)
//	gateway             SB_CLUSTER_ORCHESTRATOR=remote
//	                    SB_CLUSTER_ORCHESTRATOR_FILE=/etc/aerolvm/orchestrator.json
//	                    SB_CLUSTER_LINK_ENTRY_LISTEN=0.0.0.0:7004 (default)
//	worker              SB_CLUSTER_ORCHESTRATOR=remote
//
// An orchestrator node also sets SB_CLUSTER_SERVE_SANDBOX_ROUTES=false
// (D5): the customer's gateways are the API edge, so create bodies, exec,
// files and sessions never pass through Aerol.
//
// Every setting is off by default, and a cluster without them runs as
// before.

// DefaultLinkEntryListenAddr is a remote-mode gateway's entry listener for
// its data plane's workers. 7003 is the server join port, so the entry
// takes the next one.
const DefaultLinkEntryListenAddr = "0.0.0.0:7004"

// OrchestratorFile is SB_CLUSTER_ORCHESTRATOR_FILE: where a remote-mode
// gateway reaches the orchestrator.
type OrchestratorFile struct {
	// Endpoints are the orchestrator nodes' link addresses, host:port.
	Endpoints []string `json:"endpoints"`
	// Unknown names the file's fields this build does not know, sorted,
	// for the reader to log. Not part of the file.
	Unknown []string `json:"-"`
}

// ParseOrchestratorFile reads and checks an orchestrator file. A file that
// does not parse, or lists no endpoint or a bad one, is refused, so a
// reload keeps the last good file (ER6 item 3).
//
// A field this build does not know is skipped and named in Unknown: the
// operator writes the file, and a newer operator's new field must not stop
// an older gateway from booting. A misspelt "endpoints" is still refused,
// as a file with no endpoints.
func ParseOrchestratorFile(data []byte) (OrchestratorFile, error) {
	var f OrchestratorFile
	if err := json.Unmarshal(data, &f); err != nil {
		return OrchestratorFile{}, fmt.Errorf("orchestrator file: %w", err)
	}
	eps, err := checkLinkEndpoints(f.Endpoints)
	if err != nil {
		return OrchestratorFile{}, fmt.Errorf("orchestrator file: %w", err)
	}
	f.Endpoints = eps
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) == nil {
		for k := range fields {
			if !strings.EqualFold(k, "endpoints") {
				f.Unknown = append(f.Unknown, k)
			}
		}
		slices.Sort(f.Unknown)
	}
	return f, nil
}

// checkLinkEndpoints trims eps and checks each is host:port with a real
// port, listed once.
func checkLinkEndpoints(eps []string) ([]string, error) {
	if len(eps) == 0 {
		return nil, errors.New("no endpoints")
	}
	out := make([]string, 0, len(eps))
	seen := map[string]bool{}
	for _, ep := range eps {
		ep = strings.TrimSpace(ep)
		host, port, err := net.SplitHostPort(ep)
		if err != nil || host == "" {
			return nil, fmt.Errorf("endpoint %q is not host:port", ep)
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("endpoint %q has a bad port", ep)
		}
		if seen[ep] {
			return nil, fmt.Errorf("endpoint %q is listed twice", ep)
		}
		seen[ep] = true
		out = append(out, ep)
	}
	return out, nil
}

// ReadOrchestratorFile reads and parses path.
func ReadOrchestratorFile(path string) (OrchestratorFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return OrchestratorFile{}, fmt.Errorf("orchestrator file: %w", err)
	}
	return ParseOrchestratorFile(data)
}

// LinkEntryPort is the gateway entry's port: workers dial it on each
// gateway, and the chart gives every node the same setting.
func (c Config) LinkEntryPort() string {
	_, port, err := net.SplitHostPort(c.ClusterLinkEntryListenAddr)
	if err != nil {
		return ""
	}
	return port
}

// linkEntryListen is the entry's address on a node that serves it (a
// remote-mode gateway), "" on every other node.
func (c Config) linkEntryListen() string {
	if c.ClusterOrchestratorRemote && c.IsIngress() {
		return c.ClusterLinkEntryListenAddr
	}
	return ""
}

// OrchestratorRemote reports whether this node runs against an orchestrator
// it reaches only over the link (SB_CLUSTER_ORCHESTRATOR=remote).
func (c Config) OrchestratorRemote() bool { return c.ClusterOrchestratorRemote }

// ServesSandboxRoutes reports whether this node's API serves sandbox
// routes; false only with SB_CLUSTER_SERVE_SANDBOX_ROUTES=false (D5).
func (c Config) ServesSandboxRoutes() bool { return !c.ClusterNoSandboxRoutes }

// MaxLinkLanes bounds SB_CLUSTER_LINK_LANES. It matches
// cluster.MaxLinkLanes (the config package cannot import cluster);
// TestLinkLanesBoundMatches keeps the two equal.
const MaxLinkLanes = 16

// DefaultRemoteIdentityMaxStale is SB_IDENTITY_MAX_STALE's default on a
// remote-mode node (plans/managed-sandbox-plane.md ER6 item 10): API tokens
// keep working 6 hours into a link cut, where a flat cluster's 60 s would
// lock every caller out of their running sandboxes within a minute. A
// token revoked during a cut stops working once the mirror's next good sync
// replays the revoke: within about 30 s of the link coming back (the
// mirror's retry backoff is capped at 30 s, plus one 5 s poll). A customer
// who wants a shorter window sets SB_IDENTITY_MAX_STALE.
const DefaultRemoteIdentityMaxStale = 6 * time.Hour

// orchestratorRemoteEnv reports SB_CLUSTER_ORCHESTRATOR=remote for the
// cluster checks that run before loadLinkConfig, which refuses a bad value.
func orchestratorRemoteEnv() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("SB_CLUSTER_ORCHESTRATOR")), "remote")
}

// loadLinkConfig reads the link settings after the node roles are known.
func (cfg *Config) loadLinkConfig() error {
	switch v := strings.ToLower(strings.TrimSpace(os.Getenv("SB_CLUSTER_ORCHESTRATOR"))); v {
	case "", "local":
		cfg.ClusterOrchestratorRemote = false
	case "remote":
		cfg.ClusterOrchestratorRemote = true
	default:
		return fmt.Errorf("SB_CLUSTER_ORCHESTRATOR must be local or remote, got %q", v)
	}
	if cfg.ClusterOrchestratorRemote {
		cfg.IdentityMaxStale = getEnvDuration("SB_IDENTITY_MAX_STALE", DefaultRemoteIdentityMaxStale)
	}
	cfg.ClusterLinkListenAddr = strings.TrimSpace(os.Getenv("SB_CLUSTER_LINK_LISTEN"))
	cfg.ClusterLinkEndpoints = nil
	if raw := strings.TrimSpace(os.Getenv("SB_CLUSTER_LINK_ENDPOINTS")); raw != "" {
		cfg.ClusterLinkEndpoints = strings.Split(raw, ",")
	}
	cfg.ClusterLinkLanes = 0
	if raw := strings.TrimSpace(os.Getenv("SB_CLUSTER_LINK_LANES")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return fmt.Errorf("SB_CLUSTER_LINK_LANES must be a whole number from 1 to %d, got %q", MaxLinkLanes, raw)
		}
		cfg.ClusterLinkLanes = n
	}
	cfg.ClusterOrchestratorFile = strings.TrimSpace(os.Getenv("SB_CLUSTER_ORCHESTRATOR_FILE"))
	cfg.ClusterGatewaySignerSecret = strings.TrimSpace(os.Getenv("SB_CLUSTER_GATEWAY_SIGNER_SECRET"))
	cfg.ClusterGatewayIdentityConfigMap = strings.TrimSpace(os.Getenv("SB_CLUSTER_GATEWAY_IDENTITY_CONFIGMAP"))
	cfg.ClusterGatewayRootConfigMap = strings.TrimSpace(os.Getenv("SB_CLUSTER_GATEWAY_ROOT_CONFIGMAP"))
	cfg.ClusterGatewayRootNamespaces = nil
	for _, ns := range strings.Split(os.Getenv("SB_CLUSTER_GATEWAY_ROOT_NAMESPACES"), ",") {
		if ns = strings.TrimSpace(ns); ns != "" {
			cfg.ClusterGatewayRootNamespaces = append(cfg.ClusterGatewayRootNamespaces, ns)
		}
	}
	cfg.GatewayRootFile = strings.TrimSpace(os.Getenv("SB_GATEWAY_ROOT_FILE"))
	cfg.ClusterLinkEntryListenAddr = getEnv("SB_CLUSTER_LINK_ENTRY_LISTEN", DefaultLinkEntryListenAddr)
	serve, set, err := envBoolStrict("SB_CLUSTER_SERVE_SANDBOX_ROUTES")
	if err != nil {
		return err
	}
	cfg.ClusterNoSandboxRoutes = set && !serve
	shared, _, err := envBoolStrict("SB_CLUSTER_INSECURE_SHARED_RING")
	if err != nil {
		return err
	}
	cfg.ClusterInsecureSharedRing = shared
	// Read by a remote cell's gateway only; elsewhere it changes nothing.
	// It must parse, so a typo never leaves cut-off creates on by mistake.
	cutoff, set, err := envBoolStrict("SB_CLUSTER_CUTOFF_CREATES")
	if err != nil {
		return err
	}
	cfg.ClusterCutoffOptOut = set && !cutoff
	return cfg.validateLinkConfig()
}

// linkPortTaken names the listener already on port, besides the link's
// own (env): every listener listenerOnPort knows, plus the API port and the
// join listener, which a link listener must not take either. Without them
// SB_CLUSTER_LINK_LISTEN=0.0.0.0:7003 passed here and failed at bind.
func (cfg *Config) linkPortTaken(port, env string) string {
	if port == strconv.Itoa(cfg.APIPort) {
		return "SB_API_PORT"
	}
	if _, p, err := net.SplitHostPort(cfg.ClusterJoinListenAddr); err == nil && p == port {
		return "SB_CLUSTER_JOIN_LISTEN_ADDR"
	}
	return cfg.listenerOnPort(port, env)
}

func (cfg *Config) validateLinkConfig() error {
	if cfg.ClusterLinkListenAddr != "" {
		if !cfg.EnableCluster || !cfg.IsServer() {
			return errors.New("SB_CLUSTER_LINK_LISTEN is for orchestrator nodes: it needs SB_ENABLE_CLUSTER=true and a server role")
		}
		_, port, err := net.SplitHostPort(cfg.ClusterLinkListenAddr)
		if err != nil {
			return fmt.Errorf("SB_CLUSTER_LINK_LISTEN must be host:port, got %q", cfg.ClusterLinkListenAddr)
		}
		if other := cfg.linkPortTaken(port, "SB_CLUSTER_LINK_LISTEN"); other != "" {
			return fmt.Errorf("SB_CLUSTER_LINK_LISTEN %q uses the port of %s; give it a port of its own", cfg.ClusterLinkListenAddr, other)
		}
		// A remote gateway reads an owner or a create target on a node of
		// the cell as the cell aiming its users' calls at itself, and pages
		// (SandboxdRemoteForwardToCell, route-wall review round 4 R4-4). So
		// a cell that serves remote gateways runs no sandboxes: its servers
		// serve no sandbox routes and hold only the server role (checked
		// below). The operator sets both (orchestrator.go). It also holds
		// only the control ring (key_rings.go), so it could seal no
		// sandbox's data; the shared-ring lab opt-out does not lift this.
		if !cfg.ClusterNoSandboxRoutes {
			return errors.New("SB_CLUSTER_LINK_LISTEN needs SB_CLUSTER_SERVE_SANDBOX_ROUTES=false: an orchestrator node that serves remote gateways runs no sandboxes; set it, and give the node only the server role")
		}
	}
	if cfg.ClusterInsecureSharedRing && cfg.ClusterLinkListenAddr == "" {
		return errors.New("SB_CLUSTER_INSECURE_SHARED_RING is for a lab's orchestrator node: it needs SB_CLUSTER_LINK_LISTEN")
	}
	if len(cfg.ClusterLinkEndpoints) > 0 {
		// What remote gateways dial: the link listener as reached from the
		// customer's network (a load balancer, a port-forward), sent back in
		// a remote join's answer.
		if cfg.ClusterLinkListenAddr == "" {
			return errors.New("SB_CLUSTER_LINK_ENDPOINTS needs SB_CLUSTER_LINK_LISTEN")
		}
		eps, err := checkLinkEndpoints(cfg.ClusterLinkEndpoints)
		if err != nil {
			return fmt.Errorf("SB_CLUSTER_LINK_ENDPOINTS: %w", err)
		}
		cfg.ClusterLinkEndpoints = eps
	}
	if cfg.ClusterLinkLanes != 0 {
		if cfg.ClusterLinkListenAddr == "" {
			return errors.New("SB_CLUSTER_LINK_LANES needs SB_CLUSTER_LINK_LISTEN: it is how many link sessions this orchestrator node takes from each gateway")
		}
		if cfg.ClusterLinkLanes < 1 || cfg.ClusterLinkLanes > MaxLinkLanes {
			return fmt.Errorf("SB_CLUSTER_LINK_LANES must be from 1 to %d, got %d", MaxLinkLanes, cfg.ClusterLinkLanes)
		}
	}
	if cfg.ClusterNoSandboxRoutes {
		// A worker owns sandboxes and takes the calls forwarded to them; a
		// gateway is the API edge. Only a node that does neither may refuse
		// sandbox routes.
		if !cfg.EnableCluster || !cfg.IsServer() || cfg.IsWorker() || cfg.IsIngress() {
			return fmt.Errorf("SB_CLUSTER_SERVE_SANDBOX_ROUTES=false is for cluster nodes with only the server role, got SB_NODE_ROLE=%q", cfg.NodeRole)
		}
	}
	if cfg.ClusterGatewaySignerSecret != "" {
		// Only a remote cell's gateways hold the signing state: never a
		// worker, which holds the data ring too and must not get the
		// seed, and never a node of a flat cluster, whose servers sign.
		if !cfg.ClusterOrchestratorRemote || !cfg.IsIngress() || cfg.IsWorker() {
			return fmt.Errorf("SB_CLUSTER_GATEWAY_SIGNER_SECRET is for a remote cell's gateway (SB_CLUSTER_ORCHESTRATOR=remote, SB_NODE_ROLE=ingress), got SB_NODE_ROLE=%q", cfg.NodeRole)
		}
		if !isDNSSubdomain(cfg.ClusterGatewaySignerSecret) {
			return fmt.Errorf("SB_CLUSTER_GATEWAY_SIGNER_SECRET must be a Kubernetes Secret name, got %q", cfg.ClusterGatewaySignerSecret)
		}
	}
	if cm := cfg.ClusterGatewayIdentityConfigMap; cm != "" {
		// Only a signer gateway signs the Helm file, and it reads the key
		// SB_IDENTITY_FILE's mount names.
		switch {
		case cfg.ClusterGatewaySignerSecret == "":
			return errors.New("SB_CLUSTER_GATEWAY_IDENTITY_CONFIGMAP is for a remote cell's signer gateway: set SB_CLUSTER_GATEWAY_SIGNER_SECRET too")
		case cfg.IdentityFile == "":
			return errors.New("SB_CLUSTER_GATEWAY_IDENTITY_CONFIGMAP needs SB_IDENTITY_FILE: its file name is the ConfigMap's key")
		case !isDNSSubdomain(cm):
			return fmt.Errorf("SB_CLUSTER_GATEWAY_IDENTITY_CONFIGMAP must be a Kubernetes ConfigMap name, got %q", cm)
		}
	}
	if cm := cfg.ClusterGatewayRootConfigMap; cm != "" {
		// Only a signer gateway holds the root it publishes (#2004).
		switch {
		case cfg.ClusterGatewaySignerSecret == "":
			return errors.New("SB_CLUSTER_GATEWAY_ROOT_CONFIGMAP is for a remote cell's signer gateway: set SB_CLUSTER_GATEWAY_SIGNER_SECRET too")
		case !isDNSSubdomain(cm):
			return fmt.Errorf("SB_CLUSTER_GATEWAY_ROOT_CONFIGMAP must be a Kubernetes ConfigMap name, got %q", cm)
		}
	}
	for i, ns := range cfg.ClusterGatewayRootNamespaces {
		switch {
		case cfg.ClusterGatewayRootConfigMap == "":
			return errors.New("SB_CLUSTER_GATEWAY_ROOT_NAMESPACES needs SB_CLUSTER_GATEWAY_ROOT_CONFIGMAP: it names where else that ConfigMap is written")
		case len(ns) > 63 || strings.Contains(ns, ".") || !isDNSSubdomain(ns):
			return fmt.Errorf("SB_CLUSTER_GATEWAY_ROOT_NAMESPACES must list Kubernetes namespace names, got %q", ns)
		case slices.Contains(cfg.ClusterGatewayRootNamespaces[:i], ns):
			return fmt.Errorf("SB_CLUSTER_GATEWAY_ROOT_NAMESPACES lists %q twice", ns)
		}
	}
	if f := cfg.GatewayRootFile; f != "" {
		// The root checks the gateways' entries, which only a remote
		// cell's gateways and workers read.
		switch {
		case !cfg.ClusterOrchestratorRemote || cfg.IsServer():
			return fmt.Errorf("SB_GATEWAY_ROOT_FILE is for a remote cell's gateway or worker (SB_CLUSTER_ORCHESTRATOR=remote), got SB_NODE_ROLE=%q", cfg.NodeRole)
		case !filepath.IsAbs(f):
			return fmt.Errorf("SB_GATEWAY_ROOT_FILE must be an absolute path, got %q", f)
		}
	}
	if !cfg.ClusterOrchestratorRemote {
		if cfg.ClusterOrchestratorFile != "" {
			return errors.New("SB_CLUSTER_ORCHESTRATOR_FILE is set but SB_CLUSTER_ORCHESTRATOR is not remote")
		}
		return nil
	}
	if !cfg.EnableCluster {
		return errors.New("SB_CLUSTER_ORCHESTRATOR=remote needs SB_ENABLE_CLUSTER=true")
	}
	// The orchestrator runs elsewhere: a node here may not hold Raft.
	if cfg.IsServer() {
		return fmt.Errorf("SB_CLUSTER_ORCHESTRATOR=remote refuses SB_NODE_ROLE=%q: the orchestrator runs elsewhere, so no node here may have the server role", cfg.NodeRole)
	}
	if cfg.ClusterBootstrap {
		return errors.New("SB_CLUSTER_ORCHESTRATOR=remote is incompatible with SB_CLUSTER_BOOTSTRAP=true")
	}
	if cfg.ClusterLinkListenAddr != "" {
		return errors.New("SB_CLUSTER_LINK_LISTEN is for orchestrator nodes, not SB_CLUSTER_ORCHESTRATOR=remote")
	}
	if port := cfg.LinkEntryPort(); port == "" || port == "0" {
		return fmt.Errorf("SB_CLUSTER_LINK_ENTRY_LISTEN must be host:port with a fixed port, got %q", cfg.ClusterLinkEntryListenAddr)
	}
	if cfg.IsIngress() {
		if other := cfg.linkPortTaken(cfg.LinkEntryPort(), "SB_CLUSTER_LINK_ENTRY_LISTEN"); other != "" {
			return fmt.Errorf("SB_CLUSTER_LINK_ENTRY_LISTEN %q uses the port of %s; give it a port of its own", cfg.ClusterLinkEntryListenAddr, other)
		}
		// A gateway holds the link, so it must know where to dial.
		if cfg.ClusterOrchestratorFile == "" {
			return errors.New("SB_CLUSTER_ORCHESTRATOR=remote on a gateway needs SB_CLUSTER_ORCHESTRATOR_FILE")
		}
		if _, err := ReadOrchestratorFile(cfg.ClusterOrchestratorFile); err != nil {
			return fmt.Errorf("SB_CLUSTER_ORCHESTRATOR_FILE: %w", err)
		}
	}
	return nil
}

// isDNSSubdomain reports whether s is a Kubernetes object name (RFC 1123
// subdomain): at most 253 bytes of lowercase letters, digits, '-' and '.',
// each dot-separated part starting and ending with a letter or digit.
func isDNSSubdomain(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if part == "" || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for _, c := range part {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
