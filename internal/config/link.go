package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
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
}

// ParseOrchestratorFile reads and checks an orchestrator file. A file that
// does not parse, or lists no endpoint or a bad one, is refused, so a
// reload keeps the last good file (ER6 item 3).
func ParseOrchestratorFile(data []byte) (OrchestratorFile, error) {
	var f OrchestratorFile
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return OrchestratorFile{}, fmt.Errorf("orchestrator file: %w", err)
	}
	eps, err := checkLinkEndpoints(f.Endpoints)
	if err != nil {
		return OrchestratorFile{}, fmt.Errorf("orchestrator file: %w", err)
	}
	f.Endpoints = eps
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
	cfg.ClusterLinkEntryListenAddr = getEnv("SB_CLUSTER_LINK_ENTRY_LISTEN", DefaultLinkEntryListenAddr)
	serve, set, err := envBoolStrict("SB_CLUSTER_SERVE_SANDBOX_ROUTES")
	if err != nil {
		return err
	}
	cfg.ClusterNoSandboxRoutes = set && !serve
	return cfg.validateLinkConfig()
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
		if other := cfg.listenerOnPort(port, "SB_CLUSTER_LINK_LISTEN"); other != "" {
			return fmt.Errorf("SB_CLUSTER_LINK_LISTEN %q uses the port of %s; give it a port of its own", cfg.ClusterLinkListenAddr, other)
		}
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
		if other := cfg.listenerOnPort(cfg.LinkEntryPort(), "SB_CLUSTER_LINK_ENTRY_LISTEN"); other != "" {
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
