package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func writeOrchestratorFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "orchestrator.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// The link settings are off by default, and Load reads them.
func TestLinkConfigLoad(t *testing.T) {
	t.Setenv("SB_ENTERPRISE_MODE", "false")
	t.Setenv("SB_PAT_TOKEN", "pat-token")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OrchestratorRemote() || cfg.ClusterLinkListenAddr != "" || cfg.ClusterOrchestratorFile != "" || !cfg.ServesSandboxRoutes() {
		t.Fatalf("link settings on by default: %+v", cfg)
	}
	if cfg.ClusterLinkEntryListenAddr != DefaultLinkEntryListenAddr || cfg.LinkEntryPort() != "7004" {
		t.Fatalf("entry listen = %q, port %q", cfg.ClusterLinkEntryListenAddr, cfg.LinkEntryPort())
	}

	t.Setenv("SB_CLUSTER_ORCHESTRATOR", "remote")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "needs SB_ENABLE_CLUSTER=true") {
		t.Fatalf("remote on a single node = %v", err)
	}
	t.Setenv("SB_CLUSTER_ORCHESTRATOR", "elsewhere")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "must be local or remote") {
		t.Fatalf("a typo = %v", err)
	}
	t.Setenv("SB_CLUSTER_ORCHESTRATOR", "LOCAL")
	t.Setenv("SB_CLUSTER_LINK_LISTEN", "0.0.0.0:7443")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "is for orchestrator nodes") {
		t.Fatalf("link listen on a single node = %v", err)
	}
	t.Setenv("SB_CLUSTER_LINK_LISTEN", "")
	t.Setenv("SB_CLUSTER_LINK_ENDPOINTS", "link.example:443, 10.1.0.5:7443")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "needs SB_CLUSTER_LINK_LISTEN") {
		t.Fatalf("endpoints with no link listener = %v", err)
	}
	t.Setenv("SB_CLUSTER_LINK_ENDPOINTS", "")
	for _, bad := range []string{"0", "-2", "four", "2.5"} {
		t.Setenv("SB_CLUSTER_LINK_LANES", bad)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_CLUSTER_LINK_LANES must be a whole number") {
			t.Fatalf("lanes %q = %v", bad, err)
		}
	}
	t.Setenv("SB_CLUSTER_LINK_LANES", "8")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_CLUSTER_LINK_LANES needs SB_CLUSTER_LINK_LISTEN") {
		t.Fatalf("lanes with no link listener = %v", err)
	}
	t.Setenv("SB_CLUSTER_LINK_LANES", "")

	// D5: a typo must not leave sandbox routes on, and true is the default.
	t.Setenv("SB_CLUSTER_SERVE_SANDBOX_ROUTES", "nah")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "must be true or false") {
		t.Fatalf("a typo = %v", err)
	}
	t.Setenv("SB_CLUSTER_SERVE_SANDBOX_ROUTES", "true")
	if cfg, err := Load(); err != nil || !cfg.ServesSandboxRoutes() {
		t.Fatalf("true = %v, serves %v", err, cfg.ServesSandboxRoutes())
	}
	t.Setenv("SB_CLUSTER_SERVE_SANDBOX_ROUTES", "false")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "only the server role") {
		t.Fatalf("false on a single node = %v", err)
	}
}

// SB_CLUSTER_CUTOFF_CREATES only turns cut-off creates off: unset and true
// both take part, false opts out, and a typo fails the start, so it never
// leaves them on by mistake.
func TestCutoffCreatesOptOut(t *testing.T) {
	t.Setenv("SB_ENTERPRISE_MODE", "false")
	t.Setenv("SB_PAT_TOKEN", "pat-token")
	for _, tc := range []struct {
		val     string
		optOut  bool
		wantErr bool
	}{
		{val: "", optOut: false},
		{val: "true", optOut: false},
		{val: "false", optOut: true},
		{val: "0", optOut: true},
		{val: "off-ish", wantErr: true},
	} {
		t.Setenv("SB_CLUSTER_CUTOFF_CREATES", tc.val)
		cfg, err := Load()
		if tc.wantErr {
			if err == nil || !strings.Contains(err.Error(), "SB_CLUSTER_CUTOFF_CREATES") {
				t.Fatalf("%q = %v", tc.val, err)
			}
			continue
		}
		if err != nil || cfg.ClusterCutoffOptOut != tc.optOut {
			t.Fatalf("%q: opt out %v, err %v; want %v", tc.val, cfg.ClusterCutoffOptOut, err, tc.optOut)
		}
	}
}

// TestRemoteFirstNodeNeedsNoPeers is the regression test for BYOC M1
// review P2-W2: a remote data plane's first node has no gossip peer and
// may not bootstrap, so Load must take it with no SB_BOOTSTRAP_PEERS. Only
// a gateway can be that node: a remote worker finds its gateways through
// gossip, so it still needs peers (review r2). A node that is not remote
// always needs them.
func TestRemoteFirstNodeNeedsNoPeers(t *testing.T) {
	for _, tc := range []struct {
		role      string
		remoteOK  bool
		isGateway bool
	}{
		{role: NodeRoleIngress, remoteOK: true, isGateway: true},
		{role: NodeRoleWorker + "," + NodeRoleIngress, remoteOK: true, isGateway: true},
		{role: NodeRoleWorker},
	} {
		t.Run(tc.role, func(t *testing.T) {
			setJoinClusterEnv(t, tc.role)
			setDataRingEnv(t)
			t.Setenv("SB_CLUSTER_BOOTSTRAP", "false")
			t.Setenv("SB_CLUSTER_ORCHESTRATOR", "remote")
			t.Setenv("SB_BOOTSTRAP_PEERS", "")
			t.Setenv("SB_CLUSTER_INSECURE_NO_ROLE_PINS", "true") // peers are what this checks
			if tc.isGateway {
				t.Setenv("SB_CLUSTER_ORCHESTRATOR_FILE", writeOrchestratorFile(t, `{"endpoints":["link.cell-1.example:443"]}`))
			}
			cfg, err := Load()
			if !tc.remoteOK {
				if err == nil || !strings.Contains(err.Error(), "only a remote gateway") {
					t.Fatalf("remote %s with no peers = %v, want refused", tc.role, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("remote %s with no peers: %v", tc.role, err)
			}
			if !cfg.OrchestratorRemote() || len(cfg.BootstrapPeers) != 0 {
				t.Fatalf("remote %v, peers %v", cfg.OrchestratorRemote(), cfg.BootstrapPeers)
			}
			t.Setenv("SB_CLUSTER_INSECURE_NO_ROLE_PINS", "")
			t.Setenv("SB_CLUSTER_ORCHESTRATOR", "")
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_BOOTSTRAP_PEERS is required") {
				t.Fatalf("a flat %s with no peers = %v", tc.role, err)
			}
		})
	}
}

func TestValidateLinkConfig(t *testing.T) {
	good := writeOrchestratorFile(t, `{"endpoints":["link.cell-1.example:443","10.1.0.5:7443"]}`)
	bad := writeOrchestratorFile(t, `{"endpoints":[]}`)
	cases := []struct {
		name    string
		cfg     Config
		wantErr string
	}{
		{name: "everything off", cfg: Config{}},
		// Route-wall review round 4 R4-4: a cell that serves remote
		// gateways runs no sandboxes.
		{name: "orchestrator node with a link listener and sandbox routes",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleServer, ClusterLinkListenAddr: "0.0.0.0:7443"},
			wantErr: "SB_CLUSTER_LINK_LISTEN needs SB_CLUSTER_SERVE_SANDBOX_ROUTES=false"},
		{name: "mixed orchestrator node with a link listener",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleMixed, ClusterLinkListenAddr: "0.0.0.0:7443"},
			wantErr: "SB_CLUSTER_LINK_LISTEN needs SB_CLUSTER_SERVE_SANDBOX_ROUTES=false"},
		{name: "mixed orchestrator node with a link listener and no sandbox routes",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleMixed, ClusterLinkListenAddr: "0.0.0.0:7443", ClusterNoSandboxRoutes: true},
			wantErr: "only the server role"},
		{name: "link listener on a worker",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleWorker, ClusterLinkListenAddr: "0.0.0.0:7443"},
			wantErr: "is for orchestrator nodes"},
		{name: "link listener without a port",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleServer, ClusterLinkListenAddr: "0.0.0.0"},
			wantErr: "must be host:port"},
		{name: "link endpoints on an orchestrator node",
			cfg: Config{EnableCluster: true, NodeRole: NodeRoleServer, ClusterLinkListenAddr: "0.0.0.0:7443", ClusterNoSandboxRoutes: true, ClusterLinkEndpoints: []string{" link.example:443", "10.1.0.5:7443"}}},
		{name: "link endpoints without a link listener",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleServer, ClusterLinkEndpoints: []string{"link.example:443"}},
			wantErr: "SB_CLUSTER_LINK_ENDPOINTS needs SB_CLUSTER_LINK_LISTEN"},
		{name: "link lanes on an orchestrator node",
			cfg: Config{EnableCluster: true, NodeRole: NodeRoleServer, ClusterLinkListenAddr: "0.0.0.0:7443", ClusterNoSandboxRoutes: true, ClusterLinkLanes: MaxLinkLanes}},
		{name: "too many link lanes",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleServer, ClusterLinkListenAddr: "0.0.0.0:7443", ClusterNoSandboxRoutes: true, ClusterLinkLanes: MaxLinkLanes + 1},
			wantErr: "SB_CLUSTER_LINK_LANES must be from 1 to 16"},
		{name: "link lanes without a link listener",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleServer, ClusterLinkLanes: 2},
			wantErr: "SB_CLUSTER_LINK_LANES needs SB_CLUSTER_LINK_LISTEN"},
		{name: "a bad link endpoint",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleServer, ClusterLinkListenAddr: "0.0.0.0:7443", ClusterNoSandboxRoutes: true, ClusterLinkEndpoints: []string{"link.example"}},
			wantErr: "SB_CLUSTER_LINK_ENDPOINTS: endpoint"},
		{name: "file without remote mode",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorFile: good},
			wantErr: "is not remote"},
		{name: "remote gateway",
			cfg: Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorRemote: true, ClusterOrchestratorFile: good, ClusterLinkEntryListenAddr: DefaultLinkEntryListenAddr}},
		{name: "remote gateway that also runs sandboxes",
			cfg: Config{EnableCluster: true, NodeRole: "ingress,worker", ClusterOrchestratorRemote: true, ClusterOrchestratorFile: good, ClusterLinkEntryListenAddr: DefaultLinkEntryListenAddr}},
		{name: "remote worker needs no file",
			cfg: Config{EnableCluster: true, NodeRole: NodeRoleWorker, ClusterOrchestratorRemote: true, ClusterLinkEntryListenAddr: DefaultLinkEntryListenAddr}},
		{name: "remote without cluster mode",
			cfg:     Config{NodeRole: NodeRoleWorker, ClusterOrchestratorRemote: true},
			wantErr: "needs SB_ENABLE_CLUSTER=true"},
		{name: "remote server refused",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleServer, ClusterOrchestratorRemote: true},
			wantErr: "refuses SB_NODE_ROLE"},
		{name: "remote mixed refused",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleMixed, ClusterOrchestratorRemote: true},
			wantErr: "refuses SB_NODE_ROLE"},
		{name: "remote bootstrap refused",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleWorker, ClusterOrchestratorRemote: true, ClusterBootstrap: true},
			wantErr: "incompatible with SB_CLUSTER_BOOTSTRAP"},
		{name: "remote with an entry port of 0",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleWorker, ClusterOrchestratorRemote: true, ClusterLinkEntryListenAddr: "0.0.0.0:0"},
			wantErr: "fixed port"},
		{name: "remote with a bad entry address",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleWorker, ClusterOrchestratorRemote: true, ClusterLinkEntryListenAddr: "nope"},
			wantErr: "fixed port"},
		{name: "remote gateway without a file",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorRemote: true, ClusterLinkEntryListenAddr: DefaultLinkEntryListenAddr},
			wantErr: "needs SB_CLUSTER_ORCHESTRATOR_FILE"},
		{name: "remote gateway with a bad file",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorRemote: true, ClusterOrchestratorFile: bad, ClusterLinkEntryListenAddr: DefaultLinkEntryListenAddr},
			wantErr: "no endpoints"},
		{name: "link listener on the internal port",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleServer, ClusterLinkListenAddr: "0.0.0.0:7002", ClusterInternalListenAddr: "0.0.0.0:7002"},
			wantErr: "uses the port of SB_CLUSTER_INTERNAL_LISTEN"},
		{name: "entry on the gossip port",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorRemote: true, ClusterOrchestratorFile: good, ClusterLinkEntryListenAddr: "0.0.0.0:7001", GossipBindAddr: "0.0.0.0:7001"},
			wantErr: "uses the port of SB_GOSSIP_BIND_ADDR"},
		// BYOC M1 review, wiring P3: the API port and the join port too.
		{name: "link listener on the join port",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleServer, ClusterLinkListenAddr: "0.0.0.0:7003", ClusterJoinListenAddr: "0.0.0.0:7003"},
			wantErr: "uses the port of SB_CLUSTER_JOIN_LISTEN_ADDR"},
		{name: "link listener on the API port",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleServer, ClusterLinkListenAddr: "0.0.0.0:21212", APIPort: 21212},
			wantErr: "uses the port of SB_API_PORT"},
		{name: "entry on the API port",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorRemote: true, ClusterOrchestratorFile: good, ClusterLinkEntryListenAddr: "0.0.0.0:21212", APIPort: 21212},
			wantErr: "uses the port of SB_API_PORT"},
		{name: "worker entry setting may share a port: a worker serves no entry",
			cfg: Config{EnableCluster: true, NodeRole: NodeRoleWorker, ClusterOrchestratorRemote: true, ClusterLinkEntryListenAddr: "0.0.0.0:7001", GossipBindAddr: "0.0.0.0:7001"}},
		{name: "orchestrator node serving no sandbox routes",
			cfg: Config{EnableCluster: true, NodeRole: NodeRoleServer, ClusterLinkListenAddr: "0.0.0.0:7443", ClusterNoSandboxRoutes: true}},
		{name: "no sandbox routes on a mixed node",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleMixed, ClusterNoSandboxRoutes: true},
			wantErr: "only the server role"},
		{name: "no sandbox routes on a server that also runs sandboxes",
			cfg:     Config{EnableCluster: true, NodeRole: "server,worker", ClusterNoSandboxRoutes: true},
			wantErr: "only the server role"},
		{name: "no sandbox routes on a gateway",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorRemote: true, ClusterOrchestratorFile: good, ClusterLinkEntryListenAddr: DefaultLinkEntryListenAddr, ClusterNoSandboxRoutes: true},
			wantErr: "only the server role"},
		{name: "no sandbox routes on a single node",
			cfg:     Config{NodeRole: NodeRoleServer, ClusterNoSandboxRoutes: true},
			wantErr: "only the server role"},
		// Phase 4b: only a remote cell's gateway keeps the signing state.
		{name: "signer Secret on a remote gateway",
			cfg: Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorRemote: true, ClusterOrchestratorFile: good, ClusterLinkEntryListenAddr: DefaultLinkEntryListenAddr, ClusterGatewaySignerSecret: "cell-1-gateway-signer"}},
		{name: "signer Secret on a remote worker",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleWorker, ClusterOrchestratorRemote: true, ClusterLinkEntryListenAddr: DefaultLinkEntryListenAddr, ClusterGatewaySignerSecret: "cell-1-gateway-signer"},
			wantErr: "is for a remote cell's gateway"},
		{name: "signer Secret on a remote gateway that also runs sandboxes",
			cfg:     Config{EnableCluster: true, NodeRole: "ingress,worker", ClusterOrchestratorRemote: true, ClusterOrchestratorFile: good, ClusterLinkEntryListenAddr: DefaultLinkEntryListenAddr, ClusterGatewaySignerSecret: "cell-1-gateway-signer"},
			wantErr: "is for a remote cell's gateway"},
		{name: "signer Secret on a flat cluster's gateway",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterGatewaySignerSecret: "cell-1-gateway-signer"},
			wantErr: "is for a remote cell's gateway"},
		{name: "signer Secret on an orchestrator node",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleServer, ClusterLinkListenAddr: "0.0.0.0:7443", ClusterNoSandboxRoutes: true, ClusterGatewaySignerSecret: "cell-1-gateway-signer"},
			wantErr: "is for a remote cell's gateway"},
		{name: "signer Secret that is no Secret name",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorRemote: true, ClusterOrchestratorFile: good, ClusterLinkEntryListenAddr: DefaultLinkEntryListenAddr, ClusterGatewaySignerSecret: "Cell_1/signer"},
			wantErr: "must be a Kubernetes Secret name"},
		{name: "remote gateway with a missing file",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorRemote: true, ClusterOrchestratorFile: filepath.Join(t.TempDir(), "nope.json"), ClusterLinkEntryListenAddr: DefaultLinkEntryListenAddr},
			wantErr: "no such file"},
		// Phase 4i PR B: only a signer gateway reads the Helm identity
		// file's ConfigMap, under SB_IDENTITY_FILE's file name.
		{name: "identity ConfigMap on a signer gateway",
			cfg: Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorRemote: true, ClusterOrchestratorFile: good, ClusterLinkEntryListenAddr: DefaultLinkEntryListenAddr, ClusterGatewaySignerSecret: "cell-1-gateway-signer", IdentityFile: "/etc/aerolvm/identity/sso.yaml", ClusterGatewayIdentityConfigMap: "aerolvm-identity"}},
		{name: "identity ConfigMap with no signer Secret",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorRemote: true, ClusterOrchestratorFile: good, ClusterLinkEntryListenAddr: DefaultLinkEntryListenAddr, IdentityFile: "/etc/aerolvm/identity/sso.yaml", ClusterGatewayIdentityConfigMap: "aerolvm-identity"},
			wantErr: "set SB_CLUSTER_GATEWAY_SIGNER_SECRET too"},
		{name: "identity ConfigMap with no identity file",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorRemote: true, ClusterOrchestratorFile: good, ClusterLinkEntryListenAddr: DefaultLinkEntryListenAddr, ClusterGatewaySignerSecret: "cell-1-gateway-signer", ClusterGatewayIdentityConfigMap: "aerolvm-identity"},
			wantErr: "needs SB_IDENTITY_FILE"},
		{name: "identity ConfigMap that is no ConfigMap name",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorRemote: true, ClusterOrchestratorFile: good, ClusterLinkEntryListenAddr: DefaultLinkEntryListenAddr, ClusterGatewaySignerSecret: "cell-1-gateway-signer", IdentityFile: "/etc/aerolvm/identity/sso.yaml", ClusterGatewayIdentityConfigMap: "Aerol_Identity"},
			wantErr: "must be a Kubernetes ConfigMap name"},
		// #2004: a signer gateway publishes the root; every remote
		// gateway and worker mounts it.
		{name: "root ConfigMap and file on a signer gateway",
			cfg: Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorRemote: true, ClusterOrchestratorFile: good, ClusterLinkEntryListenAddr: DefaultLinkEntryListenAddr, ClusterGatewaySignerSecret: "cell-1-gateway-signer", ClusterGatewayRootConfigMap: "cell-1-gateway-root", GatewayRootFile: "/etc/aerolvm/gateway-root/roots"}},
		{name: "root file on a remote worker",
			cfg: Config{EnableCluster: true, NodeRole: NodeRoleWorker, ClusterOrchestratorRemote: true, ClusterLinkEntryListenAddr: DefaultLinkEntryListenAddr, GatewayRootFile: "/etc/aerolvm/gateway-root/roots"}},
		{name: "root ConfigMap with no signer Secret",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorRemote: true, ClusterOrchestratorFile: good, ClusterLinkEntryListenAddr: DefaultLinkEntryListenAddr, ClusterGatewayRootConfigMap: "cell-1-gateway-root"},
			wantErr: "SB_CLUSTER_GATEWAY_ROOT_CONFIGMAP is for a remote cell's signer gateway"},
		{name: "root ConfigMap that is no ConfigMap name",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorRemote: true, ClusterOrchestratorFile: good, ClusterLinkEntryListenAddr: DefaultLinkEntryListenAddr, ClusterGatewaySignerSecret: "cell-1-gateway-signer", ClusterGatewayRootConfigMap: "Root/Map"},
			wantErr: "SB_CLUSTER_GATEWAY_ROOT_CONFIGMAP must be a Kubernetes ConfigMap name"},
		{name: "root ConfigMap in the workers' namespace too",
			cfg: Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorRemote: true, ClusterOrchestratorFile: good, ClusterLinkEntryListenAddr: DefaultLinkEntryListenAddr, ClusterGatewaySignerSecret: "cell-1-gateway-signer", ClusterGatewayRootConfigMap: "cell-1-gateway-root", ClusterGatewayRootNamespaces: []string{"aerolvm-workers"}}},
		{name: "root namespaces with no root ConfigMap",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorRemote: true, ClusterOrchestratorFile: good, ClusterLinkEntryListenAddr: DefaultLinkEntryListenAddr, ClusterGatewaySignerSecret: "cell-1-gateway-signer", ClusterGatewayRootNamespaces: []string{"aerolvm-workers"}},
			wantErr: "SB_CLUSTER_GATEWAY_ROOT_NAMESPACES needs SB_CLUSTER_GATEWAY_ROOT_CONFIGMAP"},
		{name: "a root namespace with a dot",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorRemote: true, ClusterOrchestratorFile: good, ClusterLinkEntryListenAddr: DefaultLinkEntryListenAddr, ClusterGatewaySignerSecret: "cell-1-gateway-signer", ClusterGatewayRootConfigMap: "cell-1-gateway-root", ClusterGatewayRootNamespaces: []string{"aerolvm.workers"}},
			wantErr: "must list Kubernetes namespace names"},
		{name: "a root namespace too long",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorRemote: true, ClusterOrchestratorFile: good, ClusterLinkEntryListenAddr: DefaultLinkEntryListenAddr, ClusterGatewaySignerSecret: "cell-1-gateway-signer", ClusterGatewayRootConfigMap: "cell-1-gateway-root", ClusterGatewayRootNamespaces: []string{strings.Repeat("a", 64)}},
			wantErr: "must list Kubernetes namespace names"},
		{name: "a root namespace twice",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorRemote: true, ClusterOrchestratorFile: good, ClusterLinkEntryListenAddr: DefaultLinkEntryListenAddr, ClusterGatewaySignerSecret: "cell-1-gateway-signer", ClusterGatewayRootConfigMap: "cell-1-gateway-root", ClusterGatewayRootNamespaces: []string{"aerolvm-workers", "aerolvm-workers"}},
			wantErr: "lists \"aerolvm-workers\" twice"},
		{name: "root file off a remote cell",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleWorker, GatewayRootFile: "/etc/aerolvm/gateway-root/roots"},
			wantErr: "SB_GATEWAY_ROOT_FILE is for a remote cell's gateway or worker"},
		{name: "root file that is no absolute path",
			cfg:     Config{EnableCluster: true, NodeRole: NodeRoleWorker, ClusterOrchestratorRemote: true, ClusterLinkEntryListenAddr: DefaultLinkEntryListenAddr, GatewayRootFile: "roots"},
			wantErr: "SB_GATEWAY_ROOT_FILE must be an absolute path"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.validateLinkConfig()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("validate = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("validate = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestParseOrchestratorFile(t *testing.T) {
	f, err := ParseOrchestratorFile([]byte(`{"endpoints":[" a.example:443 ","[fd00::1]:7443"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Endpoints) != 2 || f.Endpoints[0] != "a.example:443" || f.Endpoints[1] != "[fd00::1]:7443" {
		t.Fatalf("endpoints = %q", f.Endpoints)
	}
	for _, bad := range []struct{ body, want string }{
		{`not json`, "orchestrator file"},
		{`{}`, "no endpoints"},
		{`{"endpoints":["a"]}`, "not host:port"},
		{`{"endpoints":[":443"]}`, "not host:port"},
		{`{"endpoints":["a:0"]}`, "bad port"},
		{`{"endpoints":["a:70000"]}`, "bad port"},
		{`{"endpoints":["a:https"]}`, "bad port"},
		{`{"endpoints":["a:443","a:443"]}`, "listed twice"},
	} {
		if _, err := ParseOrchestratorFile([]byte(bad.body)); err == nil || !strings.Contains(err.Error(), bad.want) {
			t.Errorf("parse %s = %v, want %q", bad.body, err, bad.want)
		}
	}
	// A newer operator's field is skipped and named; a misspelt
	// "endpoints" still leaves the file with none (BYOC M1 review, wiring P3).
	f, err = ParseOrchestratorFile([]byte(`{"zone":"a","endpoints":["a:443"],"cell":{"id":1}}`))
	if err != nil || !slices.Equal(f.Unknown, []string{"cell", "zone"}) || !slices.Equal(f.Endpoints, []string{"a:443"}) {
		t.Fatalf("newer file = %+v, %v", f, err)
	}
	if f, err := ParseOrchestratorFile([]byte(`{"Endpoints":["a:443"]}`)); err != nil || len(f.Unknown) != 0 {
		t.Fatalf("endpoints in another case = %+v, %v", f, err)
	}
	if _, err := ParseOrchestratorFile([]byte(`{"endpoint":["a:443"]}`)); err == nil || !strings.Contains(err.Error(), "no endpoints") {
		t.Fatalf("a misspelt field = %v", err)
	}
	if _, err := ReadOrchestratorFile(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("a missing file was read")
	}
	if got := (Config{ClusterLinkEntryListenAddr: "bad"}).LinkEntryPort(); got != "" {
		t.Fatalf("port of a bad address = %q", got)
	}
}

// The signer Secret's name: Load reads it, and only a Kubernetes object
// name passes.
func TestGatewaySignerSecretName(t *testing.T) {
	t.Setenv("SB_ENTERPRISE_MODE", "false")
	t.Setenv("SB_PAT_TOKEN", "pat-token")
	t.Setenv("SB_CLUSTER_GATEWAY_SIGNER_SECRET", " cell-1-gateway-signer ")
	t.Setenv("SB_CLUSTER_GATEWAY_IDENTITY_CONFIGMAP", " aerolvm-identity ")
	t.Setenv("SB_CLUSTER_GATEWAY_ROOT_CONFIGMAP", " cell-1-gateway-root ")
	t.Setenv("SB_GATEWAY_ROOT_FILE", " /etc/aerolvm/gateway-root/roots ")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "is for a remote cell's gateway") {
		t.Fatalf("on a single node = %v", err)
	}
	t.Setenv("SB_CLUSTER_GATEWAY_SIGNER_SECRET", "")
	t.Setenv("SB_CLUSTER_GATEWAY_IDENTITY_CONFIGMAP", "")
	t.Setenv("SB_CLUSTER_GATEWAY_ROOT_CONFIGMAP", "")
	t.Setenv("SB_CLUSTER_GATEWAY_ROOT_NAMESPACES", " aerolvm-workers , ,other ")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_CLUSTER_GATEWAY_ROOT_NAMESPACES needs SB_CLUSTER_GATEWAY_ROOT_CONFIGMAP") {
		t.Fatalf("root namespaces alone = %v", err)
	}
	// Read before it is checked: trimmed, the empty item dropped.
	var cfg Config
	if err := cfg.loadLinkConfig(); err == nil || !slices.Equal(cfg.ClusterGatewayRootNamespaces, []string{"aerolvm-workers", "other"}) {
		t.Fatalf("root namespaces = %q, %v", cfg.ClusterGatewayRootNamespaces, err)
	}
	t.Setenv("SB_CLUSTER_GATEWAY_ROOT_NAMESPACES", "")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_GATEWAY_ROOT_FILE is for a remote cell's gateway or worker") {
		t.Fatalf("a root file on a single node = %v", err)
	}
	for name, ok := range map[string]bool{
		"cell-1-gateway-signer": true, "a": true, "a.b-c.d0": true, strings.Repeat("a", 253): true,
		"": false, strings.Repeat("a", 254): false, "Cell": false, "a_b": false, "a/b": false,
		"-a": false, "a-": false, "a..b": false, ".a": false, "a.": false, "a.-b": false,
	} {
		if got := isDNSSubdomain(name); got != ok {
			t.Errorf("isDNSSubdomain(%q) = %v, want %v", name, got, ok)
		}
	}
}

// The admin token listener's port check sees the link's listeners, but
// only on a node that serves them.
func TestLinkListenersInPortCheck(t *testing.T) {
	gw := Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorRemote: true, ClusterLinkEntryListenAddr: DefaultLinkEntryListenAddr}
	if got := gw.listenerOnPort("7004"); got != "SB_CLUSTER_LINK_ENTRY_LISTEN" {
		t.Fatalf("gateway entry port held by %q", got)
	}
	if got := gw.listenerOnPort("7004", "SB_CLUSTER_LINK_ENTRY_LISTEN"); got != "" {
		t.Fatalf("skip ignored: %q", got)
	}
	w := gw
	w.NodeRole = NodeRoleWorker
	if got := w.listenerOnPort("7004"); got != "" {
		t.Fatalf("a worker's unused entry setting holds the port: %q", got)
	}
	orch := Config{ClusterLinkListenAddr: "0.0.0.0:7443"}
	if got := orch.listenerOnPort("7443"); got != "SB_CLUSTER_LINK_LISTEN" {
		t.Fatalf("link port held by %q", got)
	}
}
