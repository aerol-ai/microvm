package config

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// The edge state settings: off by default, for a remote cell's servers
// only, the domain canonical, and a value that cannot be used refused by
// name at boot.
func TestLoadEdgeStateConfig(t *testing.T) {
	for _, tc := range []struct {
		name         string
		cfg          Config
		domain, deny string
		hostZones    string
		allow        string
		wantAllow    bool
		wantErr      string
		wantDomain   string
		wantPrefixes []netip.Prefix
		wantZones    []string
		wantHost     []string
	}{
		{name: "nothing set", cfg: remoteCell()},
		{name: "nothing set on a flat server", cfg: Config{EnableCluster: true, NodeRole: NodeRoleServer}},
		{name: "a domain", cfg: remoteCell(), domain: "sandboxes.bank.example.com", wantDomain: "sandboxes.bank.example.com"},
		{name: "a domain made canonical", cfg: remoteCell(), domain: " Sandboxes.Bank.Example.com. ", wantDomain: "sandboxes.bank.example.com"},
		{name: "a domain and the deny list", cfg: remoteCell(), domain: "acme.aerol.cloud", deny: "44.200.0.0/16, aerol.cloud",
			wantDomain: "acme.aerol.cloud", wantPrefixes: []netip.Prefix{netip.MustParsePrefix("44.200.0.0/16")}, wantZones: []string{"aerol.cloud"}},
		{name: "the deny list alone", cfg: remoteCell(), deny: "3.4.5.6", wantPrefixes: []netip.Prefix{netip.MustParsePrefix("3.4.5.6/32")}},
		{name: "a domain that is not one", cfg: remoteCell(), domain: "not a domain", wantErr: `SB_CLUSTER_EDGE_DOMAIN: "not a domain" is not a DNS name`},
		{name: "a single-label domain", cfg: remoteCell(), domain: "bank", wantErr: "SB_CLUSTER_EDGE_DOMAIN: \"bank\" is a single label"},
		{name: "a special-use domain", cfg: remoteCell(), domain: "edge.internal", wantErr: "SB_CLUSTER_EDGE_DOMAIN: \"edge.internal\" is a special-use name"},
		{name: "a deny entry that is not one", cfg: remoteCell(), domain: "acme.aerol.cloud", deny: "44.200.0.0/16,a b", wantErr: `SB_CLUSTER_EDGE_DENY: "a b" is not a CIDR`},
		{name: "on a flat server", cfg: Config{EnableCluster: true, NodeRole: NodeRoleServer}, domain: "acme.aerol.cloud", wantErr: "need SB_CLUSTER_LINK_LISTEN"},
		{name: "the deny list on a flat server", cfg: Config{EnableCluster: true, NodeRole: NodeRoleServer}, deny: "3.4.5.6", wantErr: "need SB_CLUSTER_LINK_LISTEN"},
		{name: "on a remote-mode gateway", cfg: Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorRemote: true}, domain: "acme.aerol.cloud", wantErr: "need SB_CLUSTER_LINK_LISTEN"},
		{name: "on a single node", cfg: Config{}, domain: "acme.aerol.cloud", wantErr: "need SB_CLUSTER_LINK_LISTEN"},
		{name: "a customer's own host zone", cfg: remoteCell(), domain: "acme.aerol.cloud", hostZones: " LB.Bank.Example.com. ",
			wantDomain: "acme.aerol.cloud", wantHost: []string{"lb.bank.example.com"}},
		{name: "a shared cloud zone, the opt-in and an Aerol name", cfg: remoteCell(), domain: "acme.aerol.cloud", deny: "aerol-edge-1.elb.us-east-1.amazonaws.com",
			hostZones: " ELB.us-east-1.amazonaws.com., lb.bank.example.com", allow: "true",
			wantDomain: "acme.aerol.cloud", wantZones: []string{"aerol-edge-1.elb.us-east-1.amazonaws.com"}, wantHost: []string{"elb.us-east-1.amazonaws.com", "lb.bank.example.com"}, wantAllow: true},
		{name: "a shared cloud zone", cfg: remoteCell(), domain: "acme.aerol.cloud", deny: "aerol-edge-1.elb.us-east-1.amazonaws.com", hostZones: "elb.us-east-1.amazonaws.com",
			wantErr: `SB_CLUSTER_EDGE_HOST_ZONES: "elb.us-east-1.amazonaws.com" is a zone a cloud runs for all its customers`},
		{name: "a shared cloud zone, the opt-in false", cfg: remoteCell(), domain: "acme.aerol.cloud", deny: "aerol-edge-1.elb.us-east-1.amazonaws.com", hostZones: "elb.us-east-1.amazonaws.com", allow: "false",
			wantErr: "or set SB_CLUSTER_EDGE_ALLOW_SHARED_CLOUD_ZONE=true"},
		{name: "a shared cloud zone, the opt-in, ranges only", cfg: remoteCell(), domain: "acme.aerol.cloud", deny: "44.200.0.0/16", hostZones: "elb.us-east-1.amazonaws.com", allow: "true",
			wantErr: "SB_CLUSTER_EDGE_ALLOW_SHARED_CLOUD_ZONE=true takes the shared cloud zone elb.us-east-1.amazonaws.com only when SB_CLUSTER_EDGE_DENY names an Aerol load balancer"},
		{name: "a wildcard parent, the opt-in and a name", cfg: remoteCell(), domain: "acme.aerol.cloud", deny: "aerol.elb.amazonaws.com", hostZones: "elb.amazonaws.com", allow: "true",
			wantErr: `SB_CLUSTER_EDGE_HOST_ZONES: every name right under "elb.amazonaws.com" is a public suffix`},
		{name: "a cloud apex", cfg: remoteCell(), domain: "acme.aerol.cloud", hostZones: "amazonaws.com", wantErr: `SB_CLUSTER_EDGE_HOST_ZONES: "amazonaws.com" is a cloud provider's whole domain`},
		{name: "the opt-in alone", cfg: remoteCell(), allow: "true", wantAllow: true},
		{name: "the opt-in not a bool", cfg: remoteCell(), allow: "yes please", wantErr: `SB_CLUSTER_EDGE_ALLOW_SHARED_CLOUD_ZONE must be true or false, got "yes please"`},
		{name: "a host zone that takes a top-level domain", cfg: remoteCell(), domain: "acme.aerol.cloud", hostZones: "com", wantErr: `SB_CLUSTER_EDGE_HOST_ZONES: "com" is a single label`},
		{name: "host zones on a flat server", cfg: Config{EnableCluster: true, NodeRole: NodeRoleServer}, hostZones: "lb.bank.example.com", wantErr: "need SB_CLUSTER_LINK_LISTEN"},
		{name: "the opt-in on a flat server", cfg: Config{EnableCluster: true, NodeRole: NodeRoleServer}, allow: "false", wantErr: "need SB_CLUSTER_LINK_LISTEN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SB_CLUSTER_EDGE_DOMAIN", tc.domain)
			t.Setenv("SB_CLUSTER_EDGE_DENY", tc.deny)
			t.Setenv("SB_CLUSTER_EDGE_HOST_ZONES", tc.hostZones)
			t.Setenv("SB_CLUSTER_EDGE_ALLOW_SHARED_CLOUD_ZONE", tc.allow)
			cfg := tc.cfg
			cfg.ClusterEdgeDomain, cfg.ClusterEdgeHostZones, cfg.ClusterEdgeAllowSharedCloudZone = "left from before", []string{"left.from.before"}, true
			err := cfg.loadEdgeStateConfig()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.ClusterEdgeDomain != tc.wantDomain || !slices.Equal(cfg.ClusterEdgeDenied.Prefixes, tc.wantPrefixes) || !slices.Equal(cfg.ClusterEdgeDenied.Zones, tc.wantZones) || !slices.Equal(cfg.ClusterEdgeHostZones, tc.wantHost) || cfg.ClusterEdgeAllowSharedCloudZone != tc.wantAllow {
				t.Fatalf("domain %q, denied %+v, host zones %q, shared %v; want %q, %v %v, %q, %v", cfg.ClusterEdgeDomain, cfg.ClusterEdgeDenied, cfg.ClusterEdgeHostZones, cfg.ClusterEdgeAllowSharedCloudZone, tc.wantDomain, tc.wantPrefixes, tc.wantZones, tc.wantHost, tc.wantAllow)
			}
		})
	}
}

// Load reads them: off by default, and a node that is not a remote cell's
// server refuses to boot with them.
func TestLoadReadsEdgeState(t *testing.T) {
	t.Setenv("SB_ENTERPRISE_MODE", "false")
	t.Setenv("SB_PAT_TOKEN", "pat-token")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClusterEdgeDomain != "" || len(cfg.ClusterEdgeDenied.Prefixes) != 0 || len(cfg.ClusterEdgeDenied.Zones) != 0 || cfg.ClusterEdgeHostZones != nil {
		t.Fatalf("edge state settings on by default: %q %+v %q", cfg.ClusterEdgeDomain, cfg.ClusterEdgeDenied, cfg.ClusterEdgeHostZones)
	}
	t.Setenv("SB_CLUSTER_EDGE_HOST_ZONES", "lb.bank.example.com")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_CLUSTER_EDGE_HOST_ZONES and SB_CLUSTER_EDGE_ALLOW_SHARED_CLOUD_ZONE are for the servers of a remote cell") {
		t.Fatalf("Load on a single node with SB_CLUSTER_EDGE_HOST_ZONES: err = %v, want the remote-cell refusal", err)
	}
	t.Setenv("SB_CLUSTER_EDGE_HOST_ZONES", "")
	t.Setenv("SB_CLUSTER_EDGE_DOMAIN", "acme.aerol.cloud")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_CLUSTER_EDGE_DOMAIN, SB_CLUSTER_EDGE_DENY, SB_CLUSTER_EDGE_HOST_ZONES and SB_CLUSTER_EDGE_ALLOW_SHARED_CLOUD_ZONE are for the servers of a remote cell") {
		t.Fatalf("Load on a single node with SB_CLUSTER_EDGE_DOMAIN: err = %v, want the remote-cell refusal", err)
	}
}

// The gateway's report file (#2268): off by default, for a remote data
// plane's gateway only, and an absolute path.
func TestLoadEdgeReportFile(t *testing.T) {
	gateway := Config{EnableCluster: true, NodeRole: NodeRoleIngress, ClusterOrchestratorRemote: true}
	for _, tc := range []struct {
		name    string
		cfg     Config
		file    string
		want    string
		wantErr string
	}{
		{name: "unset", cfg: gateway},
		{name: "unset on a remote cell", cfg: remoteCell()},
		{name: "a remote-mode gateway", cfg: gateway, file: " /etc/aerolvm/edge-report/report.json ", want: "/etc/aerolvm/edge-report/report.json"},
		{name: "a gateway that also runs sandboxes", cfg: Config{EnableCluster: true, NodeRole: NodeRoleIngress + "," + NodeRoleWorker, ClusterOrchestratorRemote: true},
			file: "/etc/aerolvm/edge-report/report.json", want: "/etc/aerolvm/edge-report/report.json"},
		{name: "a relative path", cfg: gateway, file: "edge-report/report.json", wantErr: "SB_CLUSTER_EDGE_REPORT_FILE must be an absolute path"},
		{name: "a remote-mode worker", cfg: Config{EnableCluster: true, NodeRole: NodeRoleWorker, ClusterOrchestratorRemote: true},
			file: "/etc/aerolvm/edge-report/report.json", wantErr: "SB_CLUSTER_EDGE_REPORT_FILE is for a remote data plane's gateways"},
		{name: "a flat gateway", cfg: Config{EnableCluster: true, NodeRole: NodeRoleIngress},
			file: "/etc/aerolvm/edge-report/report.json", wantErr: "SB_CLUSTER_EDGE_REPORT_FILE is for a remote data plane's gateways"},
		{name: "a remote cell's server", cfg: remoteCell(), file: "/etc/aerolvm/edge-report/report.json", wantErr: "SB_CLUSTER_EDGE_REPORT_FILE is for a remote data plane's gateways"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SB_CLUSTER_EDGE_REPORT_FILE", tc.file)
			for _, k := range []string{"SB_CLUSTER_EDGE_DOMAIN", "SB_CLUSTER_EDGE_DENY", "SB_CLUSTER_EDGE_HOST_ZONES", "SB_CLUSTER_EDGE_ALLOW_SHARED_CLOUD_ZONE"} {
				t.Setenv(k, "")
			}
			cfg := tc.cfg
			cfg.ClusterEdgeReportFile = "left from before"
			err := cfg.loadEdgeStateConfig()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || cfg.ClusterEdgeReportFile != tc.want {
				t.Fatalf("file %q, err %v; want %q", cfg.ClusterEdgeReportFile, err, tc.want)
			}
		})
	}
}

// A recorded domain needs role pins: without them the cell cannot tell
// its data plane's gateways from any other (#2268).
func TestCheckEdgeStatePins(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{name: "nothing", cfg: remoteCell()},
		{name: "pins alone", cfg: Config{ClusterCAPinsFile: "/etc/aerolvm/ca-pins.json"}},
		{name: "a domain and pins", cfg: Config{ClusterEdgeDomain: "acme.aerol.cloud", ClusterCAPinsFile: "/etc/aerolvm/ca-pins.json"}},
		// The deny list and host zones alone take no report.
		{name: "the deny list, no pins", cfg: Config{ClusterEdgeHostZones: []string{"lb.bank.example.com"}}},
		{name: "a domain, no pins", cfg: Config{ClusterEdgeDomain: "acme.aerol.cloud"}, wantErr: true},
	} {
		err := tc.cfg.checkEdgeStatePins()
		if (err != nil) != tc.wantErr || (err != nil && !strings.Contains(err.Error(), "SB_CLUSTER_EDGE_DOMAIN needs SB_CLUSTER_CA_PINS_FILE")) {
			t.Fatalf("%s: err = %v, want error %v", tc.name, err, tc.wantErr)
		}
	}
}

// Load runs the pins check on a remote cell's server; the key tool, which
// reads no pins, does not.
func TestLoadEdgeDomainNeedsPins(t *testing.T) {
	setJoinClusterEnv(t, NodeRoleServer)
	t.Setenv("SB_CLUSTER_LINK_LISTEN", "0.0.0.0:7443")
	t.Setenv("SB_CLUSTER_SERVE_SANDBOX_ROUTES", "false")
	if _, err := Load(); err != nil {
		t.Fatalf("a remote cell's server with no domain: %v", err)
	}
	t.Setenv("SB_CLUSTER_EDGE_DOMAIN", "acme.aerol.cloud")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_CLUSTER_EDGE_DOMAIN needs SB_CLUSTER_CA_PINS_FILE") {
		t.Fatalf("a domain without pins: err = %v", err)
	}
	if cfg, err := LoadForKeyTool(); err != nil || cfg.ClusterEdgeDomain != "acme.aerol.cloud" {
		t.Fatalf("the key tool: %q, %v", cfg.ClusterEdgeDomain, err)
	}
}
