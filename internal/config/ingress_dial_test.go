package config

import (
	"strings"
	"testing"
)

func setIngressDialBase(t *testing.T) {
	t.Helper()
	t.Setenv("SB_PAT_TOKEN", "tok")
	t.Setenv("SB_PUBLIC_HOST", "127.0.0.1")
	t.Setenv("SB_DB_PATH", t.TempDir()+"/db.sqlite")
	t.Setenv("SB_CONTAINER_RUNTIME", "docker")
	t.Setenv("SB_TOOLBOX_BINARY_PATH", t.TempDir()+"/toolboxd")
}

// SB_INGRESS_DIAL: auto (the default) or aerolvm_route, the chart gateway's
// handler-only dial (#1997). Anything else fails the boot.
func TestIngressDialConfig(t *testing.T) {
	setIngressDialBase(t)
	for value, want := range map[string]string{"": IngressDialAuto, "auto": IngressDialAuto, "aerolvm_route": IngressDialL4Route} {
		t.Setenv("SB_INGRESS_DIAL", value)
		cfg, err := Load()
		if err != nil || cfg.IngressDial != want || cfg.IngressDialL4RouteOnly() != (want == IngressDialL4Route) {
			t.Fatalf("%q: dial %q %v, want %q", value, cfg.IngressDial, err, want)
		}
	}
	t.Setenv("SB_INGRESS_DIAL", "system")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_INGRESS_DIAL") {
		t.Fatalf("SB_INGRESS_DIAL=system: %v, want a config error", err)
	}
}

// SB_HOSTPORT_FORWARDING=false: only on a cluster node that runs no
// sandboxes (a node that runs them forwards their raw-TCP host ports in
// the kernel). A single node and a cluster worker refuse it.
func TestHostPortForwardingConfig(t *testing.T) {
	setIngressDialBase(t)
	for value, off := range map[string]bool{"": false, "true": false} {
		t.Setenv("SB_HOSTPORT_FORWARDING", value)
		cfg, err := Load()
		if err != nil || cfg.HostPortForwardingOff != off {
			t.Fatalf("%q: off %v %v, want %v", value, cfg.HostPortForwardingOff, err, off)
		}
	}
	t.Setenv("SB_HOSTPORT_FORWARDING", "false")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_HOSTPORT_FORWARDING=false on a node that runs sandboxes") {
		t.Fatalf("forwarding off on a single node: %v, want a config error", err)
	}
	t.Setenv("SB_ENABLE_CLUSTER", "true")
	t.Setenv("SB_GOSSIP_SECRET_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	t.Setenv("SB_API_ADVERTISE_URL", "http://10.0.0.5:21212")
	t.Setenv("SB_CLUSTER_TLS_DIR", t.TempDir())
	t.Setenv("SB_BOOTSTRAP_PEERS", "10.0.0.1:7000")
	for role, ok := range map[string]bool{"worker": false, "worker,ingress": false, "ingress": true, "server": true} {
		t.Setenv("SB_NODE_ROLE", role)
		cfg, err := Load()
		if ok && (err != nil || !cfg.HostPortForwardingOff) {
			t.Fatalf("forwarding off on a cluster %s node: off %v, %v", role, cfg.HostPortForwardingOff, err)
		}
		if !ok && (err == nil || !strings.Contains(err.Error(), "SB_HOSTPORT_FORWARDING")) {
			t.Fatalf("forwarding off on a cluster %s node: %v, want a config error", role, err)
		}
	}
}
