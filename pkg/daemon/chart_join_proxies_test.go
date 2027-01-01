package daemon

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// cluster.join.trustedProxies (#2785) goes to the servers, which run the
// join listener, as SB_CLUSTER_JOIN_TRUSTED_PROXIES, and sandboxd takes
// it; never to the gateways. By default no server gets it, and the join
// listener reads no PROXY header, as before.
func TestChartJoinTrustedProxies(t *testing.T) {
	helm := chartHelm(t)
	unset, err := renderChart(helm, chartClusterFlags...)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"server", "gateway"} {
		if v, ok := controlEnv(t, unset, role)["SB_CLUSTER_JOIN_TRUSTED_PROXIES"]; ok {
			t.Errorf("with no value the %s gets SB_CLUSTER_JOIN_TRUSTED_PROXIES=%q", role, v)
		}
	}
	set, err := renderChart(helm, append(slices.Clone(chartClusterFlags),
		"--set", "cluster.join.trustedProxies={10.40.102.0/28,10.40.102.16/28,2001:db8:1::/64}")...)
	if err != nil {
		t.Fatal(err)
	}
	if v := controlEnv(t, set, "server")["SB_CLUSTER_JOIN_TRUSTED_PROXIES"]; v != "10.40.102.0/28,10.40.102.16/28,2001:db8:1::/64" {
		t.Errorf("the server gets %q", v)
	}
	if v, ok := controlEnv(t, set, "gateway")["SB_CLUSTER_JOIN_TRUSTED_PROXIES"]; ok {
		t.Errorf("the gateway gets %q; it runs no join listener", v)
	}
	cfg, err := controlEnvLoad(t, set, "server")
	if err != nil {
		t.Fatalf("sandboxd refuses the server's settings: %v", err)
	}
	want := []netip.Prefix{netip.MustParsePrefix("10.40.102.0/28"), netip.MustParsePrefix("10.40.102.16/28"), netip.MustParsePrefix("2001:db8:1::/64")}
	if !slices.Equal(cfg.ClusterJoinTrustedProxies, want) {
		t.Errorf("sandboxd reads %v", cfg.ClusterJoinTrustedProxies)
	}
}

// A range of every address, or an entry that is no CIDR range, is refused
// at render.
func TestChartJoinTrustedProxiesRefusals(t *testing.T) {
	helm := chartHelm(t)
	for _, tc := range []struct{ set, want string }{
		{"cluster.join.trustedProxies={0.0.0.0/0}", `"0.0.0.0/0" trusts every address`},
		{"cluster.join.trustedProxies={10.0.0.0/28,::/0}", `cluster.join.trustedProxies[1]: "::/0" trusts every address`},
		{"cluster.join.trustedProxies={10.0.0.1}", `"10.0.0.1" is not a CIDR range`},
		{"cluster.join.trustedProxies={routers}", `"routers" is not a CIDR range`},
		{"cluster.join.trustedProxies=10.0.0.0/28", "cluster.join.trustedProxies is a list of CIDR ranges"},
	} {
		_, err := renderChart(helm, append(slices.Clone(chartClusterFlags), "--set", tc.set)...)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.set, err, tc.want)
		}
	}
}
