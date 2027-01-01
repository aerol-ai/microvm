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
	// The widest ranges taken: /16 and /48.
	if _, err := renderChart(helm, append(slices.Clone(chartClusterFlags), "--set", "cluster.join.trustedProxies={10.40.0.0/16,2001:db8:1::/48}")...); err != nil {
		t.Errorf("a /16 and a /48: %v", err)
	}
	set, err := renderChart(helm, append(slices.Clone(chartClusterFlags),
		"--set", "cluster.join.trustedProxies={10.40.102.0/28,10.40.102.16/28,2001:db8:1::/64}")...)
	if err != nil {
		t.Fatal(err)
	}
	if v := controlEnv(t, set, "server")["SB_CLUSTER_JOIN_TRUSTED_PROXIES"]; v != "10.40.102.0/28,10.40.102.16/28,2001:db8:1::/64" {
		t.Errorf("the server gets %q", v)
	}
	if v := controlEnv(t, set, "server")["SB_CLUSTER_JOIN_PROXY_HEADER"]; v != "required" {
		t.Errorf("the server's header mode is %q, want required by default", v)
	}
	for _, k := range []string{"SB_CLUSTER_JOIN_TRUSTED_PROXIES", "SB_CLUSTER_JOIN_PROXY_HEADER"} {
		if v, ok := controlEnv(t, set, "gateway")[k]; ok {
			t.Errorf("the gateway gets %s=%q; it runs no join listener", k, v)
		}
		if v, ok := controlEnv(t, unset, "server")[k]; ok {
			t.Errorf("with no ranges the server gets %s=%q", k, v)
		}
	}
	cfg, err := controlEnvLoad(t, set, "server")
	if err != nil {
		t.Fatalf("sandboxd refuses the server's settings: %v", err)
	}
	want := []netip.Prefix{netip.MustParsePrefix("10.40.102.0/28"), netip.MustParsePrefix("10.40.102.16/28"), netip.MustParsePrefix("2001:db8:1::/64")}
	if !slices.Equal(cfg.ClusterJoinTrustedProxies, want) {
		t.Errorf("sandboxd reads %v", cfg.ClusterJoinTrustedProxies)
	}
	// The rollout's first step: single addresses, and the header optional.
	optional, err := renderChart(helm, append(slices.Clone(chartClusterFlags),
		"--set", "cluster.join.trustedProxies={10.40.102.4,10.40.102.5}", "--set", "cluster.join.proxyHeader=optional")...)
	if err != nil {
		t.Fatal(err)
	}
	if env := controlEnv(t, optional, "server"); env["SB_CLUSTER_JOIN_TRUSTED_PROXIES"] != "10.40.102.4,10.40.102.5" || env["SB_CLUSTER_JOIN_PROXY_HEADER"] != "optional" {
		t.Errorf("optional: %q %q", env["SB_CLUSTER_JOIN_TRUSTED_PROXIES"], env["SB_CLUSTER_JOIN_PROXY_HEADER"])
	}
	cfg, err = controlEnvLoad(t, optional, "server")
	if err != nil || cfg.ClusterJoinProxyHeader != "optional" ||
		!slices.Equal(cfg.ClusterJoinTrustedProxies, []netip.Prefix{netip.MustParsePrefix("10.40.102.4/32"), netip.MustParsePrefix("10.40.102.5/32")}) {
		t.Errorf("sandboxd reads %v %q %v", cfg.ClusterJoinTrustedProxies, cfg.ClusterJoinProxyHeader, err)
	}
}

// A range of every address, or an entry that is no CIDR range, is refused
// at render.
func TestChartJoinTrustedProxiesRefusals(t *testing.T) {
	helm := chartHelm(t)
	for _, tc := range []struct{ set, want string }{
		{"cluster.join.trustedProxies={0.0.0.0/0}", `"0.0.0.0/0" trusts every address`},
		{"cluster.join.trustedProxies={10.0.0.0/28,::/0}", `cluster.join.trustedProxies[1]: "::/0" trusts every address`},
		{"cluster.join.trustedProxies={routers}", `"routers" is not an address or a CIDR range`},
		{"cluster.join.trustedProxies={10.40.0.0/15}", `"10.40.0.0/15" is wider than /16`},
		{"cluster.join.trustedProxies={2001:db8::/47}", `"2001:db8::/47" is wider than /48`},
		{"cluster.join.trustedProxies={10.0.0.0/33}", `"10.0.0.0/33" is not an address or a CIDR range`},
		{"cluster.join.trustedProxies=10.0.0.0/28", "cluster.join.trustedProxies is a list of CIDR ranges"},
		{"cluster.join.trustedProxies={10.0.0.0/28},cluster.join.proxyHeader=sometimes", `cluster.join.proxyHeader is required or optional, got "sometimes"`},
	} {
		_, err := renderChart(helm, append(slices.Clone(chartClusterFlags), "--set", tc.set)...)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.set, err, tc.want)
		}
	}
}
