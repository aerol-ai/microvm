package daemon

import (
	"slices"
	"strings"
	"testing"
)

// cluster.join (#2785) reaches a control-only cell's AerolCluster, as
// orchestrator.controlOnly.join, and not its server pod template: the
// operator makes each server's env from the spec and restarts each server
// for a change (operator cell_limits.go serverSettingsEnv). A template
// that also held them would make a pod made again differ from the roll's
// want. With nothing set, the AerolCluster renders as before, and a mode
// with no ranges renders nothing.
func TestChartJoinTrustedProxies(t *testing.T) {
	helm := chartHelm(t)
	controlOnly := []string{"--set", "cluster.orchestrator.controlOnly.enabled=true", "--set", "identity.enabled=true"}
	render := func(t *testing.T, flags ...string) string {
		t.Helper()
		out, err := renderChart(helm, slices.Concat(chartClusterFlags, controlOnly, flags)...)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	// templates/cluster.yaml alone: the chart also carries the CRDs, whose
	// schema names these fields, in the CRD upgrade hook.
	cluster := func(t *testing.T, flags ...string) string {
		t.Helper()
		out, err := renderChart(helm, append(slices.Concat(chartClusterFlags, controlOnly, flags), "--show-only", "templates/cluster.yaml")...)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, flags := range [][]string{nil, {"--set", "cluster.join.proxyHeader=optional"}} {
		if out := cluster(t, flags...); strings.Contains(out, "trustedProxies") || strings.Contains(out, "proxyHeader") {
			t.Errorf("%q: the cell renders join settings with no ranges", flags)
		}
	}
	set := []string{"--set", "cluster.join.trustedProxies={10.40.102.0/28,10.40.102.16/28,2001:db8:1::/64}"}
	if want := "      join:\n        trustedProxies:\n          - \"10.40.102.0/28\"\n          - \"10.40.102.16/28\"\n          - \"2001:db8:1::/64\"\n        proxyHeader: \"required\""; !strings.Contains(cluster(t, set...), want) {
		t.Errorf("the AerolCluster lacks %q", want)
	}
	for _, k := range []string{"SB_CLUSTER_JOIN_TRUSTED_PROXIES", "SB_CLUSTER_JOIN_PROXY_HEADER"} {
		if v, ok := controlEnv(t, render(t, set...), "server")[k]; ok {
			t.Errorf("the control-only server pod template sets %s=%q: the operator sets it, from the spec", k, v)
		}
	}
	// The rollout's first step: single addresses, and the header optional.
	optional := cluster(t, "--set", "cluster.join.trustedProxies={10.40.102.4,10.40.102.5}", "--set", "cluster.join.proxyHeader=optional")
	if want := "        trustedProxies:\n          - \"10.40.102.4\"\n          - \"10.40.102.5\"\n        proxyHeader: \"optional\""; !strings.Contains(optional, want) {
		t.Errorf("optional: the AerolCluster lacks %q", want)
	}
	// The widest ranges taken: /16 and /48.
	cluster(t, "--set", "cluster.join.trustedProxies={10.40.0.0/16,2001:db8:1::/48}")
}

// A cell that runs its own servers (not control-only) has no operator
// roll for these settings: they go in the server pod template, and a
// server takes them when its pod is made again. Never on a gateway, and
// never in the AerolCluster.
func TestChartJoinTrustedProxiesOwnServers(t *testing.T) {
	helm := chartHelm(t)
	out, err := renderChart(helm, append(slices.Clone(chartClusterFlags),
		"--set", "cluster.join.trustedProxies={10.40.102.0/28,10.40.102.16/28}", "--set", "cluster.join.proxyHeader=optional")...)
	if err != nil {
		t.Fatal(err)
	}
	env := controlEnv(t, out, "server")
	if env["SB_CLUSTER_JOIN_TRUSTED_PROXIES"] != "10.40.102.0/28,10.40.102.16/28" || env["SB_CLUSTER_JOIN_PROXY_HEADER"] != "optional" {
		t.Errorf("the server pod template's join settings = %q, %q", env["SB_CLUSTER_JOIN_TRUSTED_PROXIES"], env["SB_CLUSTER_JOIN_PROXY_HEADER"])
	}
	if _, ok := controlEnv(t, out, "gateway")["SB_CLUSTER_JOIN_TRUSTED_PROXIES"]; ok {
		t.Error("the gateway pod template sets the join settings")
	}
	only, err := renderChart(helm, append(slices.Clone(chartClusterFlags), "--set", "cluster.join.trustedProxies={10.40.102.0/28}", "--show-only", "templates/cluster.yaml")...)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(only, "trustedProxies") {
		t.Error("the AerolCluster of a cell with its own servers renders join settings")
	}
	// A mode alone renders nothing.
	none, err := renderChart(helm, append(slices.Clone(chartClusterFlags), "--set", "cluster.join.proxyHeader=optional")...)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := controlEnv(t, none, "server")["SB_CLUSTER_JOIN_PROXY_HEADER"]; ok {
		t.Error("a mode with no ranges renders SB_CLUSTER_JOIN_PROXY_HEADER")
	}
}

// A range of every address, one wider than /16 or /48, an entry that is
// no address or range, more than 16, a bad mode, or the setting on a
// remote cell (which runs no server) is refused at render.
func TestChartJoinTrustedProxiesRefusals(t *testing.T) {
	helm := chartHelm(t)
	controlOnly := slices.Concat(chartClusterFlags, []string{"--set", "cluster.orchestrator.controlOnly.enabled=true", "--set", "identity.enabled=true"})
	for _, tc := range []struct {
		set, want string
		flags     []string
	}{
		{"cluster.join.trustedProxies={0.0.0.0/0}", `"0.0.0.0/0" trusts every address`, controlOnly},
		{"cluster.join.trustedProxies={10.0.0.0/28,::/0}", `cluster.join.trustedProxies[1]: "::/0" trusts every address`, controlOnly},
		{"cluster.join.trustedProxies={routers}", `"routers" is not an address or a CIDR range`, controlOnly},
		{"cluster.join.trustedProxies={10.40.0.0/15}", `"10.40.0.0/15" is wider than /16`, controlOnly},
		{"cluster.join.trustedProxies={2001:db8::/47}", `"2001:db8::/47" is wider than /48`, chartClusterFlags},
		{"cluster.join.trustedProxies={10.0.0.0/33}", `"10.0.0.0/33" is not an address or a CIDR range`, controlOnly},
		{"cluster.join.trustedProxies=10.0.0.0/28", "cluster.join.trustedProxies is a list of CIDR ranges", controlOnly},
		{"cluster.join.trustedProxies={" + strings.Repeat("10.0.0.0/28,", 16) + "10.0.0.0/28}", "cluster.join.trustedProxies takes at most 16 ranges, got 17", controlOnly},
		{"cluster.join.trustedProxies={10.0.0.0/28},cluster.join.proxyHeader=sometimes", `cluster.join.proxyHeader is required or optional, got "sometimes"`, controlOnly},
		{"cluster.join.trustedProxies={10.0.0.0/28}", "cluster.join.trustedProxies is for a cell that runs servers", remoteCellFlags},
	} {
		_, err := renderChart(helm, append(slices.Clone(tc.flags), "--set", tc.set)...)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.set, err, tc.want)
		}
	}
}
