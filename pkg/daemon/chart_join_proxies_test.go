package daemon

import (
	"slices"
	"strings"
	"testing"
)

// cluster.join (#2785) reaches a control-only cell's AerolCluster, as
// orchestrator.controlOnly.join, and not the server pod template: the
// operator makes each server's env from the spec, and restarts each
// server for a change (operator cell_limits.go serverSettingsEnv). With
// nothing set, the AerolCluster and the pod templates render as before.
func TestChartJoinTrustedProxies(t *testing.T) {
	helm := chartHelm(t)
	controlOnly := []string{"--set", "cluster.orchestrator.controlOnly.enabled=true", "--set", "identity.enabled=true"}
	render := func(t *testing.T, flags ...string) string {
		t.Helper()
		// templates/cluster.yaml alone: the chart also carries the CRDs,
		// whose schema names these fields, in the CRD upgrade hook.
		out, err := renderChart(helm, append(slices.Concat(chartClusterFlags, controlOnly, flags), "--show-only", "templates/cluster.yaml")...)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	unset := render(t)
	if strings.Contains(unset, "trustedProxies") || strings.Contains(unset, "proxyHeader") {
		t.Errorf("with nothing set the cell renders join settings")
	}
	out := render(t, "--set", "cluster.join.trustedProxies={10.40.102.0/28,10.40.102.16/28,2001:db8:1::/64}")
	if want := "      join:\n        trustedProxies:\n          - \"10.40.102.0/28\"\n          - \"10.40.102.16/28\"\n          - \"2001:db8:1::/64\"\n        proxyHeader: \"required\""; !strings.Contains(out, want) {
		t.Errorf("the AerolCluster lacks %q", want)
	}
	for _, k := range []string{"SB_CLUSTER_JOIN_TRUSTED_PROXIES", "SB_CLUSTER_JOIN_PROXY_HEADER"} {
		if v, ok := controlEnv(t, out, "server")[k]; ok {
			t.Errorf("the server pod template sets %s=%q: the operator sets it, from the spec", k, v)
		}
	}
	// The rollout's first step: single addresses, and the header optional.
	optional := render(t, "--set", "cluster.join.trustedProxies={10.40.102.4,10.40.102.5}", "--set", "cluster.join.proxyHeader=optional")
	if want := "        trustedProxies:\n          - \"10.40.102.4\"\n          - \"10.40.102.5\"\n        proxyHeader: \"optional\""; !strings.Contains(optional, want) {
		t.Errorf("optional: the AerolCluster lacks %q", want)
	}
	// The widest ranges taken: /16 and /48.
	render(t, "--set", "cluster.join.trustedProxies={10.40.0.0/16,2001:db8:1::/48}")
}

// A range of every address, one wider than /16 or /48, an entry that is
// no address or range, a bad mode, or the setting on a cell that is not
// control-only is refused at render.
func TestChartJoinTrustedProxiesRefusals(t *testing.T) {
	helm := chartHelm(t)
	controlOnly := []string{"--set", "cluster.orchestrator.controlOnly.enabled=true", "--set", "identity.enabled=true"}
	for _, tc := range []struct {
		set, want   string
		controlOnly bool
	}{
		{"cluster.join.trustedProxies={0.0.0.0/0}", `"0.0.0.0/0" trusts every address`, true},
		{"cluster.join.trustedProxies={10.0.0.0/28,::/0}", `cluster.join.trustedProxies[1]: "::/0" trusts every address`, true},
		{"cluster.join.trustedProxies={routers}", `"routers" is not an address or a CIDR range`, true},
		{"cluster.join.trustedProxies={10.40.0.0/15}", `"10.40.0.0/15" is wider than /16`, true},
		{"cluster.join.trustedProxies={2001:db8::/47}", `"2001:db8::/47" is wider than /48`, true},
		{"cluster.join.trustedProxies={10.0.0.0/33}", `"10.0.0.0/33" is not an address or a CIDR range`, true},
		{"cluster.join.trustedProxies=10.0.0.0/28", "cluster.join.trustedProxies is a list of CIDR ranges", true},
		{"cluster.join.trustedProxies={" + strings.Repeat("10.0.0.0/28,", 16) + "10.0.0.0/28}", "cluster.join.trustedProxies takes at most 16 ranges, got 17", true},
		{"cluster.join.trustedProxies={10.0.0.0/28},cluster.join.proxyHeader=sometimes", `cluster.join.proxyHeader is required or optional, got "sometimes"`, true},
		{"cluster.join.trustedProxies={10.0.0.0/28}", "cluster.join.trustedProxies is for a control-only cell", false},
	} {
		flags := slices.Clone(chartClusterFlags)
		if tc.controlOnly {
			flags = append(flags, controlOnly...)
		}
		_, err := renderChart(helm, append(flags, "--set", tc.set)...)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s (control-only %v): %v, want %q", tc.set, tc.controlOnly, err, tc.want)
		}
	}
}
