package config

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// SB_CLUSTER_JOIN_TRUSTED_PROXIES (#2785): CIDRs of the proxies in front
// of the join listener, masked; never a range of every address, nor a
// bare address or an IPv4-mapped range.
func TestParseJoinTrustedProxies(t *testing.T) {
	for _, tc := range []struct {
		raw, want, err string
	}{
		{raw: "", want: ""},
		{raw: " , ", want: ""},
		{raw: "10.0.0.0/28", want: "10.0.0.0/28"},
		{raw: "10.0.0.5/28, 2001:db8::1/48\t10.1.0.0/16", want: "10.0.0.0/28 2001:db8::/48 10.1.0.0/16"},
		{raw: "10.0.0.1, 2001:db8::5", want: "10.0.0.1/32 2001:db8::5/128"},
		{raw: "0.0.0.0/0", err: "trusts every address"},
		{raw: "10.0.0.0/28,::/0", err: "trusts every address"},
		// The widest ranges taken (#2801 review): /16 and /48.
		{raw: "10.40.0.0/16, 2001:db8:1::/48", want: "10.40.0.0/16 2001:db8:1::/48"},
		{raw: "10.40.0.0/15", err: `"10.40.0.0/15" is wider than /16`},
		{raw: "2001:db8::/47", err: `"2001:db8::/47" is wider than /48`},
		{raw: "10.0.0.0/8", err: "never pod, node or client ranges"},
		{raw: "routers", err: "is not an address or a CIDR range"},
		{raw: "fe80::1%eth0", err: "is not an address or a CIDR range"},
		{raw: "::ffff:10.0.0.0/120", err: "IPv4-mapped"},
		{raw: "::ffff:10.0.0.1", err: "IPv4-mapped"},
	} {
		got, err := parseJoinTrustedProxies(tc.raw)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%q: %v, want %q", tc.raw, err, tc.err)
			}
			continue
		}
		var s []string
		for _, p := range got {
			s = append(s, p.String())
		}
		if err != nil || strings.Join(s, " ") != tc.want {
			t.Errorf("%q: %v %v, want %q", tc.raw, s, err, tc.want)
		}
	}
}

// SB_CLUSTER_JOIN_PROXY_HEADER: required by default, or optional for a
// rollout.
func TestParseJoinProxyHeader(t *testing.T) {
	for raw, want := range map[string]string{"": JoinProxyHeaderRequired, "required": JoinProxyHeaderRequired, " Optional ": JoinProxyHeaderOptional} {
		if got, err := parseJoinProxyHeader(raw); err != nil || got != want {
			t.Errorf("%q: %q %v, want %q", raw, got, err, want)
		}
	}
	if _, err := parseJoinProxyHeader("maybe"); err == nil || !strings.Contains(err.Error(), "is not required or optional") {
		t.Errorf("maybe: %v", err)
	}
}

// Load reads them on a node with a join listener, refuses a bad one, and
// keeps none on a node without a listener (a worker): there they would do
// nothing.
func TestLoadJoinTrustedProxies(t *testing.T) {
	setJoinClusterEnv(t, NodeRoleServer)
	t.Setenv("SB_CLUSTER_JOIN_TRUSTED_PROXIES", "10.40.102.0/28,10.40.102.16/28")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if want := []netip.Prefix{netip.MustParsePrefix("10.40.102.0/28"), netip.MustParsePrefix("10.40.102.16/28")}; !slices.Equal(cfg.ClusterJoinTrustedProxies, want) {
		t.Errorf("server: %v, want %v", cfg.ClusterJoinTrustedProxies, want)
	}
	if cfg.ClusterJoinProxyHeader != JoinProxyHeaderRequired {
		t.Errorf("the default mode is %q", cfg.ClusterJoinProxyHeader)
	}
	t.Setenv("SB_CLUSTER_JOIN_PROXY_HEADER", "optional")
	if cfg, err = Load(); err != nil || cfg.ClusterJoinProxyHeader != JoinProxyHeaderOptional {
		t.Errorf("optional: %q %v", cfg.ClusterJoinProxyHeader, err)
	}
	t.Setenv("SB_CLUSTER_JOIN_PROXY_HEADER", "sometimes")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_CLUSTER_JOIN_PROXY_HEADER") {
		t.Errorf("a bad mode: %v", err)
	}
	t.Setenv("SB_CLUSTER_JOIN_PROXY_HEADER", "")
	t.Setenv("SB_CLUSTER_JOIN_TRUSTED_PROXIES", "0.0.0.0/0")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "trusts every address") {
		t.Errorf("0.0.0.0/0: %v", err)
	}
	setJoinClusterEnv(t, NodeRoleWorker)
	t.Setenv("SB_CLUSTER_JOIN_TRUSTED_PROXIES", "10.40.102.0/28")
	cfg, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.ClusterJoinTrustedProxies) != 0 {
		t.Errorf("a worker keeps %v", cfg.ClusterJoinTrustedProxies)
	}
	// Unset: none, as before.
	setJoinClusterEnv(t, NodeRoleServer)
	t.Setenv("SB_CLUSTER_JOIN_TRUSTED_PROXIES", "")
	if cfg, err = Load(); err != nil || len(cfg.ClusterJoinTrustedProxies) != 0 {
		t.Errorf("unset: %v %v", cfg.ClusterJoinTrustedProxies, err)
	}
}
