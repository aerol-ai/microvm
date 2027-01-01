package controller

import (
	"fmt"
	"net/netip"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// The join listener's PROXY header modes (SB_CLUSTER_JOIN_PROXY_HEADER).
const (
	joinProxyHeaderRequired = "required"
	joinProxyHeaderOptional = "optional"
)

// checkJoinSettings names what is wrong with a control-only cell's join
// settings (orchestrator.controlOnly.join, #2785), or "". It holds the
// ranges to sandboxd's own rules (internal/config join_proxies.go): a
// server refuses a bad one at start and would crash-loop, so the operator
// refuses it first and restarts nothing. The CRD's pattern holds the
// shape and the widths; this also holds the rest (a range of every
// address, an IPv4-mapped one).
func checkJoinSettings(j *v1.ControlOnlyJoinSpec) string {
	if j == nil {
		return ""
	}
	switch j.ProxyHeader {
	case "", joinProxyHeaderRequired, joinProxyHeaderOptional:
	default:
		return fmt.Sprintf("orchestrator.controlOnly.join.proxyHeader %q is not required or optional", j.ProxyHeader)
	}
	for i, s := range j.TrustedProxies {
		at := fmt.Sprintf("orchestrator.controlOnly.join.trustedProxies[%d] %q", i, s)
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil || a.Zone() != "" {
				return at + " is not an address or a CIDR range"
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		floor := 48
		if p.Addr().Is4() {
			floor = 16
		}
		switch {
		case p.Addr().Is4In6():
			return at + " is an IPv4-mapped range: write it as IPv4"
		case p.Bits() < floor:
			return fmt.Sprintf("%s is wider than /%d: name the proxies' own subnets only, never pod, node or client ranges", at, floor)
		}
	}
	return ""
}
