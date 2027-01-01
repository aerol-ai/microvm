package config

import (
	"fmt"
	"net/netip"
	"strings"
)

// The join listener's PROXY header modes (SB_CLUSTER_JOIN_PROXY_HEADER).
const (
	// JoinProxyHeaderRequired: a trusted proxy's connection must start
	// with a header, or is refused. The default.
	JoinProxyHeaderRequired = "required"
	// JoinProxyHeaderOptional: a trusted proxy may send one; without it,
	// the peer's own address is the source, as with no trusted proxy. For
	// the rollout only: set the ranges with optional, turn on the proxies'
	// header, then switch to required.
	JoinProxyHeaderOptional = "optional"
)

// parseJoinProxyHeader reads SB_CLUSTER_JOIN_PROXY_HEADER: required (the
// default, also when empty) or optional.
func parseJoinProxyHeader(raw string) (string, error) {
	switch v := strings.ToLower(strings.TrimSpace(raw)); v {
	case "", JoinProxyHeaderRequired:
		return JoinProxyHeaderRequired, nil
	case JoinProxyHeaderOptional:
		return v, nil
	}
	return "", fmt.Errorf("SB_CLUSTER_JOIN_PROXY_HEADER: %q is not required or optional", raw)
}

// parseJoinTrustedProxies reads SB_CLUSTER_JOIN_TRUSTED_PROXIES (#2785):
// ranges or single addresses, separated by commas or spaces, of the TLS-
// passthrough proxies in front of the join listener (a managed cell's
// link routers). A single address is its /32 or /128; each range is
// masked. A range of every address (0.0.0.0/0, ::/0) is refused: it
// would let any caller say whose join it carries, and so pick its own
// rate-limit bucket and audit source. So is any IPv4 range wider than
// /16 or IPv6 wider than /48 (#2801 review): such a range would take in
// pod, node or client addresses, whose headers would be believed, and
// whose joins without one would be refused once the header is required.
// Empty means none.
func parseJoinTrustedProxies(raw string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' }) {
		p, err := netip.ParsePrefix(f)
		if err != nil {
			a, aerr := netip.ParseAddr(f)
			if aerr != nil || a.Zone() != "" {
				return nil, fmt.Errorf("SB_CLUSTER_JOIN_TRUSTED_PROXIES: %q is not an address or a CIDR range, such as 10.0.0.0/28", f)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("SB_CLUSTER_JOIN_TRUSTED_PROXIES: %q trusts every address; name the proxies' own ranges", f)
		}
		if floor := joinTrustedMinBits(p.Addr()); p.Bits() < floor {
			return nil, fmt.Errorf("SB_CLUSTER_JOIN_TRUSTED_PROXIES: %q is wider than /%d; name the proxies' own subnets only, never pod, node or client ranges", f, floor)
		}
		p = p.Masked()
		if p.Addr().Is4In6() {
			return nil, fmt.Errorf("SB_CLUSTER_JOIN_TRUSTED_PROXIES: %q is an IPv4-mapped range; write it as IPv4", f)
		}
		out = append(out, p)
	}
	return out, nil
}

// joinTrustedMinBits is the widest trusted range: /16 for IPv4, /48 for
// IPv6.
func joinTrustedMinBits(a netip.Addr) int {
	if a.Is4() {
		return 16
	}
	return 48
}
