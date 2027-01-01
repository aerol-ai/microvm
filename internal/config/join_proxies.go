package config

import (
	"fmt"
	"net/netip"
	"strings"
)

// parseJoinTrustedProxies reads SB_CLUSTER_JOIN_TRUSTED_PROXIES (#2785):
// CIDRs, separated by commas or spaces, of the TLS-passthrough proxies in
// front of the join listener (a managed cell's link routers). Each range
// is masked. A range of every address (0.0.0.0/0, ::/0) is refused: it
// would let any caller say whose join it carries, and so pick its own
// rate-limit bucket and audit source. Empty means none.
func parseJoinTrustedProxies(raw string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' }) {
		p, err := netip.ParsePrefix(f)
		if err != nil {
			return nil, fmt.Errorf("SB_CLUSTER_JOIN_TRUSTED_PROXIES: %q is not a CIDR range, such as 10.0.0.0/28", f)
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("SB_CLUSTER_JOIN_TRUSTED_PROXIES: %q trusts every address; name the proxies' own ranges", f)
		}
		p = p.Masked()
		if p.Addr().Is4In6() {
			return nil, fmt.Errorf("SB_CLUSTER_JOIN_TRUSTED_PROXIES: %q is an IPv4-mapped range; write it as IPv4", f)
		}
		out = append(out, p)
	}
	return out, nil
}
