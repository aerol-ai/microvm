// Package joinproxy holds the rules for the join listener's trusted
// proxies (#2785): how SB_CLUSTER_JOIN_TRUSTED_PROXIES and
// SB_CLUSTER_JOIN_PROXY_HEADER are read, and the token a server gossips
// for the listener it runs. sandboxd (internal/config, internal/cluster)
// and the Kubernetes operator both use this code, so the operator refuses
// exactly the ranges a server would refuse at start, and reads a server's
// token the way the server writes it.
package joinproxy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// The join listener's PROXY header modes (SB_CLUSTER_JOIN_PROXY_HEADER).
const (
	// HeaderRequired: a trusted proxy's connection must start with a
	// header, or is refused. The default.
	HeaderRequired = "required"
	// HeaderOptional: a trusted proxy may send one; without it, the peer's
	// own address is the source, as with no trusted proxy. For the rollout
	// only: set the ranges with optional, turn on the proxies' header,
	// then switch to required.
	HeaderOptional = "optional"
)

// ParseHeader reads SB_CLUSTER_JOIN_PROXY_HEADER: required (the default,
// also when empty) or optional.
func ParseHeader(raw string) (string, error) {
	switch v := strings.ToLower(strings.TrimSpace(raw)); v {
	case "", HeaderRequired:
		return HeaderRequired, nil
	case HeaderOptional:
		return v, nil
	}
	return "", fmt.Errorf("SB_CLUSTER_JOIN_PROXY_HEADER: %q is not required or optional", raw)
}

// ParseTrusted reads SB_CLUSTER_JOIN_TRUSTED_PROXIES: ranges or single
// addresses, separated by commas or spaces, of the TLS-passthrough
// proxies in front of the join listener (a managed cell's link routers).
// A single address is its /32 or /128; each range is masked. A range of
// every address (0.0.0.0/0, ::/0) is refused: it would let any caller
// say whose join it carries, and so pick its own rate-limit bucket and
// audit source. So is any IPv4 range wider than /16 or IPv6 wider than
// /48 (#2801 review): such a range would take in pod, node or client
// addresses, whose headers would be believed, and whose joins without
// one would be refused once the header is required. Empty means none.
func ParseTrusted(raw string) ([]netip.Prefix, error) {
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
		if floor := MinBits(p.Addr()); p.Bits() < floor {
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

// MinBits is the widest trusted range: /16 for IPv4, /48 for IPv6.
func MinBits(a netip.Addr) int {
	if a.Is4() {
		return 16
	}
	return 48
}

// Token is what a server gossips ("jp", pkg/gossipwire) for the join
// listener it runs: "" with no trusted range (and from a build without
// this code, which sends none); otherwise "r:" (required) or "o:"
// (optional), then the first 16 hex digits of the SHA-256 of the ranges,
// masked, sorted, without repeats, one per line. So a token names the
// listener's mode and its exact trust set, whatever order or form the
// ranges were written in, in 18 bytes of the 512-byte record; it carries
// no range itself.
func Token(trusted []netip.Prefix, optional bool) string {
	if len(trusted) == 0 {
		return ""
	}
	set := make([]string, 0, len(trusted))
	for _, p := range trusted {
		set = append(set, p.Masked().String())
	}
	slices.Sort(set)
	set = slices.Compact(set)
	sum := sha256.Sum256([]byte(strings.Join(set, "\n") + "\n"))
	mode := "r:"
	if optional {
		mode = "o:"
	}
	return mode + hex.EncodeToString(sum[:])[:16]
}

// EnvToken is Token for a server's environment, as the server reads it: ""
// when the ranges do not parse (the server would not start) or are empty.
func EnvToken(trustedRaw, headerRaw string) string {
	trusted, err := ParseTrusted(trustedRaw)
	if err != nil {
		return ""
	}
	header, err := ParseHeader(headerRaw)
	if err != nil {
		return ""
	}
	return Token(trusted, header == HeaderOptional)
}

// TokenOptional reports whether a non-empty token names a listener whose
// header is optional.
func TokenOptional(token string) bool { return strings.HasPrefix(token, "o:") }

// Covers reports whether every range in want lies inside a range of have:
// a server that trusts have believes a header from every address in want.
func Covers(have, want []netip.Prefix) bool {
	for _, w := range want {
		if !slices.ContainsFunc(have, func(h netip.Prefix) bool { return h.Bits() <= w.Bits() && h.Contains(w.Addr()) }) {
			return false
		}
	}
	return true
}
