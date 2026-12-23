package edgedns

import (
	"fmt"
	"net/netip"
	"strings"
)

// The AerolCluster annotations the chart's edge.dnsCheck values become, so
// the operator's check and `aerolvm k8s verify` read the same settings.
// Annotations and not spec fields, as the acme-dns login is: the CRD and
// every render without them stay as they were. Lists are comma-separated.
const (
	// AnnotationCheck "off" turns the check off (edge.dnsCheck.enabled).
	AnnotationCheck = "aerolvm.io/edge-dns-check"
	// AnnotationNameservers are the DNS servers to ask, as NewResolver
	// takes them (edge.dnsCheck.nameservers).
	AnnotationNameservers = "aerolvm.io/edge-dns-nameservers"
	// AnnotationAlsoAccept are Options.AlsoAccept (edge.dnsCheck.alsoAccept).
	AnnotationAlsoAccept = "aerolvm.io/edge-dns-also-accept"
	// AnnotationNAT64 are Options.NAT64 (edge.dnsCheck.nat64Prefixes).
	AnnotationNAT64 = "aerolvm.io/edge-dns-nat64-prefixes"
)

// Settings is how the check runs for one cluster.
type Settings struct {
	Off         bool
	Nameservers []string
	Options     Options
}

// SettingsFrom reads Settings from an AerolCluster's annotations. An
// entry it cannot use is an error that names it; nothing is guessed.
func SettingsFrom(annotations map[string]string) (Settings, error) {
	var s Settings
	switch v := strings.TrimSpace(annotations[AnnotationCheck]); v {
	case "", "on":
	case "off":
		s.Off = true
	default:
		return s, fmt.Errorf("%s: %q is neither on nor off", AnnotationCheck, v)
	}
	s.Nameservers = list(annotations[AnnotationNameservers])
	if _, err := NewResolver(s.Nameservers); err != nil {
		return s, fmt.Errorf("%s: %w", AnnotationNameservers, err)
	}
	s.Options.AlsoAccept = list(annotations[AnnotationAlsoAccept])
	for _, e := range s.Options.AlsoAccept {
		_, perr := netip.ParsePrefix(e)
		_, aerr := netip.ParseAddr(e)
		if perr != nil && aerr != nil && !validHost(e) {
			return s, fmt.Errorf("%s: %q is not an address, a CIDR or a host name", AnnotationAlsoAccept, e)
		}
	}
	for _, p := range list(annotations[AnnotationNAT64]) {
		pre, err := netip.ParsePrefix(p)
		if err != nil || !pre.Addr().Is6() {
			return s, fmt.Errorf("%s: %q is not an IPv6 prefix", AnnotationNAT64, p)
		}
		s.Options.NAT64 = append(s.Options.NAT64, pre.Masked())
	}
	return s, nil
}

// Key is the settings as one string, for telling a change apart.
func (s Settings) Key() string {
	var nat []string
	for _, p := range s.Options.NAT64 {
		nat = append(nat, p.String())
	}
	return strings.Join(s.Nameservers, ",") + "|" + strings.Join(s.Options.AlsoAccept, ",") + "|" + strings.Join(nat, ",")
}

// list splits a comma-separated value, dropping empty entries.
func list(v string) []string {
	var out []string
	for _, e := range strings.Split(v, ",") {
		if e = strings.TrimSpace(e); e != "" {
			out = append(out, e)
		}
	}
	return out
}
