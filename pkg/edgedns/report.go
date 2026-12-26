package edgedns

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// The edge state report (plans/managed-sandbox-plane.md Phase 6 item 2,
// errata E-3). A remote cell's operator tells its cell, every 5 minutes
// and on each change, what the data plane's edge looks like: the domain,
// the addresses of the gateways' load balancer, the EdgeDNS check, and when
// the edge certificate runs out. Aerol's fleet manager reads it from the
// cell. For an Aerol name it points D and *.D at those addresses; AerolVM
// itself never calls a DNS provider.
//
// Aerol writes public records from what the report says, so the cell
// checks every report before it keeps it (Report.Check). The domain must
// be the one recorded for the cell. Each address must be one Aerol may
// point a public name at: a public IP address outside Aerol's own ranges
// (Denied), or a host name under a load balancer zone the cell takes
// (Rules.HostZones), outside D, the special-use names and Aerol's own
// zones. A report is small and capped, so a bad one costs the cell
// nothing.

// ReportPath is the cell's route for the report: the fleet manager and
// the cell's admins read it. It takes no report (ErrCodeNotOperator):
// the data plane's gateways send it over the link (gateway_report.go).
const ReportPath = "/v1/cluster/edge-state"

// The caps on one report. A load balancer has a few addresses; the DNS
// check's reason is a short key and its message one sentence.
const (
	MaxReportAddresses = 8
	maxReportReason    = 64
	maxReportMessage   = 512
	// maxCertNotAfter is the last second of the year 9999, the last time
	// an X.509 certificate can state.
	maxCertNotAfter = 253402300799
)

// The EdgeDNS condition's statuses, as Kubernetes writes them.
const (
	DNSStatusTrue    = "True"
	DNSStatusFalse   = "False"
	DNSStatusUnknown = "Unknown"
)

// The codes the cell's refusals carry in "error"; "reason" has the words.
const (
	// ErrCodeNoRecordedDomain (409): the cell has no domain recorded
	// (SB_CLUSTER_EDGE_DOMAIN), so it takes no report and has none.
	ErrCodeNoRecordedDomain = "no_recorded_domain"
	// ErrCodeInvalidReport (400): Check refused the report.
	ErrCodeInvalidReport = "invalid_report"
	// ErrCodeNotOperator (403): the post takes no report, from anyone,
	// since #2268: the data plane's gateways send it over the link. It was
	// the answer to anyone but the cell's own operator; it stays the code
	// because an operator from before reads it as a refusal: one
	// EdgeStateRefused Warning for each report, with the reason, and the
	// post again only when the report changes or every 5 minutes. A code
	// it does not know would have it post every 30 seconds.
	ErrCodeNotOperator = "not_operator"
	// ErrCodeRateLimited (429, with Retry-After): sent too often.
	ErrCodeRateLimited = "rate_limited"
	// ErrCodeNotLeader (503, with Retry-After): the leader changed while
	// the call was on its way there.
	ErrCodeNotLeader = "not_leader"
)

// ErrorBody is a refusal's body.
type ErrorBody struct {
	Error  string `json:"error"`
	Reason string `json:"reason,omitempty"`
}

// ErrReportInvalid wraps every reason Check refuses a report.
var ErrReportInvalid = errors.New("edge state report refused")

// Report is one edge state report.
type Report struct {
	// Domain is D, the edge's domain.
	Domain string `json:"domain"`
	// Addresses are the gateways' load balancer: IP addresses, host names
	// or both, as a Service's status.loadBalancer.ingress lists them. On
	// AWS, the operator sends a Network Load Balancer's addresses, which
	// it looks up, in place of its name. Empty while the load balancer has
	// none.
	Addresses []string `json:"addresses"`
	// DNS is the operator's EdgeDNS condition.
	DNS DNSState `json:"dns"`
	// CertNotAfterUnix is when the edge certificate runs out, in Unix
	// seconds. 0: no certificate yet.
	CertNotAfterUnix int64 `json:"cert_not_after_unix,omitempty"`
	// Generation orders the operator's reports: each change it writes
	// has a higher one than the last. The leader uses it to drop a report
	// a gateway still holds from before the last change
	// (ErrCodeStaleReport), so a ConfigMap swap does not send the kept
	// report back to the old one. 0: not set (an operator from before);
	// the leader then takes reports in the order they come.
	Generation uint64 `json:"generation,omitempty"`
}

// DNSState is the EdgeDNS condition: do D and *.D point at the load
// balancer.
type DNSState struct {
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message,omitempty"`
}

// ReportState is the cell's answer to a read: the last report this leader
// took, or none. A leader keeps it in memory, so after a leader change
// there is none until the operator's next post (5 minutes at most). None
// means "not known", never "the edge has no addresses".
type ReportState struct {
	Report     *Report    `json:"report,omitempty"`
	ReceivedAt *time.Time `json:"received_at,omitempty"`
}

// Denied is what no report may name: Aerol's own address ranges, and its
// own DNS zones (a host name in one, or under one). The fleet manager sets
// them on the cell (SB_CLUSTER_EDGE_DENY), so a customer cannot have Aerol
// point a name at Aerol's own machines. That holds for an address; a host
// name's DNS can change after the check, so a host name is taken only
// under a listed zone (ParseHostZones, CheckHostZones).
type Denied struct {
	Prefixes []netip.Prefix
	Zones    []string
}

// ParseDenied reads a comma-separated list of CIDRs, addresses and DNS
// zones. name is the setting, for the error.
func ParseDenied(name, raw string) (Denied, error) {
	var d Denied
	for _, f := range strings.Split(raw, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if p, err := netip.ParsePrefix(f); err == nil {
			// Check unmaps each address before it looks here, so an
			// IPv4-mapped range is kept as the IPv4 range it names, the
			// way a single mapped address is. One wider than the mapped
			// range would name IPv6 and IPv4 addresses at once.
			if p.Addr().Is4In6() {
				if p.Bits() < 96 {
					return Denied{}, fmt.Errorf("%s: %q is wider than the IPv4-mapped range ::ffff:0:0/96", name, f)
				}
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			if p.Bits() == 0 {
				return Denied{}, fmt.Errorf("%s: %q would deny every address", name, f)
			}
			d.Prefixes = append(d.Prefixes, p.Masked())
			continue
		}
		if a, err := netip.ParseAddr(f); err == nil {
			if a.Zone() != "" {
				return Denied{}, fmt.Errorf("%s: %q has a zone", name, f)
			}
			a = a.Unmap()
			d.Prefixes = append(d.Prefixes, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		z := canonName(f)
		if !validDNSName(z) {
			return Denied{}, fmt.Errorf("%s: %q is not a CIDR, an address or a DNS zone", name, f)
		}
		d.Zones = append(d.Zones, z)
	}
	return d, nil
}

// ParseHostZones reads a comma-separated list of the DNS zones a report's
// host name must be under (SB_CLUSTER_EDGE_HOST_ZONES). Aerol points D at
// a host name with a CNAME. The deny list sees the name, not where its DNS
// points, so a name whose DNS the customer runs could point at Aerol's own
// machines after the check. Each zone has two labels at least, so none
// takes a whole top-level domain. This checks only the shape: how wide a
// zone may be, and who answers its DNS, is CheckHostZones's (#2207).
// name is the setting, for the error.
func ParseHostZones(name, raw string) ([]string, error) {
	var zones []string
	for _, f := range strings.Split(raw, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		z := canonName(f)
		switch {
		case !validDNSName(z):
			return nil, fmt.Errorf("%s: %q is not a DNS zone", name, f)
		case !strings.Contains(z, "."):
			return nil, fmt.Errorf("%s: %q is a single label: it would take every name under a top-level domain", name, f)
		case specialUse(z):
			return nil, fmt.Errorf("%s: %q is a special-use name, never public", name, f)
		}
		zones = append(zones, z)
	}
	return zones, nil
}

// ValidDomain reports whether d is a DNS name an edge may use as D: lower
// case once canonical, at least two labels, and not a special-use name.
func ValidDomain(d string) error {
	d = canonName(d)
	switch {
	case !validDNSName(d):
		return fmt.Errorf("%q is not a DNS name", d)
	case !strings.Contains(d, "."):
		return fmt.Errorf("%q is a single label; the edge needs a full domain", d)
	case specialUse(d):
		return fmt.Errorf("%q is a special-use name, never public", d)
	}
	return nil
}

// Rules are what a cell checks a report against (internal/config
// edge_state.go reads them).
type Rules struct {
	// Domain is the domain recorded for the cell (SB_CLUSTER_EDGE_DOMAIN).
	Domain string
	// Denied is what no report may name (SB_CLUSTER_EDGE_DENY).
	Denied Denied
	// HostZones are the zones a host name must be under
	// (SB_CLUSTER_EDGE_HOST_ZONES). None: IP addresses only.
	HostZones []string
}

// Check checks r against rules and returns it in its canonical form:
// names in lower case with no trailing dot, addresses in their plain form,
// sorted, each once.
func (r Report) Check(rules Rules) (Report, error) {
	refuse := func(format string, a ...any) (Report, error) {
		return Report{}, fmt.Errorf("%w: "+format, append([]any{ErrReportInvalid}, a...)...)
	}
	recorded, denied, hostZones := canonName(rules.Domain), rules.Denied, rules.HostZones
	out := Report{Domain: canonName(r.Domain), DNS: r.DNS, CertNotAfterUnix: r.CertNotAfterUnix, Generation: r.Generation}
	if out.Domain != recorded {
		return refuse("domain %q is not this cell's domain %q", out.Domain, recorded)
	}
	if len(r.Addresses) > MaxReportAddresses {
		return refuse("%d addresses, at most %d", len(r.Addresses), MaxReportAddresses)
	}
	out.Addresses = []string{}
	for _, raw := range r.Addresses {
		a, err := checkReportAddress(raw, recorded, denied, hostZones)
		if err != nil {
			return refuse("%v", err)
		}
		out.Addresses = append(out.Addresses, a)
	}
	slices.Sort(out.Addresses)
	out.Addresses = slices.Compact(out.Addresses)
	switch out.DNS.Status {
	case DNSStatusTrue, DNSStatusFalse, DNSStatusUnknown:
	default:
		return refuse("dns status %q is not True, False or Unknown", out.DNS.Status)
	}
	if len(out.DNS.Reason) > maxReportReason || strings.IndexFunc(out.DNS.Reason, notReasonRune) >= 0 {
		return refuse("dns reason must be at most %d letters and digits", maxReportReason)
	}
	if len(out.DNS.Message) > maxReportMessage || !utf8.ValidString(out.DNS.Message) || strings.IndexFunc(out.DNS.Message, notMessageRune) >= 0 {
		return refuse("dns message must be at most %d bytes of text, with no control or format characters", maxReportMessage)
	}
	if out.CertNotAfterUnix < 0 || out.CertNotAfterUnix > maxCertNotAfter {
		return refuse("cert_not_after_unix %d is not a certificate's time", out.CertNotAfterUnix)
	}
	return out, nil
}

// checkReportAddress checks one load balancer address and returns its
// canonical form.
func checkReportAddress(raw, domain string, denied Denied, hostZones []string) (string, error) {
	s := strings.TrimSpace(raw)
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" {
			return "", fmt.Errorf("address %q has a zone", s)
		}
		a = a.Unmap()
		if !publicAddr(a) {
			return "", fmt.Errorf("address %s is not a public address", a)
		}
		for _, p := range denied.Prefixes {
			if p.Contains(a) {
				return "", fmt.Errorf("address %s is in a range no edge may use", a)
			}
		}
		return a.String(), nil
	}
	h := canonName(s)
	switch {
	case !validDNSName(h) || !strings.Contains(h, "."):
		return "", fmt.Errorf("%q is neither an IP address nor a full DNS name", s)
	case h == domain || strings.HasSuffix(h, "."+domain):
		// D would point at a name under itself: a loop.
		return "", fmt.Errorf("host name %s is under the edge's own domain", h)
	case specialUse(h):
		return "", fmt.Errorf("host name %s is a special-use name, never public", h)
	}
	for _, z := range denied.Zones {
		if h == z || strings.HasSuffix(h, "."+z) {
			return "", fmt.Errorf("host name %s is in a zone no edge may use", h)
		}
	}
	// Strictly under a zone: the zone's own name is no load balancer.
	if len(hostZones) == 0 {
		return "", fmt.Errorf("host name %s: this cell takes IP addresses only", h)
	}
	for _, z := range hostZones {
		if strings.HasSuffix(h, "."+z) {
			return h, nil
		}
	}
	return "", fmt.Errorf("host name %s is not under a load balancer zone this cell takes", h)
}

// nonPublic are the ranges netip's own tests do not cover that are never
// a public load balancer's (RFC 6890 and its updates): "this network",
// shared address space, IETF protocol assignments, the documentation and
// benchmarking ranges, reserved, NAT64, discard-only, and IPv6
// documentation. Also the ranges that are gone (RFC 3879, RFC 7526): IPv6
// site-local, and 6to4 with its relay range; a 6to4 address holds an IPv4
// address inside it, which the checks of IPv4 addresses never see.
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	cgnat,
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	wellKnownNAT64,
	localNAT64,
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fec0::/10"),
}

// publicAddr reports whether a may be a public load balancer's address.
// IsGlobalUnicast leaves out loopback, link-local, multicast and the
// unspecified and broadcast addresses; IsPrivate leaves out RFC 1918 and
// fc00::/7.
func publicAddr(a netip.Addr) bool {
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// specialUseZones are names that never resolve in public DNS (RFC 6761,
// RFC 6762, RFC 8375, RFC 9476) or that only a private DNS answers
// ("internal", reserved by ICANN for private use).
var specialUseZones = []string{"localhost", "local", "internal", "invalid", "test", "example", "onion", "alt", "arpa"}

func specialUse(h string) bool {
	for _, z := range specialUseZones {
		if h == z || strings.HasSuffix(h, "."+z) {
			return true
		}
	}
	return false
}

// validDNSName reports whether s is a lower-case DNS name (RFC 1123): dot
// separated labels of letters, digits and '-', each 1-63 long and not
// starting or ending with '-', 253 characters at most, and a last label
// that is not all digits. No top-level domain is all digits (RFC 3696
// section 2), so a name that ends in one is an IPv4 address in some form:
// "10.0.0.5." with its dot dropped, "010.0.0.5", "0x2c.0xc8.1.1" or
// "44.13107457". The address checks never saw it, and a resolver may
// still read it as that address.
func validDNSName(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

// notReasonRune is true for anything but an ASCII letter or digit: a
// condition reason is a CamelCase key.
func notReasonRune(r rune) bool {
	return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9')
}

// notMessageRune is a rune a DNS message may not hold: a control character
// (Cc), or a format character (Cf), such as a bidi control that makes the
// text read in another order where Aerol shows it, or a zero-width space.
func notMessageRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
}
