// Package edgedns checks the one DNS contract the edge needs (plans/
// managed-sandbox-plane.md Phase 6 item 2, ER15): the domain D and its
// wildcard *.D point at the edge's load balancer. The API is https://D and a
// sandbox port is https://<id>-<port>.D, so those two names are all that
// matter.
//
// AerolVM writes no DNS record and calls no DNS provider. Whoever writes the
// records (a person at any provider, ExternalDNS, or Aerol for an Aerol
// name), this check reads the result the same way: the operator turns it into
// the EdgeDNS condition and aerolvm_edge_dns_ok, and `aerolvm k8s verify`
// into a rule. It shares no state and holds no lock: a caller passes the
// resolver, so tests never touch the network.
package edgedns

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
)

// Resolver is the part of *net.Resolver the check uses.
type Resolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
}

// The reasons a Result gives. They are Kubernetes condition reasons too, so
// they stay CamelCase and stable.
const (
	// OnEdge: D and *.D both point at the edge.
	OnEdge = "OnEdge"
	// NoRecord: D or *.D has no record.
	NoRecord = "NoRecord"
	// WrongAddress: D or *.D points somewhere else, such as an old load
	// balancer or a proxy in front of the edge.
	WrongAddress = "WrongAddress"
	// PrivateAnswer: D or *.D answers with private addresses while the
	// load balancer is public, and nothing more is accepted: most likely a
	// private zone for internal clients, so the check cannot tell.
	PrivateAnswer = "PrivateAnswer"
	// EdgeNameNotFound: the load balancer's own name does not resolve
	// from this DNS (a DNS firewall, or a DNS cut off from the internet),
	// so the check cannot tell.
	EdgeNameNotFound = "EdgeNameNotFound"
	// NoEdgeAddress: the load balancer has no address yet.
	NoEdgeAddress = "NoEdgeAddress"
	// LookupFailed: a lookup failed for a reason other than "no such
	// name" (a timeout, a refused query), so the check cannot tell.
	LookupFailed = "LookupFailed"
)

// Result is what the check found.
type Result struct {
	// Known is false when the check could not tell (NoEdgeAddress,
	// LookupFailed, PrivateAnswer, EdgeNameNotFound). OK is true only when
	// Known and both names point at the edge.
	Known, OK bool
	Reason    string
	// Message names what to fix, in words a person acts on.
	Message string
	// Addresses are what LoadBalancerAddresses found. No check sets them.
	Addresses []string
}

// ProbeLabel is a random first label for the wildcard's test name. A fixed
// one could be a record of its own and hide a missing wildcard.
func ProbeLabel() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "aerolvm-dns-check-" + hex.EncodeToString(b)
}

// Options fit the check to a DNS view that is not the plain public one.
// The zero value checks against the load balancer alone.
type Options struct {
	// AlsoAccept are more answers that count as the edge: IP addresses,
	// CIDRs, or host names whose addresses and CNAMEs count. They are for
	// split horizon, where a private zone gives in-VPC clients an internal
	// load balancer or a PrivateLink endpoint in front of the same edge.
	// Once set, a private answer outside them is a known WrongAddress.
	AlsoAccept []string
	// NAT64 are DNS64 prefixes besides the well-known 64:ff9b::/96 (RFC
	// 6052), which always counts. An address in one is compared by the
	// IPv4 address it carries: a DNS64 resolver adds such an AAAA to
	// every name that has only A records.
	NAT64 []netip.Prefix
}

// wellKnownNAT64 is RFC 6052's well-known DNS64 prefix.
var wellKnownNAT64 = netip.MustParsePrefix("64:ff9b::/96")

// localNAT64 is RFC 8215's prefix for a network's own NAT64.
var localNAT64 = netip.MustParsePrefix("64:ff9b:1::/48")

// cgnat is RFC 6598's shared address space, private in practice.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// Check resolves domain and probe.domain (probe from ProbeLabel; it stands
// for *.domain) and compares both with edge, the load balancer's published
// addresses: IP addresses, host names, or both, as a Service's
// status.loadBalancer.ingress lists them. At most one opts is read.
//
// A name passes when its CNAME chain ends at one of edge's host names, or
// when every address it resolves to is one of the edge's (or accepted by
// opts). A proxy in front (Cloudflare's orange cloud, for example) fails on
// purpose: it breaks SSH and raw TCP ports, and sandbox traffic would leave
// the customer's cloud.
//
// The check says it cannot tell, rather than blaming a record, when this
// DNS cannot see the load balancer's own public name (a DNS firewall, or a
// DNS cut off from the internet), and when a name answers with private
// addresses while the load balancer is public and opts accepts nothing more
// (most likely a private zone for internal clients).
func Check(ctx context.Context, r Resolver, domain string, edge []string, probe string, opts ...Options) Result {
	var o Options
	if len(opts) > 0 {
		o = opts[0]
	}
	domain = canonName(domain)
	noEdge := Result{Reason: NoEdgeAddress, Message: "the edge's load balancer has no address yet, so " + names(domain) + " cannot be checked"}
	nat64 := append([]netip.Prefix{wellKnownNAT64}, o.NAT64...)
	lb := newAccepted(nat64)
	var hostList, ipList, lbNotFound, lbFailed []string
	for _, e := range edge {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if a, err := netip.ParseAddr(e); err == nil {
			lb.add(a)
			ipList = append(ipList, a.Unmap().String())
			continue
		}
		h := canonName(e)
		hostList = append(hostList, h)
		switch err := lb.addHost(ctx, r, h); {
		case notFound(err):
			lbNotFound = append(lbNotFound, h)
		case err != nil:
			lbFailed = append(lbFailed, fmt.Sprintf("%s (%v)", h, err))
		}
	}
	if len(hostList) == 0 && len(ipList) == 0 {
		return noEdge
	}
	also := newAccepted(nat64)
	for _, e := range o.AlsoAccept {
		e = strings.TrimSpace(e)
		if p, err := netip.ParsePrefix(e); err == nil {
			also.prefixes = append(also.prefixes, p.Masked())
		} else if a, err := netip.ParseAddr(e); err == nil {
			also.add(a)
		} else if e != "" {
			// A name that does not resolve accepts nothing; its CNAME
			// still counts.
			_ = also.addHost(ctx, r, canonName(e))
		}
	}
	target := describeEdge(hostList, ipList)
	lbPublic := len(lb.addrs) > 0
	for a := range lb.addrs {
		lbPublic = lbPublic && !private(a)
	}

	var missing, wrong, privateOnly, failed []string
	for _, n := range []struct{ shown, lookup string }{{domain, domain}, {"*." + domain, probe + "." + domain}} {
		if cname, err := r.LookupCNAME(ctx, rooted(n.lookup)); err == nil && (lb.hosts[canonName(cname)] || also.hosts[canonName(cname)]) {
			continue
		}
		ips, err := r.LookupHost(ctx, rooted(n.lookup))
		switch {
		case notFound(err) || (err == nil && len(ips) == 0):
			missing = append(missing, n.shown)
			continue
		case err != nil:
			failed = append(failed, fmt.Sprintf("%s (%v)", n.shown, err))
			continue
		}
		var off []string
		allPrivate := true
		for _, ip := range ips {
			a, err := netip.ParseAddr(ip)
			if err == nil && (lb.has(a) || also.has(a)) {
				continue
			}
			off = append(off, ip)
			allPrivate = allPrivate && err == nil && private(lb.norm(a))
		}
		switch {
		case len(off) == 0:
		case len(lb.addrs) == 0:
			// Nothing to compare the addresses with: the load
			// balancer's own name did not resolve.
			failed = append(failed, n.shown)
		case allPrivate && lbPublic && len(o.AlsoAccept) == 0:
			sort.Strings(off)
			privateOnly = append(privateOnly, fmt.Sprintf("%s resolves to %s", n.shown, strings.Join(off, ", ")))
		default:
			sort.Strings(off)
			wrong = append(wrong, fmt.Sprintf("%s resolves to %s", n.shown, strings.Join(off, ", ")))
		}
	}
	blind := len(lb.addrs) == 0 && len(lbNotFound) > 0 && len(lbFailed) == 0
	switch {
	case len(missing) == 0 && len(wrong) == 0 && len(privateOnly) == 0 && len(failed) == 0:
		return Result{Known: true, OK: true, Reason: OnEdge, Message: names(domain) + " point at the edge's load balancer (" + target + ")"}
	case blind:
		// A DNS firewall or a DNS cut off from the internet answers "no
		// such name" for everything outside its list, the load
		// balancer's own public name too: a missing record here says
		// nothing.
		return Result{Reason: EdgeNameNotFound, Message: fmt.Sprintf("the edge's load balancer name %s does not resolve from this DNS, so it cannot see public names (a DNS firewall, or a DNS cut off from the internet) and cannot tell whether %s point at the edge; set edge.dnsCheck.nameservers to a resolver that sees the public zone", strings.Join(lbNotFound, ", "), names(domain))}
	case len(lb.addrs) == 0 && len(missing) == 0 && len(wrong) == 0:
		why := strings.Join(lbFailed, ", ")
		if why == "" {
			why = strings.Join(hostList, ", ") + " (no addresses)"
		}
		return Result{Reason: LookupFailed, Message: fmt.Sprintf("cannot look up the edge's load balancer %s, so %s cannot be compared with it", why, strings.Join(failed, " and "))}
	case len(wrong) > 0:
		seen := strings.Join(wrong, "; ")
		if len(missing) > 0 {
			seen = "no record for " + strings.Join(missing, " and ") + "; " + seen
		}
		// Say what was seen and what was expected, never "fix it": a
		// record that differs from the load balancer may be right for
		// internal clients.
		return Result{Known: true, Reason: WrongAddress, Message: fmt.Sprintf("%s; expected the edge's load balancer, %s%s. If those addresses are not the edge (an old load balancer, or a proxy in front, which breaks SSH and TCP ports), point %s at the load balancer; if they reach the edge for some clients (a private zone, a PrivateLink endpoint), list them in edge.dnsCheck.alsoAccept", seen, target, lb.resolvedTo(), names(domain))}
	case len(missing) > 0:
		return Result{Known: true, Reason: NoRecord, Message: fmt.Sprintf("no record for %s; point %s at the edge's load balancer (%s)", strings.Join(missing, " and "), names(domain), target)}
	case len(privateOnly) > 0:
		return Result{Reason: PrivateAnswer, Message: fmt.Sprintf("%s: private addresses, while the edge's load balancer, %s, is public. This DNS most likely holds a private zone for internal clients, so the check cannot see the public records; set edge.dnsCheck.nameservers to a resolver that sees the public zone, or list the private addresses in edge.dnsCheck.alsoAccept to check them as the edge", strings.Join(privateOnly, "; "), target+lb.resolvedTo())}
	}
	return Result{Reason: LookupFailed, Message: "cannot look up " + strings.Join(failed, ", ")}
}

// accepted is a set of answers that count as the edge: addresses, CIDRs,
// and host names (for CNAMEs). Each address is compared as norm leaves it.
type accepted struct {
	addrs    map[netip.Addr]bool
	prefixes []netip.Prefix
	hosts    map[string]bool
	nat64    []netip.Prefix
}

func newAccepted(nat64 []netip.Prefix) *accepted {
	return &accepted{addrs: map[netip.Addr]bool{}, hosts: map[string]bool{}, nat64: nat64}
}

func (s *accepted) add(a netip.Addr) { s.addrs[s.norm(a)] = true }

// addHost accepts host h as a CNAME target, and the addresses it resolves
// to now.
func (s *accepted) addHost(ctx context.Context, r Resolver, h string) error {
	s.hosts[h] = true
	ips, err := r.LookupHost(ctx, rooted(h))
	for _, ip := range ips {
		if a, err := netip.ParseAddr(ip); err == nil {
			s.add(a)
		}
	}
	return err
}

func (s *accepted) has(a netip.Addr) bool {
	a = s.norm(a)
	if s.addrs[a] {
		return true
	}
	for _, p := range s.prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// norm is a without IPv4 mapping, and the IPv4 address it carries when it
// is in a DNS64 prefix.
func (s *accepted) norm(a netip.Addr) netip.Addr {
	a = a.Unmap()
	for _, p := range s.nat64 {
		if v4, ok := nat64Embedded(a, p); ok {
			return v4
		}
	}
	return a
}

// resolvedTo lists, for a message, the addresses the load balancer's names
// resolved to.
func (s *accepted) resolvedTo() string {
	if len(s.hosts) == 0 || len(s.addrs) == 0 {
		return ""
	}
	var out []string
	for a := range s.addrs {
		out = append(out, a.String())
	}
	sort.Strings(out)
	return " (" + strings.Join(out, ", ") + ")"
}

// nat64Embedded is the IPv4 address that a carries under DNS64 prefix p,
// laid out as RFC 6052 section 2.2 says for each prefix length: bits 64 to
// 71 are skipped.
func nat64Embedded(a netip.Addr, p netip.Prefix) (netip.Addr, bool) {
	if !a.Is6() || !p.Addr().Is6() || !p.Contains(a) {
		return netip.Addr{}, false
	}
	b := a.As16()
	var at []int
	switch p.Bits() {
	case 32:
		at = []int{4, 5, 6, 7}
	case 40:
		at = []int{5, 6, 7, 9}
	case 48:
		at = []int{6, 7, 9, 10}
	case 56:
		at = []int{7, 9, 10, 11}
	case 64:
		at = []int{9, 10, 11, 12}
	case 96:
		at = []int{12, 13, 14, 15}
	default:
		return netip.Addr{}, false
	}
	return netip.AddrFrom4([4]byte{b[at[0]], b[at[1]], b[at[2]], b[at[3]]}), true
}

// private reports an address no client on the internet reaches: RFC 1918,
// unique local, shared (CGNAT), loopback and link-local.
func private(a netip.Addr) bool {
	return a.IsPrivate() || cgnat.Contains(a) || a.IsLoopback() || a.IsLinkLocalUnicast()
}

// The reasons CheckChallenge gives (and LookupFailed).
const (
	// ChallengeOnAccount: _acme-challenge.D is a CNAME to the acme-dns
	// account's fulldomain.
	ChallengeOnAccount = "ChallengeOnAccount"
	// ChallengeNoRecord: _acme-challenge.D has no CNAME.
	ChallengeNoRecord = "ChallengeNoRecord"
	// ChallengeWrongTarget: _acme-challenge.D is a CNAME to another name,
	// such as an old account's after a new registration.
	ChallengeWrongTarget = "ChallengeWrongTarget"
)

// ChallengeName is the name an ACME DNS-01 challenge for domain (and for
// *.domain) is answered at.
func ChallengeName(domain string) string { return "_acme-challenge." + canonName(domain) }

// CheckChallenge checks that _acme-challenge.domain is a CNAME to
// fulldomain, the name acme-dns gave the account at registration. That one
// CNAME is what lets the acme-dns login answer the ACME server's DNS-01
// challenges without any token for the domain's own zone; without it, or
// with an old account's name, the first issue or the next renewal fails,
// and only cert-manager's events would say why.
//
// The whole CNAME chain is followed: an acme-dns server behind another
// CNAME still passes when the chain ends at fulldomain.
func CheckChallenge(ctx context.Context, r Resolver, domain, fulldomain string) Result {
	name, want := ChallengeName(domain), canonName(fulldomain)
	fix := fmt.Sprintf("point %s (CNAME) at %s, the acme-dns account's fulldomain, or cert-manager cannot issue or renew the certificate", name, want)
	cname, err := r.LookupCNAME(ctx, rooted(name))
	got := canonName(cname)
	switch {
	case notFound(err) || (err == nil && (got == "" || got == name)):
		return Result{Known: true, Reason: ChallengeNoRecord, Message: name + " has no CNAME; " + fix}
	case err != nil:
		return Result{Reason: LookupFailed, Message: fmt.Sprintf("cannot look up %s (%v)", name, err)}
	case got != want:
		return Result{Known: true, Reason: ChallengeWrongTarget, Message: name + " points at " + got + ", not at the acme-dns account; " + fix}
	}
	return Result{Known: true, OK: true, Reason: ChallengeOnAccount, Message: name + " points at " + want + ", the acme-dns account"}
}

// names is how a message names the two records.
func names(domain string) string { return domain + " and *." + domain }

// describeEdge is the record a person adds: a CNAME to the load balancer's
// name when it has one (a name at the zone's apex takes the provider's
// alias or flattened record instead), else A or AAAA records.
func describeEdge(hosts, ips []string) string {
	var parts []string
	if len(hosts) > 0 {
		parts = append(parts, "CNAME "+strings.Join(hosts, ", "))
	}
	if len(ips) > 0 {
		parts = append(parts, "A/AAAA "+strings.Join(ips, ", "))
	}
	return strings.Join(parts, "; ")
}

// canonName is a DNS name lower-cased and without its trailing dot.
func canonName(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

// rooted is a name with its trailing dot, so the resolver asks for it as
// it is: in a pod, resolv.conf's search list (ndots:5) would first try it
// under every cluster domain.
func rooted(name string) string { return name + "." }

// notFound reports a lookup that found no such name, as opposed to one
// that could not ask.
func notFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}
