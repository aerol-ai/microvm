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
	// NoEdgeAddress: the load balancer has no address yet.
	NoEdgeAddress = "NoEdgeAddress"
	// LookupFailed: a lookup failed for a reason other than "no such
	// name" (a timeout, a refused query), so the check cannot tell.
	LookupFailed = "LookupFailed"
)

// Result is what the check found.
type Result struct {
	// Known is false when the check could not tell (NoEdgeAddress,
	// LookupFailed). OK is true only when Known and both names point at
	// the edge.
	Known, OK bool
	Reason    string
	// Message names what to fix, in words a person acts on.
	Message string
}

// ProbeLabel is a random first label for the wildcard's test name. A fixed
// one could be a record of its own and hide a missing wildcard.
func ProbeLabel() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "aerolvm-dns-check-" + hex.EncodeToString(b)
}

// Check resolves domain and probe.domain (probe from ProbeLabel; it stands
// for *.domain) and compares both with edge, the load balancer's published
// addresses: IP addresses, host names, or both, as a Service's
// status.loadBalancer.ingress lists them.
//
// A name passes when its CNAME chain ends at one of edge's host names, or
// when every address it resolves to is one of the edge's. A proxy in front
// (Cloudflare's orange cloud, for example) fails on purpose: it breaks SSH
// and raw TCP ports, and sandbox traffic would leave the customer's cloud.
func Check(ctx context.Context, r Resolver, domain string, edge []string, probe string) Result {
	domain = canonName(domain)
	if len(edge) == 0 {
		return Result{Reason: NoEdgeAddress, Message: "the edge's load balancer has no address yet, so " + names(domain) + " cannot be checked"}
	}
	want := map[string]bool{}
	hosts := map[string]bool{}
	var hostList, ipList, unresolved []string
	for _, e := range edge {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if a, err := netip.ParseAddr(e); err == nil {
			want[a.Unmap().String()] = true
			ipList = append(ipList, a.Unmap().String())
			continue
		}
		h := canonName(e)
		hosts[h] = true
		hostList = append(hostList, h)
		ips, err := r.LookupHost(ctx, rooted(h))
		if err != nil {
			unresolved = append(unresolved, fmt.Sprintf("%s (%v)", h, err))
			continue
		}
		for _, ip := range ips {
			if a, err := netip.ParseAddr(ip); err == nil {
				want[a.Unmap().String()] = true
			}
		}
	}
	if len(want) == 0 && len(hosts) == 0 {
		return Result{Reason: NoEdgeAddress, Message: "the edge's load balancer has no address yet, so " + names(domain) + " cannot be checked"}
	}
	target := describeEdge(hostList, ipList)

	var missing, wrong, failed []string
	for _, n := range []struct{ shown, lookup string }{{domain, domain}, {"*." + domain, probe + "." + domain}} {
		if cname, err := r.LookupCNAME(ctx, rooted(n.lookup)); err == nil && hosts[canonName(cname)] {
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
		case len(want) == 0:
			// The load balancer's own name did not resolve: there is
			// nothing to compare the addresses with.
			failed = append(failed, fmt.Sprintf("%s (the edge's load balancer %s)", n.shown, strings.Join(unresolved, ", ")))
			continue
		}
		var off []string
		for _, ip := range ips {
			a, err := netip.ParseAddr(ip)
			if err != nil || !want[a.Unmap().String()] {
				off = append(off, ip)
			}
		}
		if len(off) > 0 {
			sort.Strings(off)
			wrong = append(wrong, fmt.Sprintf("%s points at %s", n.shown, strings.Join(off, ", ")))
		}
	}
	switch {
	case len(missing) > 0 || len(wrong) > 0:
		res := Result{Known: true, Reason: NoRecord}
		var parts []string
		if len(missing) > 0 {
			parts = append(parts, "no record for "+strings.Join(missing, " and "))
		}
		if len(wrong) > 0 {
			res.Reason = WrongAddress
			parts = append(parts, strings.Join(wrong, "; ")+", not at the edge: an old load balancer, or a proxy in front, which breaks SSH and TCP ports")
		}
		res.Message = fmt.Sprintf("%s; point %s at the edge's load balancer (%s)", strings.Join(parts, "; "), names(domain), target)
		return res
	case len(failed) > 0:
		return Result{Reason: LookupFailed, Message: "cannot look up " + strings.Join(failed, ", ")}
	}
	return Result{Known: true, OK: true, Reason: OnEdge, Message: names(domain) + " point at the edge's load balancer (" + target + ")"}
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
