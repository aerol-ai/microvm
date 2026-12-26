package edgedns

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// An edge on AWS has a load balancer with a name and no address in its
// Service's status. The operator's edge report gives the cell addresses,
// which the cell checks against its deny list on every report, so it looks
// the name up, but only a network load balancer's: an NLB keeps one
// address per availability zone for as long as it lives (or the Elastic
// IPs it was given). A Classic or Application Load Balancer's addresses
// change while it runs, and an address it gave up can go to another AWS
// account while Aerol's record still points at it.

// AWSLoadBalancerKind is what an AWS load balancer's published name says
// it is.
type AWSLoadBalancerKind int

const (
	// NotAWSLoadBalancer is a name under no AWS domain, or none at all.
	NotAWSLoadBalancer AWSLoadBalancerKind = iota
	// AWSNetworkLoadBalancer is <name>-<id>.elb.<region>.amazonaws.com,
	// or the same under amazonaws.com.cn.
	AWSNetworkLoadBalancer
	// AWSOtherLoadBalancer is any other name under amazonaws.com or
	// amazonaws.com.cn: a Classic or Application Load Balancer is
	// <name>-<id>.<region>.elb.amazonaws.com.
	AWSOtherLoadBalancer
)

// The AWS European Sovereign Cloud (amazonaws.eu) is not known here yet:
// its names are NotAWSLoadBalancer, so they go as they are and the cell's
// host zones decide.

// nlbName is a network load balancer's name: one label, then
// elb.<region>. A Classic or Application one has <region>.elb. instead.
var nlbName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*\.elb\.[a-z]{2}(-[a-z]+)+-[0-9]+\.amazonaws\.com(\.cn)?$`)

// AWSLoadBalancerKindOf says what kind of AWS load balancer host names.
func AWSLoadBalancerKindOf(host string) AWSLoadBalancerKind {
	h := canonName(host)
	switch {
	case nlbName.MatchString(h):
		return AWSNetworkLoadBalancer
	case strings.HasSuffix(h, ".amazonaws.com"), strings.HasSuffix(h, ".amazonaws.com.cn"):
		return AWSOtherLoadBalancer
	}
	return NotAWSLoadBalancer
}

// The reasons LoadBalancerAddresses gives (and LookupFailed).
const (
	// LoadBalancerResolved: every name gave addresses.
	LoadBalancerResolved = "LoadBalancerResolved"
	// LoadBalancerNotFound: a name does not exist (or has no address):
	// its load balancer is gone.
	LoadBalancerNotFound = "LoadBalancerNotFound"
	// LoadBalancerNotPublic: a name gave addresses that are not public
	// (private, loopback, link-local, unspecified), which are left out.
	LoadBalancerNotPublic = "LoadBalancerNotPublic"
	// LoadBalancerOnlyNAT64: a name gave only NAT64 addresses, which a
	// DNS64 resolver makes up: this DNS hides the load balancer's own.
	LoadBalancerOnlyNAT64 = "LoadBalancerOnlyNAT64"
)

// LoadBalancerAddresses looks up load balancer names, A and AAAA, and
// gives their public addresses in Result.Addresses: in their plain form,
// sorted, each once.
//
// Known is true when every name gave an answer. A name that does not
// exist, or has no address, is an answer: its load balancer is gone, and
// it adds no address, so a report made from the result withdraws it.
// Known is false when a lookup failed (a timeout, SERVFAIL): the caller
// keeps what it had, so one bad answer does not drop the edge's records.
// OK is true when Known and every name gave public addresses and no
// address that is not public (NAT64 ones aside).
//
// An address that is not public, by the rule the cell checks a report
// with (publicAddr), is left out, and the reason is LoadBalancerNotPublic.
// A public name never points at one: it comes from an internal load
// balancer, or from a DNS that answers for public names itself (a DNS
// firewall, a sinkhole's 0.0.0.0). Either way it is no address of this
// edge on the internet, so it never goes into a report, and a name with
// no other address withdraws, as a gone one does.
//
// A NAT64 address (64:ff9b::/96, 64:ff9b:1::/48) is left out without a
// word: a DNS64 resolver, as an IPv6 EKS cluster's is, makes one up for a
// load balancer that has no IPv6 address of its own, next to its real
// IPv4 ones. It is not the load balancer's, so it is not a fault either.
// Only a name with nothing else is one (LoadBalancerOnlyNAT64): this DNS
// hides the load balancer's own addresses.
//
// An NLB's DNS leaves out the address of an availability zone whose
// targets are all unhealthy, and puts it back when they recover. That is
// fine here: the report follows on the next lookup, and the cell checks
// each address it is given.
func LoadBalancerAddresses(ctx context.Context, r Resolver, names []string) Result {
	var addrs, gone, asked, notPublic, onlyNAT64 []string
	for _, n := range names {
		h := canonName(n)
		asked = append(asked, h)
		ips, err := r.LookupHost(ctx, rooted(h))
		switch {
		case notFound(err) || (err == nil && len(ips) == 0):
			gone = append(gone, h)
			continue
		case err != nil:
			return Result{Reason: LookupFailed, Message: fmt.Sprintf("looking up the load balancer %s: %v", h, err)}
		}
		var own, nat64 int
		for _, ip := range ips {
			a, err := netip.ParseAddr(ip)
			switch {
			case err != nil:
			case a.Zone() == "" && (wellKnownNAT64.Contains(a) || localNAT64.Contains(a)):
				nat64++
			case a.Zone() != "" || !publicAddr(a.Unmap()):
				notPublic = append(notPublic, a.String())
				own++
			default:
				addrs = append(addrs, a.Unmap().String())
				own++
			}
		}
		if own == 0 && nat64 > 0 {
			onlyNAT64 = append(onlyNAT64, h)
		}
	}
	slices.Sort(addrs)
	addrs = slices.Compact(addrs)
	var why []string
	if len(notPublic) > 0 {
		slices.Sort(notPublic)
		why = append(why, "the load balancer names "+strings.Join(asked, ", ")+" resolve to addresses that are not public, which no report takes: "+strings.Join(slices.Compact(notPublic), ", "))
	}
	if len(onlyNAT64) > 0 {
		why = append(why, "the load balancer name "+strings.Join(onlyNAT64, ", ")+" resolves only to NAT64 addresses, which a DNS64 resolver makes up and which are not the load balancer's")
	}
	if len(gone) > 0 {
		why = append(why, "the load balancer name "+strings.Join(gone, ", ")+" does not exist or has no address: its load balancer is gone")
	}
	// The order is what a person has to fix first.
	switch {
	case len(notPublic) > 0:
		return Result{Known: true, Reason: LoadBalancerNotPublic, Addresses: addrs, Message: strings.Join(why, "; ")}
	case len(onlyNAT64) > 0:
		return Result{Known: true, Reason: LoadBalancerOnlyNAT64, Addresses: addrs, Message: strings.Join(why, "; ")}
	case len(gone) > 0:
		return Result{Known: true, Reason: LoadBalancerNotFound, Addresses: addrs, Message: strings.Join(why, "; ")}
	}
	return Result{Known: true, OK: true, Reason: LoadBalancerResolved, Addresses: addrs,
		Message: "the load balancer names " + strings.Join(asked, ", ") + " resolve to " + strings.Join(addrs, ", ")}
}
