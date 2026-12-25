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
)

// LoadBalancerAddresses looks up load balancer names, A and AAAA, and
// gives their addresses in Result.Addresses: in their plain form, sorted,
// each once.
//
// Known is true when every name gave an answer. A name that does not
// exist, or has no address, is an answer: its load balancer is gone, and
// it adds no address, so a report made from the result withdraws it.
// Known is false when a lookup failed (a timeout, SERVFAIL): the caller
// keeps what it had, so one bad answer does not drop the edge's records.
// OK is true when Known and every name gave addresses.
//
// An NLB's DNS leaves out the address of an availability zone whose
// targets are all unhealthy, and puts it back when they recover. That is
// fine here: the report follows on the next lookup, and the cell checks
// each address it is given.
func LoadBalancerAddresses(ctx context.Context, r Resolver, names []string) Result {
	var addrs, gone, asked []string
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
		for _, ip := range ips {
			if a, err := netip.ParseAddr(ip); err == nil && a.Zone() == "" {
				addrs = append(addrs, a.Unmap().String())
			}
		}
	}
	slices.Sort(addrs)
	addrs = slices.Compact(addrs)
	if len(gone) > 0 {
		return Result{Known: true, Reason: LoadBalancerNotFound, Addresses: addrs,
			Message: "the load balancer name " + strings.Join(gone, ", ") + " does not exist or has no address: its load balancer is gone"}
	}
	return Result{Known: true, OK: true, Reason: LoadBalancerResolved, Addresses: addrs,
		Message: "the load balancer names " + strings.Join(asked, ", ") + " resolve to " + strings.Join(addrs, ", ")}
}
