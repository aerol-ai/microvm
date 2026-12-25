package edgedns

import (
	"context"
	"net"
	"slices"
	"strings"
	"testing"
)

func TestAWSLoadBalancerKindOf(t *testing.T) {
	for _, tc := range []struct {
		host string
		want AWSLoadBalancerKind
	}{
		// Network load balancers: the AWS Load Balancer Controller's name,
		// the in-tree one's, upper case with a root dot, and China.
		{"k8s-aerolvm-prodgate-0123456789-0123456789abcdef.elb.us-east-1.amazonaws.com", AWSNetworkLoadBalancer},
		{"a0123456789abcdef0123456789abcdef-0123456789abcdef.elb.eu-west-2.amazonaws.com", AWSNetworkLoadBalancer},
		{"K8S-Aerolvm-GW-0123.ELB.ap-southeast-2.amazonaws.com.", AWSNetworkLoadBalancer},
		{"k8s-aerolvm-gw-0123.elb.us-gov-west-1.amazonaws.com", AWSNetworkLoadBalancer},
		{"k8s-aerolvm-gw-0123.elb.cn-north-1.amazonaws.com.cn", AWSNetworkLoadBalancer},
		// Classic and Application load balancers.
		{"a0123456789abcdef0123456789abcdef-1234567890.us-east-1.elb.amazonaws.com", AWSOtherLoadBalancer},
		{"internal-k8s-aerolvm-gw-1234567890.eu-west-1.elb.amazonaws.com", AWSOtherLoadBalancer},
		{"dualstack.k8s-aerolvm-gw-1234567890.eu-west-1.elb.amazonaws.com", AWSOtherLoadBalancer},
		{"k8s-aerolvm-gw-1234567890.cn-north-1.elb.amazonaws.com.cn", AWSOtherLoadBalancer},
		// Not quite an NLB's: two labels before elb, or no region.
		{"a.b.elb.us-east-1.amazonaws.com", AWSOtherLoadBalancer},
		{"k8s-aerolvm-gw-0123.elb.amazonaws.com", AWSOtherLoadBalancer},
		{"ec2-44-200-1-1.compute-1.amazonaws.com", AWSOtherLoadBalancer},
		// Not AWS.
		{"lb.example.net", NotAWSLoadBalancer},
		{"k8s-aerolvm-gw-0123.elb.us-east-1.amazonaws.com.evil.example", NotAWSLoadBalancer},
		{"34.120.7.10", NotAWSLoadBalancer},
		{"", NotAWSLoadBalancer},
	} {
		if got := AWSLoadBalancerKindOf(tc.host); got != tc.want {
			t.Errorf("AWSLoadBalancerKindOf(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestLoadBalancerAddresses(t *testing.T) {
	const a, b = "k8s-a-0123.elb.us-east-1.amazonaws.com", "k8s-b-4567.elb.us-east-1.amazonaws.com"
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		r      fakeResolver
		names  []string
		known  bool
		ok     bool
		reason string
		want   []string
	}{
		{name: "A and AAAA, sorted and each once", r: fakeResolver{hosts: map[string][]string{
			a: {"44.200.1.2", "2600:1f18::5", "3.4.5.6", "::ffff:3.4.5.6"},
			b: {"44.200.1.2", "fe80::1%eth0", "not an address"},
		}}, names: []string{a, b}, known: true, ok: true, reason: LoadBalancerResolved, want: []string{"2600:1f18::5", "3.4.5.6", "44.200.1.2"}},
		{name: "a name written another way", r: fakeResolver{hosts: map[string][]string{a: {"3.4.5.6"}}},
			names: []string{strings.ToUpper(a) + "."}, known: true, ok: true, reason: LoadBalancerResolved, want: []string{"3.4.5.6"}},
		// The load balancer is gone: no address from it, so a report
		// withdraws it.
		{name: "no such name", r: fakeResolver{}, names: []string{a}, known: true, reason: LoadBalancerNotFound},
		{name: "no address", r: fakeResolver{hosts: map[string][]string{a: {}}}, names: []string{a}, known: true, reason: LoadBalancerNotFound},
		{name: "one of two gone", r: fakeResolver{hosts: map[string][]string{b: {"3.4.5.6"}}}, names: []string{a, b}, known: true, reason: LoadBalancerNotFound, want: []string{"3.4.5.6"}},
		// A lookup that failed tells nothing: the caller keeps what it had.
		{name: "a timeout", r: fakeResolver{hosts: map[string][]string{a: {"3.4.5.6"}},
			errs: map[string]error{b: &net.DNSError{Err: "i/o timeout", Name: b, IsTimeout: true}}}, names: []string{a, b}, reason: LookupFailed},
		{name: "SERVFAIL", r: fakeResolver{errs: map[string]error{a: &net.DNSError{Err: "server misbehaving", Name: a, IsTemporary: true}}}, names: []string{a}, reason: LookupFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := LoadBalancerAddresses(ctx, tc.r, tc.names)
			if got.Known != tc.known || got.OK != tc.ok || got.Reason != tc.reason || !slices.Equal(got.Addresses, tc.want) || got.Message == "" {
				t.Fatalf("LoadBalancerAddresses = %+v, want known %v ok %v %s %q", got, tc.known, tc.ok, tc.reason, tc.want)
			}
		})
	}
}
