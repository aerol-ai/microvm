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
		{"k8s-gw-0123.elb.us-east-1a.amazonaws.com", AWSOtherLoadBalancer},
		{"ec2-44-200-1-1.compute-1.amazonaws.com", AWSOtherLoadBalancer},
		// Not AWS.
		{"lb.example.net", NotAWSLoadBalancer},
		// The AWS European Sovereign Cloud is not known yet.
		{"k8s-gw-0123.elb.eusc-de-east-1.amazonaws.eu", NotAWSLoadBalancer},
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
		msg    string   // in the message, when set
		notMsg []string // none of these in the message
	}{
		{name: "A and AAAA, sorted and each once", r: fakeResolver{hosts: map[string][]string{
			a: {"44.200.1.2", "2600:1f18::5", "3.4.5.6", "::ffff:3.4.5.6"},
			b: {"44.200.1.2", "not an address"},
		}}, names: []string{a, b}, known: true, ok: true, reason: LoadBalancerResolved, want: []string{"2600:1f18::5", "3.4.5.6", "44.200.1.2"}},
		{name: "a name written another way", r: fakeResolver{hosts: map[string][]string{a: {"3.4.5.6"}}},
			names: []string{strings.ToUpper(a) + "."}, known: true, ok: true, reason: LoadBalancerResolved, want: []string{"3.4.5.6"}},
		// The load balancer is gone: no address from it, so a report
		// withdraws it.
		{name: "no such name", r: fakeResolver{}, names: []string{a}, known: true, reason: LoadBalancerNotFound},
		{name: "no address", r: fakeResolver{hosts: map[string][]string{a: {}}}, names: []string{a}, known: true, reason: LoadBalancerNotFound},
		{name: "one of two gone", r: fakeResolver{hosts: map[string][]string{b: {"3.4.5.6"}}}, names: []string{a, b}, known: true, reason: LoadBalancerNotFound, want: []string{"3.4.5.6"}},
		// An address that is not public never goes into a report: an
		// internal NLB's, or a DNS firewall's answer for a public name.
		{name: "an internal NLB", r: fakeResolver{hosts: map[string][]string{a: {"10.0.1.5", "10.0.2.6"}}}, names: []string{a}, known: true, reason: LoadBalancerNotPublic, msg: "not public, which no report takes: 10.0.1.5, 10.0.2.6"},
		{name: "a sinkhole", r: fakeResolver{hosts: map[string][]string{a: {"0.0.0.0", "::"}}}, names: []string{a}, known: true, reason: LoadBalancerNotPublic, msg: "0.0.0.0"},
		{name: "public and not", r: fakeResolver{hosts: map[string][]string{a: {"3.4.5.6", "127.0.0.1", "::1", "fe80::1%eth0", "169.254.1.1", "100.64.0.1", "::ffff:10.0.0.1", "192.0.2.7", "10.0.0.1", "2600:1f18::9%eth0", "::ffff:100.64.0.1", "::ffff:192.0.2.7"}}},
			names: []string{a}, known: true, reason: LoadBalancerNotPublic, want: []string{"3.4.5.6"}, msg: "10.0.0.1, 100.64.0.1, 127.0.0.1, 169.254.1.1, 192.0.2.7, 2600:1f18::9%eth0, ::1, ::ffff:10.0.0.1, ::ffff:100.64.0.1, ::ffff:192.0.2.7, fe80::1%eth0"},
		{name: "not public, and one gone", r: fakeResolver{hosts: map[string][]string{b: {"10.0.0.1"}}}, names: []string{a, b}, known: true, reason: LoadBalancerNotPublic, msg: "; the load balancer name " + a + " does not exist"},
		// A DNS64 resolver makes up NAT64 addresses for a name with no
		// IPv6 address: they are not the load balancer's, and no fault.
		{name: "NAT64 beside the real addresses", r: fakeResolver{hosts: map[string][]string{a: {"3.4.5.6", "64:ff9b::304:506", "64:ff9b:1::a:b"}}},
			names: []string{a}, known: true, ok: true, reason: LoadBalancerResolved, want: []string{"3.4.5.6"}, notMsg: []string{"64:ff9b", "only to NAT64"}},
		{name: "only NAT64", r: fakeResolver{hosts: map[string][]string{a: {"64:ff9b::304:506"}}}, names: []string{a}, known: true, reason: LoadBalancerOnlyNAT64, msg: "only to NAT64 addresses, which a DNS64 resolver makes up"},
		// The private address is the name's own, so the name is not
		// "only NAT64": the message names neither the NAT64 address nor
		// that clause (#2234).
		{name: "NAT64 and a private address", r: fakeResolver{hosts: map[string][]string{a: {"10.0.0.1", "64:ff9b::a00:1"}}}, names: []string{a}, known: true, reason: LoadBalancerNotPublic, msg: "takes: 10.0.0.1",
			notMsg: []string{"64:ff9b", "only to NAT64"}},
		{name: "one name only NAT64, one public", r: fakeResolver{hosts: map[string][]string{a: {"64:ff9b::304:506"}, b: {"3.4.5.6"}}}, names: []string{a, b}, known: true, reason: LoadBalancerOnlyNAT64, want: []string{"3.4.5.6"}, msg: a},
		// Two names that disagree: the reason is what a person fixes
		// first, not the first name's (#2234). Not public, then only
		// NAT64, then gone ("not public, and one gone" above). Each lists
		// the lesser reason's name first, and the message keeps every
		// clause in that order.
		{name: "only NAT64, and one not public", r: fakeResolver{hosts: map[string][]string{a: {"64:ff9b::304:506"}, b: {"10.0.0.1"}}}, names: []string{a, b}, known: true, reason: LoadBalancerNotPublic,
			msg: "takes: 10.0.0.1; the load balancer name " + a + " resolves only to NAT64 addresses"},
		{name: "gone, and one only NAT64", r: fakeResolver{hosts: map[string][]string{b: {"64:ff9b::304:506"}}}, names: []string{a, b}, known: true, reason: LoadBalancerOnlyNAT64,
			msg: "the load balancer name " + b + " resolves only to NAT64 addresses, which a DNS64 resolver makes up and which are not the load balancer's; the load balancer name " + a + " does not exist"},
		// A lookup that failed tells nothing: the caller keeps what it had.
		{name: "a timeout", r: fakeResolver{hosts: map[string][]string{a: {"3.4.5.6"}},
			errs: map[string]error{b: &net.DNSError{Err: "i/o timeout", Name: b, IsTimeout: true}}}, names: []string{a, b}, reason: LookupFailed},
		{name: "SERVFAIL", r: fakeResolver{errs: map[string]error{a: &net.DNSError{Err: "server misbehaving", Name: a, IsTemporary: true}}}, names: []string{a}, reason: LookupFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := LoadBalancerAddresses(ctx, tc.r, tc.names)
			if got.Known != tc.known || got.OK != tc.ok || got.Reason != tc.reason || !slices.Equal(got.Addresses, tc.want) || got.Message == "" || !strings.Contains(got.Message, tc.msg) {
				t.Fatalf("LoadBalancerAddresses = %+v, want known %v ok %v %s %q", got, tc.known, tc.ok, tc.reason, tc.want)
			}
			for _, bad := range tc.notMsg {
				if strings.Contains(got.Message, bad) {
					t.Fatalf("message %q names %q", got.Message, bad)
				}
			}
		})
	}
}
