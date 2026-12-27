package controller

import (
	"context"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/aerol-ai/microvm/pkg/edgedns"
)

// The gateways' load balancer as each cloud publishes it.
const (
	reportNLB   = "k8s-aerolvm-gateway-0123456789.elb.us-east-1.amazonaws.com"
	reportNLBCN = "k8s-aerolvm-gateway-0123456789.elb.cn-north-1.amazonaws.com.cn"
	reportCLB   = "a0123456789abcdef0123456789abcdef-1234567890.us-east-1.elb.amazonaws.com"
	reportALB   = "k8s-aerolvm-gateway-1234567890.eu-west-1.elb.amazonaws.com"
	newNLB      = "k8s-aerolvm-gateway-9876543210.elb.us-east-1.amazonaws.com"
)

// What the edge report says for each kind of load balancer, and for each
// answer the NLB's name gets.
func TestEdgeReportLoadBalancerAddresses(t *testing.T) {
	notAfter := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	timeout := &net.DNSError{Err: "i/o timeout", Name: reportNLB, IsTimeout: true}
	servfail := &net.DNSError{Err: "server misbehaving", Name: reportNLB, IsTemporary: true}
	for _, tc := range []struct {
		name    string
		ingress []corev1.LoadBalancerIngress
		hosts   map[string][]string
		err     error
		// notRun leaves the lookup not run yet.
		notRun bool
		ok     bool
		want   []string
		why    string // in the Warning, "" for none
		asked  bool   // the DNS was asked
		// lookups, when set, is how many lookups the DNS answered.
		lookups int
	}{
		// Azure and GKE publish IP addresses: they go in their plain
		// form, and nothing is looked up.
		{name: "GKE: an IP", ingress: []corev1.LoadBalancerIngress{{IP: "34.120.7.10"}}, ok: true, want: []string{"34.120.7.10"}},
		{name: "Azure: IPv4 and IPv6", ingress: []corev1.LoadBalancerIngress{{IP: "20.51.1.2"}, {IP: "2603:1030::7"}, {IP: "20.51.1.2"}}, ok: true, want: []string{"20.51.1.2", "2603:1030::7"}},
		// One address written two ways takes one slot, as on the NLB
		// path (#2311).
		{name: "one address written two ways", ingress: []corev1.LoadBalancerIngress{{IP: "3.4.5.6"}, {IP: "::ffff:3.4.5.6"}}, ok: true, want: []string{"3.4.5.6"}},
		{name: "IPv6 in capitals and in long form", ingress: []corev1.LoadBalancerIngress{{IP: "2603:1030::A"}, {IP: "2603:1030:0:0::a"}}, ok: true, want: []string{"2603:1030::a"}},
		{name: "an IP that does not parse", ingress: []corev1.LoadBalancerIngress{{IP: "3.4.5"}}, ok: true, want: []string{"3.4.5"}},
		{name: "a name under no AWS domain", ingress: []corev1.LoadBalancerIngress{{Hostname: "lb.example.net"}}, ok: true, want: []string{"lb.example.net"}},
		// A host name goes after the addresses, even one that string
		// order puts first (#2234).
		{name: "a host name after an IP", ingress: []corev1.LoadBalancerIngress{{Hostname: "1.lb.example.net"}, {IP: "34.120.7.10"}}, ok: true, want: []string{"34.120.7.10", "1.lb.example.net"}},
		{name: "no address yet", ok: true, want: []string{}},
		// An NLB: its A and AAAA records, each once, IPv4 first, each in
		// address order (#2234).
		{name: "an NLB", ingress: []corev1.LoadBalancerIngress{{Hostname: reportNLB}},
			hosts: map[string][]string{reportNLB: {"44.200.1.2", "2600:1f18::5", "3.4.5.6", "::ffff:44.200.1.2"}},
			ok:    true, want: []string{"3.4.5.6", "44.200.1.2", "2600:1f18::5"}, asked: true},
		{name: "address order, not string order", ingress: []corev1.LoadBalancerIngress{{Hostname: reportNLB}},
			hosts: map[string][]string{reportNLB: {"18.1.1.1", "9.9.9.9", "2600:1f18::10", "2600:1f18::9"}},
			ok:    true, want: []string{"9.9.9.9", "18.1.1.1", "2600:1f18::9", "2600:1f18::10"}, asked: true},
		{name: "an NLB in China", ingress: []corev1.LoadBalancerIngress{{Hostname: reportNLBCN}},
			hosts: map[string][]string{reportNLBCN: {"52.80.1.2"}}, ok: true, want: []string{"52.80.1.2"}, asked: true},
		{name: "an NLB listed twice", ingress: []corev1.LoadBalancerIngress{{Hostname: reportNLB}, {Hostname: reportNLB}},
			hosts: map[string][]string{reportNLB: {"3.4.5.6"}}, ok: true, want: []string{"3.4.5.6"}, asked: true, lookups: 1},
		// A name that does not exist withdraws; a failed lookup
		// sends nothing, so the cell keeps the last report.
		{name: "an NLB's name gone", ingress: []corev1.LoadBalancerIngress{{Hostname: reportNLB}}, ok: true, want: []string{}, asked: true},
		{name: "an NLB's name with no address", ingress: []corev1.LoadBalancerIngress{{Hostname: reportNLB}}, hosts: map[string][]string{reportNLB: {}}, ok: true, want: []string{}, asked: true},
		{name: "an NLB not looked up yet", ingress: []corev1.LoadBalancerIngress{{Hostname: reportNLB}}, hosts: map[string][]string{reportNLB: {"3.4.5.6"}}, notRun: true},
		{name: "a timeout", ingress: []corev1.LoadBalancerIngress{{Hostname: reportNLB}}, err: timeout, asked: true},
		{name: "SERVFAIL", ingress: []corev1.LoadBalancerIngress{{Hostname: reportNLB}}, err: servfail, asked: true},
		// An answer that is not public never goes into the report: an
		// internal NLB's, or a DNS firewall's. With none left, the report
		// withdraws, and the Warning says what to fix.
		{name: "an internal NLB", ingress: []corev1.LoadBalancerIngress{{Hostname: reportNLB}}, hosts: map[string][]string{reportNLB: {"10.0.1.5", "10.0.2.6"}},
			ok: true, want: []string{}, why: "10.0.1.5, 10.0.2.6. An internal load balancer cannot serve a public name", asked: true},
		{name: "a DNS firewall's sinkhole", ingress: []corev1.LoadBalancerIngress{{Hostname: reportNLB}}, hosts: map[string][]string{reportNLB: {"0.0.0.0"}},
			ok: true, want: []string{}, why: "edge.dnsCheck.nameservers", asked: true},
		{name: "an NLB with one private answer", ingress: []corev1.LoadBalancerIngress{{Hostname: reportNLB}}, hosts: map[string][]string{reportNLB: {"3.4.5.6", "10.0.1.5"}},
			ok: true, want: []string{"3.4.5.6"}, why: "not public, which no report takes: 10.0.1.5", asked: true},
		// An IPv6 cluster's DNS64 resolver adds NAT64 addresses for an
		// IPv4-only NLB: left out, with no Warning, beside its own.
		{name: "NAT64 beside the NLB's addresses", ingress: []corev1.LoadBalancerIngress{{Hostname: reportNLB}}, hosts: map[string][]string{reportNLB: {"3.4.5.6", "64:ff9b::304:506"}},
			ok: true, want: []string{"3.4.5.6"}, asked: true},
		{name: "only NAT64", ingress: []corev1.LoadBalancerIngress{{Hostname: reportNLB}}, hosts: map[string][]string{reportNLB: {"64:ff9b::304:506"}},
			ok: true, want: []string{}, why: "a DNS64 resolver", asked: true},
		// A dual-stack NLB in 5 zones has 10 addresses; a report takes 8.
		// The cut keeps every IPv4 address, so IPv4-only clients reach
		// every zone, and drops the last IPv6 ones (#2234).
		{name: "more addresses than a report takes", ingress: []corev1.LoadBalancerIngress{{Hostname: reportNLB}},
			hosts: map[string][]string{reportNLB: {"3.4.5.1", "3.4.5.2", "3.4.5.3", "3.4.5.4", "3.4.5.5", "2600:1f18::1", "2600:1f18::2", "2600:1f18::3", "2600:1f18::4", "2600:1f18::5"}},
			ok:    true, want: []string{"3.4.5.1", "3.4.5.2", "3.4.5.3", "3.4.5.4", "3.4.5.5", "2600:1f18::1", "2600:1f18::2", "2600:1f18::3"},
			why: "has 10 addresses, and a report takes at most 8: it leaves out 2600:1f18::4, 2600:1f18::5,", asked: true},
		// The IP path, for comparison: a private address the Service
		// publishes goes as it is, as before, and the cell refuses it
		// (TestReportEdgeStateWhenDue).
		{name: "a private IP from the Service", ingress: []corev1.LoadBalancerIngress{{IP: "10.0.0.5"}}, ok: true, want: []string{"10.0.0.5"}},
		// A Classic or Application Load Balancer reports no
		// address, NLB or not beside it, and nothing is looked up.
		{name: "a Classic Load Balancer", ingress: []corev1.LoadBalancerIngress{{Hostname: reportCLB}}, ok: true, want: []string{}, why: "Use a Network Load Balancer"},
		{name: "an Application Load Balancer", ingress: []corev1.LoadBalancerIngress{{Hostname: reportALB}}, ok: true, want: []string{}, why: reportALB + " is not an AWS Network Load Balancer"},
		{name: "a Classic one beside an NLB", ingress: []corev1.LoadBalancerIngress{{Hostname: reportNLB}, {Hostname: reportCLB}, {Hostname: "lb.example.net"}},
			hosts: map[string][]string{reportNLB: {"3.4.5.6"}}, ok: true, want: []string{}, why: reportCLB},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, svc, sec := edgeCluster(t, notAfter)
			svc.Status.LoadBalancer.Ingress = tc.ingress
			r, _, _ := clusterRig(t, c, svc, sec)
			dns := &dnsAnswers{hosts: tc.hosts, err: tc.err}
			r.Resolver = dns
			ctx := context.Background()
			pass := func() (edgedns.Report, string, bool) { return r.edgeReport(ctx, c) }
			if !tc.notRun {
				pass()
				r.dns().runDue(ctx)
			}
			rep, why, ok := pass()
			if ok != tc.ok || (ok && !slices.Equal(rep.Addresses, tc.want)) {
				t.Fatalf("report = %q %v, want %q %v", rep.Addresses, ok, tc.want, tc.ok)
			}
			if (why == "") != (tc.why == "") || !strings.Contains(why, tc.why) {
				t.Fatalf("why = %q, want it to say %q", why, tc.why)
			}
			if asked := dns.count() > 0; asked != tc.asked {
				t.Fatalf("asked the DNS = %v, want %v", asked, tc.asked)
			}
			if tc.lookups > 0 && dns.count() != tc.lookups {
				t.Fatalf("%d lookups, want %d", dns.count(), tc.lookups)
			}
			if ok && rep.CertNotAfterUnix != notAfter.Unix() {
				t.Fatalf("the report lost the certificate: %+v", rep)
			}
			// The next pass makes the same report, cut included: no change
			// to send.
			if again, againWhy, againOK := pass(); againOK != ok || !slices.Equal(again.Addresses, rep.Addresses) || againWhy != why {
				t.Fatalf("the next pass made %q %q %v, after %q %q %v", again.Addresses, againWhy, againOK, rep.Addresses, why, ok)
			}
		})
	}
}

// lbLookupHeld reports whether the checker holds a cluster's NLB lookup.
func lbLookupHeld(r *ClusterReconciler, ns, name string) bool {
	d := r.dns()
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ok := d.jobs[dnsJobKey{types.NamespacedName{Namespace: ns, Name: name}, dnsJobLBAddresses}]
	return ok
}

// The NLB's name is asked of the servers the edge DNS check asks, when
// the cluster names usable ones: a DNS firewall in front of the cluster's
// DNS hides the public name from it, as it does from the check.
func TestEdgeReportLookupNameservers(t *testing.T) {
	for _, tc := range []struct {
		name, annotation string
		want             []string
	}{
		{name: "none named: the cluster's DNS"},
		{name: "two named", annotation: "192.0.2.53, 198.51.100.53:5353", want: []string{"192.0.2.53", "198.51.100.53:5353"}},
		{name: "not usable: the cluster's DNS", annotation: "not a server"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, svc, sec := edgeCluster(t, time.Now().Add(time.Hour))
			if tc.annotation != "" {
				c.Annotations[edgedns.AnnotationNameservers] = tc.annotation
			}
			svc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{Hostname: reportNLB}}
			r, _, _ := clusterRig(t, c, svc, sec)
			r.edgeReport(context.Background(), c)
			d := r.dns()
			d.mu.Lock()
			defer d.mu.Unlock()
			j := d.jobs[dnsJobKey{types.NamespacedName{Namespace: c.Namespace, Name: c.Name}, dnsJobLBAddresses}]
			if j == nil || !slices.Equal(j.nameservers, tc.want) {
				t.Fatalf("lookup = %+v, want it to ask %q", j, tc.want)
			}
		})
	}
}

// Over time: a lookup that fails keeps the last report (the file is not
// rewritten, so the records stay), a name that is gone or a Service with
// no load balancer withdraws it, and a Classic Load Balancer withdraws it
// with one Warning for as long as it stays.
func TestReportEdgeStateNLBWithdrawAndKeep(t *testing.T) {
	notAfter := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	c, svc, sec := edgeCluster(t, notAfter)
	svc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{Hostname: reportNLB}}
	r, _, cl := clusterRig(t, c, svc, sec)
	now := time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)
	r.Now = func() time.Time { return now }
	dns := &dnsAnswers{hosts: map[string][]string{reportNLB: {"3.4.5.6", "44.200.1.2"}}}
	r.Resolver = dns
	ctx := context.Background()
	setLB := func(ingress ...corev1.LoadBalancerIngress) func() {
		return func() {
			svc.Status.LoadBalancer.Ingress = ingress
			if err := cl.Status().Update(ctx, svc); err != nil {
				t.Fatal(err)
			}
		}
	}
	dnsDown := func() {
		dns.mu.Lock()
		dns.err = &net.DNSError{Err: "server misbehaving", Name: reportNLB, IsTemporary: true}
		dns.mu.Unlock()
	}
	dnsUp := func() { dns.mu.Lock(); dns.err = nil; dns.mu.Unlock() }
	for _, step := range []struct {
		name    string
		advance time.Duration
		edit    func()
		// sent is what the file says when it is written; nil: not written.
		sent  []string
		event string
	}{
		{name: "the first pass", sent: []string{"3.4.5.6", "44.200.1.2"}},
		{name: "unchanged", advance: time.Minute},
		// The NLB's DNS gives its addresses in turn, and leaves out a zone
		// whose targets all fail their health checks. The report is the
		// sorted set: a new order writes nothing, and a zone that drops out
		// and comes back is two writes, no more.
		{name: "the same addresses in another order", advance: edgeDNSInterval, edit: func() { dns.set(reportNLB, "44.200.1.2", "3.4.5.6") }},
		{name: "a zone drops out", advance: edgeDNSInterval, edit: func() { dns.set(reportNLB, "3.4.5.6") }, sent: []string{"3.4.5.6"}},
		{name: "still out", advance: edgeDNSInterval},
		{name: "the zone comes back, in another order", advance: edgeDNSInterval, edit: func() { dns.set(reportNLB, "44.200.1.2", "3.4.5.6") }, sent: []string{"3.4.5.6", "44.200.1.2"}},
		{name: "back, unchanged", advance: edgeDNSInterval},
		{name: "the DNS fails: the last report stands", advance: edgeDNSInterval, edit: dnsDown},
		{name: "still failing at edgeReportEvery", advance: edgeReportEvery},
		{name: "the DNS is back, one zone left out", advance: edgeDNSRetry, edit: func() { dnsUp(); dns.set(reportNLB, "3.4.5.6") }, sent: []string{"3.4.5.6"}},
		{name: "the zone is back", advance: edgeDNSInterval, edit: func() { dns.set(reportNLB, "3.4.5.6", "44.200.1.2") }, sent: []string{"3.4.5.6", "44.200.1.2"}},
		{name: "the NLB is deleted: withdraw", advance: edgeDNSInterval, edit: func() { dns.mu.Lock(); delete(dns.hosts, reportNLB); dns.mu.Unlock() }, sent: []string{}},
		// A new NLB's name takes a while to resolve. Until it does there is
		// nothing to write: the last report already has no address.
		{name: "a new NLB", advance: time.Second, edit: setLB(corev1.LoadBalancerIngress{Hostname: newNLB})},
		{name: "its name resolves", advance: edgeDNSRetry, edit: func() { dns.set(newNLB, "1.2.3.4") }, sent: []string{"1.2.3.4"}},
		{name: "a Classic Load Balancer: withdraw, one Warning", advance: time.Second, edit: setLB(corev1.LoadBalancerIngress{Hostname: reportCLB}), sent: []string{}, event: "Warning EdgeStateRefused"},
		{name: "still Classic, no second Warning", advance: edgeReportEvery},
		{name: "an Application one: a new Warning, nothing to write", advance: time.Second, edit: setLB(corev1.LoadBalancerIngress{Hostname: reportALB}), event: "Warning EdgeStateRefused"},
		{name: "a Service with no load balancer", advance: time.Second, edit: setLB()},
		{name: "a Classic one again: a Warning", advance: time.Second, edit: setLB(corev1.LoadBalancerIngress{Hostname: reportCLB}), event: "Warning EdgeStateRefused"},
		{name: "an NLB again", advance: time.Second, edit: func() {
			dns.set(reportNLB, "3.4.5.6", "44.200.1.2")
			setLB(corev1.LoadBalancerIngress{Hostname: reportNLB})()
		}, sent: []string{"3.4.5.6", "44.200.1.2"}},
		// The NLB is made again as an internal one: its private addresses
		// never go, the report withdraws, and one Warning says why.
		{name: "the NLB is internal now: withdraw, one Warning", advance: edgeDNSInterval, edit: func() { dns.set(reportNLB, "10.0.1.5", "10.0.2.6") }, sent: []string{}, event: "Warning EdgeStateRefused"},
		{name: "still internal: no second Warning", advance: edgeDNSRetry},
		{name: "internet-facing again", advance: edgeDNSRetry, edit: func() { dns.set(reportNLB, "3.4.5.6", "44.200.1.2") }, sent: []string{"3.4.5.6", "44.200.1.2"}},
		{name: "the load balancer is gone: withdraw", advance: time.Second, edit: setLB(), sent: []string{}},
	} {
		now = now.Add(step.advance)
		if step.edit != nil {
			step.edit()
		}
		_, before, _ := edgeFile(t, cl, c)
		drainRecorder(r)
		r.reportEdgeState(ctx, c)
		r.dns().runDue(ctx)
		r.reportEdgeState(ctx, c)
		file, rv, _ := edgeFile(t, cl, c)
		switch {
		case step.sent == nil && rv != before:
			t.Fatalf("%s: wrote %q, want the file unchanged", step.name, file.Addresses)
		case step.sent != nil && (rv == before || !slices.Equal(file.Addresses, step.sent)):
			t.Fatalf("%s: the file says %q (written %v), want %q written", step.name, file.Addresses, rv != before, step.sent)
		}
		got := strings.Join(drainRecorder(r), "\n")
		if (step.event == "") != (got == "") || !strings.Contains(got, step.event) {
			t.Fatalf("%s: events %q, want %q", step.name, got, step.event)
		}
		// The checker looks a name up only while the Service has an NLB.
		nlb := slices.ContainsFunc(svc.Status.LoadBalancer.Ingress, func(in corev1.LoadBalancerIngress) bool { return in.Hostname == reportNLB || in.Hostname == newNLB })
		if held := lbLookupHeld(r, c.Namespace, c.Name); held != nlb {
			t.Fatalf("%s: the lookup is held = %v, want %v", step.name, held, nlb)
		}
	}
}
