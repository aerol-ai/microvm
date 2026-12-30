package controller

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/edgedns"
)

const (
	edgeDomain = "sbx.example.com"
	edgeLB     = "k8s-prod-gw-1.elb.eu-west-1.amazonaws.com"
)

// realSystemResolver is systemResolver as the operator ships it, read
// before init below swaps it: package variables are set before any init.
var realSystemResolver = systemResolver

// No test in this package reaches the network: a check a test runs
// without a Resolver asks offlineDNS, which fails every lookup.
func init() { systemResolver = offlineDNS{} }

type offlineDNS struct{}

func (offlineDNS) LookupHost(_ context.Context, h string) ([]string, error) {
	return nil, &net.DNSError{Err: "a test asked the real DNS", Name: h, IsTimeout: true}
}

func (offlineDNS) LookupCNAME(_ context.Context, h string) (string, error) {
	return "", &net.DNSError{Err: "a test asked the real DNS", Name: h, IsTimeout: true}
}

// dnsAnswers is a DNS server in a map: a name in cnames has that canonical
// name, a name in hosts those addresses; any other name does not exist. A
// name that starts with "aerolvm-dns-check-" under the domain is the
// wildcard's test name, answered from "*.<domain>". It counts what it is
// asked, so a test sees when the check ran.
type dnsAnswers struct {
	mu     sync.Mutex
	hosts  map[string][]string
	cnames map[string]string
	err    error
	asked  int
}

func (d *dnsAnswers) name(h string) string {
	h = strings.TrimSuffix(h, ".")
	if first, rest, ok := strings.Cut(h, "."); ok && strings.HasPrefix(first, "aerolvm-dns-check-") {
		return "*." + rest
	}
	return h
}

func (d *dnsAnswers) LookupHost(_ context.Context, h string) ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.asked++
	if d.err != nil {
		return nil, d.err
	}
	h = d.name(h)
	if c, ok := d.cnames[h]; ok {
		h = c
	}
	if ips, ok := d.hosts[h]; ok {
		return ips, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: h, IsNotFound: true}
}

func (d *dnsAnswers) LookupCNAME(_ context.Context, h string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.asked++
	if d.err != nil {
		return "", d.err
	}
	h = d.name(h)
	if c, ok := d.cnames[h]; ok {
		return c + ".", nil
	}
	return h + ".", nil
}

func (d *dnsAnswers) count() int { d.mu.Lock(); defer d.mu.Unlock(); return d.asked }

func (d *dnsAnswers) set(name string, ips ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.hosts[name] = ips
}

// hangingDNS never answers: a CoreDNS outage, or UDP 53 dropped.
type hangingDNS struct{}

func (hangingDNS) LookupHost(ctx context.Context, _ string) ([]string, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (hangingDNS) LookupCNAME(ctx context.Context, _ string) (string, error) {
	<-ctx.Done()
	return "", ctx.Err()
}

// gatewayService is the gateways' Service as the cloud left it: type typ,
// with the load balancer's published addresses.
func gatewayService(typ corev1.ServiceType, ingress ...corev1.LoadBalancerIngress) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: GatewayService("prod"), Namespace: testNS},
		Spec:       corev1.ServiceSpec{Type: typ},
		Status:     corev1.ServiceStatus{LoadBalancer: corev1.LoadBalancerStatus{Ingress: ingress}},
	}
}

// edgeDNSValue is aerolvm_edge_dns_ok for a cluster, and whether it exists.
func edgeDNSValue(t *testing.T, ns, name string) (float64, bool) {
	t.Helper()
	ch := make(chan prometheus.Metric, 64)
	edgeDNSOK.Collect(ch)
	close(ch)
	for m := range ch {
		var d dto.Metric
		if err := m.Write(&d); err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, l := range d.GetLabel() {
			got[l.GetName()] = l.GetValue()
		}
		if got["aerolcluster_namespace"] == ns && got["aerolcluster"] == name {
			return d.GetGauge().GetValue(), true
		}
	}
	return 0, false
}

var prodName = types.NamespacedName{Namespace: testNS, Name: "prod"}

// settled runs pass, the checks it asked for, and pass again: what a pass
// shows once the checker has answered.
func settled(r *ClusterReconciler, pass func()) {
	pass()
	r.dns().runDue(context.Background())
	pass()
}

// The checker asks the pod's own DNS unless the cluster names
// nameservers, and refuses nameservers it cannot use without asking.
func TestEdgeDNSCheckerResolver(t *testing.T) {
	if realSystemResolver != net.DefaultResolver {
		t.Fatalf("systemResolver = %T, want net.DefaultResolver", realSystemResolver)
	}
	var got edgedns.Resolver
	run := func(_ context.Context, r edgedns.Resolver) edgedns.Result {
		got = r
		return edgedns.Result{Reason: "Ran"}
	}
	d := &EdgeDNSChecker{}
	if d.check(context.Background(), nil, run); got != systemResolver {
		t.Fatalf("no nameservers asked %T", got)
	}
	if d.check(context.Background(), []string{"192.0.2.53"}, run); got == systemResolver || got == nil {
		t.Fatalf("nameservers asked %T", got)
	}
	got = nil
	res := d.check(context.Background(), []string{"not a server"}, run)
	if got != nil || res.Known || res.Reason != edgedns.LookupFailed || !strings.HasPrefix(res.Message, "edge.dnsCheck.nameservers: DNS server") {
		t.Fatalf("unusable nameservers: %+v (ran %v)", res, got != nil)
	}
	fake := &dnsAnswers{}
	d = &EdgeDNSChecker{Resolver: fake}
	if d.check(context.Background(), []string{"192.0.2.53"}, run); got != fake {
		t.Fatalf("a set Resolver was not asked: %T", got)
	}
}

// The DNS check (plan Phase 6 item 2, ER15): the condition and the metric
// for each way the records, the load balancer and the cluster's DNS can
// stand.
func TestCheckEdgeDNS(t *testing.T) {
	lbIP := corev1.LoadBalancerIngress{Hostname: edgeLB}
	onEdge := map[string][]string{edgeLB: {"198.51.100.10", "198.51.100.11"}, edgeDomain: {"198.51.100.10"}, "*." + edgeDomain: {"198.51.100.11"}}
	private := map[string][]string{edgeLB: {"198.51.100.10"}, edgeDomain: {"10.0.12.34"}, "*." + edgeDomain: {"10.0.12.34"}}
	// Behind the bank's Gateway with readAddresses on (#2173): the records
	// are checked against the Gateway's addresses.
	readGW := func(c *v1.AerolCluster) {
		c.Spec.Gateways.GatewayRef = &v1.GatewayRef{Name: "bank-gw", Namespace: "gateways", ReadAddresses: true}
	}
	gwOnEdge := map[string][]string{edgeDomain: {"34.120.7.10"}, "*." + edgeDomain: {"34.120.7.10"}}
	for _, tc := range []struct {
		name      string
		edit      func(c *v1.AerolCluster)
		svc       *corev1.Service
		gw        *unstructured.Unstructured
		gwErr     error // the Gateway read fails with it
		waits     bool  // the condition stays as it was, for the next pass
		dns       *dnsAnswers
		status    metav1.ConditionStatus // "" = no condition
		reason    string
		msg       string
		metric    float64
		hasMetr   bool
		noLookups bool
	}{
		{name: "records on the load balancer", svc: gatewayService(corev1.ServiceTypeLoadBalancer, lbIP),
			dns:    &dnsAnswers{hosts: onEdge},
			status: metav1.ConditionTrue, reason: "OnEdge", msg: edgeDomain + " and *." + edgeDomain + " point at the edge's load balancer (CNAME " + edgeLB + ")",
			metric: 1, hasMetr: true},
		{name: "CNAMEs to the load balancer's name", svc: gatewayService(corev1.ServiceTypeLoadBalancer, lbIP),
			dns:    &dnsAnswers{hosts: map[string][]string{edgeLB: {"198.51.100.10"}}, cnames: map[string]string{edgeDomain: edgeLB, "*." + edgeDomain: edgeLB}},
			status: metav1.ConditionTrue, reason: "OnEdge", metric: 1, hasMetr: true},
		{name: "an old load balancer's address", svc: gatewayService(corev1.ServiceTypeLoadBalancer, lbIP),
			dns:    &dnsAnswers{hosts: map[string][]string{edgeLB: {"198.51.100.10"}, edgeDomain: {"203.0.113.9"}, "*." + edgeDomain: {"198.51.100.10"}}},
			status: metav1.ConditionFalse, reason: "WrongAddress", msg: edgeDomain + " resolves to 203.0.113.9; expected the edge's load balancer, CNAME " + edgeLB,
			metric: 0, hasMetr: true},
		{name: "a proxy in front", svc: gatewayService(corev1.ServiceTypeLoadBalancer, corev1.LoadBalancerIngress{IP: "198.51.100.10"}),
			dns:    &dnsAnswers{hosts: map[string][]string{edgeDomain: {"104.16.1.1"}, "*." + edgeDomain: {"104.16.1.1"}}},
			status: metav1.ConditionFalse, reason: "WrongAddress", msg: "a proxy in front", metric: 0, hasMetr: true},
		{name: "no records yet", svc: gatewayService(corev1.ServiceTypeLoadBalancer, lbIP),
			dns:    &dnsAnswers{hosts: map[string][]string{edgeLB: {"198.51.100.10"}}},
			status: metav1.ConditionFalse, reason: "NoRecord", msg: "no record for " + edgeDomain + " and *." + edgeDomain + "; point",
			metric: 0, hasMetr: true},
		// The cluster's DNS cannot see the public records (review of
		// #1940, P2-2): it cannot tell, and nothing alerts.
		{name: "a DNS firewall: the load balancer's own name is not found either", svc: gatewayService(corev1.ServiceTypeLoadBalancer, lbIP),
			dns:    &dnsAnswers{},
			status: metav1.ConditionUnknown, reason: "EdgeNameNotFound", msg: "edge.dnsCheck.nameservers"},
		{name: "split horizon: a private zone answers", svc: gatewayService(corev1.ServiceTypeLoadBalancer, lbIP),
			dns:    &dnsAnswers{hosts: private},
			status: metav1.ConditionUnknown, reason: "PrivateAnswer", msg: "edge.dnsCheck.alsoAccept"},
		{name: "split horizon, its private addresses accepted", svc: gatewayService(corev1.ServiceTypeLoadBalancer, lbIP),
			edit: func(c *v1.AerolCluster) {
				c.Annotations = map[string]string{edgedns.AnnotationAlsoAccept: "10.0.12.0/24"}
			},
			dns:    &dnsAnswers{hosts: private},
			status: metav1.ConditionTrue, reason: "OnEdge", metric: 1, hasMetr: true},
		{name: "the check turned off", svc: gatewayService(corev1.ServiceTypeLoadBalancer, lbIP),
			edit:      func(c *v1.AerolCluster) { c.Annotations = map[string]string{edgedns.AnnotationCheck: "off"} },
			dns:       &dnsAnswers{hosts: private},
			noLookups: true},
		{name: "settings that cannot be used", svc: gatewayService(corev1.ServiceTypeLoadBalancer, lbIP),
			edit:   func(c *v1.AerolCluster) { c.Annotations = map[string]string{edgedns.AnnotationNAT64: "10.0.0.0/8"} },
			dns:    &dnsAnswers{hosts: onEdge},
			status: metav1.ConditionUnknown, reason: "InvalidDNSCheck", msg: "the edge DNS check's settings (edge.dnsCheck) are not usable: aerolvm.io/edge-dns-nat64-prefixes",
			noLookups: true},
		{name: "the load balancer has no address yet", svc: gatewayService(corev1.ServiceTypeLoadBalancer),
			dns:    &dnsAnswers{},
			status: metav1.ConditionUnknown, reason: "NoEdgeAddress"},
		{name: "the resolver does not answer", svc: gatewayService(corev1.ServiceTypeLoadBalancer, lbIP),
			dns:    &dnsAnswers{err: &net.DNSError{Err: "i/o timeout", IsTimeout: true}},
			status: metav1.ConditionUnknown, reason: "LookupFailed"},
		{name: "the gateways' Service is not a load balancer", svc: gatewayService(corev1.ServiceTypeClusterIP),
			dns:    &dnsAnswers{},
			status: metav1.ConditionUnknown, reason: "NotALoadBalancer", msg: "Service prod-gateway is ClusterIP, not a load balancer", noLookups: true},
		{name: "behind the bank's own Gateway", edit: func(c *v1.AerolCluster) { c.Spec.Gateways.GatewayRef = &v1.GatewayRef{Name: "bank-gw"} },
			svc: gatewayService(corev1.ServiceTypeClusterIP), dns: &dnsAnswers{},
			status: metav1.ConditionUnknown, reason: "BehindGateway", msg: "behind Gateway bank-gw", noLookups: true},
		{name: "readAddresses on: records on the Gateway's address", edit: readGW, svc: gatewayService(corev1.ServiceTypeClusterIP),
			gw:  bankGateway("gateways", "bank-gw", gwAddr("IPAddress", "34.120.7.10")),
			dns: &dnsAnswers{hosts: gwOnEdge}, status: metav1.ConditionTrue, reason: "OnEdge", metric: 1, hasMetr: true},
		{name: "readAddresses on: a record elsewhere", edit: readGW, svc: gatewayService(corev1.ServiceTypeClusterIP),
			gw:     bankGateway("gateways", "bank-gw", gwAddr("IPAddress", "34.120.7.10")),
			dns:    &dnsAnswers{hosts: map[string][]string{edgeDomain: {"203.0.113.9"}, "*." + edgeDomain: {"34.120.7.10"}}},
			status: metav1.ConditionFalse, reason: "WrongAddress", msg: edgeDomain + " resolves to 203.0.113.9", metric: 0, hasMetr: true},
		{name: "readAddresses on: the Gateway has no address yet", edit: readGW,
			gw:  bankGateway("gateways", "bank-gw"),
			dns: &dnsAnswers{}, status: metav1.ConditionUnknown, reason: "NoEdgeAddress"},
		{name: "readAddresses on: the Gateway is not there", edit: readGW, dns: &dnsAnswers{hosts: gwOnEdge},
			status: metav1.ConditionUnknown, reason: "GatewayAddressUnknown", msg: "gateways/bank-gw that gatewayRef names is not there", noLookups: true},
		{name: "readAddresses on: the read is forbidden", edit: readGW,
			gw:    bankGateway("gateways", "bank-gw", gwAddr("IPAddress", "34.120.7.10")),
			gwErr: apierrors.NewForbidden(schema.GroupResource{Group: gatewayGVK.Group, Resource: "gateways"}, "bank-gw", errors.New("no right")),
			dns:   &dnsAnswers{hosts: gwOnEdge}, waits: true, noLookups: true},
		{name: "no edge", edit: func(c *v1.AerolCluster) { c.Spec.Edge.Domain = "" },
			svc: gatewayService(corev1.ServiceTypeLoadBalancer, lbIP), dns: &dnsAnswers{hosts: onEdge}, noLookups: true},
		{name: "the gateways' Service is not there yet", dns: &dnsAnswers{hosts: onEdge}, waits: true, noLookups: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testCluster()
			c.Spec.Edge.Domain = edgeDomain
			if tc.edit != nil {
				tc.edit(c)
			}
			// Each case starts from a stale condition and a stale 0, which
			// a case that drops them must drop.
			r := &ClusterReconciler{Resolver: tc.dns, Now: time.Now}
			r.setCondition(c, CondEdgeDNS, metav1.ConditionFalse, "Stale", "stale")
			edgeDNSOK.WithLabelValues(testNS, "prod").Set(0)
			t.Cleanup(func() { forgetEdgeDNS(prodName) })
			var objs []client.Object
			if tc.svc != nil {
				objs = append(objs, tc.svc)
			}
			if tc.gw != nil {
				objs = append(objs, tc.gw)
			}
			r.Client = newFakeClient(t, objs...)
			if tc.gwErr != nil {
				r.Reader = gatewayReadFails{r.Client, tc.gwErr}
			}
			settled(r, func() { r.checkEdgeDNS(context.Background(), c) })

			cond := meta.FindStatusCondition(c.Status.Conditions, CondEdgeDNS)
			if tc.noLookups && tc.dns.count() != 0 {
				t.Fatalf("%d lookups, want none", tc.dns.count())
			}
			switch {
			case tc.waits:
				// Nothing to compare with: the condition waits for the next pass.
				if cond == nil || cond.Reason != "Stale" {
					t.Fatalf("condition %+v", cond)
				}
				return
			case tc.status == "":
				if cond != nil {
					t.Fatalf("condition %+v; want none", cond)
				}
			case cond == nil || cond.Status != tc.status || cond.Reason != tc.reason || !strings.Contains(cond.Message, tc.msg):
				t.Fatalf("condition %+v, want %s %s %q", cond, tc.status, tc.reason, tc.msg)
			}
			got, has := edgeDNSValue(t, testNS, "prod")
			if has != tc.hasMetr || got != tc.metric {
				t.Fatalf("aerolvm_edge_dns_ok = %v (present %v), want %v (present %v)", got, has, tc.metric, tc.hasMetr)
			}
		})
	}
}

// The checker's pacing: until a check has answered for the cluster's
// current inputs the condition says Checking; a failing check is redone
// every 15 s and a passing one every minute; new inputs are checked at the
// next tick; and two clusters of one name in two namespaces are apart, in
// their checks and their series (review of #1940, P2-3; ER18).
func TestEdgeDNSCheckerPacing(t *testing.T) {
	c := testCluster()
	c.Spec.Edge.Domain = edgeDomain
	dns := &dnsAnswers{hosts: map[string][]string{edgeLB: {"198.51.100.10"}}}
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	svc := gatewayService(corev1.ServiceTypeLoadBalancer, corev1.LoadBalancerIngress{Hostname: edgeLB})
	cl := newFakeClient(t, svc)
	r := &ClusterReconciler{Client: cl, Resolver: dns, Now: clock}
	t.Cleanup(func() {
		forgetEdgeDNS(prodName)
		forgetEdgeDNS(types.NamespacedName{Namespace: "trial-2", Name: "prod"})
	})
	ctx := context.Background()
	reason := func() string {
		t.Helper()
		r.checkEdgeDNS(ctx, c)
		return meta.FindStatusCondition(c.Status.Conditions, CondEdgeDNS).Reason
	}
	if got := reason(); got != "Checking" || dns.count() != 0 {
		t.Fatalf("before any check: %s after %d lookups", got, dns.count())
	}
	if _, ok := edgeDNSValue(t, testNS, "prod"); ok {
		t.Fatal("a series before any check")
	}
	r.dns().runDue(ctx)
	if got := reason(); got != "NoRecord" {
		t.Fatalf("first check: %s", got)
	}
	// The records are added; 10 s later the failing check is not due yet.
	dns.set(edgeDomain, "198.51.100.10")
	dns.set("*."+edgeDomain, "198.51.100.10")
	first := dns.count()
	now = now.Add(10 * time.Second)
	r.dns().runDue(ctx)
	if got := reason(); got != "NoRecord" || dns.count() != first {
		t.Fatalf("a failing check redone within 15 s: %s after %d lookups", got, dns.count()-first)
	}
	// After 15 s it is: the fix shows.
	now = now.Add(6 * time.Second)
	r.dns().runDue(ctx)
	if got := reason(); got != "OnEdge" {
		t.Fatalf("after 15 s: %s", got)
	}
	// Passing, it waits a minute.
	n := dns.count()
	now = now.Add(30 * time.Second)
	r.dns().runDue(ctx)
	if dns.count() != n {
		t.Fatal("a passing check redone within the minute")
	}
	now = now.Add(31 * time.Second)
	r.dns().runDue(ctx)
	if dns.count() == n {
		t.Fatal("a passing check not redone after the minute")
	}
	// A new load balancer address: the last answer is not shown for it.
	svc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: "198.51.100.77"}}
	if err := cl.Status().Update(ctx, svc); err != nil {
		t.Fatal(err)
	}
	if got := reason(); got != "Checking" {
		t.Fatalf("new inputs: %s", got)
	}
	if _, ok := edgeDNSValue(t, testNS, "prod"); ok {
		t.Fatal("new inputs kept the old answer's series")
	}
	r.dns().runDue(ctx)
	if got := reason(); got != "WrongAddress" {
		t.Fatalf("new inputs checked: %s", got)
	}

	// The same name in another namespace (ER18): its own check and series.
	other := testCluster()
	other.Namespace, other.UID, other.Spec.Edge.Domain = "trial-2", "uid-other", "other.example.com"
	svc2 := gatewayService(corev1.ServiceTypeLoadBalancer, corev1.LoadBalancerIngress{IP: "198.51.100.20"})
	svc2.Namespace = "trial-2"
	if err := cl.Create(ctx, svc2); err != nil {
		t.Fatal(err)
	}
	dns.set("other.example.com", "198.51.100.20")
	dns.set("*.other.example.com", "198.51.100.20")
	settled(r, func() { r.checkEdgeDNS(ctx, other) })
	if v, ok := edgeDNSValue(t, "trial-2", "prod"); !ok || v != 1 {
		t.Fatalf("trial-2/prod = %v (present %v)", v, ok)
	}
	if v, ok := edgeDNSValue(t, testNS, "prod"); !ok || v != 0 {
		t.Fatalf("%s/prod = %v (present %v): the other namespace's answer reached it", testNS, v, ok)
	}
	r.forgetEdge(types.NamespacedName{Namespace: "trial-2", Name: "prod"})
	if _, ok := edgeDNSValue(t, testNS, "prod"); !ok {
		t.Fatal("forgetting trial-2/prod dropped " + testNS + "/prod's series")
	}
	// A check no pass asks for in ten minutes is dropped.
	now = now.Add(11 * time.Minute)
	r.dns().runDue(ctx)
	if len(r.dns().jobs) != 0 {
		t.Fatalf("%d checks left after ten minutes unasked", len(r.dns().jobs))
	}
}

// A DNS that never answers does not hold up the cluster pass: the
// servers, workers and upgrades after the edge steps (review of #1940,
// P2-3).
func TestHangingDNSDoesNotHoldTheReconcile(t *testing.T) {
	c := bootstrapped(testCluster())
	c.Spec.Edge = v1.EdgeSpec{Domain: edgeDomain, TLSSecret: "aerolvm-edge-tls"}
	c.Annotations = map[string]string{AnnotationEdgeACMEDNSLogin: "edge-acme-dns-login"}
	svc := gatewayService(corev1.ServiceTypeLoadBalancer, corev1.LoadBalancerIngress{Hostname: edgeLB})
	r, api, _ := clusterRig(t, c, svc, acmeDNSLogin(goodLogin))
	api.membersErr = errors.New("down")
	r.Resolver = hangingDNS{}
	t.Cleanup(func() { forgetEdgeDNS(prodName) })
	start := time.Now()
	for range 3 {
		reconcileCluster(t, r)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("three passes took %s with DNS down", d.Round(time.Millisecond))
	}
	if n := len(r.dns().jobs); n != 2 {
		t.Fatalf("%d checks asked for, want the records and the challenge", n)
	}
}

// The checker runs at most Workers checks at once, and a check dropped
// while it runs (its cluster deleted) stays dropped.
func TestEdgeDNSCheckerWorkers(t *testing.T) {
	d := &EdgeDNSChecker{Workers: 2}
	var running, most atomic.Int32
	release := make(chan struct{})
	started := make(chan struct{}, 8)
	run := func(context.Context, edgedns.Resolver) edgedns.Result {
		n := running.Add(1)
		for {
			m := most.Load()
			if n <= m || most.CompareAndSwap(m, n) {
				break
			}
		}
		started <- struct{}{}
		<-release
		running.Add(-1)
		return edgedns.Result{Known: true, OK: true, Reason: "OnEdge"}
	}
	names := []string{"a", "b", "c", "d", "e"}
	for _, n := range names {
		d.want(dnsJobKey{types.NamespacedName{Namespace: "ns", Name: n}, dnsJobRecords}, "in", nil, run)
	}
	done := make(chan struct{})
	go func() { d.runDue(context.Background()); close(done) }()
	<-started
	<-started
	// The two running are the first two in map order: drop every check
	// whose name has not started, and check that the dropped ones that ran
	// do not come back.
	for _, n := range names[:2] {
		d.forget(types.NamespacedName{Namespace: "ns", Name: n})
	}
	close(release)
	<-done
	if most.Load() != 2 {
		t.Fatalf("%d checks ran at once, want 2", most.Load())
	}
	for _, n := range names[:2] {
		if _, ok := d.jobs[dnsJobKey{types.NamespacedName{Namespace: "ns", Name: n}, dnsJobRecords}]; ok {
			t.Fatalf("%s was dropped but came back", n)
		}
	}
	for k, j := range d.jobs {
		if j.running || j.resultFor != "in" {
			t.Fatalf("%v: %+v", k, j)
		}
	}
}

// Start checks on its own ticker until its context ends.
func TestEdgeDNSCheckerStart(t *testing.T) {
	old := edgeDNSTick
	edgeDNSTick = 5 * time.Millisecond
	t.Cleanup(func() { edgeDNSTick = old })
	d := &EdgeDNSChecker{}
	var ran atomic.Int32
	key := dnsJobKey{prodName, dnsJobRecords}
	run := func(context.Context, edgedns.Resolver) edgedns.Result {
		ran.Add(1)
		return edgedns.Result{Reason: "LookupFailed"}
	}
	d.want(key, "in", nil, run)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- d.Start(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if res, ok := d.want(key, "in", nil, run); ok && res.Reason == "LookupFailed" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Start did not run the check")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// Through the whole pass: the condition is in the stored status, the
// metric follows it, and deleting the cluster drops the metric and its
// checks.
func TestReconcileReportsEdgeDNS(t *testing.T) {
	c := bootstrapped(testCluster())
	c.Spec.Edge = v1.EdgeSpec{Domain: edgeDomain, TLSSecret: "aerolvm-edge-tls"}
	svc := gatewayService(corev1.ServiceTypeLoadBalancer, corev1.LoadBalancerIngress{IP: "198.51.100.10"})
	r, api, cl := clusterRig(t, c, svc)
	api.membersErr = errors.New("down")
	r.Resolver = &dnsAnswers{hosts: map[string][]string{edgeDomain: {"198.51.100.10"}, "*." + edgeDomain: {"198.51.100.10"}}}
	t.Cleanup(func() { forgetEdgeDNS(prodName) })

	reconcileCluster(t, r)
	r.dns().runDue(context.Background())
	got := reconcileCluster(t, r)
	cond := meta.FindStatusCondition(got.Status.Conditions, CondEdgeDNS)
	if cond == nil || cond.Status != metav1.ConditionTrue || cond.ObservedGeneration != got.Generation {
		t.Fatalf("stored condition %+v", cond)
	}
	if v, ok := edgeDNSValue(t, testNS, "prod"); !ok || v != 1 {
		t.Fatalf("aerolvm_edge_dns_ok = %v (present %v)", v, ok)
	}
	if err := cl.Delete(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: prodName}); err != nil {
		t.Fatal(err)
	}
	if _, ok := edgeDNSValue(t, testNS, "prod"); ok || len(r.dns().jobs) != 0 {
		t.Fatalf("a deleted cluster kept aerolvm_edge_dns_ok (%v) or %d checks", ok, len(r.dns().jobs))
	}
	// A cluster being deleted drops them too.
	edgeDNSOK.WithLabelValues(testNS, "prod").Set(0)
	now := metav1.Now()
	dying := bootstrapped(testCluster())
	dying.DeletionTimestamp, dying.Finalizers = &now, []string{"test"}
	r2, _, _ := clusterRig(t, dying)
	r2.dns().want(dnsJobKey{prodName, dnsJobRecords}, "in", nil, nil)
	if _, err := r2.Reconcile(context.Background(), ctrl.Request{NamespacedName: prodName}); err != nil {
		t.Fatal(err)
	}
	if _, ok := edgeDNSValue(t, testNS, "prod"); ok || len(r2.dns().jobs) != 0 {
		t.Fatalf("a cluster being deleted kept aerolvm_edge_dns_ok (%v) or %d checks", ok, len(r2.dns().jobs))
	}
}

// acmeDNSLogin is the Secret enrollment hands over: acme-dns's /register
// answer, key by key.
func acmeDNSLogin(data map[string]string) *corev1.Secret {
	s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "edge-acme-dns-login", Namespace: testNS}, Data: map[string][]byte{}}
	for k, v := range data {
		s.Data[k] = []byte(v)
	}
	return s
}

var goodLogin = map[string]string{"username": "u-1", "password": "p-1", "subdomain": "sub-1", "fulldomain": "sub-1.auth.acme-dns.example"}

// challengeOnAccount answers _acme-challenge.<edgeDomain> with the login's
// fulldomain.
func challengeOnAccount() *dnsAnswers {
	return &dnsAnswers{cnames: map[string]string{"_acme-challenge." + edgeDomain: goodLogin["fulldomain"]}}
}

// The acme-dns login from enrollment becomes cert-manager's account Secret
// for the domain and its wildcard; the _acme-challenge CNAME is checked
// against it; anything wrong is a condition that names it, never a failed
// pass (review of #1940, P3-3).
func TestSyncEdgeACMEDNS(t *testing.T) {
	without := func(k string) map[string]string {
		m := map[string]string{}
		for key, v := range goodLogin {
			if key != k {
				m[key] = v
			}
		}
		m[k] = "  "
		return m
	}
	const login = "edge-acme-dns-login"
	accountKeys := []string{"*." + edgeDomain, edgeDomain}
	forbidden := interceptor.Funcs{Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
		if key.Name == login {
			return errors.New("forbidden")
		}
		return cl.Get(ctx, key, obj, opts...)
	}}
	quota := interceptor.Funcs{Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error {
		return errors.New("denied by the bank's admission policy")
	}}
	for _, tc := range []struct {
		name   string
		ann    map[string]string // the cluster's annotations
		domain string
		login  *corev1.Secret
		funcs  *interceptor.Funcs
		dns    *dnsAnswers // nil = _acme-challenge points at the account
		status metav1.ConditionStatus
		reason string
		msg    string
		keys   []string // the account's domains; nil = no account
	}{
		{name: "a login for the domain and its wildcard", ann: map[string]string{AnnotationEdgeACMEDNSLogin: login, AnnotationEdgeACMEDNSHost: "https://auth.acme-dns.example"},
			domain: edgeDomain, login: acmeDNSLogin(goodLogin),
			status: metav1.ConditionTrue, reason: "AccountWritten",
			msg:  "Secret prod-edge-acme-dns holds the acme-dns login for " + edgeDomain + " and *." + edgeDomain + ", for cert-manager's acmeDNS solver; _acme-challenge." + edgeDomain + " points at sub-1.auth.acme-dns.example, the acme-dns account",
			keys: accountKeys},
		{name: "the domain as written in values, upper case and rooted", ann: map[string]string{AnnotationEdgeACMEDNSLogin: login}, domain: "SBX.Example.com.", login: acmeDNSLogin(goodLogin),
			status: metav1.ConditionTrue, reason: "AccountWritten", keys: accountKeys},
		{name: "the login is not there yet", ann: map[string]string{AnnotationEdgeACMEDNSLogin: login}, domain: edgeDomain,
			status: metav1.ConditionFalse, reason: "LoginMissing", msg: "Secret edge-acme-dns-login, the acme-dns login from enrollment, is missing"},
		{name: "a login the operator may not read", ann: map[string]string{AnnotationEdgeACMEDNSLogin: login}, domain: edgeDomain, login: acmeDNSLogin(goodLogin), funcs: &forbidden,
			status: metav1.ConditionUnknown, reason: "LoginUnreadable", msg: "cannot read Secret edge-acme-dns-login, the acme-dns login: forbidden"},
		{name: "a login without its password", ann: map[string]string{AnnotationEdgeACMEDNSLogin: login}, domain: edgeDomain, login: acmeDNSLogin(without("password")),
			status: metav1.ConditionFalse, reason: "LoginIncomplete", msg: "Secret edge-acme-dns-login lacks password; it needs username, password, subdomain, fulldomain"},
		{name: "a login without its full domain", ann: map[string]string{AnnotationEdgeACMEDNSLogin: login}, domain: edgeDomain, login: acmeDNSLogin(without("fulldomain")),
			status: metav1.ConditionFalse, reason: "LoginIncomplete", msg: "lacks fulldomain"},
		{name: "an account the cluster's policy refuses", ann: map[string]string{AnnotationEdgeACMEDNSLogin: login}, domain: edgeDomain, login: acmeDNSLogin(goodLogin), funcs: &quota,
			status: metav1.ConditionFalse, reason: "AccountWriteFailed", msg: "cannot write Secret prod-edge-acme-dns, the acme-dns account cert-manager reads: denied by the bank's admission policy"},
		// review of #1940, P3-1: the login never goes to a plain-HTTP
		// server unless a lab says so.
		{name: "a plain-HTTP acme-dns server", ann: map[string]string{AnnotationEdgeACMEDNSLogin: login, AnnotationEdgeACMEDNSHost: "HTTP://auth.acme-dns.example"},
			domain: edgeDomain, login: acmeDNSLogin(goodLogin),
			status: metav1.ConditionFalse, reason: "InsecureHost", msg: "the acme-dns server HTTP://auth.acme-dns.example is plain HTTP: the login would cross the network unencrypted, and anyone on the path could get a certificate for *." + edgeDomain},
		{name: "a plain-HTTP acme-dns server a lab allowed", ann: map[string]string{AnnotationEdgeACMEDNSLogin: login, AnnotationEdgeACMEDNSHost: "http://acme-dns.edgelab", AnnotationEdgeACMEDNSInsecure: "true"},
			domain: edgeDomain, login: acmeDNSLogin(goodLogin),
			status: metav1.ConditionTrue, reason: "AccountWritten", keys: accountKeys},
		{name: "no login named", domain: edgeDomain, login: acmeDNSLogin(goodLogin)},
		{name: "no edge", ann: map[string]string{AnnotationEdgeACMEDNSLogin: login}, login: acmeDNSLogin(goodLogin)},
		// The account is written either way: the CNAME is someone else's
		// to add, and cert-manager retries once it is there.
		{name: "no _acme-challenge CNAME yet", ann: map[string]string{AnnotationEdgeACMEDNSLogin: login}, domain: edgeDomain, login: acmeDNSLogin(goodLogin),
			dns:    &dnsAnswers{},
			status: metav1.ConditionFalse, reason: "ChallengeNoRecord",
			msg:  "_acme-challenge." + edgeDomain + " has no CNAME; point _acme-challenge." + edgeDomain + " (CNAME) at sub-1.auth.acme-dns.example",
			keys: accountKeys},
		{name: "_acme-challenge names an old account", ann: map[string]string{AnnotationEdgeACMEDNSLogin: login}, domain: edgeDomain, login: acmeDNSLogin(goodLogin),
			dns:    &dnsAnswers{cnames: map[string]string{"_acme-challenge." + edgeDomain: "sub-0.auth.acme-dns.example"}},
			status: metav1.ConditionFalse, reason: "ChallengeWrongTarget",
			msg:  "_acme-challenge." + edgeDomain + " points at sub-0.auth.acme-dns.example, not at the acme-dns account",
			keys: accountKeys},
		{name: "the CNAME lookup fails", ann: map[string]string{AnnotationEdgeACMEDNSLogin: login}, domain: edgeDomain, login: acmeDNSLogin(goodLogin),
			dns:    &dnsAnswers{err: &net.DNSError{Err: "i/o timeout", IsTimeout: true}},
			status: metav1.ConditionUnknown, reason: "LookupFailed",
			msg:  "Secret prod-edge-acme-dns holds the acme-dns login for " + edgeDomain + " and *." + edgeDomain + ", for cert-manager's acmeDNS solver; cannot look up _acme-challenge." + edgeDomain,
			keys: accountKeys},
		{name: "the DNS check turned off", ann: map[string]string{AnnotationEdgeACMEDNSLogin: login, edgedns.AnnotationCheck: "off"}, domain: edgeDomain, login: acmeDNSLogin(goodLogin),
			dns:    &dnsAnswers{},
			status: metav1.ConditionTrue, reason: "AccountWritten", msg: "; the _acme-challenge CNAME is not checked (edge.dnsCheck.enabled is false)",
			keys: accountKeys},
		{name: "DNS check settings that cannot be used", ann: map[string]string{AnnotationEdgeACMEDNSLogin: login, edgedns.AnnotationCheck: "maybe"}, domain: edgeDomain, login: acmeDNSLogin(goodLogin),
			dns:    &dnsAnswers{},
			status: metav1.ConditionUnknown, reason: "InvalidDNSCheck", msg: "; the _acme-challenge CNAME is not checked: aerolvm.io/edge-dns-check",
			keys: accountKeys},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testCluster()
			c.Spec.Edge.Domain = tc.domain
			c.Annotations = tc.ann
			// A stale condition: a case with no login must drop it.
			r0 := &ClusterReconciler{}
			r0.setCondition(c, CondEdgeACMEDNS, metav1.ConditionFalse, "Stale", "stale")
			objs := []client.Object{c}
			if tc.login != nil {
				objs = append(objs, tc.login)
			}
			cl := newFakeClient(t, objs...)
			if tc.funcs != nil {
				cl = newFakeClientWith(t, *tc.funcs, objs...)
			}
			dns := tc.dns
			if dns == nil {
				dns = challengeOnAccount()
			}
			r := &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Now: time.Now, Resolver: dns}
			settled(r, func() { r.syncEdgeACMEDNS(context.Background(), c) })
			cond := meta.FindStatusCondition(c.Status.Conditions, CondEdgeACMEDNS)
			switch {
			case tc.status == "" && cond != nil:
				t.Fatalf("condition %+v, want none", cond)
			case tc.status != "" && (cond == nil || cond.Status != tc.status || cond.Reason != tc.reason || !strings.Contains(cond.Message, tc.msg)):
				t.Fatalf("condition %+v, want %s %s %q", cond, tc.status, tc.reason, tc.msg)
			case cond != nil && strings.Contains(cond.Message, "p-1"):
				t.Fatalf("the condition shows the password: %s", cond.Message)
			}
			var acct corev1.Secret
			err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: EdgeACMEDNSAccountSecret("prod")}, &acct)
			if tc.keys == nil {
				if err == nil {
					t.Fatalf("an account was written: %s", acct.Data[EdgeACMEDNSAccountKey])
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var accounts map[string]acmeDNSAccount
			if err := json.Unmarshal(acct.Data[EdgeACMEDNSAccountKey], &accounts); err != nil {
				t.Fatalf("account JSON: %v", err)
			}
			var keys []string
			for k, a := range accounts {
				keys = append(keys, k)
				if a != (acmeDNSAccount{FullDomain: "sub-1.auth.acme-dns.example", SubDomain: "sub-1", Username: "u-1", Password: "p-1"}) {
					t.Errorf("%s: account %+v", k, a)
				}
			}
			if strings.Join(sortStrings(keys), ",") != strings.Join(tc.keys, ",") || len(acct.Data) != 1 {
				t.Fatalf("account domains %v (keys %d), want %v", keys, len(acct.Data), tc.keys)
			}
			if len(acct.OwnerReferences) != 1 || acct.OwnerReferences[0].Name != "prod" || acct.Labels[LabelCluster] != "prod" {
				t.Fatalf("account owner %v, labels %v", acct.OwnerReferences, acct.Labels)
			}
		})
	}
}

// The account Secret, a copy of the acme-dns password, goes when acme-dns
// does: the login no longer named, the edge gone, or the server turned to
// plain HTTP. A Secret of that name the operator did not write for this
// cluster stays (review of #1940, P3-2).
func TestACMEDNSAccountDeletedWhenOff(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		off  func(c *v1.AerolCluster)
	}{
		{"the login no longer named", func(c *v1.AerolCluster) { delete(c.Annotations, AnnotationEdgeACMEDNSLogin) }},
		{"the edge gone", func(c *v1.AerolCluster) { c.Spec.Edge.Domain = "" }},
		{"the server turned to plain HTTP", func(c *v1.AerolCluster) { c.Annotations[AnnotationEdgeACMEDNSHost] = "http://auth.acme-dns.example" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testCluster()
			c.Spec.Edge.Domain = edgeDomain
			c.Annotations = map[string]string{AnnotationEdgeACMEDNSLogin: "edge-acme-dns-login", AnnotationEdgeACMEDNSHost: "https://auth.acme-dns.example"}
			cl := newFakeClient(t, c, acmeDNSLogin(goodLogin))
			r := &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Now: time.Now, Resolver: challengeOnAccount()}
			r.syncEdgeACMEDNS(ctx, c)
			key := types.NamespacedName{Namespace: testNS, Name: EdgeACMEDNSAccountSecret("prod")}
			var acct corev1.Secret
			if err := cl.Get(ctx, key, &acct); err != nil {
				t.Fatal(err)
			}
			tc.off(c)
			r.syncEdgeACMEDNS(ctx, c)
			if err := cl.Get(ctx, key, &acct); err == nil {
				t.Fatal("the account Secret is still there")
			}
			if _, ok := r.dns().jobs[dnsJobKey{prodName, dnsJobChallenge}]; ok {
				t.Fatal("the challenge check is still asked for")
			}
		})
	}
	// Not the operator's: kept.
	c := testCluster()
	mine := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: EdgeACMEDNSAccountSecret("prod"), Namespace: testNS, Labels: map[string]string{LabelCluster: "prod"}}}
	cl := newFakeClient(t, c, mine)
	r := &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Now: time.Now}
	r.syncEdgeACMEDNS(ctx, c)
	if err := cl.Get(ctx, client.ObjectKeyFromObject(mine), &corev1.Secret{}); err != nil {
		t.Fatalf("a Secret the operator did not write was deleted: %v", err)
	}
	// A delete that fails is tried again next pass, without failing this one.
	owned := mine.DeepCopy()
	owned.OwnerReferences = []metav1.OwnerReference{{APIVersion: "aerolvm.io/v1alpha1", Kind: "AerolCluster", Name: "prod", UID: c.UID, Controller: ptrTo(true)}}
	var deletes atomic.Int32
	failing := newFakeClientWith(t, interceptor.Funcs{Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error {
		deletes.Add(1)
		return errors.New("denied")
	}}, c, owned)
	rf := &ClusterReconciler{Client: failing, Scheme: failing.Scheme(), Now: time.Now}
	rf.syncEdgeACMEDNS(ctx, c)
	if deletes.Load() != 1 {
		t.Fatalf("%d deletes of the operator's own account, want 1", deletes.Load())
	}
}

func ptrTo[T any](v T) *T { return &v }

// The _acme-challenge check is paced like the record check: while it
// fails it is redone every 15 s, so a fixed CNAME shows soon; a re-issued
// login (another fulldomain) is checked at once.
func TestCheckACMEChallengePaced(t *testing.T) {
	c := testCluster()
	c.Spec.Edge.Domain = edgeDomain
	c.Annotations = map[string]string{AnnotationEdgeACMEDNSLogin: "edge-acme-dns-login"}
	login := acmeDNSLogin(goodLogin)
	cl := newFakeClient(t, c, login)
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	dns := &dnsAnswers{cnames: map[string]string{"_acme-challenge." + edgeDomain: "sub-0.auth.acme-dns.example"}}
	r := &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Now: func() time.Time { return now }, Resolver: dns}
	ctx := context.Background()
	reason := func() string {
		t.Helper()
		r.syncEdgeACMEDNS(ctx, c)
		return meta.FindStatusCondition(c.Status.Conditions, CondEdgeACMEDNS).Reason
	}
	if got := reason(); got != "Checking" {
		t.Fatalf("before the first check: %s", got)
	}
	r.dns().runDue(ctx)
	if got := reason(); got != "ChallengeWrongTarget" {
		t.Fatalf("first check: %s", got)
	}
	dns.mu.Lock()
	dns.cnames["_acme-challenge."+edgeDomain] = goodLogin["fulldomain"]
	dns.mu.Unlock()
	now = now.Add(10 * time.Second)
	r.dns().runDue(ctx)
	if got := reason(); got != "ChallengeWrongTarget" {
		t.Fatalf("within 15 s: %s", got)
	}
	now = now.Add(6 * time.Second)
	r.dns().runDue(ctx)
	if got := reason(); got != "AccountWritten" {
		t.Fatalf("after 15 s: %s", got)
	}
	// A re-issued login names another account: checked at the next tick.
	login.Data["fulldomain"] = []byte("sub-2.auth.acme-dns.example")
	if err := cl.Update(ctx, login); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	if got := reason(); got != "Checking" {
		t.Fatalf("a new login: %s", got)
	}
	r.dns().runDue(ctx)
	if got := reason(); got != "ChallengeWrongTarget" {
		t.Fatalf("a new login, checked: %s", got)
	}
}

// A new login from enrollment (a re-issue) reaches the account on the next
// pass, through the whole reconcile.
func TestReconcileWritesACMEDNSAccount(t *testing.T) {
	c := bootstrapped(testCluster())
	c.Spec.Edge = v1.EdgeSpec{Domain: edgeDomain, TLSSecret: "aerolvm-edge-tls"}
	c.Annotations = map[string]string{AnnotationEdgeACMEDNSLogin: "edge-acme-dns-login"}
	login := acmeDNSLogin(goodLogin)
	r, api, cl := clusterRig(t, c, login)
	api.membersErr = errors.New("down")
	r.Resolver = challengeOnAccount()
	ctx := context.Background()

	reconcileCluster(t, r)
	r.dns().runDue(ctx)
	got := reconcileCluster(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondEdgeACMEDNS); cond == nil || cond.Status != metav1.ConditionTrue {
		t.Fatalf("stored condition %+v", cond)
	}
	login.Data["password"] = []byte("p-2")
	if err := cl.Update(ctx, login); err != nil {
		t.Fatal(err)
	}
	reconcileCluster(t, r)
	var acct corev1.Secret
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: EdgeACMEDNSAccountSecret("prod")}, &acct); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(acct.Data[EdgeACMEDNSAccountKey]), `"password":"p-2"`) {
		t.Fatalf("account after a new login: %s", acct.Data[EdgeACMEDNSAccountKey])
	}
}

// The chart and the operator name the same objects: the annotations the
// chart sets on the AerolCluster, and the account Secret and key its
// Issuer reads (charts/aerolvm/templates/edge-issuer.yaml). A rename on one
// side alone would leave cert-manager waiting for a Secret never written,
// or a setting never read.
func TestChartNamesTheACMEDNSAccount(t *testing.T) {
	read := func(file string) string {
		raw, err := os.ReadFile(filepath.Join("..", "..", "..", "charts", "aerolvm", "templates", file))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	issuer, cluster := read("edge-issuer.yaml"), read("cluster.yaml")
	for _, want := range []string{
		"name: {{ .Values.cluster.name }}" + EdgeACMEDNSAccountSecret(""),
		"key: " + EdgeACMEDNSAccountKey,
	} {
		if !strings.Contains(issuer, want) {
			t.Errorf("edge-issuer.yaml lacks %q", want)
		}
	}
	for _, want := range []string{
		AnnotationEdgeACMEDNSLogin + ": {{ .Values.edge.acmeDNS.loginSecret | quote }}",
		AnnotationEdgeACMEDNSHost + ": {{ .Values.edge.acmeDNS.host | quote }}",
		AnnotationEdgeACMEDNSInsecure + `: "true"`,
		edgedns.AnnotationCheck + `: "off"`,
		edgedns.AnnotationNameservers + ":",
		edgedns.AnnotationAlsoAccept + ":",
		edgedns.AnnotationNAT64 + ":",
	} {
		if !strings.Contains(cluster, want) {
			t.Errorf("cluster.yaml does not set %q", want)
		}
	}
}

func sortStrings(s []string) []string {
	out := append([]string(nil), s...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

// oksInARow counts the OK answers in a row for the inputs asked about,
// one per lookup: reading an answer again does not count it twice, an
// answer that is not OK starts the count again, and other inputs or a
// dropped check start from nothing (review of #2695, P3-3).
func TestEdgeDNSCheckerOKsInARow(t *testing.T) {
	now := time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)
	d := &EdgeDNSChecker{Now: func() time.Time { return now }}
	key := dnsJobKey{prodName, dnsJobNextChallenge}
	ok := true
	run := func(context.Context, edgedns.Resolver) edgedns.Result { return edgedns.Result{Known: true, OK: ok} }
	ctx := context.Background()
	lookup := func(inputs string) int {
		t.Helper()
		d.want(key, inputs, nil, run)
		d.runDue(ctx)
		now = now.Add(edgeDNSInterval)
		return d.oksInARow(key, inputs)
	}
	d.want(key, "a", nil, run)
	if n := d.oksInARow(key, "a"); n != 0 {
		t.Fatalf("before any lookup: %d", n)
	}
	for i, tc := range []struct {
		ok     bool
		inputs string
		want   int
	}{
		{true, "a", 1}, {true, "a", 2}, {true, "a", 3},
		{false, "a", 0}, {true, "a", 1}, {true, "a", 2},
		{true, "b", 1},
	} {
		ok = tc.ok
		if n := lookup(tc.inputs); n != tc.want {
			t.Fatalf("lookup %d (%s, ok %v): %d in a row, want %d", i, tc.inputs, tc.ok, n, tc.want)
		}
	}
	// Read again with no lookup between: the same count.
	d.want(key, "b", nil, run)
	if n := d.oksInARow(key, "b"); n != 1 {
		t.Fatalf("a second read: %d", n)
	}
	if n := d.oksInARow(key, "a"); n != 0 {
		t.Fatalf("the old inputs: %d", n)
	}
	d.drop(key)
	if n := d.oksInARow(key, "b"); n != 0 {
		t.Fatalf("a dropped check: %d", n)
	}
}
