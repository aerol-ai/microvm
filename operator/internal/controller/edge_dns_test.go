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
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

const (
	edgeDomain = "sbx.example.com"
	edgeLB     = "k8s-prod-gw-1.elb.eu-west-1.amazonaws.com"
)

// realSystemResolver is systemResolver as the operator ships it, read
// before init below swaps it: package variables are set before any init.
var realSystemResolver = systemResolver

// No test in this package reaches the network: a reconciler a test made
// without a Resolver asks offlineDNS, which fails every lookup.
func init() { systemResolver = offlineDNS{} }

type offlineDNS struct{}

func (offlineDNS) LookupHost(_ context.Context, h string) ([]string, error) {
	return nil, &net.DNSError{Err: "a test asked the real DNS", Name: h, IsTimeout: true}
}

func (offlineDNS) LookupCNAME(_ context.Context, h string) (string, error) {
	return "", &net.DNSError{Err: "a test asked the real DNS", Name: h, IsTimeout: true}
}

// The operator asks the pod's own DNS unless a Resolver is set.
func TestSystemResolverIsThePodsOwn(t *testing.T) {
	if realSystemResolver != net.DefaultResolver {
		t.Fatalf("systemResolver = %T, want net.DefaultResolver", realSystemResolver)
	}
	if (&ClusterReconciler{}).resolver() != systemResolver {
		t.Fatal("a reconciler with no Resolver does not ask systemResolver")
	}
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
func edgeDNSValue(t *testing.T, name string) (float64, bool) {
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
		if got["aerolcluster"] == name {
			return d.GetGauge().GetValue(), true
		}
	}
	return 0, false
}

// The DNS check (plan Phase 6 item 2, ER15): the condition and the metric
// for each way the records and the load balancer can stand.
func TestCheckEdgeDNS(t *testing.T) {
	lbIP := corev1.LoadBalancerIngress{Hostname: edgeLB}
	onEdge := map[string][]string{edgeLB: {"198.51.100.10", "198.51.100.11"}, edgeDomain: {"198.51.100.10"}, "*." + edgeDomain: {"198.51.100.11"}}
	for _, tc := range []struct {
		name    string
		edit    func(c *v1.AerolCluster)
		svc     *corev1.Service
		dns     *dnsAnswers
		status  metav1.ConditionStatus // "" = no condition
		reason  string
		msg     string
		metric  float64
		hasMetr bool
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
			status: metav1.ConditionFalse, reason: "WrongAddress", msg: edgeDomain + " points at 203.0.113.9, not at the edge",
			metric: 0, hasMetr: true},
		{name: "a proxy in front", svc: gatewayService(corev1.ServiceTypeLoadBalancer, corev1.LoadBalancerIngress{IP: "198.51.100.10"}),
			dns:    &dnsAnswers{hosts: map[string][]string{edgeDomain: {"104.16.1.1"}, "*." + edgeDomain: {"104.16.1.1"}}},
			status: metav1.ConditionFalse, reason: "WrongAddress", msg: "a proxy in front", metric: 0, hasMetr: true},
		{name: "no records yet", svc: gatewayService(corev1.ServiceTypeLoadBalancer, lbIP),
			dns:    &dnsAnswers{hosts: map[string][]string{edgeLB: {"198.51.100.10"}}},
			status: metav1.ConditionFalse, reason: "NoRecord", msg: "no record for " + edgeDomain + " and *." + edgeDomain + "; point",
			metric: 0, hasMetr: true},
		{name: "the load balancer has no address yet", svc: gatewayService(corev1.ServiceTypeLoadBalancer),
			dns:    &dnsAnswers{},
			status: metav1.ConditionUnknown, reason: "NoEdgeAddress"},
		{name: "the resolver does not answer", svc: gatewayService(corev1.ServiceTypeLoadBalancer, lbIP),
			dns:    &dnsAnswers{err: &net.DNSError{Err: "i/o timeout", IsTimeout: true}},
			status: metav1.ConditionUnknown, reason: "LookupFailed"},
		{name: "the gateways' Service is not a load balancer", svc: gatewayService(corev1.ServiceTypeClusterIP),
			dns:    &dnsAnswers{},
			status: metav1.ConditionUnknown, reason: "NotALoadBalancer", msg: "Service prod-gateway is ClusterIP, not a load balancer"},
		{name: "behind the bank's own Gateway", edit: func(c *v1.AerolCluster) { c.Spec.Gateways.GatewayRef = &v1.GatewayRef{Name: "bank-gw"} },
			svc: gatewayService(corev1.ServiceTypeClusterIP), dns: &dnsAnswers{},
			status: metav1.ConditionUnknown, reason: "BehindGateway", msg: "behind Gateway bank-gw"},
		{name: "no edge", edit: func(c *v1.AerolCluster) { c.Spec.Edge.Domain = "" },
			svc: gatewayService(corev1.ServiceTypeLoadBalancer, lbIP), dns: &dnsAnswers{hosts: onEdge}},
		{name: "the gateways' Service is not there yet", dns: &dnsAnswers{hosts: onEdge}},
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
			edgeDNSOK.WithLabelValues("prod").Set(0)
			t.Cleanup(func() { forgetEdgeDNS("prod") })
			var objs []client.Object
			if tc.svc != nil {
				objs = append(objs, tc.svc)
			}
			r.Client = newFakeClient(t, objs...)
			r.checkEdgeDNS(context.Background(), c)

			cond := meta.FindStatusCondition(c.Status.Conditions, CondEdgeDNS)
			switch {
			case tc.name == "the gateways' Service is not there yet":
				// Nothing to compare with: the condition waits for the next pass.
				if cond == nil || cond.Reason != "Stale" || tc.dns.count() != 0 {
					t.Fatalf("condition %+v, %d lookups", cond, tc.dns.count())
				}
				return
			case tc.status == "":
				if cond != nil || tc.dns.count() != 0 {
					t.Fatalf("condition %+v, %d lookups; want none", cond, tc.dns.count())
				}
			case cond == nil || cond.Status != tc.status || cond.Reason != tc.reason || !strings.Contains(cond.Message, tc.msg):
				t.Fatalf("condition %+v, want %s %s %q", cond, tc.status, tc.reason, tc.msg)
			}
			got, has := edgeDNSValue(t, "prod")
			if has != tc.hasMetr || got != tc.metric {
				t.Fatalf("aerolvm_edge_dns_ok = %v (present %v), want %v (present %v)", got, has, tc.metric, tc.hasMetr)
			}
		})
	}
}

// The check runs once a minute per cluster: a pass in between keeps the
// condition, and the next one after the minute looks again and sees a fix.
func TestCheckEdgeDNSPacedPerCluster(t *testing.T) {
	c := testCluster()
	c.Spec.Edge.Domain = edgeDomain
	dns := &dnsAnswers{hosts: map[string][]string{edgeLB: {"198.51.100.10"}}}
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	r := &ClusterReconciler{Client: newFakeClient(t, gatewayService(corev1.ServiceTypeLoadBalancer, corev1.LoadBalancerIngress{Hostname: edgeLB})),
		Resolver: dns, Now: func() time.Time { return now }}
	t.Cleanup(func() { forgetEdgeDNS("prod") })
	ctx := context.Background()

	r.checkEdgeDNS(ctx, c)
	first := dns.count()
	if cond := meta.FindStatusCondition(c.Status.Conditions, CondEdgeDNS); first == 0 || cond == nil || cond.Reason != "NoRecord" {
		t.Fatalf("first check: %+v after %d lookups", cond, first)
	}
	// The records are added; 30 s later the condition stays as it was.
	dns.mu.Lock()
	dns.hosts[edgeDomain], dns.hosts["*."+edgeDomain] = []string{"198.51.100.10"}, []string{"198.51.100.10"}
	dns.mu.Unlock()
	now = now.Add(30 * time.Second)
	r.checkEdgeDNS(ctx, c)
	if dns.count() != first || meta.FindStatusCondition(c.Status.Conditions, CondEdgeDNS).Reason != "NoRecord" {
		t.Fatalf("checked again within the minute: %d lookups", dns.count())
	}
	// Another cluster in the same minute is its own.
	other := testCluster()
	other.UID, other.Spec.Edge.Domain = "uid-other", edgeDomain
	r.checkEdgeDNS(ctx, other)
	if dns.count() == first {
		t.Fatal("a second cluster waited for the first one's minute")
	}
	// After the minute: the fix shows.
	now = now.Add(31 * time.Second)
	r.checkEdgeDNS(ctx, c)
	if cond := meta.FindStatusCondition(c.Status.Conditions, CondEdgeDNS); cond.Status != metav1.ConditionTrue {
		t.Fatalf("after the minute: %+v", cond)
	}
	// A condition lost (a status restored from a backup) is checked again
	// at once.
	meta.RemoveStatusCondition(&c.Status.Conditions, CondEdgeDNS)
	n := dns.count()
	r.checkEdgeDNS(ctx, c)
	if dns.count() == n || meta.FindStatusCondition(c.Status.Conditions, CondEdgeDNS) == nil {
		t.Fatal("a lost condition waited for the minute")
	}
}

// Through the whole pass: the condition is in the stored status, the
// metric follows it, and deleting the cluster drops the metric.
func TestReconcileReportsEdgeDNS(t *testing.T) {
	c := bootstrapped(testCluster())
	c.Spec.Edge = v1.EdgeSpec{Domain: edgeDomain, TLSSecret: "aerolvm-edge-tls"}
	svc := gatewayService(corev1.ServiceTypeLoadBalancer, corev1.LoadBalancerIngress{IP: "198.51.100.10"})
	r, api, cl := clusterRig(t, c, svc)
	api.membersErr = errors.New("down")
	r.Resolver = &dnsAnswers{hosts: map[string][]string{edgeDomain: {"198.51.100.10"}, "*." + edgeDomain: {"198.51.100.10"}}}
	t.Cleanup(func() { forgetEdgeDNS("prod") })

	got := reconcileCluster(t, r)
	cond := meta.FindStatusCondition(got.Status.Conditions, CondEdgeDNS)
	if cond == nil || cond.Status != metav1.ConditionTrue || cond.ObservedGeneration != got.Generation {
		t.Fatalf("stored condition %+v", cond)
	}
	if v, ok := edgeDNSValue(t, "prod"); !ok || v != 1 {
		t.Fatalf("aerolvm_edge_dns_ok = %v (present %v)", v, ok)
	}
	if err := cl.Delete(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: "prod"}}); err != nil {
		t.Fatal(err)
	}
	if _, ok := edgeDNSValue(t, "prod"); ok {
		t.Fatal("a deleted cluster kept aerolvm_edge_dns_ok")
	}
	// A cluster being deleted drops it too.
	edgeDNSOK.WithLabelValues("prod").Set(0)
	now := metav1.Now()
	dying := bootstrapped(testCluster())
	dying.DeletionTimestamp, dying.Finalizers = &now, []string{"test"}
	r2, _, _ := clusterRig(t, dying)
	if _, err := r2.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNS, Name: "prod"}}); err != nil {
		t.Fatal(err)
	}
	if _, ok := edgeDNSValue(t, "prod"); ok {
		t.Fatal("a cluster being deleted kept aerolvm_edge_dns_ok")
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

// The acme-dns login from enrollment becomes cert-manager's account Secret
// for the domain and its wildcard; a missing or incomplete login is a
// condition that names it, never a failed pass.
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
	for _, tc := range []struct {
		name       string
		annotation string
		domain     string
		login      *corev1.Secret
		status     metav1.ConditionStatus // "" = no condition
		reason     string
		msg        string
		keys       []string    // the account's domains; nil = no account
		dns        *dnsAnswers // nil = _acme-challenge points at the account
	}{
		{name: "a login for the domain and its wildcard", annotation: "edge-acme-dns-login", domain: edgeDomain, login: acmeDNSLogin(goodLogin),
			status: metav1.ConditionTrue, reason: "AccountWritten", msg: "Secret prod-edge-acme-dns holds the acme-dns login for " + edgeDomain,
			keys: []string{"*." + edgeDomain, edgeDomain}},
		{name: "the domain as written in values, upper case and rooted", annotation: "edge-acme-dns-login", domain: "SBX.Example.com.", login: acmeDNSLogin(goodLogin),
			status: metav1.ConditionTrue, reason: "AccountWritten", keys: []string{"*." + edgeDomain, edgeDomain}},
		{name: "the login is not there yet", annotation: "edge-acme-dns-login", domain: edgeDomain,
			status: metav1.ConditionFalse, reason: "LoginMissing", msg: "Secret edge-acme-dns-login, the acme-dns login from enrollment, is missing"},
		{name: "a login without its password", annotation: "edge-acme-dns-login", domain: edgeDomain, login: acmeDNSLogin(without("password")),
			status: metav1.ConditionFalse, reason: "LoginIncomplete", msg: "Secret edge-acme-dns-login lacks password; it needs username, password, subdomain, fulldomain"},
		{name: "a login without its full domain", annotation: "edge-acme-dns-login", domain: edgeDomain, login: acmeDNSLogin(without("fulldomain")),
			status: metav1.ConditionFalse, reason: "LoginIncomplete", msg: "lacks fulldomain"},
		{name: "no login named", domain: edgeDomain, login: acmeDNSLogin(goodLogin)},
		{name: "no edge", annotation: "edge-acme-dns-login", login: acmeDNSLogin(goodLogin)},
		// The account is written either way: the CNAME is someone else's
		// to add, and cert-manager retries once it is there.
		{name: "no _acme-challenge CNAME yet", annotation: "edge-acme-dns-login", domain: edgeDomain, login: acmeDNSLogin(goodLogin),
			dns:    &dnsAnswers{},
			status: metav1.ConditionFalse, reason: "ChallengeNoRecord",
			msg:  "_acme-challenge." + edgeDomain + " has no CNAME; point _acme-challenge." + edgeDomain + " (CNAME) at sub-1.auth.acme-dns.example",
			keys: []string{"*." + edgeDomain, edgeDomain}},
		{name: "_acme-challenge names an old account", annotation: "edge-acme-dns-login", domain: edgeDomain, login: acmeDNSLogin(goodLogin),
			dns:    &dnsAnswers{cnames: map[string]string{"_acme-challenge." + edgeDomain: "sub-0.auth.acme-dns.example"}},
			status: metav1.ConditionFalse, reason: "ChallengeWrongTarget",
			msg:  "_acme-challenge." + edgeDomain + " points at sub-0.auth.acme-dns.example, not at the acme-dns account",
			keys: []string{"*." + edgeDomain, edgeDomain}},
		{name: "the CNAME lookup fails", annotation: "edge-acme-dns-login", domain: edgeDomain, login: acmeDNSLogin(goodLogin),
			dns:    &dnsAnswers{err: &net.DNSError{Err: "i/o timeout", IsTimeout: true}},
			status: metav1.ConditionUnknown, reason: "LookupFailed",
			msg:  "Secret prod-edge-acme-dns holds the acme-dns login for " + edgeDomain + " and *." + edgeDomain + ", for cert-manager's acmeDNS solver; cannot look up _acme-challenge." + edgeDomain,
			keys: []string{"*." + edgeDomain, edgeDomain}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testCluster()
			c.Spec.Edge.Domain = tc.domain
			if tc.annotation != "" {
				c.Annotations = map[string]string{AnnotationEdgeACMEDNSLogin: tc.annotation}
			}
			// A stale condition: a case with no login must drop it.
			r0 := &ClusterReconciler{}
			r0.setCondition(c, CondEdgeACMEDNS, metav1.ConditionFalse, "Stale", "stale")
			objs := []client.Object{c}
			if tc.login != nil {
				objs = append(objs, tc.login)
			}
			cl := newFakeClient(t, objs...)
			dns := tc.dns
			if dns == nil {
				dns = &dnsAnswers{cnames: map[string]string{"_acme-challenge." + edgeDomain: goodLogin["fulldomain"]}}
			}
			r := &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Now: time.Now, Resolver: dns}
			if err := r.syncEdgeACMEDNS(context.Background(), c); err != nil {
				t.Fatal(err)
			}
			cond := meta.FindStatusCondition(c.Status.Conditions, CondEdgeACMEDNS)
			switch {
			case tc.status == "" && cond != nil:
				t.Fatalf("condition %+v, want none", cond)
			case tc.status != "" && (cond == nil || cond.Status != tc.status || cond.Reason != tc.reason || !strings.Contains(cond.Message, tc.msg)):
				t.Fatalf("condition %+v, want %s %s %q", cond, tc.status, tc.reason, tc.msg)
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

// The _acme-challenge lookup is paced like the record check: a pass within
// the minute keeps its answer, even after the CNAME was fixed; a pass after
// the minute sees the fix; a re-issued login (another fulldomain) is
// checked at once.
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
		if err := r.syncEdgeACMEDNS(ctx, c); err != nil {
			t.Fatal(err)
		}
		return meta.FindStatusCondition(c.Status.Conditions, CondEdgeACMEDNS).Reason
	}
	if got := reason(); got != "ChallengeWrongTarget" {
		t.Fatalf("first pass: %s", got)
	}
	first := dns.count()
	dns.mu.Lock()
	dns.cnames["_acme-challenge."+edgeDomain] = goodLogin["fulldomain"]
	dns.mu.Unlock()
	now = now.Add(30 * time.Second)
	if got := reason(); got != "ChallengeWrongTarget" || dns.count() != first {
		t.Fatalf("within the minute: %s after %d lookups", got, dns.count()-first)
	}
	now = now.Add(31 * time.Second)
	if got := reason(); got != "AccountWritten" || dns.count() == first {
		t.Fatalf("after the minute: %s after %d lookups", got, dns.count()-first)
	}
	// A re-issued login names another account: checked at once.
	login.Data["fulldomain"] = []byte("sub-2.auth.acme-dns.example")
	if err := cl.Update(ctx, login); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	if got := reason(); got != "ChallengeWrongTarget" {
		t.Fatalf("a new login within the minute: %s", got)
	}
}

// A new login from enrollment (a re-issue) reaches the account on the next
// pass, through the whole reconcile, and an unreadable login fails the pass
// so it is retried.
func TestReconcileWritesACMEDNSAccount(t *testing.T) {
	c := bootstrapped(testCluster())
	c.Spec.Edge = v1.EdgeSpec{Domain: edgeDomain, TLSSecret: "aerolvm-edge-tls"}
	c.Annotations = map[string]string{AnnotationEdgeACMEDNSLogin: "edge-acme-dns-login"}
	login := acmeDNSLogin(goodLogin)
	r, api, cl := clusterRig(t, c, login)
	api.membersErr = errors.New("down")
	r.Resolver = &dnsAnswers{cnames: map[string]string{"_acme-challenge." + edgeDomain: goodLogin["fulldomain"]}}
	ctx := context.Background()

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

	denied := newFakeClientWith(t, interceptor.Funcs{Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
		if key.Name == "edge-acme-dns-login" {
			return errors.New("forbidden")
		}
		return cl.Get(ctx, key, obj, opts...)
	}}, c.DeepCopy(), login.DeepCopy())
	rd := &ClusterReconciler{Client: denied, Scheme: denied.Scheme()}
	if err := rd.syncEdgeACMEDNS(ctx, c.DeepCopy()); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("an unreadable login: %v", err)
	}
	failing := newFakeClientWith(t, interceptor.Funcs{Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
		return errors.New("quota")
	}}, c.DeepCopy(), login.DeepCopy())
	rf := &ClusterReconciler{Client: failing, Scheme: failing.Scheme()}
	cf := c.DeepCopy()
	err := rf.syncEdgeACMEDNS(ctx, cf)
	if cond := meta.FindStatusCondition(cf.Status.Conditions, CondEdgeACMEDNS); err == nil || (cond != nil && cond.Status == metav1.ConditionTrue) {
		t.Fatalf("a failed write: %v, %+v", err, cf.Status.Conditions)
	}
}

// The chart and the operator name the same objects: the annotation the
// chart sets on the AerolCluster, and the account Secret and key its
// Issuer reads (charts/aerolvm/templates/edge-issuer.yaml). A rename on one
// side alone would leave cert-manager waiting for a Secret never written.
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
	if !strings.Contains(cluster, AnnotationEdgeACMEDNSLogin+": {{ .Values.edge.acmeDNS.loginSecret | quote }}") {
		t.Errorf("cluster.yaml does not set %s from edge.acmeDNS.loginSecret", AnnotationEdgeACMEDNSLogin)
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
