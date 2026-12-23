package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/log"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/edgedns"
)

// The edge's DNS names and certificate, from any provider (plans/
// managed-sandbox-plane.md Phase 6 item 2, ER15). AerolVM calls no DNS
// provider: whoever writes the records (a person, ExternalDNS, or Aerol for
// an Aerol name), the operator only checks that the domain and its wildcard
// point at the gateways' load balancer, and says so in the EdgeDNS
// condition and aerolvm_edge_dns_ok. For an Aerol name it also turns the
// acme-dns login from enrollment into the account Secret cert-manager's
// acmeDNS solver reads.

// Conditions on an AerolCluster for the edge.
const (
	// CondEdgeDNS: the domain and *.domain point at the gateways' load
	// balancer (True), do not (False, the message names what to fix), or
	// the check cannot tell (Unknown).
	CondEdgeDNS = "EdgeDNS"
	// CondEdgeACMEDNS: cert-manager's acme-dns account holds the login
	// from enrollment and _acme-challenge.<domain> is a CNAME to its
	// fulldomain (True); the login is missing or incomplete, or that CNAME
	// is missing or names another account (False); or the CNAME lookup
	// failed (Unknown). Set only while the cluster names a login.
	CondEdgeACMEDNS = "EdgeACMEDNS"
)

// AnnotationEdgeACMEDNSLogin on an AerolCluster names the Secret, in its
// namespace, that holds the acme-dns login enrollment gives an Aerol name:
// username, password, subdomain and fulldomain, as acme-dns's /register
// answers them. The chart sets it from edge.acmeDNS.loginSecret. An
// annotation and not a spec field, so the CRD and every cluster render stay
// as they were.
const AnnotationEdgeACMEDNSLogin = "aerolvm.io/edge-acme-dns-login"

// EdgeACMEDNSAccountKey is the key of the account Secret the chart's acme-dns
// Issuer names (accountSecretRef).
const EdgeACMEDNSAccountKey = "acmedns.json"

// EdgeACMEDNSAccountSecret is the Secret the operator writes for
// cert-manager's acmeDNS solver: the login, by domain.
func EdgeACMEDNSAccountSecret(cluster string) string { return cluster + "-edge-acme-dns" }

// edgeACMEDNSLoginKeys are the login Secret's keys, in acme-dns's own names.
var edgeACMEDNSLoginKeys = []string{"username", "password", "subdomain", "fulldomain"}

// acmeDNSAccount is one entry of the account JSON, as cert-manager's
// acmeDNS solver reads it.
type acmeDNSAccount struct {
	FullDomain string `json:"fulldomain"`
	SubDomain  string `json:"subdomain"`
	Username   string `json:"username"`
	Password   string `json:"password"`
}

// syncEdgeACMEDNS writes cert-manager's acme-dns account Secret from the
// login the cluster names, for the domain and its wildcard: cert-manager
// looks the account up by the challenge's domain, and both challenges use
// _acme-challenge.<domain>, which acme-dns answers with its last two TXT
// values. The keys come from spec.edge.domain, so the account always
// matches the certificate's names. A missing or incomplete login is a
// condition, not an error: the rest of the pass goes on, and cert-manager
// retries the challenge until the account exists.
func (r *ClusterReconciler) syncEdgeACMEDNS(ctx context.Context, c *v1.AerolCluster) error {
	login := c.Annotations[AnnotationEdgeACMEDNSLogin]
	domain := strings.ToLower(strings.TrimSuffix(c.Spec.Edge.Domain, "."))
	if login == "" || domain == "" {
		meta.RemoveStatusCondition(&c.Status.Conditions, CondEdgeACMEDNS)
		return nil
	}
	var src corev1.Secret
	if err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: login}, &src); err != nil {
		if !apierrors.IsNotFound(err) {
			return err
		}
		r.setCondition(c, CondEdgeACMEDNS, metav1.ConditionFalse, "LoginMissing",
			fmt.Sprintf("Secret %s, the acme-dns login from enrollment, is missing; the certificate waits for it", login))
		return nil
	}
	var missing []string
	for _, k := range edgeACMEDNSLoginKeys {
		if strings.TrimSpace(string(src.Data[k])) == "" {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		r.setCondition(c, CondEdgeACMEDNS, metav1.ConditionFalse, "LoginIncomplete",
			fmt.Sprintf("Secret %s lacks %s; it needs %s, as acme-dns's /register answers them", login, strings.Join(missing, ", "), strings.Join(edgeACMEDNSLoginKeys, ", ")))
		return nil
	}
	acct := acmeDNSAccount{
		FullDomain: strings.TrimSpace(string(src.Data["fulldomain"])),
		SubDomain:  strings.TrimSpace(string(src.Data["subdomain"])),
		Username:   strings.TrimSpace(string(src.Data["username"])),
		Password:   strings.TrimSpace(string(src.Data["password"])),
	}
	// A map marshals with sorted keys, so an unchanged login writes the
	// same bytes and the update below is skipped.
	body, err := json.Marshal(map[string]acmeDNSAccount{domain: acct, "*." + domain: acct})
	if err != nil {
		return err
	}
	name := EdgeACMEDNSAccountSecret(c.Name)
	dst := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: c.Namespace}}
	if err := r.apply(ctx, c, dst, func() {
		dst.Labels = clusterLabels(c)
		dst.Type = corev1.SecretTypeOpaque
		dst.Data = map[string][]byte{EdgeACMEDNSAccountKey: body}
	}); err != nil {
		return err
	}
	// The account answers a challenge only through the _acme-challenge
	// CNAME, which whoever runs the domain's zone adds once. A wrong or
	// missing one is said here, by name, rather than only in
	// cert-manager's events.
	written := fmt.Sprintf("Secret %s holds the acme-dns login for %s and *.%s, for cert-manager's acmeDNS solver", name, domain, domain)
	res := r.checkACMEChallenge(ctx, c, domain, acct.FullDomain)
	switch {
	case res.OK:
		r.setCondition(c, CondEdgeACMEDNS, metav1.ConditionTrue, "AccountWritten", written+"; "+res.Message)
	case res.Known:
		r.setCondition(c, CondEdgeACMEDNS, metav1.ConditionFalse, res.Reason, res.Message)
	default:
		r.setCondition(c, CondEdgeACMEDNS, metav1.ConditionUnknown, res.Reason, written+"; "+res.Message)
	}
	return nil
}

// edgeDNSInterval paces the DNS check per cluster: records change by hand
// or through ExternalDNS, minutes apart, and the alert waits 15 minutes, so
// one look a minute is ample and keeps the lookups off most passes.
var edgeDNSInterval = time.Minute

// edgeDNSTimeout bounds one check's lookups: a resolver that does not
// answer holds up the cluster's pass by this much at most.
const edgeDNSTimeout = 5 * time.Second

// systemResolver is the DNS the checks ask when the reconciler names none:
// the pod's own, the cluster DNS. The package's tests swap it for one that
// never reaches the network.
var systemResolver edgedns.Resolver = net.DefaultResolver

// resolver is the DNS the check asks: systemResolver unless a test set one.
func (r *ClusterReconciler) resolver() edgedns.Resolver {
	if r.Resolver != nil {
		return r.Resolver
	}
	return systemResolver
}

// challengeSeen is a cluster's last _acme-challenge check: the names it
// checked, when, and what it found.
type challengeSeen struct {
	domain, fulldomain string
	at                 time.Time
	res                edgedns.Result
}

// checkACMEChallenge checks that _acme-challenge.domain is a CNAME to the
// acme-dns account's fulldomain (edgedns.CheckChallenge), at most once a
// minute per cluster as the record check is paced: a pass in between gets
// the last answer. A new login (another fulldomain) or domain is checked
// at once.
func (r *ClusterReconciler) checkACMEChallenge(ctx context.Context, c *v1.AerolCluster, domain, fulldomain string) edgedns.Result {
	now := r.now()
	r.dnsMu.Lock()
	last, seen := r.challengeAt[c.UID]
	r.dnsMu.Unlock()
	if seen && last.domain == domain && last.fulldomain == fulldomain && now.Sub(last.at) < edgeDNSInterval {
		return last.res
	}
	lctx, cancel := context.WithTimeout(ctx, edgeDNSTimeout)
	defer cancel()
	res := edgedns.CheckChallenge(lctx, r.resolver(), domain, fulldomain)
	r.dnsMu.Lock()
	if r.challengeAt == nil {
		r.challengeAt = map[types.UID]challengeSeen{}
	}
	r.challengeAt[c.UID] = challengeSeen{domain: domain, fulldomain: fulldomain, at: now, res: res}
	r.dnsMu.Unlock()
	return res
}

// checkEdgeDNS sets CondEdgeDNS and aerolvm_edge_dns_ok from the gateways'
// load balancer and what the domain and a random name under it resolve to.
// It never fails the pass: a record is the customer's (or Aerol's) to fix,
// and the condition's message names it.
func (r *ClusterReconciler) checkEdgeDNS(ctx context.Context, c *v1.AerolCluster) {
	domain := c.Spec.Edge.Domain
	switch {
	case domain == "":
		meta.RemoveStatusCondition(&c.Status.Conditions, CondEdgeDNS)
		forgetEdgeDNS(c.Name)
		return
	case c.Spec.Gateways.GatewayRef != nil:
		// The bank's Gateway holds the address; aerolvm k8s verify checks
		// its routes.
		r.setCondition(c, CondEdgeDNS, metav1.ConditionUnknown, "BehindGateway",
			fmt.Sprintf("the gateways are behind Gateway %s: point %s and *.%s at its address", c.Spec.Gateways.GatewayRef.Name, domain, domain))
		forgetEdgeDNS(c.Name)
		return
	}
	now := r.now()
	r.dnsMu.Lock()
	last, seen := r.dnsAt[c.UID]
	r.dnsMu.Unlock()
	if seen && now.Sub(last) < edgeDNSInterval && meta.FindStatusCondition(c.Status.Conditions, CondEdgeDNS) != nil {
		return
	}
	var svc corev1.Service
	if err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: GatewayService(c.Name)}, &svc); err != nil {
		// Made earlier in this pass: the cache may not show it yet. The
		// next pass checks.
		log.FromContext(ctx).V(1).Info("edge DNS check: cannot read the gateways' Service yet", "err", err.Error())
		return
	}
	r.dnsMu.Lock()
	if r.dnsAt == nil {
		r.dnsAt = map[types.UID]time.Time{}
	}
	r.dnsAt[c.UID] = now
	r.dnsMu.Unlock()
	if svc.Spec.Type != corev1.ServiceTypeLoadBalancer {
		r.setCondition(c, CondEdgeDNS, metav1.ConditionUnknown, "NotALoadBalancer",
			fmt.Sprintf("Service %s is %s, not a load balancer: point %s and *.%s at what fronts it", svc.Name, svc.Spec.Type, domain, domain))
		forgetEdgeDNS(c.Name)
		return
	}
	var edge []string
	for _, in := range svc.Status.LoadBalancer.Ingress {
		edge = append(edge, in.Hostname, in.IP)
	}
	sort.Strings(edge)
	lctx, cancel := context.WithTimeout(ctx, edgeDNSTimeout)
	defer cancel()
	res := edgedns.Check(lctx, r.resolver(), domain, edge, edgedns.ProbeLabel())
	switch {
	case res.OK:
		r.setCondition(c, CondEdgeDNS, metav1.ConditionTrue, res.Reason, res.Message)
		edgeDNSOK.WithLabelValues(c.Name).Set(1)
	case res.Known:
		r.setCondition(c, CondEdgeDNS, metav1.ConditionFalse, res.Reason, res.Message)
		edgeDNSOK.WithLabelValues(c.Name).Set(0)
	default:
		r.setCondition(c, CondEdgeDNS, metav1.ConditionUnknown, res.Reason, res.Message)
		forgetEdgeDNS(c.Name)
	}
}

// forgetEdgeDNS drops a cluster's aerolvm_edge_dns_ok: a series left behind
// at 0 for a cluster that is gone, or no longer checked, would page forever.
func forgetEdgeDNS(name string) {
	edgeDNSOK.DeleteLabelValues(name)
}
