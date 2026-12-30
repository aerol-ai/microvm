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
	"sigs.k8s.io/controller-runtime/pkg/client"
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

// AnnotationEdgeACMEDNSHost is the acme-dns server the chart's Issuer
// sends the login to (edge.acmeDNS.host), and AnnotationEdgeACMEDNSInsecure
// "true" allows it to be plain HTTP (edge.acmeDNS.allowInsecureHTTP, for a
// lab). Without it the operator writes no account for an http:// server.
const (
	AnnotationEdgeACMEDNSHost     = "aerolvm.io/edge-acme-dns-host"
	AnnotationEdgeACMEDNSInsecure = "aerolvm.io/edge-acme-dns-insecure"
)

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
// matches the certificate's names. Nothing here fails the pass (review of
// #1940, P3-3): a missing or unreadable login, or an account that cannot
// be written (a bank's admission policy, say), is a condition, and the
// servers, workers and upgrades go on. cert-manager retries the challenge
// until the account exists.
func (r *ClusterReconciler) syncEdgeACMEDNS(ctx context.Context, c *v1.AerolCluster) {
	login := c.Annotations[AnnotationEdgeACMEDNSLogin]
	domain := strings.ToLower(strings.TrimSuffix(c.Spec.Edge.Domain, "."))
	key := dnsJobKey{types.NamespacedName{Namespace: c.Namespace, Name: c.Name}, dnsJobChallenge}
	if login == "" || domain == "" {
		meta.RemoveStatusCondition(&c.Status.Conditions, CondEdgeACMEDNS)
		r.dns().drop(key)
		r.deleteACMEDNSAccount(ctx, c)
		return
	}
	if host := strings.TrimSpace(c.Annotations[AnnotationEdgeACMEDNSHost]); strings.HasPrefix(strings.ToLower(host), "http://") && c.Annotations[AnnotationEdgeACMEDNSInsecure] != "true" {
		// cert-manager would send the login in clear text, and anyone on
		// the path could use it to answer a challenge for the domain: a
		// certificate for *.<domain>. The chart refuses this too; this
		// holds for an AerolCluster written by hand.
		r.setCondition(c, CondEdgeACMEDNS, metav1.ConditionFalse, "InsecureHost",
			fmt.Sprintf("the acme-dns server %s is plain HTTP: the login would cross the network unencrypted, and anyone on the path could get a certificate for *.%s with it; use https://, or set edge.acmeDNS.allowInsecureHTTP for a lab", host, domain))
		r.dns().drop(key)
		r.deleteACMEDNSAccount(ctx, c)
		return
	}
	var src corev1.Secret
	if err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: login}, &src); err != nil {
		if apierrors.IsNotFound(err) {
			r.setCondition(c, CondEdgeACMEDNS, metav1.ConditionFalse, "LoginMissing",
				fmt.Sprintf("Secret %s, the acme-dns login from enrollment, is missing; the certificate waits for it", login))
		} else {
			r.setCondition(c, CondEdgeACMEDNS, metav1.ConditionUnknown, "LoginUnreadable",
				fmt.Sprintf("cannot read Secret %s, the acme-dns login: %v; the next pass tries again", login, err))
		}
		return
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
		return
	}
	acct := acmeDNSAccount{
		FullDomain: strings.TrimSpace(string(src.Data["fulldomain"])),
		SubDomain:  strings.TrimSpace(string(src.Data["subdomain"])),
		Username:   strings.TrimSpace(string(src.Data["username"])),
		Password:   strings.TrimSpace(string(src.Data["password"])),
	}
	// A map marshals with sorted keys, so an unchanged login writes the
	// same bytes and the update below is skipped. Strings and a fixed
	// struct: it cannot fail.
	body, _ := json.Marshal(map[string]acmeDNSAccount{domain: acct, "*." + domain: acct})
	name := EdgeACMEDNSAccountSecret(c.Name)
	dst := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: c.Namespace}}
	if err := r.apply(ctx, c, dst, func() {
		dst.Labels = clusterLabels(c)
		dst.Type = corev1.SecretTypeOpaque
		dst.Data = map[string][]byte{EdgeACMEDNSAccountKey: body}
	}); err != nil {
		r.setCondition(c, CondEdgeACMEDNS, metav1.ConditionFalse, "AccountWriteFailed",
			fmt.Sprintf("cannot write Secret %s, the acme-dns account cert-manager reads: %v; the next pass tries again", name, err))
		return
	}
	// The account answers a challenge only through the _acme-challenge
	// CNAME, which whoever runs the domain's zone adds once. A wrong or
	// missing one is said here, by name, rather than only in
	// cert-manager's events.
	written := fmt.Sprintf("Secret %s holds the acme-dns login for %s and *.%s, for cert-manager's acmeDNS solver", name, domain, domain)
	settings, err := edgedns.SettingsFrom(c.Annotations)
	switch {
	case err != nil:
		r.dns().drop(key)
		r.setCondition(c, CondEdgeACMEDNS, metav1.ConditionUnknown, "InvalidDNSCheck", written+"; the _acme-challenge CNAME is not checked: "+err.Error())
		return
	case settings.Off:
		r.dns().drop(key)
		r.setCondition(c, CondEdgeACMEDNS, metav1.ConditionTrue, "AccountWritten", written+"; the _acme-challenge CNAME is not checked (edge.dnsCheck.enabled is false)")
		return
	}
	full := acct.FullDomain
	res, ok := r.dns().want(key, domain+"|"+full+"|"+settings.Key(), settings.Nameservers,
		func(ctx context.Context, rv edgedns.Resolver) edgedns.Result {
			return edgedns.CheckChallenge(ctx, rv, domain, full)
		})
	switch {
	case !ok:
		r.setCondition(c, CondEdgeACMEDNS, metav1.ConditionUnknown, "Checking", written+"; checking the _acme-challenge CNAME")
	case res.OK:
		r.setCondition(c, CondEdgeACMEDNS, metav1.ConditionTrue, "AccountWritten", written+"; "+res.Message)
	case res.Known:
		r.setCondition(c, CondEdgeACMEDNS, metav1.ConditionFalse, res.Reason, res.Message)
	default:
		r.setCondition(c, CondEdgeACMEDNS, metav1.ConditionUnknown, res.Reason, written+"; "+res.Message)
	}
}

// deleteACMEDNSAccount deletes the account Secret, a copy of the acme-dns
// password, once the cluster no longer uses acme-dns (review of #1940,
// P3-2). Only one the operator wrote for this cluster. A failure is logged
// and tried again next pass. It runs on every pass of a cell without
// acme-dns, so it reads the cache alone (cacheOnly): the operator writes
// the account with clusterLabels, and deletes only one with them.
func (r *ClusterReconciler) deleteACMEDNSAccount(ctx context.Context, c *v1.AerolCluster) {
	var s corev1.Secret
	err := cacheOnly(r.Client).Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: EdgeACMEDNSAccountSecret(c.Name)}, &s)
	if err != nil || s.Labels[LabelCluster] != c.Name || !metav1.IsControlledBy(&s, c) {
		return
	}
	if err := r.Delete(ctx, &s); client.IgnoreNotFound(err) != nil {
		log.FromContext(ctx).Info("cannot delete the acme-dns account Secret; the next pass tries again", "secret", s.Name, "err", err.Error())
	}
}

// edgeDNSInterval paces each check while it passes. A record is changed
// by hand and rarely; a minute is soon enough to see it and cheap at any
// number of clusters.
var edgeDNSInterval = time.Minute

// edgeDNSTimeout bounds one check's lookups.
const edgeDNSTimeout = 5 * time.Second

// systemResolver is the DNS the checks ask when the cluster names no
// nameservers: the pod's own, the cluster DNS. The package's tests swap it
// for one that never reaches the network.
var systemResolver edgedns.Resolver = net.DefaultResolver

// dns is the reconciler's checker; one made here is not started (tests run
// it with runDue), SetupWithManager starts its own.
func (r *ClusterReconciler) dns() *EdgeDNSChecker {
	r.dnsOnce.Do(func() {
		if r.DNS == nil {
			r.DNS = &EdgeDNSChecker{Resolver: r.Resolver, Now: r.Now}
		}
	})
	return r.DNS
}

// checkEdgeDNS sets CondEdgeDNS and aerolvm_edge_dns_ok from the last
// answer of the cluster's record check, and says what the next one checks:
// the gateways' load balancer against what the domain and a random name
// under it resolve to. It looks nothing up itself (EdgeDNSChecker does),
// and never fails the pass: a record is the customer's (or Aerol's) to
// fix, and nothing in AerolVM acts on the result.
func (r *ClusterReconciler) checkEdgeDNS(ctx context.Context, c *v1.AerolCluster) {
	domain := c.Spec.Edge.Domain
	name := types.NamespacedName{Namespace: c.Namespace, Name: c.Name}
	key := dnsJobKey{name, dnsJobRecords}
	unknown := func(reason, msg string) {
		r.setCondition(c, CondEdgeDNS, metav1.ConditionUnknown, reason, msg)
		forgetEdgeDNS(name)
		r.dns().drop(key)
	}
	settings, err := edgedns.SettingsFrom(c.Annotations)
	switch {
	case domain == "" || (err == nil && settings.Off):
		meta.RemoveStatusCondition(&c.Status.Conditions, CondEdgeDNS)
		forgetEdgeDNS(name)
		r.dns().drop(key)
		return
	case err != nil:
		unknown("InvalidDNSCheck", "the edge DNS check's settings (edge.dnsCheck) are not usable: "+err.Error())
		return
	case c.Spec.Gateways.GatewayRef != nil && !c.Spec.Gateways.GatewayRef.ReadAddresses:
		// The bank's Gateway holds the address, and the operator may not
		// read it; aerolvm k8s verify checks its routes.
		unknown("BehindGateway", fmt.Sprintf("the gateways are behind Gateway %s: point %s and *.%s at its address (or set readAddresses on gatewayRef, and the operator checks them)", c.Spec.Gateways.GatewayRef.Name, domain, domain))
		return
	}
	var ingress []corev1.LoadBalancerIngress
	if ref := c.Spec.Gateways.GatewayRef; ref != nil {
		// readAddresses on (#2173): the records are checked against the
		// bank's Gateway's addresses, the ones the edge report names.
		var why string
		var known bool
		ingress, why, known = r.gatewayAddresses(ctx, c, ref)
		switch {
		case !known:
			// gatewayAddresses logged why. As for the Service below, the
			// condition waits for the next pass.
			return
		case why != "":
			unknown("GatewayAddressUnknown", why+fmt.Sprintf(": point %s and *.%s at the Gateway's address", domain, domain))
			return
		}
	} else {
		var svc corev1.Service
		if err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: GatewayService(c.Name)}, &svc); err != nil {
			// Made earlier in this pass: the cache may not show it yet. The
			// next pass checks.
			log.FromContext(ctx).V(1).Info("edge DNS check: cannot read the gateways' Service yet", "err", err.Error())
			return
		}
		if svc.Spec.Type != corev1.ServiceTypeLoadBalancer {
			unknown("NotALoadBalancer", fmt.Sprintf("Service %s is %s, not a load balancer: point %s and *.%s at what fronts it", svc.Name, svc.Spec.Type, domain, domain))
			return
		}
		ingress = svc.Status.LoadBalancer.Ingress
	}
	var edge []string
	for _, in := range ingress {
		edge = append(edge, in.Hostname, in.IP)
	}
	sort.Strings(edge)
	opts := settings.Options
	res, ok := r.dns().want(key, domain+"|"+strings.Join(edge, ",")+"|"+settings.Key(), settings.Nameservers,
		func(ctx context.Context, rv edgedns.Resolver) edgedns.Result {
			return edgedns.Check(ctx, rv, domain, edge, edgedns.ProbeLabel(), opts)
		})
	switch {
	case !ok:
		r.setCondition(c, CondEdgeDNS, metav1.ConditionUnknown, "Checking", fmt.Sprintf("checking that %s and *.%s point at the edge's load balancer", domain, domain))
		forgetEdgeDNS(name)
	case res.OK:
		r.setCondition(c, CondEdgeDNS, metav1.ConditionTrue, res.Reason, res.Message)
		edgeDNSOK.WithLabelValues(c.Namespace, c.Name).Set(1)
	case res.Known:
		r.setCondition(c, CondEdgeDNS, metav1.ConditionFalse, res.Reason, res.Message)
		edgeDNSOK.WithLabelValues(c.Namespace, c.Name).Set(0)
	default:
		r.setCondition(c, CondEdgeDNS, metav1.ConditionUnknown, res.Reason, res.Message)
		forgetEdgeDNS(name)
	}
}

// forgetEdge drops what the operator keeps for a cluster's edge checks:
// its checks and its aerolvm_edge_dns_ok, for a cluster deleted or being
// deleted (review of #1940, P3-7).
func (r *ClusterReconciler) forgetEdge(name types.NamespacedName) {
	r.dns().forget(name)
	forgetEdgeDNS(name)
	edgeACMEDNSChallengeHeld.DeleteLabelValues(name.Namespace, name.Name)
	r.edgeReportMu.Lock()
	delete(r.edgeReported, name)
	r.edgeReportMu.Unlock()
}

// forgetEdgeDNS drops a cluster's aerolvm_edge_dns_ok: a series left behind
// at 0 for a cluster that is gone, or no longer checked, would page forever.
func forgetEdgeDNS(name types.NamespacedName) {
	edgeDNSOK.DeleteLabelValues(name.Namespace, name.Name)
}
