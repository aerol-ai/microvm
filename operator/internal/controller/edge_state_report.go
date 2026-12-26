package controller

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/log"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
	"github.com/aerol-ai/microvm/pkg/edgedns"
)

// The edge state report (plans/managed-sandbox-plane.md Phase 6 item 2,
// errata E-3; pkg/edgedns report.go). On a data plane whose orchestrator
// is a remote cell, with an Aerol name (edge.records: aerol, the opt-in),
// this operator tells the cell what its edge looks like:
// the gateways' load balancer addresses (on AWS, the Network Load
// Balancer's, which it looks up: edgeReport), the EdgeDNS condition, and
// when the edge certificate expires. Aerol's fleet manager reads the report on
// the cell to point an Aerol name at the edge. AerolVM still calls no DNS
// provider: this only says what the edge is.
//
// It posts when the report changes, and again every edgeReportEvery, so a
// new leader (which starts with none) has one within that time. The cell
// takes a report only for the domain Aerol recorded for it. A cell with
// none (409 no_recorded_domain), or from before the route (404), is asked
// again only after edgeReportIdle. A report the cell refuses (400
// invalid_report, or 403 not_operator) is a Warning event, once for each
// report. Any other failure (a leader change, the cell's rate limit, the
// network) is tried again after edgeReportRetry.

const (
	edgeReportEvery = 5 * time.Minute
	edgeReportRetry = 30 * time.Second
	edgeReportIdle  = time.Hour
)

// edgeOutcome is what the cell made of the last report.
type edgeOutcome int

const (
	edgeTaken edgeOutcome = iota
	edgeFailed
	edgeIdle
	edgeRefused
)

// edgeReportSent is the last report this operator sent for one cluster.
type edgeReportSent struct {
	report  edgedns.Report
	at      time.Time
	outcome edgeOutcome
	// why is set when this operator left load balancer addresses out of
	// the report itself (edgeReport): its Warning event goes once for each
	// reason.
	why string
}

// reportEdgeState posts the edge state report when it is due. A failure
// stops nothing here: the report only tells Aerol what the edge is.
func (r *ClusterReconciler) reportEdgeState(ctx context.Context, c *v1.AerolCluster, api AerolAPI) {
	if remoteOrchestrator(c) == nil || c.Spec.Edge.Domain == "" || c.Spec.Edge.Records != v1.EdgeRecordsAerol {
		return
	}
	rep, why, ok := r.edgeReport(ctx, c)
	if !ok {
		return
	}
	name := types.NamespacedName{Namespace: c.Namespace, Name: c.Name}
	now := r.now()
	r.edgeReportMu.Lock()
	last, sent := r.edgeReported[name]
	warn := why != "" && (!sent || last.why != why)
	if sent && last.why != why {
		// Kept even when nothing is posted now, so the event goes once.
		last.why = why
		r.edgeReported[name] = last
	}
	r.edgeReportMu.Unlock()
	if warn {
		r.event(c, corev1.EventTypeWarning, "EdgeStateRefused", why)
	}
	if sent && !edgeReportDue(last, rep, now) {
		return
	}
	_, err := api.PostEdgeState(ctx, rep)
	out := edgeTaken
	switch {
	case err == nil:
	case aerolapi.IsStatus(err, http.StatusNotFound), aerolapi.IsCode(err, edgedns.ErrCodeNoRecordedDomain):
		out = edgeIdle
	case aerolapi.IsCode(err, edgedns.ErrCodeInvalidReport), aerolapi.IsCode(err, edgedns.ErrCodeNotOperator):
		out = edgeRefused
		if !sent || last.outcome != edgeRefused || !sameEdgeReport(last.report, rep) {
			r.event(c, corev1.EventTypeWarning, "EdgeStateRefused", fmt.Sprintf(
				"the orchestrator refused this data plane's edge state report: %v. Aerol cannot point %s at the edge until it takes one; this operator sends it again when it changes, or in %s", err, rep.Domain, edgeReportEvery))
		}
	default:
		out = edgeFailed
		log.FromContext(ctx).Info("edge state report not sent; trying again", "err", err.Error(), "in", edgeReportRetry.String())
	}
	r.edgeReportMu.Lock()
	if r.edgeReported == nil {
		r.edgeReported = map[types.NamespacedName]edgeReportSent{}
	}
	r.edgeReported[name] = edgeReportSent{report: rep, at: now, outcome: out, why: why}
	r.edgeReportMu.Unlock()
}

// edgeReportDue reports whether rep goes to the cell now, after last.
func edgeReportDue(last edgeReportSent, rep edgedns.Report, now time.Time) bool {
	age := now.Sub(last.at)
	switch last.outcome {
	case edgeIdle:
		return age >= edgeReportIdle
	case edgeFailed:
		return age >= edgeReportRetry
	}
	return !sameEdgeReport(last.report, rep) || age >= edgeReportEvery
}

func sameEdgeReport(a, b edgedns.Report) bool {
	return a.Domain == b.Domain && slices.Equal(a.Addresses, b.Addresses) && a.DNS == b.DNS && a.CertNotAfterUnix == b.CertNotAfterUnix
}

// edgeReport is the report as this pass sees the edge. ok is false while
// the gateways' Service cannot be read yet, and while an AWS Network Load
// Balancer's name has no answer yet or its last lookup failed (a timeout,
// SERVFAIL): nothing is posted, so the cell keeps the last report, and a
// later pass reports.
//
// An address the Service publishes (Azure, GKE) is reported as it is. On
// AWS the Service publishes a name only, so the report gives the cell the
// Network Load Balancer's addresses (edgedns.LoadBalancerAddresses), which
// the cell checks against its deny list on every report. The lookup runs
// on EdgeDNSChecker, off the reconcile worker. A name that does not exist
// any more, or a Service with no load balancer, reports no address: the
// cell drops the records, and none is left pointing at an address the
// load balancer gave up. A Classic or Application Load Balancer's
// addresses change while it runs, so this operator reports none for it
// and says why (why): Aerol's record could point at an address another
// AWS account now holds. An NLB name's answers that are not public
// (an internal NLB, or a DNS firewall's) are left out too, with a why:
// no public report names them. A Service's own IP addresses go as they
// are, as before, and the cell refuses one that is not public. A name
// from any other cloud goes as it is, and the cell's host zones decide.
func (r *ClusterReconciler) edgeReport(ctx context.Context, c *v1.AerolCluster) (rep edgedns.Report, why string, ok bool) {
	rep = edgedns.Report{Domain: c.Spec.Edge.Domain, Addresses: []string{}}
	key := dnsJobKey{types.NamespacedName{Namespace: c.Namespace, Name: c.Name}, dnsJobLBAddresses}
	var nlbs []string
	// Behind the bank's Gateway the address is the Gateway's: the report
	// names none, and EdgeDNS says BehindGateway.
	if c.Spec.Gateways.GatewayRef == nil {
		var svc corev1.Service
		if err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: GatewayService(c.Name)}, &svc); err != nil {
			return edgedns.Report{}, "", false
		}
		if svc.Spec.Type == corev1.ServiceTypeLoadBalancer {
			for _, in := range svc.Status.LoadBalancer.Ingress {
				if in.IP != "" {
					rep.Addresses = append(rep.Addresses, in.IP)
				}
				switch h := in.Hostname; {
				case h == "":
				case edgedns.AWSLoadBalancerKindOf(h) == edgedns.AWSNetworkLoadBalancer:
					nlbs = append(nlbs, h)
				case edgedns.AWSLoadBalancerKindOf(h) == edgedns.AWSOtherLoadBalancer:
					if why == "" {
						why = fmt.Sprintf("the gateways' load balancer %s is not an AWS Network Load Balancer, so this operator reports no address for it. A Classic or Application Load Balancer's addresses change while it runs, and one it gives up can go to another AWS account. Use a Network Load Balancer: see \"DNS and certificates\" in the AerolVM docs", h)
					}
				default:
					rep.Addresses = append(rep.Addresses, h)
				}
			}
		}
	}
	switch {
	case why != "":
		rep.Addresses = []string{}
		r.dns().drop(key)
	case len(nlbs) > 0:
		slices.Sort(nlbs)
		nlbs = slices.Compact(nlbs)
		// The edge DNS check's nameservers, when they are usable: a DNS
		// firewall in front of the cluster's own DNS hides public names.
		var nameservers []string
		if s, err := edgedns.SettingsFrom(c.Annotations); err == nil {
			nameservers = s.Nameservers
		}
		res, have := r.dns().want(key, strings.Join(nlbs, ",")+"|"+strings.Join(nameservers, ","), nameservers,
			func(ctx context.Context, rv edgedns.Resolver) edgedns.Result {
				return edgedns.LoadBalancerAddresses(ctx, rv, nlbs)
			})
		if !have || !res.Known {
			log.FromContext(ctx).V(1).Info("edge state report waits for the load balancer's addresses; the last report stands", "names", nlbs, "reason", res.Reason, "message", res.Message)
			return edgedns.Report{}, "", false
		}
		rep.Addresses = append(rep.Addresses, res.Addresses...)
		switch res.Reason {
		case edgedns.LoadBalancerNotPublic:
			why = res.Message + ". An internal load balancer cannot serve a public name: give the NLB the scheme internet-facing. If the cluster's DNS answers for public names itself (a DNS firewall), list servers that see the public zone in edge.dnsCheck.nameservers"
		case edgedns.LoadBalancerOnlyNAT64:
			why = res.Message + ". The cluster's DNS is a DNS64 resolver that does not pass on the load balancer's IPv4 addresses: list servers that give them in edge.dnsCheck.nameservers"
		}
	default:
		r.dns().drop(key)
	}
	slices.Sort(rep.Addresses)
	rep.Addresses = slices.Compact(rep.Addresses)
	// The cell refuses a report with more (edgedns.Report.Check). An NLB
	// in 5 zones with IPv6 has 10. The cut is the same on every pass (the
	// list is sorted), and the Warning says what it left out.
	if n := len(rep.Addresses); n > edgedns.MaxReportAddresses {
		cut := fmt.Sprintf("the gateways' load balancer has %d addresses, and a report takes at most %d: it leaves out %s, so Aerol's records do not point at them", n, edgedns.MaxReportAddresses, strings.Join(rep.Addresses[edgedns.MaxReportAddresses:], ", "))
		why = strings.Join(slices.DeleteFunc([]string{why, cut}, func(s string) bool { return s == "" }), "; ")
		rep.Addresses = rep.Addresses[:edgedns.MaxReportAddresses]
	}
	if cond := meta.FindStatusCondition(c.Status.Conditions, CondEdgeDNS); cond != nil {
		rep.DNS = edgedns.NewDNSState(string(cond.Status), cond.Reason, cond.Message)
	} else {
		rep.DNS = edgedns.NewDNSState(edgedns.DNSStatusUnknown, "NotChecked", "the operator has not checked the edge's DNS records yet")
	}
	rep.CertNotAfterUnix = r.edgeCertNotAfter(ctx, c)
	return rep, why, true
}

// edgeCertNotAfter is when the edge certificate expires, from the TLS
// Secret's first certificate: 0 (not reported) while it is not issued or
// cannot be read.
func (r *ClusterReconciler) edgeCertNotAfter(ctx context.Context, c *v1.AerolCluster) int64 {
	if c.Spec.Edge.TLSSecret == "" {
		return 0
	}
	var s corev1.Secret
	if err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: c.Spec.Edge.TLSSecret}, &s); err != nil {
		return 0
	}
	block, _ := pem.Decode(s.Data[corev1.TLSCertKey])
	if block == nil || block.Type != "CERTIFICATE" {
		return 0
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || cert.NotAfter.Unix() < 0 {
		return 0
	}
	return cert.NotAfter.Unix()
}
