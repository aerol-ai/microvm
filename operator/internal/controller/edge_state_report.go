package controller

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"slices"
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
// the gateways' load balancer addresses, the EdgeDNS condition, and when
// the edge certificate expires. Aerol's fleet manager reads the report on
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
}

// reportEdgeState posts the edge state report when it is due. A failure
// stops nothing here: the report only tells Aerol what the edge is.
func (r *ClusterReconciler) reportEdgeState(ctx context.Context, c *v1.AerolCluster, api AerolAPI) {
	if remoteOrchestrator(c) == nil || c.Spec.Edge.Domain == "" || c.Spec.Edge.Records != v1.EdgeRecordsAerol {
		return
	}
	rep, ok := r.edgeReport(ctx, c)
	if !ok {
		return
	}
	name := types.NamespacedName{Namespace: c.Namespace, Name: c.Name}
	now := r.now()
	r.edgeReportMu.Lock()
	last, sent := r.edgeReported[name]
	r.edgeReportMu.Unlock()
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
	r.edgeReported[name] = edgeReportSent{report: rep, at: now, outcome: out}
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
// the gateways' Service cannot be read yet (the next pass reports).
func (r *ClusterReconciler) edgeReport(ctx context.Context, c *v1.AerolCluster) (edgedns.Report, bool) {
	rep := edgedns.Report{Domain: c.Spec.Edge.Domain, Addresses: []string{}}
	// Behind the bank's Gateway the address is the Gateway's: the report
	// names none, and EdgeDNS says BehindGateway.
	if c.Spec.Gateways.GatewayRef == nil {
		var svc corev1.Service
		if err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: GatewayService(c.Name)}, &svc); err != nil {
			return edgedns.Report{}, false
		}
		if svc.Spec.Type == corev1.ServiceTypeLoadBalancer {
			for _, in := range svc.Status.LoadBalancer.Ingress {
				for _, a := range []string{in.IP, in.Hostname} {
					if a != "" {
						rep.Addresses = append(rep.Addresses, a)
					}
				}
			}
		}
	}
	slices.Sort(rep.Addresses)
	rep.Addresses = slices.Compact(rep.Addresses)
	if len(rep.Addresses) > edgedns.MaxReportAddresses {
		rep.Addresses = rep.Addresses[:edgedns.MaxReportAddresses]
	}
	if cond := meta.FindStatusCondition(c.Status.Conditions, CondEdgeDNS); cond != nil {
		rep.DNS = edgedns.NewDNSState(string(cond.Status), cond.Reason, cond.Message)
	} else {
		rep.DNS = edgedns.NewDNSState(edgedns.DNSStatusUnknown, "NotChecked", "the operator has not checked the edge's DNS records yet")
	}
	rep.CertNotAfterUnix = r.edgeCertNotAfter(ctx, c)
	return rep, true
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
