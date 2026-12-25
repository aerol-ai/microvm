package v1

import (
	"errors"
	"net/http"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/edgedns"
)

// The edge state report on a remote cell (plans/managed-sandbox-plane.md
// Phase 6 item 2, errata E-3; pkg/edgedns report.go):
//
//	POST /v1/cluster/edge-state  the cell's own operator, with its enrollment
//	                             credential, and no one else: not the
//	                             customer's admin, not a gateway or a worker,
//	                             not a fleet ticket
//	GET  /v1/cluster/edge-state  the cell's admins (fleet.admin), and Aerol's
//	                             fleet manager with a ticket for
//	                             cluster.edge-state
//
// Aerol writes public DNS records from what the report says, so only the
// one credential that runs the data plane's edge may say it. The route's
// row keeps the customer's admin (internal/routetable: every enrollment
// route is a customer route), and the POST handler narrows it to the
// enrollment credential.
//
// Both run on the leader, which keeps the report in memory
// (internal/cluster edge_state.go); any other server forwards there. A
// cell with no recorded domain (SB_CLUSTER_EDGE_DOMAIN) refuses both with
// 409 no_recorded_domain: it can take no report, and has none.

// edgeStateLeaderHeader marks a call this route already forwarded to the
// leader, so a server that lost the lead since answers 503 instead of
// forwarding again.
const edgeStateLeaderHeader = "X-Edge-State-Leader"

// maxEdgeReportBody caps a post: a report at its caps is under 3 KiB.
const maxEdgeReportBody = 16 << 10

func writeEdgeStateError(w http.ResponseWriter, status int, code, reason string) {
	apihttp.WriteJSON(w, status, edgedns.ErrorBody{Error: code, Reason: reason})
}

// edgeStateLeader answers for a cell with no recorded domain, forwards the
// call to the leader from any other server, and returns the leader's
// report store when this server leads.
func (h *handlers) edgeStateLeader(w http.ResponseWriter, r *http.Request) (cluster.EdgeStates, string, edgedns.Denied, bool) {
	domain, denied := h.deps.Service.EdgeStateSettings()
	if domain == "" {
		writeEdgeStateError(w, http.StatusConflict, edgedns.ErrCodeNoRecordedDomain,
			"this cell has no edge domain recorded (SB_CLUSTER_EDGE_DOMAIN), so it takes no edge state report")
		return nil, "", edgedns.Denied{}, false
	}
	// A domain is set only on a remote cell's server (internal/config
	// edge_state.go), whose cluster client is a *cluster.Cluster.
	c := h.deps.Service.Cluster()
	es, ok := c.(cluster.EdgeStates)
	if !ok {
		writeEdgeStateError(w, http.StatusConflict, edgedns.ErrCodeNoRecordedDomain, "this node keeps no edge state")
		return nil, "", edgedns.Denied{}, false
	}
	if c.Leader() == c.SelfNodeID() {
		return es, domain, denied, true
	}
	if r.Header.Get(edgeStateLeaderHeader) == "1" {
		w.Header().Set("Retry-After", "1")
		writeEdgeStateError(w, http.StatusServiceUnavailable, edgedns.ErrCodeNotLeader, "the leader changed while this call was forwarded; retry")
		return nil, "", edgedns.Denied{}, false
	}
	h.forwardTemplateToLeader(w, r, c, edgeStateLeaderHeader)
	return nil, "", edgedns.Denied{}, false
}

// writeEdgeStateStoreError maps the leader's refusals.
func writeEdgeStateStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, cluster.ErrNotLeader):
		w.Header().Set("Retry-After", "1")
		writeEdgeStateError(w, http.StatusServiceUnavailable, edgedns.ErrCodeNotLeader, "the leader changed; retry")
	case errors.Is(err, cluster.ErrEdgeStateRateLimited):
		w.Header().Set("Retry-After", "10")
		writeEdgeStateError(w, http.StatusTooManyRequests, edgedns.ErrCodeRateLimited, "edge state posted too often; post again later")
	default:
		writeEdgeStateError(w, http.StatusInternalServerError, "internal", err.Error())
	}
}

// postEdgeState takes the operator's report.
func (h *handlers) postEdgeState(w http.ResponseWriter, r *http.Request) {
	// Checked before the forward too: a refused caller costs no hop. The
	// leader checks again, as it authenticates a forwarded call itself.
	if access, ok := controlplane.AccessFromContext(r.Context()); !ok || !access.Enrollment() {
		writeEdgeStateError(w, http.StatusForbidden, edgedns.ErrCodeNotOperator,
			"only this cell's operator, with its enrollment credential, reports the edge state")
		return
	}
	es, domain, denied, ok := h.edgeStateLeader(w, r)
	if !ok {
		return
	}
	var rep edgedns.Report
	if err := apihttp.DecodeJSONLimit(w, r, &rep, maxEdgeReportBody); err != nil {
		writeEdgeStateError(w, http.StatusBadRequest, edgedns.ErrCodeInvalidReport, "invalid JSON body")
		return
	}
	rep, err := rep.Check(domain, denied)
	if err != nil {
		writeEdgeStateError(w, http.StatusBadRequest, edgedns.ErrCodeInvalidReport, err.Error())
		return
	}
	changed, err := es.PutEdgeState(rep)
	if err != nil {
		writeEdgeStateStoreError(w, err)
		return
	}
	if changed && h.deps.Logger != nil {
		h.deps.Logger.Info("cluster: the customer's operator reported the edge state",
			"domain", rep.Domain, "addresses", rep.Addresses, "dns", rep.DNS.Status, "dns_reason", rep.DNS.Reason, "cert_not_after_unix", rep.CertNotAfterUnix)
	}
	st, err := es.EdgeState()
	if err != nil {
		writeEdgeStateStoreError(w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, st)
}

// getEdgeState answers the last report this leader took, or none.
func (h *handlers) getEdgeState(w http.ResponseWriter, r *http.Request) {
	es, _, _, ok := h.edgeStateLeader(w, r)
	if !ok {
		return
	}
	st, err := es.EdgeState()
	if err != nil {
		writeEdgeStateStoreError(w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, st)
}
