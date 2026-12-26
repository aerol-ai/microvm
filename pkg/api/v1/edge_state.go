package v1

import (
	"errors"
	"net/http"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/edgedns"
)

// The edge state report on a remote cell (plans/managed-sandbox-plane.md
// Phase 6 item 2, errata E-3; pkg/edgedns report.go):
//
//	GET  /v1/cluster/edge-state  the cell's admins (fleet.admin), and Aerol's
//	                             fleet manager with a ticket for
//	                             cluster.edge-state
//	POST /v1/cluster/edge-state  takes no report (403 not_operator)
//
// Aerol writes public DNS records from what the report says, so only the
// data plane the cell serves may say it. Its gateways send the report,
// each as itself over the link (internal/cluster edge_state_link.go,
// #2268). Before that, the operator posted it here with its enrollment
// credential; but whoever holds that credential is not proven to be the
// data plane, while a gateway's certificate, under the cell's role pins,
// is. The route stays so an operator from before #2268 hears why it is
// refused. not_operator is the code it reads as a refusal: it raises one
// EdgeStateRefused event per report, with this reason, which tells its
// admins to upgrade, and posts again only every 5 minutes
// (edgedns.ErrCodeNotOperator).
//
// The read runs on the leader, which keeps the report in memory
// (internal/cluster edge_state.go); any other server forwards there. A
// cell with no recorded domain (SB_CLUSTER_EDGE_DOMAIN) refuses both with
// 409 no_recorded_domain: it can take no report, and has none. An old
// operator waits an hour after that answer, as before.

// edgeStateLeaderHeader marks a call this route already forwarded to the
// leader, so a server that lost the lead since answers 503 instead of
// forwarding again.
const edgeStateLeaderHeader = "X-Edge-State-Leader"

func writeEdgeStateError(w http.ResponseWriter, status int, code, reason string) {
	apihttp.WriteJSON(w, status, edgedns.ErrorBody{Error: code, Reason: reason})
}

// edgeStateLeader answers for a cell with no recorded domain, forwards the
// read to the leader from any other server, and returns the leader's
// report store when this server leads.
func (h *handlers) edgeStateLeader(w http.ResponseWriter, r *http.Request) (cluster.EdgeStates, bool) {
	if h.deps.Service.EdgeStateRules().Domain == "" {
		writeEdgeStateError(w, http.StatusConflict, edgedns.ErrCodeNoRecordedDomain,
			"this cell has no edge domain recorded (SB_CLUSTER_EDGE_DOMAIN), so it takes no edge state report")
		return nil, false
	}
	// A domain is set only on a remote cell's server (internal/config
	// edge_state.go), whose cluster client is a *cluster.Cluster.
	c := h.deps.Service.Cluster()
	es, ok := c.(cluster.EdgeStates)
	if !ok {
		writeEdgeStateError(w, http.StatusConflict, edgedns.ErrCodeNoRecordedDomain, "this node keeps no edge state")
		return nil, false
	}
	if c.Leader() == c.SelfNodeID() {
		return es, true
	}
	if r.Header.Get(edgeStateLeaderHeader) == "1" {
		w.Header().Set("Retry-After", "1")
		writeEdgeStateError(w, http.StatusServiceUnavailable, edgedns.ErrCodeNotLeader, "the leader changed while this call was forwarded; retry")
		return nil, false
	}
	h.forwardTemplateToLeader(w, r, c, edgeStateLeaderHeader)
	return nil, false
}

// writeEdgeStateStoreError maps the leader's refusals.
func writeEdgeStateStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, cluster.ErrNotLeader):
		w.Header().Set("Retry-After", "1")
		writeEdgeStateError(w, http.StatusServiceUnavailable, edgedns.ErrCodeNotLeader, "the leader changed; retry")
	default:
		writeEdgeStateError(w, http.StatusInternalServerError, "internal", err.Error())
	}
}

// postEdgeState takes no report: the data plane's gateways send it over
// the link. It reads no body and forwards nothing, so it costs no hop and
// keeps nothing, whoever calls.
func (h *handlers) postEdgeState(w http.ResponseWriter, r *http.Request) {
	if h.deps.Service.EdgeStateRules().Domain == "" {
		writeEdgeStateError(w, http.StatusConflict, edgedns.ErrCodeNoRecordedDomain,
			"this cell has no edge domain recorded (SB_CLUSTER_EDGE_DOMAIN), so it takes no edge state report")
		return
	}
	writeEdgeStateError(w, http.StatusForbidden, edgedns.ErrCodeNotOperator,
		"the data plane's gateways send the edge state report over the link (SB_CLUSTER_EDGE_REPORT_FILE); upgrade the operator, which no longer posts it")
}

// getEdgeState answers the last report this leader took, or none.
func (h *handlers) getEdgeState(w http.ResponseWriter, r *http.Request) {
	es, ok := h.edgeStateLeader(w, r)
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
