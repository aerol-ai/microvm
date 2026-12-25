package v1

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
)

// unplacedLister is a server's FSM view of the sandboxes a restore left
// for the admin (cluster.UnplacedRows). A worker sends the call to a
// server (viaServers); a single node has nothing to list.
type unplacedLister interface {
	UnplacedRows(ctx context.Context, filter cluster.UnplacedFilter) (cluster.UnplacedList, error)
}

// clusterUnplaced serves GET /v1/cluster/unplaced: the held and frozen
// sandboxes after a restore (plans/cell-generation-id.md, 11.4), for
// `aerolvm unplaced list`. Query: node, reason, after (the last page's
// next), limit.
func (h *handlers) clusterUnplaced(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := cluster.UnplacedFilter{
		NodeID: strings.TrimSpace(q.Get("node")),
		Reason: strings.TrimSpace(q.Get("reason")),
		After:  strings.TrimSpace(q.Get("after")),
	}
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			apihttp.WriteError(w, http.StatusBadRequest, "limit must be a positive number")
			return
		}
		filter.Limit = n
	}
	c, ok := h.deps.Service.Cluster().(unplacedLister)
	if !ok {
		apihttp.WriteJSON(w, http.StatusOK, cluster.UnplacedList{Rows: []cluster.UnplacedRow{}})
		return
	}
	list, err := c.UnplacedRows(r.Context(), filter)
	if errors.Is(err, cluster.ErrUnplacedCursor) {
		apihttp.WriteError(w, http.StatusBadRequest, "after is not a cursor this list made: list again from the start")
		return
	}
	if err != nil {
		apihttp.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, list)
}

// clusterUnplacedLeaderHeader marks a keep or delete already forwarded to
// the leader, so a leader change mid-forward answers 503 instead of
// looping.
const clusterUnplacedLeaderHeader = "X-Cluster-Unplaced-Leader"

// clusterUnplacedDecideRequest is the body of a keep or a delete: rows of
// one `aerolvm unplaced list`, under the cell generation id that list
// showed. Each row carries the values the list showed, which the leader
// compares (11.5).
type clusterUnplacedDecideRequest struct {
	Generation string                   `json:"generation"`
	Rows       []cluster.UnplacedRowRef `json:"rows"`
}

func (h *handlers) clusterUnplacedKeep(w http.ResponseWriter, r *http.Request) {
	h.clusterUnplacedDecide(w, r, cluster.UnplacedKeep)
}

func (h *handlers) clusterUnplacedDelete(w http.ResponseWriter, r *http.Request) {
	h.clusterUnplacedDecide(w, r, cluster.UnplacedDelete)
}

// clusterUnplacedDecide serves POST /v1/cluster/unplaced/keep and
// /delete: the admin decides rows of the list (plans/cell-generation-id.md
// 11.5). A delete destroys a tenant's sandbox and a keep brings one back,
// so the call takes a named person, as a brake release does. The leader
// acts; any other server forwards the call to it once.
func (h *handlers) clusterUnplacedDecide(w http.ResponseWriter, r *http.Request, action string) {
	onClusterLeader(h, w, r, clusterUnplacedLeaderHeader, func(d cluster.UnplacedDecider) {
		var req clusterUnplacedDecideRequest
		if err := apihttp.DecodeJSON(w, r, &req); err != nil {
			apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body: want {\"generation\": \"...\", \"rows\": [...]}")
			return
		}
		by, ok := namedPerson(r)
		if !ok {
			apihttp.WriteError(w, http.StatusForbidden, "an unplaced keep or delete needs a named person: use an API token (avm_) or single sign-on, not the operator token or a node's certificate")
			return
		}
		res, err := d.DecideUnplaced(r.Context(), by, cluster.UnplacedDecision{Action: action, Generation: req.Generation, Rows: req.Rows})
		switch {
		case errors.Is(err, cluster.ErrUnplacedDecisionInvalid), errors.Is(err, cluster.ErrCreateControlActorRequired):
			apihttp.WriteError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, cluster.ErrClusterVersion):
			apihttp.WriteError(w, http.StatusConflict, err.Error())
		case errors.Is(err, cluster.ErrCutoffGenerationPending), errors.Is(err, cluster.ErrLeaderReadNotReady):
			w.Header().Set("Retry-After", "1")
			apihttp.WriteError(w, http.StatusServiceUnavailable, err.Error())
		case err != nil:
			// A lost lead (ErrNotLeader) is a 503 with Retry-After here.
			apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		default:
			apihttp.WriteJSON(w, http.StatusOK, res)
		}
	})
}

// clusterNodeRestoreHolds is the holder's half of a keep or delete (the
// internal route the leader calls): read a held copy, end its hold, or
// destroy it. Only the current leader may ask, and only for this node,
// as for a move (clusterNodeMove). The node checks its own hold and the
// cell's placement itself before it acts.
func (h *handlers) clusterNodeRestoreHolds(w http.ResponseWriter, r *http.Request) {
	if h.deps.Service == nil || h.deps.Service.Cluster() == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	c := h.deps.Service.Cluster()
	peerID, _ := r.Context().Value(clusterPeerNodeIDContextKey{}).(string)
	// A call refused here never reaches the service, which logs the rest:
	// the same line, so the customer's record of what the cell asked has
	// every call (setup/runbooks/byoc-route-wall.md).
	refuse := func(code int, msg string) {
		if h.deps.Logger != nil {
			h.deps.Logger.Warn("cluster: restore hold action asked by the cell",
				"outcome", "refused", "status", code, "error", msg, "peer", peerID, "path_node", r.PathValue("id"))
		}
		apihttp.WriteError(w, code, msg)
	}
	if id := strings.TrimSpace(r.PathValue("id")); id != c.SelfNodeID() {
		refuse(http.StatusMisdirectedRequest, "cluster: this is not node "+id)
		return
	}
	if strings.TrimSpace(peerID) == "" || peerID != c.Leader() {
		refuse(http.StatusForbidden, "cluster: only the leader acts on this node's restore holds")
		return
	}
	var a cluster.RestoreHoldAction
	if err := apihttp.DecodeJSON(w, r, &a); err != nil {
		refuse(http.StatusBadRequest, "invalid JSON body")
		return
	}
	res, err := h.deps.Service.RestoreHoldAction(r.Context(), a)
	switch {
	case errors.Is(err, cluster.ErrUnplacedDecisionInvalid):
		apihttp.WriteError(w, http.StatusBadRequest, err.Error())
	case err != nil:
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
	default:
		apihttp.WriteJSON(w, http.StatusOK, res)
	}
}
