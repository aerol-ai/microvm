package v1

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
)

// The two routes a remote cell's gateways use to read the Aerol action
// log out of the cell (internal/cluster action_log_pull.go): the pull and
// the confirm. Both answer on the cell's servers, to a gateway only. A
// worker runs tenant code, so it gets neither: it has no use for Aerol's
// actions, and a sandbox escape there must not trim the customer's record
// of them. A server writes the FSM anyway; refusing it here keeps these
// routes from being the way it does.

// actionLogCell is what the routes need of this node's cluster: a
// server's (*cluster.Cluster).
type actionLogCell interface {
	ActionLogSince(since uint64, limit int) cluster.ActionLogPage
	ConfirmActionLog(ctx context.Context, through uint64, head string) (cluster.ActionLogConfirmAnswer, error)
}

// actionLogGatewayCell answers the routes' common checks: a server's
// cluster, a gateway's certificate, a cell that serves the link. ok false
// means the answer is written.
func (h *handlers) actionLogGatewayCell(w http.ResponseWriter, r *http.Request) (actionLogCell, bool) {
	cell, ok := h.deps.Service.Cluster().(actionLogCell)
	if !ok {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: node holds no placement state")
		return nil, false
	}
	peerID, leaf := internalPeer(r)
	if role := cluster.PeerRole(h.deps.Service.Cluster(), peerID, leaf); role != cluster.JoinRoleIngress {
		apihttp.WriteError(w, http.StatusForbidden, "only a gateway reads or confirms the action log")
		return nil, false
	}
	if !h.servesLink() {
		apihttp.WriteError(w, http.StatusNotFound, cluster.ErrActionLogOff.Error())
		return nil, false
	}
	return cell, true
}

// clusterInternalActionLog is the pull: the events after since, from this
// server's copy. A server cut off from the leader answers 503, so the
// gateway reads the next; a follower in touch is at most a few entries
// behind, and the gateway's next pull has the rest.
func (h *handlers) clusterInternalActionLog(w http.ResponseWriter, r *http.Request) {
	cell, ok := h.actionLogGatewayCell(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	since, err := strconv.ParseUint(q.Get("since"), 10, 64)
	if err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "since must be a sequence number")
		return
	}
	limit := 0
	if raw := q.Get("limit"); raw != "" {
		if limit, err = strconv.Atoi(raw); err != nil || limit < 0 {
			apihttp.WriteError(w, http.StatusBadRequest, fmt.Sprintf("limit must be a number from 0 to %d", cluster.ActionLogPageMax))
			return
		}
	}
	if !cluster.PlacementViewFresh(h.deps.Service.Cluster()) {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: this server lost contact with the leader")
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, cell.ActionLogSince(since, limit))
}

// clusterInternalActionLogConfirm takes a gateway's confirm. On the leader
// only; another server answers 503 and the gateway tries the next
// (doServerJSON).
func (h *handlers) clusterInternalActionLogConfirm(w http.ResponseWriter, r *http.Request) {
	cell, ok := h.actionLogGatewayCell(w, r)
	if !ok {
		return
	}
	var req cluster.ActionLogConfirmRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	out, err := cell.ConfirmActionLog(r.Context(), req.Through, req.Head)
	if err != nil {
		apihttp.WriteError(w, actionLogConfirmStatus(err), err.Error())
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, out)
}

// actionLogConfirmStatus maps a refused confirm: 404 on a cell that writes
// no action log, 409 when the outbox holds no event that ends there (the
// gateway pulls again), and 503 for what a retry, here or on another
// server, may fix (not the leader, a cell below the gate, a Raft error).
func actionLogConfirmStatus(err error) int {
	switch {
	case errors.Is(err, cluster.ErrActionLogOff):
		return http.StatusNotFound
	case errors.Is(err, cluster.ErrActionLogConfirm):
		return http.StatusConflict
	}
	return http.StatusServiceUnavailable
}
