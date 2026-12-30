package v1

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
)

// clusterInternalActionLogMatch is a gateway's answer to a node about the
// calls of the commands the cell sent it (internal/actionlogmatch). Only
// a data-plane node asks, a worker or another gateway, by its
// certificate. The cell never does: its own log is what the answer
// checks, and the wall refuses it first (the route's row admits no
// orchestrator node). A gateway with no index answers 503, so the node
// asks the next one.
func (h *handlers) clusterInternalActionLogMatch(w http.ResponseWriter, r *http.Request) {
	peerID, leaf := internalPeer(r)
	switch cluster.PeerRole(h.deps.Service.Cluster(), peerID, leaf) {
	case cluster.JoinRoleWorker, cluster.JoinRoleIngress:
	default:
		apihttp.WriteError(w, http.StatusForbidden, "only a worker or a gateway asks about the cell's commands")
		return
	}
	var req cluster.ActionLogMatchRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if len(req.Calls) > cluster.ActionLogMatchMax {
		apihttp.WriteError(w, http.StatusBadRequest, fmt.Sprintf("at most %d calls in one question", cluster.ActionLogMatchMax))
		return
	}
	out, err := h.deps.Service.AnswerActionLogMatch(r.Context(), req.Calls)
	if errors.Is(err, service.ErrActionLogMatchOff) {
		apihttp.WriteError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	if err != nil {
		apihttp.WriteError(w, http.StatusInternalServerError, "action-log match: "+err.Error())
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, cluster.ActionLogMatchResponse{Answers: out})
}
