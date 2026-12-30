package v1

import (
	"net/http"

	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A remote cell node's command-call gates (internal/service
// action_log_match.go, #2691). Only the node's own operator calls these:
// `sandboxd action-log-gate` in the node's pod. They are served where they
// land, on a gateway or a worker, never sent on: each node keeps its own
// latch.

func (h *handlers) actionLogCommandGates(w http.ResponseWriter, r *http.Request) {
	out, err := h.deps.Service.ActionLogCommandGates(r.Context())
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, out)
}

// lowerActionLogCommandGate deletes one gate's latch, for a rollback of
// the cell on purpose. Safe to send again: a second lowering finds no
// latch and says so.
func (h *handlers) lowerActionLogCommandGate(w http.ResponseWriter, r *http.Request) {
	var req models.ActionLogCommandGateLowerRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	out, err := h.deps.Service.LowerActionLogCommandGate(r.Context(), req)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, out)
}
