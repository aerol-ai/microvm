package v1

import (
	"net/http"

	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The approval key of a remote cell's gateways (internal/service
// gateway_approval_key.go). Only the node's own operator calls these:
// `sandboxd gateway-signer` in the gateway's pod. They are served where
// they land, never sent on to a server: the gateway keeps the key.

func (h *handlers) gatewayApprovalKey(w http.ResponseWriter, r *http.Request) {
	out, err := h.deps.Service.GatewayApprovalKey(r.Context())
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, out)
}

func (h *handlers) rotateGatewayApprovalKey(w http.ResponseWriter, r *http.Request) {
	var req models.RotateGatewayApprovalKeyRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	out, err := h.deps.Service.RotateGatewayApprovalKey(r.Context(), req.IfCurrent)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, out)
}

// ackGatewaySignerReset acknowledges a rolled-back signer Secret's reset,
// named by its generation, so API token creates start again.
func (h *handlers) ackGatewaySignerReset(w http.ResponseWriter, r *http.Request) {
	var req models.AckGatewaySignerResetRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	out, err := h.deps.Service.AckGatewaySignerReset(r.Context(), req.Generation)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, out)
}

// The identity floor of a remote cell's node (internal/service
// identity_floor_reset.go, #2228). Only the node's own operator calls
// these: `sandboxd identity-floor` in the node's pod. They are served
// where they land, on a gateway or a worker, never sent on: each node
// keeps its own floor.

func (h *handlers) identityFloor(w http.ResponseWriter, r *http.Request) {
	out, err := h.deps.Service.IdentityFloor(r.Context())
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, out)
}

// resetIdentityFloor is the break-glass reset of the node's identity
// floor, from a floor named exactly to another.
func (h *handlers) resetIdentityFloor(w http.ResponseWriter, r *http.Request) {
	var req models.IdentityFloorResetRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	out, err := h.deps.Service.ResetIdentityFloor(r.Context(), req)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, out)
}
