package v1

import (
	"errors"
	"net/http"

	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The customer's approval of a remote cell's identity file (internal/service
// identity_approval.go). Served where they land, on a signer gateway, and
// never sent on to a server: the gateway keeps the approval key. The route
// needs admin on every team; the service also takes only the customer's
// own caller (an OIDC sign-in, or an API token that is not an operator
// token). Every other node answers 404.

func (h *handlers) listSignInProposals(w http.ResponseWriter, r *http.Request) {
	out, err := h.deps.Service.ListSignInProposals(r.Context())
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, out)
}

func (h *handlers) getSignInProposal(w http.ResponseWriter, r *http.Request) {
	out, err := h.deps.Service.SignInProposal(r.Context(), r.PathValue("id"))
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, out)
}

func (h *handlers) approveSignInProposal(w http.ResponseWriter, r *http.Request) {
	var req models.SignInApproveRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	out, err := h.deps.Service.ApproveSignInProposal(r.Context(), r.PathValue("id"), req)
	writeSignInApproval(h, w, out, err)
}

func (h *handlers) signInFile(w http.ResponseWriter, r *http.Request) {
	out, err := h.deps.Service.SignInFile(r.Context())
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, out)
}

func (h *handlers) signInHelm(w http.ResponseWriter, r *http.Request) {
	out, err := h.deps.Service.SignInHelm(r.Context())
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, out)
}

func (h *handlers) approveSignInHelm(w http.ResponseWriter, r *http.Request) {
	var req models.SignInApproveRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	out, err := h.deps.Service.ApproveSignInHelm(r.Context(), req)
	writeSignInApproval(h, w, out, err)
}

// writeSignInApproval answers an approval: 200 when the cell took it, 202
// when the gateways hold it and the cell has not answered, 409 with the
// checks when one failed. Every other error is the classifier's.
func writeSignInApproval(h *handlers, w http.ResponseWriter, out models.SignInApproveResult, err error) {
	switch {
	case errors.Is(err, service.ErrSignInApprovalChecks):
		apihttp.WriteJSON(w, http.StatusConflict, out)
	case err != nil:
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
	case !out.Taken:
		apihttp.WriteJSON(w, http.StatusAccepted, out)
	default:
		apihttp.WriteJSON(w, http.StatusOK, out)
	}
}
