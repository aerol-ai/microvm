package v1

import (
	"context"
	"net/http"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/subcawire"
)

// The orchestrator sub-CA's renewal (pkg/subcawire has the flow,
// internal/cluster subca_renewal.go the checks). Every call runs on the
// leader. A write that moves the renewal is audited, as is a refusal; a
// repeat that changes nothing is not, so the action log holds what
// happened, not every pass of two operators.

// subCARenewals is the leader's renewal capability, or false when this
// node forwarded the call or answered it.
func (h *handlers) subCARenewals(w http.ResponseWriter, r *http.Request) (cluster.SubCARenewals, bool) {
	ro, ok := h.onLeader(w, r)
	if !ok {
		return nil, false
	}
	sr, ok := ro.(cluster.SubCARenewals)
	if !ok {
		writeUpgradeError(w, http.StatusConflict, "not_supported", "this server cannot renew the sub-CA", "")
		return nil, false
	}
	return sr, true
}

func (h *handlers) clusterGetSubCARenewal(w http.ResponseWriter, r *http.Request) {
	sr, ok := h.subCARenewals(w, r)
	if !ok {
		return
	}
	out, err := sr.SubCARenewal(r.Context())
	if err != nil {
		writeRolloutError(w, err)
		return
	}
	if out == nil {
		writeUpgradeError(w, http.StatusNotFound, "not_found", "this cell never renewed its sub-CA", "")
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, out)
}

// subCARenewalWrite decodes one write's body and runs it on the leader.
func subCARenewalWrite[B any](h *handlers, route string, call func(cluster.SubCARenewals, context.Context, string, B) (subcawire.Renewal, bool, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sr, ok := h.subCARenewals(w, r)
		if !ok {
			return
		}
		var req B
		r.Body = http.MaxBytesReader(w, r.Body, 4*subcawire.MaxPEMBytes)
		if err := apihttp.DecodeJSON(w, r, &req); err != nil {
			writeUpgradeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body", "")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), rolloutWriteTimeout)
		defer cancel()
		out, changed, err := call(sr, ctx, upgradeCaller(r), req)
		if err != nil || changed {
			h.auditUpgrade(r, route, out.ID, err)
		}
		if err != nil {
			writeRolloutError(w, err)
			return
		}
		apihttp.WriteJSON(w, http.StatusOK, out)
	}
}

func (h *handlers) clusterRequestSubCARenewal() http.HandlerFunc {
	return subCARenewalWrite(h, "sub-ca-renewal-request", cluster.SubCARenewals.RequestSubCARenewal)
}

func (h *handlers) clusterSignSubCARenewal() http.HandlerFunc {
	return subCARenewalWrite(h, "sub-ca-renewal-certificate", cluster.SubCARenewals.SignSubCARenewal)
}

func (h *handlers) clusterSubCARenewalInstalled() http.HandlerFunc {
	return subCARenewalWrite(h, "sub-ca-renewal-installed", cluster.SubCARenewals.SubCARenewalInstalled)
}
