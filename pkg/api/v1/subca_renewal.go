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
			id := out.ID
			if id == "" {
				id = subCARenewalAuditID(req)
			}
			h.auditUpgrade(r, route, id, err)
		}
		if err != nil {
			writeRolloutError(w, err)
			return
		}
		apihttp.WriteJSON(w, http.StatusOK, out)
	}
}

// subCARenewalAuditID names the renewal a refused write was about: the
// leader answers no record then, and an audit entry with no ID cannot be
// matched to the renewal it refused. A certificate or installed body
// names its renewal; the ID is logged only when it has a renewal ID's
// form, since a refused body is whatever the caller sent. A request names
// none, so its entry takes the ID the request would open, when its CSR
// and current certificate parse.
func subCARenewalAuditID(body any) string {
	switch b := body.(type) {
	case subcawire.CertificateBody:
		return renewalIDForm(b.ID)
	case subcawire.InstalledBody:
		return renewalIDForm(b.ID)
	case subcawire.RequestBody:
		csr, err := subcawire.ParseCSR(b.CSR)
		if err != nil {
			return ""
		}
		chain, err := subcawire.ParseChain(b.Current)
		if err != nil {
			return ""
		}
		return subcawire.RenewalID(csr, chain[0])
	}
	return ""
}

// renewalIDForm is id if it is 64 lowercase hex digits (RenewalID's
// form), else "".
func renewalIDForm(id string) string {
	if len(id) != 64 {
		return ""
	}
	for _, c := range id {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return ""
		}
	}
	return id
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
