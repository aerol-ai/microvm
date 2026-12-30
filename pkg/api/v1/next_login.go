package v1

import (
	"errors"
	"net/http"
	"strings"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/edgedns"
)

// A new acme-dns login for the data plane (pkg/edgedns next_login.go has
// the flow; internal/cluster next_login.go keeps it on the leader):
//
//	PUT    /v1/cluster/edge-acme-dns/next-login         Aerol's fleet manager (a ticket): offer it
//	DELETE /v1/cluster/edge-acme-dns/next-login         "              withdraw it (?fulldomain=F)
//	GET    /v1/cluster/edge-acme-dns/next-login/status  "              read the operator's ack
//	GET    /v1/cluster/edge-acme-dns/next-login         the data plane's operator only: read the login
//	POST   /v1/cluster/edge-acme-dns/next-login/ack     "              ack it, by fulldomain
//
// The GET is the one route that answers the password, so it takes the
// enrollment credential and nothing else: not a person, not a PAT with
// fleet.admin, not a ticket, not a node. The route rows let the customer's
// people reach it too (every enrollment row does, routetable), so this
// file refuses them, as tokens.go refuses a renewal by anyone else. The
// ack is the operator's too: an ack moves the fleet manager to point the
// CNAME, so no one else may send it.
//
// Only a remote cell with a recorded edge domain keeps a login; any other
// answers 409 no_recorded_domain, as the edge state does. Every call runs
// on the leader; another server forwards it there. No answer but the GET's
// holds the password, and no log line, event or audit record does: the
// route rows log no body, and this file logs the fulldomain only.

// nextLoginLeaderHeader marks a call this route already forwarded to the
// leader.
const nextLoginLeaderHeader = "X-Next-Login-Leader"

// maxNextLoginBody caps a body: a login is four short fields.
const maxNextLoginBody = 4 << 10

// nextLoginLeader answers for a cell with no recorded domain, forwards
// the call to the leader from any other server, and returns the leader's
// login box when this server leads.
func (h *handlers) nextLoginLeader(w http.ResponseWriter, r *http.Request) (cluster.NextLogins, bool) {
	if h.deps.Service.EdgeStateRules().Domain == "" {
		writeEdgeStateError(w, http.StatusConflict, edgedns.ErrCodeNoRecordedDomain,
			"this cell has no edge domain recorded (SB_CLUSTER_EDGE_DOMAIN), so it holds no acme-dns login")
		return nil, false
	}
	c := h.deps.Service.Cluster()
	nl, ok := c.(cluster.NextLogins)
	if !ok {
		writeEdgeStateError(w, http.StatusConflict, edgedns.ErrCodeNoRecordedDomain, "this node holds no acme-dns login")
		return nil, false
	}
	if c.Leader() == c.SelfNodeID() {
		return nl, true
	}
	if r.Header.Get(nextLoginLeaderHeader) == "1" {
		w.Header().Set("Retry-After", "1")
		writeEdgeStateError(w, http.StatusServiceUnavailable, edgedns.ErrCodeNotLeader, "the leader changed while this call was forwarded; retry")
		return nil, false
	}
	h.forwardTemplateToLeader(w, r, c, nextLoginLeaderHeader)
	return nil, false
}

// enrollmentOnly refuses every caller but the enrollment credential
// itself, before a forward, so a refused call costs no hop; the leader
// checks again.
func enrollmentOnly(w http.ResponseWriter, r *http.Request) bool {
	a, ok := controlplane.AccessFromContext(r.Context())
	if ok && a.Principal.Kind == controlplane.PrincipalToken && a.Enrollment() {
		return true
	}
	writeEdgeStateError(w, http.StatusForbidden, edgedns.ErrCodeNotEnrollment,
		"only the data plane's operator, with its enrollment credential, reads or acks the acme-dns login")
	return false
}

// writeNextLoginError maps the leader's refusals.
func writeNextLoginError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, cluster.ErrNoNextLogin):
		writeEdgeStateError(w, http.StatusConflict, edgedns.ErrCodeNoNextLogin, "this cell holds no new acme-dns login; keep the one you have")
	case errors.Is(err, cluster.ErrOtherNextLogin):
		writeEdgeStateError(w, http.StatusConflict, edgedns.ErrCodeOtherLogin, "this cell holds another acme-dns login; nothing changed")
	case errors.Is(err, cluster.ErrNextLoginInGrace):
		writeEdgeStateError(w, http.StatusConflict, edgedns.ErrCodeInGrace, "the operator switched to this login less than a grace ago; withdraw it after grace_ends")
	default:
		writeEdgeStateStoreError(w, err)
	}
}

// decodeNextLogin decodes a body of at most maxNextLoginBody.
func decodeNextLogin(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxNextLoginBody)
	if err := apihttp.DecodeJSON(w, r, dst); err != nil {
		writeEdgeStateError(w, http.StatusBadRequest, edgedns.ErrCodeInvalidLogin, "invalid JSON body")
		return false
	}
	return true
}

// logNextLogin logs a change, by fulldomain only.
func (h *handlers) logNextLogin(r *http.Request, msg, fulldomain, ack string) {
	if h.deps.Logger != nil {
		h.deps.Logger.Info(msg, "fulldomain", fulldomain, "ack", ack, "caller", upgradeCaller(r))
	}
}

// putNextLogin takes the fleet manager's offer.
func (h *handlers) putNextLogin(w http.ResponseWriter, r *http.Request) {
	nl, ok := h.nextLoginLeader(w, r)
	if !ok {
		return
	}
	var req edgedns.NextLoginOffer
	if !decodeNextLogin(w, r, &req) {
		return
	}
	if err := edgedns.CheckLogin(req.Login); err != nil {
		writeEdgeStateError(w, http.StatusBadRequest, edgedns.ErrCodeInvalidLogin, err.Error())
		return
	}
	st, changed, err := nl.OfferNextLogin(req.Login)
	if err != nil {
		writeNextLoginError(w, err)
		return
	}
	if changed {
		h.logNextLogin(r, "new acme-dns login offered", st.FullDomain, st.Ack)
	}
	apihttp.WriteJSON(w, http.StatusOK, st)
}

// deleteNextLogin withdraws the login named by ?fulldomain=, and only it.
func (h *handlers) deleteNextLogin(w http.ResponseWriter, r *http.Request) {
	nl, ok := h.nextLoginLeader(w, r)
	if !ok {
		return
	}
	full := strings.TrimSpace(r.URL.Query().Get("fulldomain"))
	if err := edgedns.CheckAck(edgedns.NextLoginAck{FullDomain: full, State: edgedns.AckStored}); err != nil {
		writeEdgeStateError(w, http.StatusBadRequest, edgedns.ErrCodeInvalidLogin, "give ?fulldomain=, the login to withdraw: "+err.Error())
		return
	}
	st, changed, err := nl.WithdrawNextLogin(full)
	if err != nil {
		writeNextLoginError(w, err)
		return
	}
	if changed {
		h.logNextLogin(r, "new acme-dns login withdrawn", full, "")
	}
	apihttp.WriteJSON(w, http.StatusOK, st)
}

// getNextLoginStatus answers the held login's fulldomain and ack.
func (h *handlers) getNextLoginStatus(w http.ResponseWriter, r *http.Request) {
	nl, ok := h.nextLoginLeader(w, r)
	if !ok {
		return
	}
	st, err := nl.NextLoginStatus()
	if err != nil {
		writeNextLoginError(w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, st)
}

// getNextLogin answers the login to the data plane's operator.
func (h *handlers) getNextLogin(w http.ResponseWriter, r *http.Request) {
	if !enrollmentOnly(w, r) {
		return
	}
	nl, ok := h.nextLoginLeader(w, r)
	if !ok {
		return
	}
	out, err := nl.NextLogin()
	if err != nil {
		writeNextLoginError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	apihttp.WriteJSON(w, http.StatusOK, out)
}

// postNextLoginAck takes the operator's ack.
func (h *handlers) postNextLoginAck(w http.ResponseWriter, r *http.Request) {
	if !enrollmentOnly(w, r) {
		return
	}
	nl, ok := h.nextLoginLeader(w, r)
	if !ok {
		return
	}
	var req edgedns.NextLoginAck
	if !decodeNextLogin(w, r, &req) {
		return
	}
	if err := edgedns.CheckAck(req); err != nil {
		writeEdgeStateError(w, http.StatusBadRequest, edgedns.ErrCodeInvalidLogin, err.Error())
		return
	}
	st, changed, err := nl.AckNextLogin(req)
	if err != nil {
		writeNextLoginError(w, err)
		return
	}
	if changed {
		h.logNextLogin(r, "new acme-dns login acked", st.FullDomain, st.Ack)
	}
	apihttp.WriteJSON(w, http.StatusOK, st)
}
