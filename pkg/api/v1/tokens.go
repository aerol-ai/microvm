package v1

import (
	"context"
	"crypto/x509"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/internal/routetable"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Scoped API tokens (plans/identity-and-access.md §5.4). Not sandbox-scoped,
// so never owner-forwarded: in a cluster the service writes through Raft
// from whichever node took the request.
//
//	POST   /v1/tokens       token.write  201 {token once, id, …}; name taken → 409;
//	                                     on a remote cell a gateway makes it,
//	                                     and any other node there answers 409
//	                                     create_at_gateway
//	GET    /v1/tokens       token.read   200 {tokens: […]}, never a hash
//	GET    /v1/tokens/{id}  token.read   200 one token, never a hash; gone or
//	                                     expired → 404 not_found; a fleet
//	                                     ticket reads an enrollment token only
//	POST   /v1/tokens/renew enrollment   200 {token, id, …}: the caller's own
//	                                     successor, the same one on a retry
//	                                     while unused (api_token_renewal.go)
//	DELETE /v1/tokens/{id}  token.write  204, also when already gone; on a
//	                                     remote cell a gateway revokes it,
//	                                     and a worker there answers 409
//	                                     revoke_at_gateway

// createToken mints a token. The plaintext is in this response only. On a
// remote cell's gateway or worker the service takes it here: a gateway
// makes the token, and no node there sends a caller's call to the cell.
func (h *handlers) createToken(w http.ResponseWriter, r *http.Request) {
	if h.refuseNodeTokenWrite(w, r, "an API token create") || h.forwardTokenWrite(w, r) {
		return
	}
	var req models.CreateAPITokenRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if h.refuseTicketTokenCreate(w, r, req.Role) {
		return
	}
	created, err := h.deps.Service.CreateAPIToken(r.Context(), req)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	// The call's api record names the token it minted and what it can do,
	// never the secret (plans/identity-and-access.md §5.9).
	auditlog.NoteCreatedToken(r.Context(), created.ID, created.Role, created.Team)
	// The body holds a credential: never cache it anywhere on the way.
	w.Header().Set("Cache-Control", "no-store")
	apihttp.WriteJSON(w, http.StatusCreated, created)
}

func (h *handlers) listTokens(w http.ResponseWriter, r *http.Request) {
	list, err := h.deps.Service.ListAPITokens(r.Context())
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, list)
}

// getToken reads one token (#2309). A fleet ticket reads an enrollment
// token and no other: the edge took the ticket for the row's action, and
// the role is checked again here, apart from the row. A token gone or
// expired is a 404 before that, so a ticket learns no more of another
// token than that it is not readable.
func (h *handlers) getToken(w http.ResponseWriter, r *http.Request) {
	tok, err := h.deps.Service.GetAPIToken(r.Context(), r.PathValue("id"))
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	if access, _ := controlplane.AccessFromContext(r.Context()); access.Principal.Kind == controlplane.PrincipalFleetTicket &&
		(ticketAction(access) != routetable.EnrollmentCredentialStatusAction || tok.Role != string(controlplane.RoleEnrollment)) {
		if h.deps.Logger != nil {
			h.deps.Logger.Warn("refused a token read for a fleet ticket", "principal", access.Principal.ID, "action", ticketAction(access), "role", tok.Role)
		}
		apihttp.WriteErrorCode(w, http.StatusForbidden, models.ErrorCodeEnrollmentCredentialOnly,
			"a fleet ticket reads enrollment tokens only (action "+routetable.EnrollmentCredentialStatusAction+"); other tokens are the customer's admin's to read")
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, tok)
}

// renewToken answers the enrollment credential's own successor (#2300).
// Every other caller is refused here, before a worker's forward, so a
// refused call costs no hop; the server the forward reaches checks again.
// The bearer the call authenticated with goes to the service: the
// successor's secret is made from it, and the cell stores none.
func (h *handlers) renewToken(w http.ResponseWriter, r *http.Request) {
	if access, ok := controlplane.AccessFromContext(r.Context()); !ok || access.Principal.Kind != controlplane.PrincipalToken || !access.Enrollment() {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, service.ErrAPITokenRenewEnrollmentOnly)
		return
	}
	if h.forwardTokenWrite(w, r) {
		return
	}
	created, err := h.deps.Service.RenewAPIToken(r.Context(), apihttp.BearerToken(r))
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	auditlog.NoteCreatedToken(r.Context(), created.ID, created.Role, created.Team)
	// The body holds a credential: never cache it anywhere on the way.
	w.Header().Set("Cache-Control", "no-store")
	apihttp.WriteJSON(w, http.StatusOK, created)
}

// revokeToken deletes a token. A malformed id is a 400, so a mistyped id is
// never silently "revoked"; a well-formed one that is gone is a 204. On a
// remote cell's gateway or worker the service takes it here, as a create.
func (h *handlers) revokeToken(w http.ResponseWriter, r *http.Request) {
	if h.refuseNodeTokenWrite(w, r, "an API token revoke") || h.forwardTokenWrite(w, r) ||
		h.refuseTicketTokenRevoke(w, r, r.PathValue("id")) {
		return
	}
	if err := h.deps.Service.RevokeAPIToken(r.Context(), r.PathValue("id")); err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// A fleet ticket on the token routes (routetable.EnrollmentCredentialAction)
// makes or revokes the enrollment credential and nothing else. The edge took
// the ticket only for the route's own action; these checks run again here,
// apart from the row, so a change to the row alone cannot let a ticket make
// or remove any other token. Any other token could act for the customer's
// people, and the ticket's api record and Aerol's action log name the
// action, so they would say what did not happen. The ticket names the exact
// request, so a refusal is the fleet manager's mistake: the ticket is
// spent, and the fleet manager signs a new one.

// refuseTicketTokenCreate answers a ticket's create unless the ticket is
// for EnrollmentCredentialAction and the token's role is enrollment. It
// reports whether it answered.
func (h *handlers) refuseTicketTokenCreate(w http.ResponseWriter, r *http.Request, role string) bool {
	access, _ := controlplane.AccessFromContext(r.Context())
	if access.Principal.Kind != controlplane.PrincipalFleetTicket {
		return false
	}
	if ticketAction(access) == routetable.EnrollmentCredentialAction && strings.TrimSpace(role) == string(controlplane.RoleEnrollment) {
		return false
	}
	h.refuseTicketToken(w, access, "make", role)
	return true
}

// refuseTicketTokenRevoke answers a ticket's revoke unless the ticket is
// for EnrollmentCredentialRevokeAction and the token is an enrollment token
// or gone: a gone token is a 204 that removes nothing but its unused
// renewal chain, as for any caller (a successor keeps its token's role).
// The role comes from the token state of this server, the leader, which
// serves every ticket call. A token's role never changes, and the one id
// made again, a renewal's successor's, keeps its old token's role
// (identity.CheckRenewal). "Absent" lets the revoke through to a plain delete, so on
// a cluster it is read again after a Raft barrier: the leader's state can
// lag a committed create, as just after an election (the ticket term fence
// makes that unlikely, but does not rule it out). State this server cannot
// vouch for is a 503, never a guess. It reports whether it answered.
func (h *handlers) refuseTicketTokenRevoke(w http.ResponseWriter, r *http.Request, id string) bool {
	access, _ := controlplane.AccessFromContext(r.Context())
	if access.Principal.Kind != controlplane.PrincipalFleetTicket {
		return false
	}
	if ticketAction(access) != routetable.EnrollmentCredentialRevokeAction {
		h.refuseTicketToken(w, access, "revoke", "")
		return true
	}
	rec, found, fresh := h.deps.Service.APITokenLookup().LookupToken(strings.TrimSpace(id))
	switch {
	case !fresh:
		w.Header().Set("Retry-After", "5")
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: this server cannot read the token list yet, so it cannot tell what the token is; retry")
		return true
	case found && rec.Role != controlplane.RoleEnrollment:
		h.refuseTicketToken(w, access, "revoke", string(rec.Role))
		return true
	}
	if found || !h.deps.Service.ClusterEnabled() {
		// A single node's own token store applies a create before it
		// returns: its "absent" holds.
		return false
	}
	auth, ok := h.deps.Service.Cluster().(authoritativeTokenLookup)
	if !ok {
		writeTokenListUnconfirmed(w)
		return true
	}
	held, found, err := auth.LookupTokenAuthoritative(r.Context(), strings.TrimSpace(id))
	switch {
	case err != nil:
		writeTokenListUnconfirmed(w)
		return true
	case found && held.Role != controlplane.RoleEnrollment:
		h.refuseTicketToken(w, access, "revoke", string(held.Role))
		return true
	}
	return false
}

// authoritativeTokenLookup is Cluster.LookupTokenAuthoritative: a token read
// after a Raft barrier on the leader.
type authoritativeTokenLookup interface {
	LookupTokenAuthoritative(ctx context.Context, id string) (identity.TokenRecord, bool, error)
}

// writeTokenListUnconfirmed is the 503 for a token list this server could
// not confirm is current (no barrier, or one that did not complete).
func writeTokenListUnconfirmed(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "5")
	apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: this server could not confirm its token list is current, so it cannot tell what the token is; retry")
}

// ticketAction is the action a fleet ticket caller names, or "".
func ticketAction(a controlplane.Access) string {
	if a.FleetTicket == nil {
		return ""
	}
	return a.FleetTicket.Action
}

// refuseTicketToken writes a ticket's 403 on the token routes.
func (h *handlers) refuseTicketToken(w http.ResponseWriter, a controlplane.Access, what, role string) {
	if h.deps.Logger != nil {
		h.deps.Logger.Warn("refused a token "+what+" for a fleet ticket", "principal", a.Principal.ID, "action", ticketAction(a), "role", role)
	}
	apihttp.WriteError(w, http.StatusForbidden, "a fleet ticket makes and revokes enrollment tokens only (actions "+
		routetable.EnrollmentCredentialAction+" and "+routetable.EnrollmentCredentialRevokeAction+"); other tokens are the customer's admin's to "+what)
}

// tokenUncarryRequest is the body of POST /v1/cluster/tokens/uncarry: the
// token ids to lift from the carry, or all. The record is written for the
// current cell generation, but all lifts every carried token on each
// node, from this restore or an earlier one (review P3-6 on #2117).
type tokenUncarryRequest struct {
	IDs []string `json:"ids,omitempty"`
	All bool     `json:"all,omitempty"`
}

// tokenUncarryResponse is the cell's uncarry record after the call: every
// id lifted in this cell generation so far, or all.
type tokenUncarryResponse struct {
	GenerationID string   `json:"generation_id"`
	All          bool     `json:"all"`
	IDs          []string `json:"ids"`
}

// clusterUncarryTokens lifts tokens from the carry a restore left on every
// worker and gateway (service.UncarryAPITokens). A cluster admin route,
// not in the SDKs, like the other /v1/cluster admin routes: the CLI calls
// it (aerolvm token uncarry). Sent on to a server like any token write.
func (h *handlers) clusterUncarryTokens(w http.ResponseWriter, r *http.Request) {
	if h.refuseNodeTokenWrite(w, r, "a token uncarry") || h.forwardTokenWrite(w, r) {
		return
	}
	var req tokenUncarryRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	rec, err := h.deps.Service.UncarryAPITokens(r.Context(), req.IDs, req.All)
	if err != nil {
		apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		return
	}
	out := tokenUncarryResponse{GenerationID: rec.GenerationID, All: rec.All, IDs: rec.IDs}
	if out.IDs == nil {
		out.IDs = []string{}
	}
	apihttp.WriteJSON(w, http.StatusOK, out)
}

// tokenWritePeerChecker is the role binding for token writes
// (Cluster.IsTokenWritePeer): servers.
type tokenWritePeerChecker interface {
	IsTokenWritePeer(peerID string) bool
}

// refuseNodeTokenWrite answers a token write a node makes on its own behalf
// (a node principal: its certificate, or the PAT over mTLS) unless the node
// is a server: token writes come only from servers (defense in depth). A
// caller's own credential that a worker or gateway forwarded is that
// caller, not the node, and passes. It reports whether it answered.
func (h *handlers) refuseNodeTokenWrite(w http.ResponseWriter, r *http.Request, what string) bool {
	access, ok := controlplane.AccessFromContext(r.Context())
	if !ok || access.Principal.Kind != controlplane.PrincipalNode {
		return false
	}
	peer := strings.TrimPrefix(access.Principal.ID, "node:")
	if h.isTokenWritePeer(peer) {
		return false
	}
	if h.deps.Logger != nil {
		h.deps.Logger.Warn("cluster: refused a token write a node made for itself", "what", what, "peer", peer)
	}
	apihttp.WriteError(w, http.StatusForbidden, fmt.Sprintf("%s by node %q: a node's own identity cannot write tokens here, only a server's; send the call with an operator token or a user token", what, peer))
	return true
}

// forwardTokenWrite sends a caller's token create or revoke on to a server
// when this node does not write tokens (a worker or a gateway of a flat
// cluster), so a cluster whose API address reaches only those can still
// create and revoke them. Only with the caller's own credential: the
// server authenticates the caller itself, and a call that carries none is
// refused here, never sent as this node. A remote cell's nodes send no
// caller's call to the cell (SendsAPITokenWritesToServers). It reports
// whether it answered.
func (h *handlers) forwardTokenWrite(w http.ResponseWriter, r *http.Request) bool {
	if !h.deps.Service.SendsAPITokenWritesToServers() {
		return false
	}
	h.sendToServer(w, r, "token writes")
	return true
}

// clusterInternalAPITokenWrite applies a peer's token write on the leader,
// or forwards it one hop there. FSM verdicts travel in a 200 body so they
// survive the hops; anything else is a 503 the caller retries elsewhere.
// Only a server may send one (IsTokenWritePeer), or on a split cell a
// gateway its own signed creates and its revokes (tokenWriteRefusal); a
// gateway's revoke is marked here to remove only a signed record
// (cluster.APITokenWriteRequest SignedOnly), whatever the gateway sent.
// Every write
// is recorded here with the sending node and the record's created_by, a
// refused one at most once a minute per node (RecordInternalTokenWrite):
// the cluster.internal routes are otherwise never recorded (api_audit.go).
func (h *handlers) clusterInternalAPITokenWrite(w http.ResponseWriter, r *http.Request) {
	writer, ok := h.deps.Service.Cluster().(interface {
		WriteAPIToken(context.Context, cluster.APITokenWriteRequest) (cluster.APITokenWriteResponse, error)
	})
	if !ok || !servesTokenState(h) {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: node holds no placement state")
		return
	}
	var req cluster.APITokenWriteRequest
	if err := apihttp.DecodeJSON(w, r, &req); err != nil {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	peerID, leaf := internalPeer(r)
	if why := h.tokenWriteRefusal(peerID, leaf, req); why != "" {
		if h.deps.Logger != nil {
			h.deps.Logger.Warn("cluster: refused an API token write from a node that may not send it", "peer", peerID,
				"token_id", tokenWriteID(req), "created_by", req.Token.CreatedBy, "why", why)
		}
		h.deps.Service.RecordInternalTokenWrite(r.Context(), peerID, req, http.StatusForbidden, true)
		apihttp.WriteJSON(w, http.StatusOK, cluster.APITokenWriteOutcome(
			fmt.Errorf("%w: %s", cluster.ErrAPITokenWriterRefused, why)))
		return
	}
	if !h.isTokenWritePeer(peerID) {
		// Only a gateway gets here (tokenWriteRefusal). Its revoke is the
		// customer's own, named from the mTLS peer and never from the body,
		// so the token feed does not read it as the cell's
		// (cluster.tokenDeleteProposer). A server's value is kept: a
		// follower that forwards a gateway's revoke keeps the gateway.
		req.ProposedBy = ""
		if req.Delete {
			req.SignedOnly = true
			req.ProposedBy = cluster.NodeProposer(peerID)
		}
	}
	resp, err := writer.WriteAPIToken(r.Context(), req)
	if err != nil {
		if out := cluster.APITokenWriteOutcome(err); out.Code != "" {
			h.deps.Service.RecordInternalTokenWrite(r.Context(), peerID, req, http.StatusConflict, false)
			apihttp.WriteJSON(w, http.StatusOK, out)
			return
		}
		h.deps.Service.RecordInternalTokenWrite(r.Context(), peerID, req, http.StatusServiceUnavailable, false)
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: API token write failed: "+err.Error())
		return
	}
	h.deps.Service.RecordInternalTokenWrite(r.Context(), peerID, req, http.StatusOK, false)
	apihttp.WriteJSON(w, http.StatusOK, resp)
}

// tokenWriteRefusal says why the peer that sent req may not write it, or
// "" when it may. A server writes any token write. On a split cell
// (plans/managed-sandbox-plane.md Phase 4i) a gateway also writes the
// tokens it makes there, and nothing else:
//   - only on a cell that serves the link: a flat cluster's gateways make
//     no tokens;
//   - a revoke, which removes only a record with the customer's
//     signature (the caller marks it SignedOnly): the gateway lists the
//     token as revoked in its Secret first, and the cell's own tokens
//     are not the customer's to remove;
//   - a create only if it signed it: the data plane takes a token only
//     with the customer's signature, so an unsigned one from a gateway is
//     a mistake or a forgery;
//   - never one of the cell's own credentials: an enrollment token, or a
//     token named as the Kubernetes operator's, which the servers take on
//     routes that are Aerol's on a remote cell (pkg/api fleet_ticket.go
//     aerolOnly). The customer's gateway must not mint those.
//   - created_by bounded and printable, so it fails here rather than in
//     the apply: this build's Unicode tables (cluster.SafeToPrint), which
//     refuse all that the apply's fixed rule refuses, then the apply's
//     own check (cluster.CheckSignedCreatedBy) for the bound.
//   - never an uncarry, whatever else the write names: lifting a
//     restore's carry is the admin's call, made on a server
//     (/v1/cluster/tokens/uncarry), and the checks below are a create's
//     and a revoke's.
//   - never a token's first use or the enrollment credential's renewal:
//     the cell's servers write both for the tokens they check, and a
//     first use may revoke the cell's own credential.
//
// The gateway's role comes from its verified certificate and admitted
// record (cluster.PeerRole), never from the request. A worker gets
// nothing: it never makes tokens.
func (h *handlers) tokenWriteRefusal(peerID string, leaf *x509.Certificate, req cluster.APITokenWriteRequest) string {
	if h.isTokenWritePeer(peerID) {
		return ""
	}
	if cluster.PeerRole(h.deps.Service.Cluster(), peerID, leaf) != cluster.JoinRoleIngress {
		return fmt.Sprintf("node %q is not a server", peerID)
	}
	switch {
	case req.Uncarry != nil:
		return fmt.Sprintf("gateway %q: the token uncarry is a server's write", peerID)
	case req.FirstUse != nil || len(req.ReplaceHash) > 0 || req.Token.RenewedFrom != "":
		return fmt.Sprintf("gateway %q: a token's first use and a renewal are a server's write", peerID)
	case !h.servesLink():
		return fmt.Sprintf("gateway %q: only a cell that serves the link takes tokens from its gateways", peerID)
	case req.Delete:
		return ""
	case len(req.Token.Signed) == 0:
		return fmt.Sprintf("gateway %q: a gateway writes only token records it signed", peerID)
	case req.Token.Role == controlplane.RoleEnrollment:
		return fmt.Sprintf("gateway %q: enrollment tokens are made on the cell only", peerID)
	case identitywire.IsOperatorTokenName(req.Token.Name):
		return fmt.Sprintf("gateway %q: the %s* names are the cell's operator tokens", peerID, identitywire.OperatorTokenPrefix)
	}
	if !cluster.SafeToPrint(req.Token.CreatedBy) {
		return fmt.Sprintf("gateway %q: created_by is not printable text by this build's Unicode tables", peerID)
	}
	if err := cluster.CheckSignedCreatedBy(req.Token.CreatedBy); err != nil {
		return fmt.Sprintf("gateway %q: %v", peerID, err)
	}
	return ""
}

// isTokenWritePeer reports whether peerID is a node that writes any token
// write: a server (cluster.IsTokenWritePeer).
func (h *handlers) isTokenWritePeer(peerID string) bool {
	checker, ok := h.deps.Service.Cluster().(tokenWritePeerChecker)
	return ok && checker.IsTokenWritePeer(peerID)
}

// tokenWriteID is the token a write names: the record's for a create, the
// id for a revoke or a first use.
func tokenWriteID(req cluster.APITokenWriteRequest) string {
	switch {
	case req.Delete:
		return req.ID
	case req.FirstUse != nil:
		return req.FirstUse.ID
	}
	return req.Token.ID
}

// apiTokenFeed is what a Raft server serves its peers' token mirrors from.
type apiTokenFeed interface {
	APITokenChanges(since uint64) (identity.TokenChanges, bool)
	APITokenPage(after string, limit int) identity.TokenPage
}

// apiTokenPageLimiter is a server's bound on token page reads in flight
// (Cluster.BeginAPITokenPageRead).
type apiTokenPageLimiter interface {
	BeginAPITokenPageRead() (done func(), ok bool)
}

// apiTokenPageRetryAfter is the Retry-After on a page read refused at the
// bound: short, since the agent tries the next server first anyway.
const apiTokenPageRetryAfter = "2"

// servesTokenState reports whether this node holds the token FSM (a Raft
// server). A worker answering the feed would hand out its own empty view.
func servesTokenState(h *handlers) bool {
	_, ok := h.deps.Service.Cluster().(apiTokenFeed)
	return ok
}

// clusterInternalAPITokenChanges is a mirror's poll. A current cursor is a
// 304 with no body: one compare under a read lock, so 2,000 mirrors polling
// every 5 s cost the server tier next to nothing.
func (h *handlers) clusterInternalAPITokenChanges(w http.ResponseWriter, r *http.Request) {
	feed, ok := h.deps.Service.Cluster().(apiTokenFeed)
	if !ok {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: API token feed not served by this node")
		return
	}
	var since uint64
	if raw := strings.TrimSpace(r.URL.Query().Get("since")); raw != "" {
		v, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			apihttp.WriteError(w, http.StatusBadRequest, "since must be an unsigned integer")
			return
		}
		since = v
	}
	resp, changed := feed.APITokenChanges(since)
	if !changed {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, resp)
}

// clusterInternalAPITokenPage is one page of a mirror's page walk.
func (h *handlers) clusterInternalAPITokenPage(w http.ResponseWriter, r *http.Request) {
	feed, ok := h.deps.Service.Cluster().(apiTokenFeed)
	if !ok {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: API token feed not served by this node")
		return
	}
	q := r.URL.Query()
	limit := 0
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 {
			apihttp.WriteError(w, http.StatusBadRequest, "limit must be a non-negative integer")
			return
		}
		limit = v
	}
	// The slot is held through the encode: that is the cost it bounds.
	if lim, ok := feed.(apiTokenPageLimiter); ok {
		done, ok := lim.BeginAPITokenPageRead()
		if !ok {
			w.Header().Set("Retry-After", apiTokenPageRetryAfter)
			apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: this server is serving too many token page reads; try again")
			return
		}
		defer done()
	}
	apihttp.WriteJSON(w, http.StatusOK, feed.APITokenPage(strings.TrimSpace(q.Get("after")), limit))
}
