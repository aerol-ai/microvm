package v1

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/routetable"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/api/clusterroute"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// What the enrollment credential may call (plans/managed-sandbox-plane.md
// Phase 5 item 3; controlplane.RoleEnrollment). A remote cell's operator,
// in the customer's cluster, holds it. It holds no permission of its own;
// these routes grant it by name in routes.go (Deps.enroll), and every other
// route refuses it:
//
//	GET    /v1/whoami                               who it is
//	GET    /v1/cluster/members                      the members, every pass
//	GET    /v1/cluster/upgrade                      the rollout (the desired version)
//	GET    /v1/cluster/sub-ca-renewal               the orchestrator sub-CA's renewal
//	POST   /v1/cluster/sub-ca-renewal/certificate   the certificate the customer's root signed for it
//	POST   /v1/cluster/upgrade/operator             its own release (internal/cluster operator_skew.go)
//	POST   /v1/cluster/edge-state                   the edge state, its only caller (edge_state.go)
//	GET    /v1/cluster/edge-acme-dns/next-login     a new acme-dns login for its edge, it only (next_login.go)
//	POST   /v1/cluster/edge-acme-dns/next-login/ack "
//	POST   /v1/cluster/join-tokens                  worker and gateway tokens only
//	POST   /v1/tokens/renew                         its own successor, nothing else (tokens.go renewToken)
//	GET    /v1/cluster/nodes/{id}                   any node but a server (enrollOwnNode), no sandbox IDs
//	GET    /v1/cluster/nodes/{id}/audit-export      "
//	GET    /v1/cluster/nodes/{id}/upgrade-prepare   "
//	POST   /v1/cluster/nodes/{id}/cordon            a known gateway or worker (enrollOwnNodeWrite)
//	POST   /v1/cluster/nodes/{id}/evacuate          "
//	POST   /v1/cluster/nodes/{id}/gone              "
//	DELETE /v1/cluster/nodes/{id}                   "
//	POST   /v1/cluster/nodes/{id}/upgrade-prepare   "
//
// Never a rollout start, stop, resume, finalize or rollback, never a
// placement or a sandbox, never a token but its own successor, a server
// join token or the cell's secrets, and never a server node
// (cluster.EnrollmentNodeChecker).
//
// What a leaked one can do: take the customer's own gateways and workers
// out of service (cordon, evacuate, mark as gone, delete). Evacuate moves
// or stops a node's sandboxes; gone and delete let failover move or stop
// them. It can also report a false operator release: a newer one lets a
// data-plane rollout past the operator skew line, an older one holds
// data-plane rollouts until the real operator reports again (it does when
// the rollout read shows another version). Servers-only rollouts never
// wait on it. It can report a false edge state: for an Aerol name, Aerol
// then points the customer's domain at the addresses it names, which the
// cell holds to public ones outside Aerol's own (pkg/edgedns report.go).
// It can read a new acme-dns login while Aerol offers one (next_login.go):
// a login that answers the DNS challenge for the data plane's own Aerol
// name, which the first one, kept beside this credential in a Secret of
// the same namespace, already does. A false ack can at most have Aerol
// point that name at the new login before the real operator holds it:
// the certificate then stops renewing until a person acts, a stop like
// the node actions above.
// That reach is one customer's data plane only, because each
// customer has a control cell of their own (plans/managed-sandbox-plane.md
// D2); the grants check no owner.
//
// Its renewal (internal/service api_token_renewal.go) adds no reach: the
// successor has the same role and team and no longer a life, and a leaked
// credential that renews itself holds what it held, for as long as the
// fleet manager or an admin lets it.
//
// The sub-CA renewal (internal/cluster subca_renewal.go) adds no reach: a
// certificate is taken only when it is on the key the cell already uses,
// chains to the cell's root and is no wider than the one it replaces, so a
// leaked credential can at most hand in a certificate the customer's root
// signed anyway. Only the cell's own operator opens or closes a renewal.

// enrollAny grants the enrollment credential every request on the route.
func enrollAny(*http.Request, controlplane.Access) apihttp.EnrollmentVerdict {
	return apihttp.EnrollmentAllowed
}

// enrollJoinTokenRoles are the join tokens the enrollment credential may
// make: the roles of the nodes a remote cell's operator runs.
var enrollJoinTokenRoles = map[string]bool{cluster.JoinRoleWorker: true, cluster.JoinRoleIngress: true}

// enrollJoinToken grants a join token for a worker or a gateway, never for
// a server: a server join hands out the control ring, the CA key and a Raft
// seat. It reads the role the way CreateJoinToken does (trimmed, lower
// case, empty is worker) from the body it puts back for the handler. A body
// it cannot read is refused.
func enrollJoinToken(r *http.Request, _ controlplane.Access) apihttp.EnrollmentVerdict {
	if r.Body == nil {
		return apihttp.EnrollmentRefused
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, apihttp.MaxJSONBodyBytes+1))
	_ = r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(body))
	if err != nil || int64(len(body)) > apihttp.MaxJSONBodyBytes {
		return apihttp.EnrollmentRefused
	}
	var req cluster.JoinTokenCreateRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return apihttp.EnrollmentRefused
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	if role == "" {
		role = cluster.JoinRoleWorker
	}
	return apihttp.EnrollIf(enrollJoinTokenRoles[role])
}

// enrollNodeIDMaxBytes caps the {id} an enrollment grant looks up: a DNS
// name's limit, which a Kubernetes pod name and a node on the link
// (validLinkToken) keep to. No node of the cell has a longer one.
const enrollNodeIDMaxBytes = 253

// enrollNodeChecker is the node grants' view of the cell, or false on a
// node that cannot tell a server from a worker (a worker, a gateway, a
// single node): the grants then refuse. The operator calls the cell's
// API, which a server answers.
func (h *handlers) enrollNodeChecker(r *http.Request) (string, cluster.EnrollmentNodeChecker, bool) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" || len(id) > enrollNodeIDMaxBytes || h.deps.Service == nil {
		return "", nil, false
	}
	checker, ok := h.deps.Service.Cluster().(cluster.EnrollmentNodeChecker)
	return id, checker, ok
}

// enrollOwnNode grants a node read for any node that this server knows is
// not one of the cell's servers. A node that has not joined yet passes, so
// the read answers 404 as it does for anyone: the operator reads that as
// "still joining".
func (h *handlers) enrollOwnNode(r *http.Request, _ controlplane.Access) apihttp.EnrollmentVerdict {
	id, checker, ok := h.enrollNodeChecker(r)
	return apihttp.EnrollIf(ok && !checker.NodeMayBeServer(id))
}

// enrollOwnNodeWrite grants a node write (cordon, evacuate, gone, delete,
// upgrade-prepare) only for one of the cell's own gateways and workers: a
// node the cell knows by that role and never as a server. A server is
// refused. Any other ID (made up, or a server's that has not joined yet)
// is not found, so nothing is written for it; the operator reads a 404 on
// a node as "not there" and goes on. So a server that has restarted and
// not yet applied the log, which may not know a node that exists, answers
// 503 instead (cluster.ErrNotCaughtUp, as deleteNodeLocal does): taken as
// done, a delete's 404 would leave the node admitted and its cert good.
// A caught-up follower can still trail the leader, so it asks the leader
// before it answers 404 (enrollNodeFromLeader).
func (h *handlers) enrollOwnNodeWrite(r *http.Request, _ controlplane.Access) apihttp.EnrollmentVerdict {
	id, checker, ok := h.enrollNodeChecker(r)
	switch {
	case !ok || checker.NodeMayBeServer(id):
		return apihttp.EnrollmentRefused
	case checker.NodeIsWorkerOrGateway(id):
		return apihttp.EnrollmentAllowed
	case !cluster.CaughtUp(h.deps.Service.Cluster()):
		return apihttp.EnrollmentNotCaughtUp
	}
	return enrollNodeFromLeader(r, checker, id)
}

// enrollNodeFromLeader answers a node write for an ID this server does not
// know, from the raft leader's copy (cluster.LeaderEnrollmentNode): a
// follower's copy can trail the leader's, and a 404 is taken as "already
// gone" (round-3 review of #1965). The leader answers from its own copy
// with no call. A leader on an older build, without the read, leaves this
// server's own 404, as before; a leader that cannot be asked is a 503.
func enrollNodeFromLeader(r *http.Request, checker cluster.EnrollmentNodeChecker, id string) apihttp.EnrollmentVerdict {
	asker, ok := checker.(cluster.EnrollmentLeaderChecker)
	if !ok {
		return apihttp.EnrollmentNotFound
	}
	view, err := asker.LeaderEnrollmentNode(r.Context(), id)
	switch {
	case errors.Is(err, cluster.ErrLeaderLacksEnrollmentRead):
		return apihttp.EnrollmentNotFound
	case err != nil:
		return apihttp.EnrollmentLeaderUnknown
	case view.MayBeServer:
		return apihttp.EnrollmentRefused
	case view.WorkerOrGateway:
		return apihttp.EnrollmentAllowed
	}
	return apihttp.EnrollmentNotFound
}

// clusterInternalEnrollmentNode is the leader's side of
// enrollNodeFromLeader: this server's own answer for one node, only while
// it is the leader. A follower answers 503 and the asker gets a 503 too;
// the read never answers 404, which the asker takes for an older leader.
func (h *handlers) clusterInternalEnrollmentNode(w http.ResponseWriter, r *http.Request) {
	c := h.deps.Service.Cluster()
	checker, ok := c.(cluster.EnrollmentNodeChecker)
	if !ok {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not a cluster server")
		return
	}
	if leader := c.Leader(); leader == "" || leader != c.SelfNodeID() {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not leader")
		return
	}
	if refuseUnreadyLeaderRead(w, r, c) {
		return
	}
	// A leader still catching up after a restart may not hold the node yet,
	// and its "unknown" would reach the operator as a 404, which it takes
	// as done. The asker reads this 503 as "could not check" and answers
	// 503 too, as the placement leader read does (writeInternalNoPlacement).
	if !cluster.CaughtUp(c) {
		clusterroute.WriteNotCaughtUp(w, apihttp.WriteError)
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" || len(id) > enrollNodeIDMaxBytes {
		apihttp.WriteError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	apihttp.WriteJSON(w, http.StatusOK, cluster.EnrollmentNodeView{
		MayBeServer: checker.NodeMayBeServer(id), WorkerOrGateway: checker.NodeIsWorkerOrGateway(id)})
}

// refuseServerJoinTokenCaller is the second wall on a server join token,
// after the route table: the enrollment credential never gets one, and on
// an orchestrator node no call that came over the link does, whatever
// credential it carries. A link call comes from the customer's network:
// their gateways, their workers, and their own users' calls those
// forward. A server token for any of them would put the customer's
// machine in the cell's Raft. On a node that takes links, a direct call
// gets one only with Aerol's own fleet credentials (linkCellServerTokenCaller).
// It reports whether it answered.
func (h *handlers) refuseServerJoinTokenCaller(w http.ResponseWriter, r *http.Request) bool {
	access, _ := controlplane.AccessFromContext(r.Context())
	var why string
	switch {
	case access.Enrollment():
		why = "the enrollment credential makes worker and gateway join tokens only"
	case cluster.ArrivedOverLink(r):
		why = "a call that came over the link never gets a server join token"
	case h.servesLink() && !linkCellServerTokenCaller(access):
		why = "this cell takes links, so a server join token needs the admin token, a server's certificate, the operator's own token or a fleet ticket"
	default:
		return false
	}
	if h.deps.Logger != nil {
		h.deps.Logger.Warn("cluster: refused a server join token", "principal", access.Principal.ID, "why", why)
	}
	apihttp.WriteError(w, http.StatusForbidden, "cluster: "+why+"; make server join tokens on the cell itself with the admin token")
	return true
}

// servesLink reports whether this node takes links from remote gateways:
// a cell whose gateways and workers run on a customer's network.
func (h *handlers) servesLink() bool {
	if h.deps.Service == nil {
		return false
	}
	cell, ok := h.deps.Service.Cluster().(cluster.LinkCell)
	return ok && cell.ServesLink()
}

// linkCellServerTokenCaller is who may make a server join token on a cell
// that takes links: Aerol's own fleet credentials. That is the admin
// token (PAT), a server's certificate (refuseNonServerNode checks it
// again), the Kubernetes operator's own API token, which mints server
// pods' tokens (identitywire.OperatorTokenPrefix names it), and a fleet
// ticket for a server join token. Only the PAT or an operator token may
// make a token with the operator's name (service.mayCreateOperatorToken),
// there is no rename, and only a server takes it (pkg/api
// operatorTokenPlace). A ticket is signed by Aerol's region key for this
// exact request, and the edge took it on this route only for
// routetable.ServerJoinTokenAction; the action is checked here again, so
// a change to the row alone cannot hand a server token to a ticket for
// something else. Any other API token for team * is refused: every admin
// may make one (token.write), so a refused sign-in would be one call away
// from a token that passes. Every sign-in (SSO, an IdP), a Kubernetes user
// and the managed provider are refused: each may stand for a customer's
// person, and a server token puts a machine in the cell's Raft. A kind
// added later is refused until it is named here.
func linkCellServerTokenCaller(a controlplane.Access) bool {
	switch a.Principal.Kind {
	case controlplane.PrincipalOperator:
		return true
	case controlplane.PrincipalNode:
		return a.NodeRole == controlplane.NodeRoleServer
	case controlplane.PrincipalToken:
		return a.Fleet && identitywire.IsOperatorTokenName(a.Principal.Name)
	case controlplane.PrincipalFleetTicket:
		return a.FleetTicket != nil && a.FleetTicket.Action == routetable.ServerJoinTokenAction
	}
	return false
}

// refuseTicketJoinTokenRole: a fleet ticket on the join-token route makes
// a server join token and nothing else. Its action says "server join
// token", and the audit record and Aerol's action log name that action, so
// a ticket for a worker or gateway token would make them say what did not
// happen. The ticket names the exact body, so this is a fleet manager's
// mistake; the ticket is spent and the fleet manager signs a new one. It
// reports whether it answered.
func (h *handlers) refuseTicketJoinTokenRole(w http.ResponseWriter, r *http.Request, role string) bool {
	access, _ := controlplane.AccessFromContext(r.Context())
	if access.Principal.Kind != controlplane.PrincipalFleetTicket || strings.EqualFold(strings.TrimSpace(role), cluster.JoinRoleServer) {
		return false
	}
	if h.deps.Logger != nil {
		h.deps.Logger.Warn("cluster: refused a join token for a fleet ticket", "principal", access.Principal.ID, "role", role)
	}
	apihttp.WriteError(w, http.StatusForbidden, "cluster: a fleet ticket makes a server join token only (action "+routetable.ServerJoinTokenAction+"); worker and gateway join tokens are made with the cell's own credentials")
	return true
}
