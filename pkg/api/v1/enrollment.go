package v1

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/controlplane"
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
//	POST   /v1/cluster/join-tokens                  worker and gateway tokens only
//	GET    /v1/cluster/nodes/{id}                   its own nodes only (enrollOwnNode)
//	DELETE /v1/cluster/nodes/{id}                   "
//	POST   /v1/cluster/nodes/{id}/cordon            "
//	POST   /v1/cluster/nodes/{id}/evacuate          "
//	POST   /v1/cluster/nodes/{id}/gone              "
//	GET    /v1/cluster/nodes/{id}/audit-export      "
//	POST   /v1/cluster/nodes/{id}/upgrade-prepare   "
//	GET    /v1/cluster/nodes/{id}/upgrade-prepare   "
//
// Never a rollout start, stop, resume, finalize or rollback, never a
// placement or a sandbox, never a token, a server join token or the cell's
// secrets. Its own nodes are the cell's gateways and workers: any node that
// is not, and may not be, one of the cell's servers
// (cluster.ServerNodeChecker).
//
// The sub-CA renewal (the cell sends a new CSR to the customer's operator
// 60 days before its sub-CA expires) is the enrollment service's other half
// in Phase 5 item 3 and has no route yet. When it lands, its route takes
// enrollAny here, like the rollout read.

// enrollAny grants the enrollment credential every request on the route.
func enrollAny(*http.Request, controlplane.Access) bool { return true }

// enrollJoinTokenRoles are the join tokens the enrollment credential may
// make: the roles of the nodes a remote cell's operator runs.
var enrollJoinTokenRoles = map[string]bool{cluster.JoinRoleWorker: true, cluster.JoinRoleIngress: true}

// enrollJoinToken grants a join token for a worker or a gateway, never for
// a server: a server join hands out the control ring, the CA key and a Raft
// seat. It reads the role the way CreateJoinToken does (trimmed, lower
// case, empty is worker) from the body it puts back for the handler. A body
// it cannot read is refused.
func enrollJoinToken(r *http.Request, _ controlplane.Access) bool {
	if r.Body == nil {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, apihttp.MaxJSONBodyBytes+1))
	_ = r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(body))
	if err != nil || int64(len(body)) > apihttp.MaxJSONBodyBytes {
		return false
	}
	var req cluster.JoinTokenCreateRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return false
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	if role == "" {
		role = cluster.JoinRoleWorker
	}
	return enrollJoinTokenRoles[role]
}

// enrollOwnNode grants a node route only for one of the cell's own gateways
// and workers: a node that this node, holding the Raft view, knows is not a
// server. A worker or gateway cannot tell, so it refuses; the operator
// calls the cell's API, which a server answers.
func (h *handlers) enrollOwnNode(r *http.Request, _ controlplane.Access) bool {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" || h.deps.Service == nil {
		return false
	}
	checker, ok := h.deps.Service.Cluster().(cluster.ServerNodeChecker)
	return ok && !checker.NodeMayBeServer(id)
}

// refuseServerJoinTokenCaller is the second wall on a server join token,
// after the route table: the enrollment credential never gets one, and on
// an orchestrator node no call that came over the link does, whatever
// credential it carries. A link call comes from the customer's network:
// their gateways, their workers, and their own users' calls those
// forward. A server token for any of them would put the customer's
// machine in the cell's Raft. It reports whether it answered.
func (h *handlers) refuseServerJoinTokenCaller(w http.ResponseWriter, r *http.Request) bool {
	access, _ := controlplane.AccessFromContext(r.Context())
	var why string
	switch {
	case access.Enrollment():
		why = "the enrollment credential makes worker and gateway join tokens only"
	case cluster.ArrivedOverLink(r):
		why = "a call that came over the link never gets a server join token"
	default:
		return false
	}
	if h.deps.Logger != nil {
		h.deps.Logger.Warn("cluster: refused a server join token", "principal", access.Principal.ID, "why", why)
	}
	apihttp.WriteError(w, http.StatusForbidden, "cluster: "+why+"; make server join tokens on the cell itself with a fleet admin credential")
	return true
}
