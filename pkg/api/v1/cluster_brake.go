package v1

import (
	"errors"
	"net/http"
	"strings"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// The mass-death brake's admin routes (internal/cluster/brake.go):
//
//	GET  /v1/cluster/brake          the leader's view: held, why, which nodes
//	POST /v1/cluster/brake/release  {"reason": "...", "expect": [...]}: let
//	                                the held moves go for one window (ER3,
//	                                D23)
//
// Both are fleet.admin and refuse node certificates (op in routes.go). A
// release moves sandboxes off nodes the cluster cannot confirm dead, so it
// takes a named person: the customer's admin, with an API token (avm_),
// single sign-on, Kubernetes or the managed control plane, or Aerol's
// fleet manager, with a fleet ticket for cluster.brake-release (D23). Never a node, a server, a background loop, a sandbox credential,
// or the shared operator token, which names no one (namedPerson).
// The leader acts; any other server forwards the call to it once, and the
// forwarded call keeps its caller.

const clusterBrakeLeaderHeader = "X-Cluster-Brake-Leader"

// clusterBrakeReleaseRequest is the release's body. The reason is required:
// it goes in the action log and the audit record.
//
// Expect is optional: the node IDs the caller saw held (GET's held_nodes).
// When it is there, the leader releases only if the brake holds exactly
// those, and answers 409 with the nodes held now otherwise (#2012). A
// fleet ticket binds the body by its hash, so a signed release frees what
// its signer saw. Without it, a release frees what is held when it lands.
type clusterBrakeReleaseRequest struct {
	Reason string   `json:"reason"`
	Expect []string `json:"expect,omitempty"`
}

func (h *handlers) clusterBrake(w http.ResponseWriter, r *http.Request) {
	h.onBrakeLeader(w, r, func(ctrl cluster.BrakeController) {
		apihttp.WriteJSON(w, http.StatusOK, ctrl.BrakeStatus())
	})
}

func (h *handlers) clusterBrakeRelease(w http.ResponseWriter, r *http.Request) {
	h.onBrakeLeader(w, r, func(ctrl cluster.BrakeController) {
		var req clusterBrakeReleaseRequest
		if err := apihttp.DecodeJSON(w, r, &req); err != nil {
			apihttp.WriteError(w, http.StatusBadRequest, "invalid JSON body: want {\"reason\": \"...\"}")
			return
		}
		by, ok := namedPerson(r)
		if !ok {
			apihttp.WriteError(w, http.StatusForbidden, "a brake release needs a named person: use an API token (avm_), single sign-on or a fleet ticket, not the operator token or a node's certificate")
			return
		}
		st, err := ctrl.ReleaseBrake(r.Context(), by, req.Reason, req.Expect)
		switch {
		case errors.Is(err, cluster.ErrBrakeReasonRequired), errors.Is(err, cluster.ErrBrakeActorRequired):
			apihttp.WriteError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, cluster.ErrBrakeNotHeld), errors.Is(err, cluster.ErrBrakeHoldChanged), errors.Is(err, cluster.ErrClusterVersion):
			apihttp.WriteError(w, http.StatusConflict, err.Error())
		case err != nil:
			// A lost lead (ErrNotLeader) is a 503 with Retry-After here.
			apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		default:
			apihttp.WriteJSON(w, http.StatusOK, st)
		}
	})
}

// namedPerson is the person behind an admin change (a brake release, a
// create-control change): their credential's kind and ID, and their name,
// which the audit record keeps as its structured caller. It refuses the
// call unless the credential names one person.
func namedPerson(r *http.Request) (cluster.BrakeActor, bool) {
	access, ok := controlplane.AccessFromContext(r.Context())
	if !ok {
		return cluster.BrakeActor{}, false
	}
	p := access.Principal
	switch p.Kind {
	case controlplane.PrincipalToken, controlplane.PrincipalOIDC, controlplane.PrincipalKubernetes, controlplane.PrincipalControlPlane,
		// The fleet manager (D23): a ticket for cluster.brake-release names
		// one person at Aerol, and its id is the ticket's.
		controlplane.PrincipalFleetTicket:
	default:
		return cluster.BrakeActor{}, false
	}
	id := strings.TrimSpace(p.ID)
	if id == "" {
		return cluster.BrakeActor{}, false
	}
	// Names come from outside (token names, claims); the record is
	// evidence, so control characters never reach it.
	by := cluster.BrakeActor{Kind: string(p.Kind), ID: id, Name: controlplane.SanitizeDisplayName(p.Name), Via: access.Via}
	switch p.Kind {
	case controlplane.PrincipalToken, controlplane.PrincipalOIDC:
		// Only a team-bound credential names a team, as callerFromAccess
		// (internal/service/audit_caller.go) keeps it.
		by.Team = access.Team()
	}
	return by, true
}

// onBrakeLeader runs serve on the leader, and forwards the call to it from
// any other server.
func (h *handlers) onBrakeLeader(w http.ResponseWriter, r *http.Request, serve func(cluster.BrakeController)) {
	onClusterLeader(h, w, r, clusterBrakeLeaderHeader, serve)
}

// onClusterLeader runs serve on the leader with its controller T (a
// server's Cluster), and forwards the call to it from any other server,
// once: routedHeader marks a forwarded call. The body is read only on the
// leader, so a forwarded call carries it whole.
func onClusterLeader[T any](h *handlers, w http.ResponseWriter, r *http.Request, routedHeader string, serve func(T)) {
	if h.deps.Service == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	c := h.deps.Service.Cluster()
	if c == nil {
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: not enabled on this node")
		return
	}
	if ctrl, isServer := any(c).(T); isServer && c.Leader() == c.SelfNodeID() {
		serve(ctrl)
		return
	}
	if r.Header.Get(routedHeader) == "1" {
		w.Header().Set("Retry-After", "1")
		apihttp.WriteError(w, http.StatusServiceUnavailable, "the leader changed while this call was forwarded; retry")
		return
	}
	if !h.forwardTemplateToLeader(w, r, c, routedHeader) {
		// This node names itself the leader but keeps no Raft state: a
		// single node, which has no brake and no create control.
		apihttp.WriteError(w, http.StatusServiceUnavailable, "cluster: this node is not a cluster server")
	}
}
