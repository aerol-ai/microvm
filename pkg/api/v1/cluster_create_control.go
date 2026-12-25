package v1

import (
	"errors"
	"net/http"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
)

// The create control's admin routes (internal/cluster/fsm_create_control.go):
//
//	GET /v1/cluster/create-control  the record: version, pause, cut-off grant
//	PUT /v1/cluster/create-control  {"version": N, "paused": true,
//	                                "pause_reason": "...", "grant": {...}}:
//	                                a whole new state, compare-and-set on N
//
// Both refuse node certificates (op in routes.go). A PUT takes a named
// person (namedPerson), as a brake release does: on a remote cell that is
// Aerol's fleet manager with a ticket for cluster.create-control (the
// route-table row is aerol), anywhere else the customer's admin. The
// leader acts; any other server forwards the call to it once, and the
// forwarded call keeps its caller.

const clusterCreateControlLeaderHeader = "X-Cluster-Create-Control-Leader"

func (h *handlers) clusterCreateControl(w http.ResponseWriter, r *http.Request) {
	onClusterLeader(h, w, r, clusterCreateControlLeaderHeader, func(ctrl cluster.CreateControlController) {
		apihttp.WriteJSON(w, http.StatusOK, ctrl.CreateControlStatus())
	})
}

func (h *handlers) clusterPutCreateControl(w http.ResponseWriter, r *http.Request) {
	onClusterLeader(h, w, r, clusterCreateControlLeaderHeader, func(ctrl cluster.CreateControlController) {
		var req cluster.CreateControlChange
		if err := apihttp.DecodeJSON(w, r, &req); err != nil {
			apihttp.WriteError(w, http.StatusBadRequest, `invalid JSON body: want {"version": N, "paused": bool, "pause_reason": "...", "grant": {...}}`)
			return
		}
		// The person and the time in the body are ignored: SetCreateControl
		// stamps them from the credential and the leader's clock.
		by, ok := namedPerson(r)
		if !ok {
			apihttp.WriteError(w, http.StatusForbidden, "a create control change needs a named person: use an API token (avm_), single sign-on or a fleet ticket, not the operator token or a node's certificate")
			return
		}
		st, err := ctrl.SetCreateControl(r.Context(), by, req)
		switch {
		case errors.Is(err, cluster.ErrCreateControlInvalid), errors.Is(err, cluster.ErrCreateControlActorRequired):
			apihttp.WriteError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, cluster.ErrCreateControlVersion):
			// The current record, so the caller can read it and decide again.
			apihttp.WriteJSON(w, http.StatusConflict, createControlConflict{Error: err.Error(), Code: createControlVersionConflictCode, Current: st})
		case errors.Is(err, cluster.ErrCreateControlNoLink), errors.Is(err, cluster.ErrClusterVersion):
			apihttp.WriteError(w, http.StatusConflict, err.Error())
		case err != nil:
			// A lost lead (ErrNotLeader) is a 503 with Retry-After here.
			apihttp.WriteStoreAwareError(h.deps.Logger, w, err)
		default:
			apihttp.WriteJSON(w, http.StatusOK, st)
		}
	})
}

// createControlVersionConflictCode is a stale version's error code.
const createControlVersionConflictCode = "create_control_version_conflict"

// createControlConflict is a 409 for a stale version: the error, its code
// and the record as it stands.
type createControlConflict struct {
	Error   string                      `json:"error"`
	Code    string                      `json:"code"`
	Current cluster.CreateControlStatus `json:"current"`
}
