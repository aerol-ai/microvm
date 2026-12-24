package clusterroute

import (
	"net/http"
	"strings"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// A sandbox left on a node an operator deleted (internal/cluster
// abandoned_placement.go). Its placement either still names the node (the
// moment between the node's deny record and the leader handing its
// sandboxes off) or was orphaned from it. Either way no node runs it, and
// the deleted node is refused as a peer and drops out of gossip, so a
// forward to it can only fail: with no InternalURL the mTLS rule refuses it
// (503), which is what every DELETE of such a sandbox used to answer.
//
// So the router never forwards there. A DELETE is run by a server, which
// deletes the placement (service.deleteAbandonedPlacement), or in remote
// mode by the gateway it reached, whose servers are the cell and take no
// user's call: its service checks the caller and sends the delete to the
// cell as the gateway's own (cluster.AbandonedDeleter, route-wall review
// round 3 N2). A worker in remote mode answers 421: it runs tenant code,
// so the cell takes that delete from gateways only (round 4 R4-1), and the
// caller asks a gateway. Any other call for a sandbox still named on the deleted
// node answers 503 with Retry-After until the hand-off lands, and is then
// routed by what it finds.

// serverForwarder is cluster.Agent's call to the server tier, with the
// caller's own credential.
type serverForwarder interface {
	ForwardToServer(http.ResponseWriter, *http.Request)
}

// remoteNode is cluster.Agent's remote mode.
type remoteNode interface {
	OrchestratorRemote() bool
}

// abandonedCallAGateway is a remote worker's answer to a DELETE of a
// sandbox left on a deleted node.
const abandonedCallAGateway = "cluster: a worker does not delete a sandbox left on a deleted node; call a gateway"

// destroyAbandoned serves a DELETE of a sandbox left on a deleted node: on a
// server, or a gateway in remote mode, the local handler, whose service
// checks the caller and deletes the placement; on a worker in remote mode,
// 421; on a flat cluster's worker or gateway, which may not write another
// node's placement, a server. It returns false and leaves the answer to the
// caller when the sandbox is not left on a deleted node after all (an
// orphan of a node that only died keeps its 410), or when no server can
// take the call.
func destroyAbandoned(c cluster.Client, id string, w http.ResponseWriter, r *http.Request, write ErrorWriter, serveLocal func(string)) bool {
	p, ok := c.PlacementOf(id)
	if !ok || !cluster.PlacementAbandoned(c, p) {
		return false
	}
	if _, deletes := cluster.AbandonedDeleter(c); deletes {
		serveLocal(id)
		return true
	}
	if rn, ok := c.(remoteNode); ok && rn.OrchestratorRemote() {
		// Not to the server tier: that is the cell, which takes no user's
		// call (it would answer 501, as if only the orchestrator could).
		write(w, http.StatusMisdirectedRequest, abandonedCallAGateway)
		return true
	}
	// A forwarded call is already a hop from another node: a second hop
	// would only bounce. A call with no credential of its own would reach
	// the server as this node, which may not delete sandboxes.
	fw, ok := c.(serverForwarder)
	if !ok || r.Header.Get(cluster.HeaderForwarded) == "1" || !(hasBearer(r) || kubernetesCaller(r)) {
		return false
	}
	fw.ForwardToServer(w, r)
	return true
}

// hasBearer reports whether r carries a bearer credential of its own.
func hasBearer(r *http.Request) bool {
	scheme, cred, _ := strings.Cut(strings.TrimSpace(r.Header.Get("Authorization")), " ")
	return strings.EqualFold(scheme, "Bearer") && strings.TrimSpace(cred) != ""
}

// kubernetesCaller reports whether r is the agent-sandbox API's in-process
// call for a Kubernetes user (pkg/api KubeBackend). It has no credential, but
// the forward names the user and its owner (cluster.StampForward), and the
// server grants the call only that owner's runner access, never this node's
// own. The server then checks the owner again before it deletes.
func kubernetesCaller(r *http.Request) bool {
	access, ok := controlplane.AccessFromContext(r.Context())
	return ok && access.Principal.Kind == controlplane.PrincipalKubernetes
}

// writeOwnerDeleted answers a call for a sandbox whose placement still names
// a deleted node. The leader is handing that node's sandboxes off; once it
// has, a retry finds the new owner, the orphan, or no sandbox.
func writeOwnerDeleted(w http.ResponseWriter, write ErrorWriter) {
	w.Header().Set("Retry-After", "5")
	write(w, http.StatusServiceUnavailable, "cluster: the node that ran this sandbox was deleted; its sandboxes are being handed off, retry")
}
