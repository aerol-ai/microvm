package apihttp

import (
	"expvar"
	"log/slog"
	"net/http"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/routetable"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// A forward that a node speaks for itself carries the forward marker and
// X-Cluster-Caller: node, and no caller's credential (pkg/api
// nodeCertAccess gives it the node principal). A node sends one for a call
// a tool on its machine made with the node's own token, which no other
// node knows (internal/cluster stampCaller). That token works on its own
// node only (#2406), so such a forward is served here only on a route a
// node's tool needs on another node (cluster.NodeForwardAllowed): a row
// that names Peer, which the node reaches as itself anyway (#2015), or a
// row that names LocalTool, the SSH gateway's calls. Every other one is
// refused, after its role allowed it, and counted by route.
//
// The sending node keeps such a call to itself already, with an answer
// that names where to run it (internal/cluster local_tool_forwards.go).
// This is the fence for a node on an older release, and for anything else
// that sends the headers with a node's certificate. A server's role holds
// every permission, so before this its forward had the admin's reach on
// every node. A worker's or gateway's role held only these routes already
// (its grants; pkg/api route_table_test.go holds the two lists together),
// so for them nothing changes.
//
// Aerol's cell forwards to a remote-mode node through the link the same
// way. The 4 d wall (pkg/api route_gate.go) keeps that to the command
// rows, and every command row names Peer (internal/routetable
// TestLocalToolRows), so it passes as before. A single node has no node
// principal, so nothing changes there.
//
// SB_NODE_SELF_CALLS=observe counts and logs such a forward and lets it
// through, the same switch as the self-call rule (node_self_calls.go).

var (
	// nodeForwardRefused counts the forwards refused here, by route.
	nodeForwardRefused = expvar.NewMap("aerolvm_api_node_forward_refused_total")
	// nodeForwardObserved counts the forwards that would have been
	// refused, by route, under SB_NODE_SELF_CALLS=observe.
	nodeForwardObserved = expvar.NewMap("aerolvm_api_node_forward_observed_total")
)

// refuseNodeForward reports whether r, which its role allowed, is a
// forward a node speaks for itself on a route no node's tool needs on
// another node. It counts and logs every such forward; under observe it
// reports false.
func refuseNodeForward(r *http.Request, perm controlplane.Permission, access controlplane.Access) bool {
	if access.Principal.Kind != controlplane.PrincipalNode || perm == controlplane.PermClusterInternal ||
		r.Header.Get(cluster.HeaderForwarded) != "1" {
		return false
	}
	// r.Pattern is the mux pattern that matched, which is a row's key.
	// None (a handler served without a mux) has no row and is refused.
	if row, ok := routetable.Lookup(routetable.API, r.Pattern); ok && cluster.NodeForwardAllowed(r.Pattern, row, r) {
		return false
	}
	route := r.Pattern
	if route == "" {
		route = "unknown"
	}
	observe := nodeSelfCallsObserve.Load()
	msg := "refused a node's forward of a call its own tool made: that token works on the node only"
	if observe {
		nodeForwardObserved.Add(route, 1)
		msg = "a node forwarded a call its own tool made; SB_NODE_SELF_CALLS=observe let it through"
	} else {
		nodeForwardRefused.Add(route, 1)
	}
	logger := nodeSelfCallsLogger.Load()
	if logger == nil {
		logger = slog.Default()
	}
	nodeSelfCallLog.Warn(logger, "forward "+access.Principal.ID, msg,
		"node", access.Principal.ID, "node_role", access.NodeRole, "route", route, "path", r.URL.Path)
	return !observe
}

// nodeForwardMessage is the 403 text for a forward refuseNodeForward
// refused. It names the forwarding node and its role, which the peer
// already knows.
func nodeForwardMessage(a controlplane.Access) string {
	role := a.NodeRole
	if role == "" {
		role = "unknown"
	}
	return a.Principal.ID + " (role " + role + ") sent a call a tool on that node made with the node's own token, which works on that node only: " +
		"run the command on the node that runs the sandbox, or use the admin token or a login (aerolvm login)"
}
