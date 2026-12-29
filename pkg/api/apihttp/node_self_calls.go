package apihttp

import (
	"expvar"
	"log/slog"
	"net/http"
	"sync/atomic"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/loglimit"
	"github.com/aerol-ai/microvm/internal/routetable"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// A node calls a few of the customer's routes as itself, with its own
// certificate (or the PAT over mTLS) and no forward marker: membership,
// the leader, an owner's capacity, and leaving or reading itself. Their
// API rows name Peer (routetable selfCall). On every other customer route
// a node only carries a forward, which has the marker
// (cluster.StampForward). So a node principal with no marker on any other
// route is refused here, on every surface, after its role allowed the
// call (#2015). A server's role holds every permission, so this is what
// keeps a server's own certificate to the calls a server makes.
//
// cluster.internal routes are the cluster's own and are left alone: their
// rows name Peer anyway, and their handlers check the peer themselves.
// Nothing changes on a single node: there is no node principal without
// cluster mode (pkg/api auth.go makes one only from a verified peer
// certificate).
//
// SB_NODE_SELF_CALLS=observe (SetNodeSelfCalls) counts and logs such a
// call and lets it through: a fix-forward tool for a node release that
// turns out to make a call the list lacks, not a setting to keep.

var (
	// nodeUnforwardedRefused counts the calls refused here, by route.
	nodeUnforwardedRefused = expvar.NewMap("aerolvm_api_node_unforwarded_refused_total")
	// nodeUnforwardedObserved counts the calls that would have been
	// refused, by route, under SB_NODE_SELF_CALLS=observe.
	nodeUnforwardedObserved = expvar.NewMap("aerolvm_api_node_unforwarded_observed_total")

	nodeSelfCallsObserve atomic.Bool
	nodeSelfCallsLogger  atomic.Pointer[slog.Logger]
	// nodeSelfCallLog spaces out the lines: a node in a loop must not
	// flood the log, and the counters keep the exact numbers.
	nodeSelfCallLog loglimit.Limiter
)

func init() {
	// 1 while the node is in observe: a node left that way shows on a
	// dashboard and pages (SandboxdNodeSelfCallsObserveOn).
	expvar.Publish("aerolvm_api_node_self_calls_observe", expvar.Func(func() any {
		if nodeSelfCallsObserve.Load() {
			return 1
		}
		return 0
	}))
}

// SetNodeSelfCalls sets SB_NODE_SELF_CALLS for this process: observe true
// counts and logs a node's call the rule would refuse and lets it through;
// false (the default) refuses it. The same switch covers a forward a node
// speaks for itself (node_forwards.go), here and on the sending side
// (cluster.SetLocalToolForwardsObserve). logger is where this package's
// lines go; nil keeps slog's default. The daemon calls it once at boot,
// before it serves.
func SetNodeSelfCalls(observe bool, logger *slog.Logger) {
	nodeSelfCallsObserve.Store(observe)
	nodeSelfCallsLogger.Store(logger)
	cluster.SetLocalToolForwardsObserve(observe)
}

// refuseNodeSelfCall reports whether r, which its role allowed, is a node
// calling as itself a customer route that no node calls that way. It
// counts and logs every such call; under observe it reports false.
func refuseNodeSelfCall(r *http.Request, perm controlplane.Permission, access controlplane.Access) bool {
	if access.Principal.Kind != controlplane.PrincipalNode || perm == controlplane.PermClusterInternal ||
		r.Header.Get(cluster.HeaderForwarded) == "1" {
		return false
	}
	// r.Pattern is the mux pattern that matched, which is a row's key.
	// None (a handler served without a mux) has no row and is refused.
	if row, ok := routetable.Lookup(routetable.API, r.Pattern); ok && row.Allows(routetable.Peer) {
		return false
	}
	route := r.Pattern
	if route == "" {
		route = "unknown"
	}
	observe := nodeSelfCallsObserve.Load()
	msg := "refused a node's call to a route no node calls as itself"
	if observe {
		nodeUnforwardedObserved.Add(route, 1)
		msg = "a node called a route no node calls as itself; SB_NODE_SELF_CALLS=observe let it through"
	} else {
		nodeUnforwardedRefused.Add(route, 1)
	}
	logger := nodeSelfCallsLogger.Load()
	if logger == nil {
		logger = slog.Default()
	}
	nodeSelfCallLog.Warn(logger, access.Principal.ID, msg,
		"node", access.Principal.ID, "node_role", access.NodeRole, "route", route, "path", r.URL.Path)
	return !observe
}

// nodeSelfCallMessage is the 403 text for a call refuseNodeSelfCall
// refused. It names the node and its role, which the peer already knows.
func nodeSelfCallMessage(a controlplane.Access) string {
	role := a.NodeRole
	if role == "" {
		role = "unknown"
	}
	return a.Principal.ID + " (role " + role + ") may not make this call as itself: no node calls this route for itself, " +
		"and a node reaches it only by forwarding a caller's request"
}
