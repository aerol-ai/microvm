package ingressproxy

import (
	"expvar"
	"net"
	"net/http"
	"strings"

	"github.com/aerol-ai/microvm/internal/routedns"
	"github.com/aerol-ai/microvm/internal/scaleobs"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
)

// HostRoutes wires the host router: the fallback the static Caddy routes send
// a request to whenever the route responder answers NXDOMAIN
// (plans/ingress-proxy-routing.md §3.3). Nil means the router is not mounted
// (flag off), which is exactly today's behaviour.
type HostRoutes struct {
	Owner      *routedns.OwnerTable
	Ingress    *routedns.IngressIndex // nil on nodes that are not ingress
	SelfNodeID string
	// ClusterMode decides what an owner answers for a host it does not hold.
	// In a cluster that is 421 (the client reconnects, and the ingress,
	// which holds the full index, gives the real answer). Single-node has
	// no one to bounce to, so it answers 404.
	ClusterMode bool
	// OwnerHost is set on a remote-mode node: where this node's own gossip
	// places an owner, the route responder's own rule (routedns
	// Responder.OwnerHost). For an owner it cannot place, the responder
	// sends the connection to this router as in flux. A 421 here would only
	// send the client back through the responder to the same answer, so
	// the router says in flux too.
	OwnerHost func(nodeID string) (string, bool)
}

// ownerHostUnplaced counts ingress hits answered in flux because this
// node's own gossip could not place the owner (OwnerHost). A count that
// keeps rising names a worker the gateway does not see, not a moving
// sandbox.
var ownerHostUnplaced = expvar.NewInt("aerolvm_ingress_owner_unplaced_total")

// Keys of aerolvm_ingress_misdirected_total: one per 421 in hostRoute, so
// the key space grows only with code paths.
const (
	// The ingress index says another node owns the host.
	misdirectedOwnedElsewhere = "owned_elsewhere"
	// A node in a cluster with no index does not hold the host.
	misdirectedNotHeld = "not_held"
)

// ingressMisdirected counts hostRoute's 421s. A 421 asks the client to come
// back on a new connection, which the route responder then sends to the
// owner. So a count that rises with each retry means the new connections
// come back here. One way: a connection that reaches this node's Caddy on
// its loopback, as a kubectl port-forward's does, which Caddy keeps for
// this node and never splices to an owner.
var ingressMisdirected = expvar.NewMap("aerolvm_ingress_misdirected_total")

// placeable reports whether this node can say where nodeID is: always,
// unless OwnerHost is set and does not place it.
func (hr *HostRoutes) placeable(nodeID string) bool {
	if hr.OwnerHost == nil {
		return true
	}
	_, ok := hr.OwnerHost(nodeID)
	return ok
}

// hostRoute dispatches by Host:
//
//	owner table hit    in-flux → 503 + Retry-After
//	                   wake / router / ready → serveSandboxPort (wake,
//	                   masking, WASM/isolate mediators, readiness)
//	ingress index hit  in-flux → 503 · private → 404 · owned elsewhere → 421
//	                   (HTTP/2 connection coalescing, review 2A), or 503
//	                   when OwnerHost cannot place the owner
//	miss               ingress → 404 (it holds the full index)
//	                   worker in a cluster → 421 (review T6: no lookup, no
//	                   existence oracle) · single-node → 404
func (h *handlers) hostRoute(w http.ResponseWriter, r *http.Request) {
	hr := h.deps.Hosts
	host := requestHost(r)
	if hr == nil || host == "" {
		apihttp.WriteError(w, http.StatusNotFound, "not found")
		return
	}
	if hr.Owner != nil {
		if t, ok := hr.Owner.Lookup(host); ok {
			if t.State == routedns.TargetInFlux {
				inFlux(w)
				return
			}
			if t.SandboxID == "" || t.GuestPort <= 0 {
				apihttp.WriteError(w, http.StatusNotFound, "not found")
				return
			}
			h.serveSandboxPort(w, r, t.SandboxID, t.GuestPort, r.URL.Path)
			return
		}
	}
	if hr.Ingress != nil {
		e, ok := hr.Ingress.Lookup(host)
		switch {
		case !ok, e.Private:
			apihttp.WriteError(w, http.StatusNotFound, "not found")
		case e.InFlux:
			inFlux(w)
		case e.Routable && e.OwnerNodeID != hr.SelfNodeID && !hr.placeable(e.OwnerNodeID):
			ownerHostUnplaced.Add(1)
			inFlux(w)
		case e.Routable && e.OwnerNodeID != hr.SelfNodeID:
			h.misdirected(w, host, misdirectedOwnedElsewhere, e.OwnerNodeID)
		default:
			// Owned here but no route entry: not public or not exposed.
			apihttp.WriteError(w, http.StatusNotFound, "not found")
		}
		return
	}
	if hr.ClusterMode {
		h.misdirected(w, host, misdirectedNotHeld, "")
		return
	}
	apihttp.WriteError(w, http.StatusNotFound, "not found")
}

// inFlux answers 503 with Retry-After: the owner cannot be reached now, and
// a client that waits gets the real answer.
func inFlux(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "2")
	apihttp.WriteError(w, http.StatusServiceUnavailable, "sandbox is moving; retry")
}

// misdirected answers 421. For HTTP/2 this tells the client to retry the
// request on a NEW connection, which the ingress splices to the right owner.
// It also closes this HTTP/1.1 connection, for the same reason. The debug
// line names the host and the owner the index gave, so a 421 that keeps
// coming back can be traced to one sandbox and one node.
func (h *handlers) misdirected(w http.ResponseWriter, host, reason, owner string) {
	scaleobs.Add(ingressMisdirected, reason, 1)
	args := []any{"host", host, "reason", reason}
	if owner != "" {
		args = append(args, "owner_node", owner)
	}
	h.deps.Logger.Debug("ingress host answered 421", args...)
	w.Header().Set("Connection", "close")
	apihttp.WriteError(w, http.StatusMisdirectedRequest, "misdirected request; reconnect")
}

func requestHost(r *http.Request) string {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}
