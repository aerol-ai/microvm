package api

import (
	"net/http"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/routetable"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
)

// The route gate: the one place a node refuses a route by its own settings,
// before the route authenticates anyone. Two rules use it
// (plans/managed-sandbox-plane.md):
//
//	D5   a server with SB_CLUSTER_SERVE_SANDBOX_ROUTES=false serves no
//	     sandbox route (sandbox_routes_off.go)
//	4 d  a gateway or worker with SB_CLUSTER_ORCHESTRATOR=remote serves an
//	     orchestrator node only the routes internal/routetable allows it:
//	     the data-route wall
//
// Both answer 421 and count the refusal. Config keeps them apart (D5 is for
// servers, remote mode for gateways and workers), so a node runs at most
// one. With both off, NewServer mounts every route as it is: a flat cluster
// and a single node do not run the gate at all.
//
// The wall runs before authentication on purpose: it keys on the peer that
// sent the call, whatever token the call carries. An orchestrator node's
// own certificate is an admin on every node (NodeAccess), and it can send
// any token it holds, or forward one a caller gave it, so no token may
// carry an orchestrator node past the wall.

// gateMux mounts routes behind routeGate.
type gateMux struct {
	next apihttp.Mux
	// noSandboxRoutes is D5.
	noSandboxRoutes bool
	// fromOrchestrator is the wall's test of a call; nil with the wall off.
	fromOrchestrator func(*http.Request) (role string, walled bool)
	// recordCommand keeps a call the wall lets an orchestrator node make:
	// the node's own record of the cell's commands, which a gateway checks
	// against the action log (internal/actionlogmatch). Nil with the wall
	// off.
	recordCommand func(r *http.Request, route string, fromServer bool)
}

func (m gateMux) Handle(pattern string, h http.Handler) {
	g := routeGate{next: h, pattern: pattern, fromOrchestrator: m.fromOrchestrator, recordCommand: m.recordCommand}
	if m.noSandboxRoutes {
		if isSandboxFacade(pattern) {
			g.facade = true
		} else {
			g.route, _ = apihttp.RouteOf(h)
		}
	}
	if m.fromOrchestrator != nil {
		// A route with no row is refused to an orchestrator node; the
		// route-table test fails on it first.
		row, ok := routetable.Lookup(routetable.API, pattern)
		g.orchestratorOK = ok && row.Allows(routetable.Orchestrator)
	}
	if !g.facade && g.route == nil && g.fromOrchestrator == nil {
		// D5 leaves public routes as they are.
		m.next.Handle(pattern, h)
		return
	}
	m.next.Handle(pattern, g)
}

// routeGate is one route behind the gate.
type routeGate struct {
	next http.Handler
	// pattern is the route's: the wall counts its refusals by it.
	pattern string
	// facade (D5): the whole route is an SDK facade's.
	facade bool
	// route (D5): the calls that need a sandbox verb are refused. RouteBy
	// routes decide per call (GET /v1/sandboxes/{id} needs sandbox.secrets
	// only with include_env).
	route *apihttp.RouteHandler
	// fromOrchestrator and orchestratorOK are the wall.
	fromOrchestrator func(*http.Request) (role string, walled bool)
	orchestratorOK   bool
	recordCommand    func(r *http.Request, route string, fromServer bool)
}

// records reports whether r, from an orchestrator node, is a command the
// node records: anything but a read.
func (g routeGate) records(r *http.Request) bool {
	return g.recordCommand != nil && r.Method != http.MethodGet && r.Method != http.MethodHead
}

// refusesSandbox reports whether D5 refuses r.
func (g routeGate) refusesSandbox(r *http.Request) bool {
	return g.facade || (g.route != nil && sandboxVerb(g.route.PermissionFor(r)))
}

func (g routeGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// The certificate is read only on a route the wall refuses or a command
	// it records: a row that admits the cell is one of its few command
	// routes, never a sandbox route.
	if g.fromOrchestrator != nil && (!g.orchestratorOK || g.records(r)) {
		if role, walled := g.fromOrchestrator(r); walled {
			if !g.orchestratorOK {
				writeError(w, http.StatusMisdirectedRequest, cluster.RefuseOrchestratorCall(role, g.pattern))
				return
			}
			// Kept before it runs: a command the node then refuses was
			// still sent, and its call is in the log all the same. Its call
			// counts only from a server's certificate (the edge's rule,
			// forwardedActionLogCall): the wall also stops a caller whose
			// role it cannot tell.
			g.recordCommand(r, g.pattern, role == cluster.JoinRoleServer)
		}
	}
	if g.refusesSandbox(r) {
		refuseSandboxRoute(w, r)
		return
	}
	g.next.ServeHTTP(w, r)
}

// Unwrap keeps the route visible to apihttp.RouteOf.
func (g routeGate) Unwrap() http.Handler { return g.next }

// fromOrchestrator reports whether r came from an orchestrator node: over
// mTLS with a verified certificate whose role is not the data plane's
// (cluster.OrchestratorPeerRole), and that role ("" when the certificate
// names none). Read from the certificate alone: a call with no verified
// certificate is a token's, and the token rules apply. The node id comes
// from the certificate too, never the peer-id header, which a caller could
// set to make mtlsPeer fail and so look like no peer at all.
func (s *Server) fromOrchestrator(r *http.Request) (string, bool) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		return "", false
	}
	leaf := r.TLS.PeerCertificates[0]
	role := s.nodeRole(r, cluster.ExtractPeerNodeID(leaf))
	return role, cluster.OrchestratorPeerRole(role)
}
