package api

import (
	"expvar"
	"net/http"
	"strings"

	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// An orchestrator node that serves no sandbox route
// (SB_CLUSTER_SERVE_SANDBOX_ROUTES=false, D5 in
// plans/managed-sandbox-plane.md).
//
// In BYOC the customer's gateways are the API edge. A create body carries
// the sandbox's env in plain text, and exec, file and session bytes pass
// through whichever node takes the call: a node that is not the owner
// forwards it (internal/cluster/forward.go). A sandbox call that reached
// an orchestrator node at Aerol would carry the customer's data through
// Aerol, and through the link back to the worker. So such a node mounts
// its routes behind the route gate (route_gate.go) with this rule on.
//
// One rule, read from each route's own permission, so a new route needs
// no list of its own:
//
//	call needs sandbox.read, .write, .exec, .secrets or audit.read  -> 421
//	/daytona, /e2b, /runloop (whole SDK facades)                    -> 421
//	anything else (health, sign-in discovery, dashboard, tokens,
//	fleet admin, /v1/cluster/... that gateways and workers call)    -> served
//
// /mcp is not built at all (NewServer). The cluster's internal listener
// and the link hand peers' calls to this same handler (internal_server.go
// catch-all), so the rule covers them too.
//
// 421 Misdirected Request, not 404: an SDK must not read "not found" as
// "this sandbox is gone", and the SDKs retry only 429 and 503.

// sandboxRoutesRefused counts calls refused here: an SDK or a script
// pointed at an orchestrator node instead of a gateway.
var sandboxRoutesRefused = expvar.NewInt("aerolvm_api_sandbox_routes_refused_total")

// sandboxFacades are whole sandbox surfaces.
var sandboxFacades = []string{"/daytona", "/e2b", "/runloop"}

// isSandboxFacade reports whether pattern ("GET /e2b/sandboxes" or
// "/daytona/toolbox/{id}") belongs to an SDK facade.
func isSandboxFacade(pattern string) bool {
	path := pattern
	if i := strings.IndexByte(pattern, ' '); i >= 0 {
		path = strings.TrimSpace(pattern[i+1:])
	}
	for _, p := range sandboxFacades {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}

// sandboxVerb reports whether p is a permission on sandboxes themselves.
func sandboxVerb(p controlplane.Permission) bool {
	switch p {
	case controlplane.PermSandboxRead, controlplane.PermSandboxWrite, controlplane.PermSandboxExec,
		controlplane.PermSandboxSecrets, controlplane.PermAuditRead:
		return true
	}
	return false
}

func refuseSandboxRoute(w http.ResponseWriter, _ *http.Request) {
	sandboxRoutesRefused.Add(1)
	writeError(w, http.StatusMisdirectedRequest, "this is an orchestrator node and serves no sandbox routes; call a gateway")
}
