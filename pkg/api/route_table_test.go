package api

import (
	"crypto/tls"
	"crypto/x509"
	"expvar"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/routetable"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/fleetticket"
)

// The one route test (plans/managed-sandbox-plane.md Phase 4 d, ER8): it
// walks every mux that carries an admin or a peer route, and fails on a
// route with no row in internal/routetable and on a row with no route. So
// a new route has to pick a side before it can land.

// routeTableConfigs are the API's configurations: every route mounts
// under at least one, and the D5 and remote-mode ones mount through the
// route gate.
func routeTableConfigs() map[string]*Server {
	resource := WithMCPResource(func() MCPResource { return MCPResource{Resource: "https://mcp.example/mcp"} })
	return map[string]*Server{
		"single node": NewServer(discardLogger(), nil, nil, nil, config.Config{}, "pat-token", nil),
		"every surface": NewServer(discardLogger(), nil, nil, nil,
			config.Config{MCPEnabled: true, IdentityEnabled: true, EnablePprof: true}, "pat-token", nil, resource),
		"orchestrator node, no sandbox routes (D5)": NewServer(discardLogger(), nil, nil, nil, orchestratorOnlyConfig(), "pat-token", nil),
		"remote-mode worker":                        NewServer(discardLogger(), nil, nil, nil, remoteNode(config.NodeRoleWorker), "pat-token", nil, resource),
		"remote-mode gateway":                       NewServer(discardLogger(), nil, nil, nil, remoteNode(config.NodeRoleIngress), "pat-token", nil, resource),
	}
}

// remoteNode is a gateway or a worker behind the link, with every surface
// on.
func remoteNode(role string) config.Config {
	return config.Config{
		EnableCluster: true, NodeRole: role, ClusterOrchestratorRemote: true,
		MCPEnabled: true, IdentityEnabled: true, EnablePprof: true,
	}
}

func TestRouteTableCoversEveryRoute(t *testing.T) {
	served := map[routetable.Listener]map[string]bool{
		routetable.API: {}, routetable.Internal: {}, routetable.Join: {},
	}
	for name, s := range routeTableConfigs() {
		for pattern := range registeredRoutes(t, s) {
			served[routetable.API][pattern] = true
			if _, ok := routetable.Lookup(routetable.API, pattern); !ok {
				t.Errorf("%s: %q has no row in internal/routetable: give it one (who may call it, action log, sandbox data)", name, pattern)
			}
		}
	}
	for _, p := range cluster.InternalListenerRoutes() {
		served[routetable.Internal][p] = true
	}
	for _, p := range cluster.JoinListenerRoutes() {
		served[routetable.Join][p] = true
	}
	if got := slices.Sorted(maps.Keys(served)); !slices.Equal(got, slices.Sorted(slices.Values(routetable.Listeners()))) {
		t.Fatalf("the test walks %v, the table has %v: walk the new listener's mux here", got, routetable.Listeners())
	}
	for l, patterns := range served {
		for p := range patterns {
			if _, ok := routetable.Lookup(l, p); !ok {
				t.Errorf("%s: %q has no row", l, p)
			}
		}
		for _, p := range routetable.Patterns(l) {
			if !patterns[p] {
				t.Errorf("%s: the row for %q has no route; drop it", l, p)
			}
		}
	}
	if len(served[routetable.API]) < 200 {
		t.Fatalf("only %d API routes walked; the walk is broken", len(served[routetable.API]))
	}
}

// orchestratorRoutes is the wall's allow-list: the routes behind 5.3's
// cell-to-node commands. Adding to it lets Aerol's cell call a route on
// the customer's nodes, a decision a reviewer must see here.
var orchestratorRoutes = map[routetable.Listener][]string{
	routetable.API: {
		"GET /v1/cluster/internal/audit-export",    // export status
		"GET /v1/cluster/internal/upgrade-prepare", // upgrade prepare
		"GET /v1/cluster/nodes/{id}/upgrade",       // rollout steps
		"POST /v1/cluster/internal/upgrade-prepare",
		"POST /v1/cluster/nodes/{id}/move",          // evacuate
		"POST /v1/cluster/nodes/{id}/restore-holds", // unplaced keep and delete
		"POST /v1/cluster/nodes/{id}/upgrade",
	},
	// The catch-all hands the call to the API handler, which walls it on
	// its API row.
	routetable.Internal: {"/"},
}

// fleetTicketRoutes are the admin routes a fleet manager's ticket opens
// (Phase 5 item 6), with the action its ticket must name. Placement
// deletes, token admin (except a server join token and the enrollment
// credential, which the handlers limit a ticket to) and the deletes of
// gateways and workers stay with the customer's admin, so none of them
// is here: the three server-node rows take a ticket for a server only
// (serverNodeRoutes). A new entry gives Aerol a power on every
// customer's cell: a reviewer must see it here. The ticket reads
// (ticketReadRoutes) are here too.
var fleetTicketRoutes = map[string]string{
	"GET /v1/cluster/edge-state":                  "cluster.edge-state",
	"GET /v1/cluster/link-status":                 "cluster.link-status",
	"POST /v1/cluster/brake/release":              "cluster.brake-release",
	"PUT /v1/cluster/create-control":              "cluster.create-control",
	"POST /v1/cluster/nodes/{id}/cordon":          "node.cordon",
	"POST /v1/cluster/nodes/{id}/drain":           "node.drain",
	"POST /v1/cluster/nodes/{id}/evacuate":        "node.evacuate",
	"POST /v1/cluster/nodes/{id}/uncordon":        "node.uncordon",
	"POST /v1/cluster/nodes/{id}/upgrade-prepare": "node.upgrade-prepare",
	"POST /v1/cluster/upgrade":                    "rollout.start",
	"POST /v1/cluster/upgrade/finalize":           "rollout.finalize",
	"POST /v1/cluster/upgrade/resume":             "rollout.resume",
	"POST /v1/cluster/upgrade/rollback":           "rollout.rollback",
	"POST /v1/cluster/upgrade/stop":               "rollout.stop",
	"PUT /v1/cluster/upgrade/files/{sha256}":      "rollout.upload-file",
	"POST /v1/cluster/leader/transfer":            "cluster.leader-transfer",
	"POST /v1/cluster/join-tokens":                "cluster.server-join-token",
	"POST /v1/tokens":                             "cluster.enrollment-credential",
	"DELETE /v1/tokens/{id}":                      "cluster.enrollment-credential-revoke",
	"GET /v1/tokens/{id}":                         "cluster.enrollment-credential-status",
	"DELETE /v1/cluster/nodes/{id}":               "server.delete",
	"POST /v1/cluster/nodes/{id}/gone":            "server.gone",
	"DELETE /v1/cluster/members/{id}":             "server.remove",
	// The console's sign-in proposals (#2168 part 1): Aerol proposes; only
	// the customer's admin approves, at a gateway.
	"GET /v1/cluster/signin/proposals":         "signin.proposals",
	"GET /v1/cluster/signin/file":              "signin.file",
	"POST /v1/cluster/signin/proposals":        "signin.propose",
	"DELETE /v1/cluster/signin/proposals/{id}": "signin.withdraw",
	// A new acme-dns login for the data plane on an Aerol name
	// (pkg/edgedns next_login.go): Aerol runs acme-dns and the name's zone.
	// It hands a login to the data plane's operator and reads its ack; it
	// never reads the login back.
	"PUT /v1/cluster/edge-acme-dns/next-login":        "cluster.edge-acme-dns.offer",
	"DELETE /v1/cluster/edge-acme-dns/next-login":     "cluster.edge-acme-dns.withdraw",
	"GET /v1/cluster/edge-acme-dns/next-login/status": "cluster.edge-acme-dns.status",
}

// aerolOnRemoteCellRoutes are the routes that, on a server of a remote
// cell, only Aerol (a ticket, the cell's PAT, the cell's operator token)
// may call: they change the servers Aerol runs, or they are Aerol's word
// to the customer (the sign-in proposals, which the customer reads and
// approves at their own gateways, never here). A new entry takes a route
// from the customer's admin on a remote cell. Sorted.
var aerolOnRemoteCellRoutes = []string{
	// The new acme-dns login: Aerol's, since Aerol runs acme-dns.
	"DELETE /v1/cluster/edge-acme-dns/next-login",
	"DELETE /v1/cluster/signin/proposals/{id}",
	"GET /v1/cluster/edge-acme-dns/next-login/status",
	"GET /v1/cluster/signin/file",
	"GET /v1/cluster/signin/proposals",
	"POST /v1/cluster/leader/transfer",
	"POST /v1/cluster/signin/proposals",
	"POST /v1/cluster/upgrade",
	"POST /v1/cluster/upgrade/finalize",
	"POST /v1/cluster/upgrade/resume",
	"POST /v1/cluster/upgrade/rollback",
	"POST /v1/cluster/upgrade/stop",
	// The create control: the cut-off grant is Aerol's to give.
	"PUT /v1/cluster/create-control",
	"PUT /v1/cluster/edge-acme-dns/next-login",
	"PUT /v1/cluster/upgrade/files/{sha256}",
}

// serverNodeRoutes are the routes that, on a server of a remote cell, are
// Aerol's when they name one of the cell's servers (AerolOnServerNode):
// they take a server out of the cell or fence it. A new entry takes a
// route on the servers from the customer's admin on a remote cell.
var serverNodeRoutes = []string{
	"DELETE /v1/cluster/members/{id}",
	"DELETE /v1/cluster/nodes/{id}",
	"POST /v1/cluster/nodes/{id}/gone",
}

// ticketReadRoutes are the reads a fleet ticket opens. Every other ticket
// route is a write, and a write logs its action (Phase 4 g); a read logs
// none, as no read does. Only a GET may be here, and only a route whose
// answer Aerol needs and the customer may let it see: a new entry lets
// Aerol read something on every customer's cell, a decision a reviewer
// must see here.
var ticketReadRoutes = []string{
	"GET /v1/cluster/edge-state",  // what Aerol needs to point an Aerol name at the edge (errata E-3)
	"GET /v1/cluster/link-status", // the cell's own witness that a new data plane linked (Phase 5 design Q7)
	// Where the console's own proposals stand, and the version they count
	// from (#2168 part 1). No file content, and no approval: what the
	// customer approved stays at their gateways.
	"GET /v1/cluster/signin/proposals",
	"GET /v1/cluster/signin/file",
	// Whether the data plane's operator holds a new acme-dns login and
	// switched to it, by fulldomain: the step before Aerol moves the
	// name's CNAME. Never the password.
	"GET /v1/cluster/edge-acme-dns/next-login/status",
	// One enrollment credential's times, its first use above all, so the
	// fleet manager revokes an old credential only once its replacement
	// worked (#2309). Never a secret or a hash, and never another role's
	// token: the handler checks the role again.
	"GET /v1/tokens/{id}",
}

// enrollmentRoutes are the routes a remote cell's operator calls with the
// enrollment credential (Phase 5 item 3). Adding to it lets a credential
// kept in the customer's cluster call a route on Aerol's cell, a decision
// a reviewer must see here. A server join token is never one of them: the
// join-token grant takes worker and gateway tokens only. None of them
// changes the cell's role pins or its root (ca.crt): the sub-CA renewal
// replaces only the CA that signs the cell's own servers, whose key is on
// the orchestrator pins (internal/cluster subca_renewal.go). The cell
// takes the edge state report from a gateway because its certificate,
// under those pins, proves it is the data plane's (#2268, internal/cluster
// edge_state_link.go); a route here that could change them would let this
// credential stand in for it.
var enrollmentRoutes = []string{
	"DELETE /v1/cluster/nodes/{id}",
	// A new acme-dns login, and its ack (pkg/edgedns next_login.go). The
	// one route here that answers a secret: the handler takes this
	// credential and nothing else. It adds no reach: the operator keeps this
	// credential and the first login, from enrollment, in Secrets of one
	// namespace, so whoever can read the one can read the other. The ack
	// moves nothing on its own: Aerol moves the CNAME, and only for the
	// login it offered.
	"GET /v1/cluster/edge-acme-dns/next-login",
	"GET /v1/cluster/members",
	"GET /v1/cluster/nodes/{id}",
	"GET /v1/cluster/nodes/{id}/audit-export",
	"GET /v1/cluster/nodes/{id}/upgrade-prepare",
	"GET /v1/cluster/sub-ca-renewal",
	"GET /v1/cluster/upgrade",
	"GET /v1/whoami",
	"POST /v1/cluster/edge-acme-dns/next-login/ack",
	"POST /v1/cluster/edge-state",
	"POST /v1/cluster/join-tokens",
	"POST /v1/cluster/nodes/{id}/cordon",
	"POST /v1/cluster/nodes/{id}/evacuate",
	"POST /v1/cluster/nodes/{id}/gone",
	"POST /v1/cluster/nodes/{id}/upgrade-prepare",
	"POST /v1/cluster/sub-ca-renewal/certificate",
	"POST /v1/cluster/upgrade/operator",
	// Its own successor and nothing else (#2300): same role and team, no
	// longer a life.
	"POST /v1/tokens/renew",
}

// nodeSelfCallRoutes are the customer routes a node calls as itself, with
// its certificate and no forward marker (#2015): the rows that name Peer
// next to Customer (routetable selfCall). A node with no marker is refused
// every other customer route (apihttp node_self_calls.go), so adding to
// this list lets every node's certificate reach the route that way, after
// its role's grant: a decision a reviewer must see here, with the call that
// needs it. internal/cluster's TestNodeSelfCallPathsGuard ties each entry
// to a path the cluster's code sends.
var nodeSelfCallRoutes = []string{
	"DELETE /v1/cluster/members/{id}", // Agent.RemoveMember (its own id); a follower to the leader
	"DELETE /v1/cluster/nodes/{id}",   // a follower sends the delete to the leader (forwardDeleteNodeToLeader)
	"GET /v1/capacity",                // a server's capacity-lease loop reads each owner
	"GET /v1/cluster/leader",          // Agent.Leader
	"GET /v1/cluster/members",         // Agent.Members
	"GET /v1/cluster/nodes/{id}",      // Agent.NodeDetail (its own id)
}

// nodeGrantForwardsOnly are the routes whose node grant serves a call that
// always reaches the route as a forward, with the marker, so they are not
// on nodeSelfCallRoutes. Every route with a node grant is on one list or
// the other.
var nodeGrantForwardsOnly = map[string]string{
	"GET /v1/sandboxes/{id}":                "the SSH gateway reads the row through its own node's API, which forwards it to the owner (pkg/sshgateway forward.go)",
	"/v1/sandboxes/{id}/sessions":           "SSH-bridged sessions, forwarded to the owner with the gateway's marker",
	"/v1/sandboxes/{id}/sessions/{path...}": "SSH-bridged sessions, forwarded to the owner with the gateway's marker",
}

// The self-call list (#2015): the customer rows that name Peer are exactly
// nodeSelfCallRoutes, each a registered route that is not cluster.internal,
// and every route that grants node certificates something is on it or is
// reached only by a forward. The rows that name LocalTool (#2406) are
// exactly the forwards-only grants: what a worker's or gateway's
// certificate may do on a forward is what any node's forward may reach,
// so the node-forward rule takes nothing from them.
func TestNodeSelfCallRoutes(t *testing.T) {
	perms := map[string]string{}
	grants := map[string]bool{}
	for _, s := range routeTableConfigs() {
		for pattern, h := range registeredRoutes(t, s) {
			if rh, ok := apihttp.RouteOf(h); ok {
				perms[pattern] = rh.PermissionTag()
				if rh.NodeGrant() != nil {
					grants[pattern] = true
				}
			}
		}
	}
	var got []string
	for _, p := range routetable.Patterns(routetable.API) {
		if row, _ := routetable.Lookup(routetable.API, p); row.Allows(routetable.Peer) && row.Allows(routetable.Customer) {
			got = append(got, p)
		}
	}
	if !slices.Equal(got, nodeSelfCallRoutes) {
		t.Errorf("self-call rows = %v, want %v", got, nodeSelfCallRoutes)
	}
	for _, p := range nodeSelfCallRoutes {
		switch perm, ok := perms[p]; {
		case !ok:
			t.Errorf("self-call %s is not a registered Route", p)
		case perm == string(controlplane.PermClusterInternal) || perm == "public":
			t.Errorf("self-call %s is %s: the list holds customer routes only", p, perm)
		}
	}
	for p := range grants {
		_, forwards := nodeGrantForwardsOnly[p]
		if listed := slices.Contains(nodeSelfCallRoutes, p); listed == forwards {
			t.Errorf("%s grants node certificates: put it on nodeSelfCallRoutes (a node calls it as itself) or nodeGrantForwardsOnly (only a forward reaches it), one of them", p)
		}
	}
	for p, why := range nodeGrantForwardsOnly {
		if !grants[p] || why == "" {
			t.Errorf("nodeGrantForwardsOnly names %s, which grants node certificates nothing, or says nothing", p)
		}
	}
	var local []string
	for _, p := range routetable.Patterns(routetable.API) {
		if row, _ := routetable.Lookup(routetable.API, p); row.Allows(routetable.LocalTool) {
			local = append(local, p)
		}
	}
	if want := slices.Sorted(maps.Keys(nodeGrantForwardsOnly)); !slices.Equal(local, want) {
		t.Errorf("LocalTool rows = %v, want the forwards-only grants %v", local, want)
	}
}

// TestRouteTableRules holds the columns to the rules the plan sets, read
// against each route's own permission, so a row cannot quietly drift.
func TestRouteTableRules(t *testing.T) {
	all := map[string]string{}   // pattern -> permission tag
	granted := map[string]bool{} // patterns whose route grants the enrollment credential
	for _, s := range routeTableConfigs() {
		for pattern, h := range registeredRoutes(t, s) {
			if rh, ok := apihttp.RouteOf(h); ok {
				all[pattern] = rh.PermissionTag()
				if rh.EnrollmentGrant() != nil {
					granted[pattern] = true
				}
			} else {
				all[pattern] = "public"
			}
		}
	}
	var gotOrch = map[routetable.Listener][]string{}
	gotTicket := map[string]string{}
	var gotAerol, gotEnroll, gotServerNode []string
	for _, l := range routetable.Listeners() {
		for _, p := range routetable.Patterns(l) {
			row, _ := routetable.Lookup(l, p)
			if row.Allows(routetable.Orchestrator) {
				gotOrch[l] = append(gotOrch[l], p)
				if row.Why == "" {
					t.Errorf("%s %q: an orchestrator row says which 5.3 command it serves", l, p)
				}
				if row.SandboxData {
					t.Errorf("%s %q: an orchestrator may not reach a sandbox data route", l, p)
				}
			}
			if row.Allows(routetable.FleetTicket) {
				if l != routetable.API {
					t.Errorf("%s %q: a ticket is taken on the API listener only", l, p)
				}
				gotTicket[p] = row.Ticket
				if row.SandboxData {
					t.Errorf("%s %q: a fleet-ticket route moves no sandbox data", l, p)
				}
				switch method, _, _ := strings.Cut(p, " "); {
				case slices.Contains(ticketReadRoutes, p):
					if row.ActionLog.Logs() {
						t.Errorf("%s %q: a ticket read logs no action", l, p)
					}
				case method == http.MethodGet || method == http.MethodHead:
					t.Errorf("%s %q: a ticket read must be on ticketReadRoutes", l, p)
				case !row.ActionLog.Logs():
					t.Errorf("%s %q: a fleet-ticket write logs its action", l, p)
				}
				if !fleetticket.ValidAction(row.Ticket) {
					t.Errorf("%s %q: action %q is not one a ticket can name", l, p, row.Ticket)
				}
			} else if row.Ticket != "" || row.AerolOnRemoteCell || row.AerolOnServerNode || row.BodyInPath {
				t.Errorf("%s %q: a ticket action, Aerol-only or body-in-path on a row that takes no ticket", l, p)
			}
			if row.AerolOnServerNode {
				gotServerNode = append(gotServerNode, p)
				// The leader reads the node from {id}; a row cannot be Aerol's
				// whole and per node at once.
				if !strings.Contains(p, "/{id}") || row.AerolOnRemoteCell || !row.Allows(routetable.Customer) {
					t.Errorf("%s %q: a server-node row names its node in {id}, is not Aerol's whole, and keeps the customer's admin", l, p)
				}
			}
			if row.AerolOnRemoteCell {
				gotAerol = append(gotAerol, p)
			}
			if row.BodyInPath && (!strings.HasPrefix(p, "PUT ") || !strings.HasSuffix(p, "/{sha256}")) {
				t.Errorf("%s %q: only an upload named by its {sha256} carries its body hash in its path", l, p)
			}
			if row.Allows(routetable.Enrollment) {
				gotEnroll = append(gotEnroll, p)
				if l != routetable.API || row.SandboxData || !row.Allows(routetable.Customer) {
					t.Errorf("%s %q: the enrollment credential calls customer API routes with no sandbox data", l, p)
				}
			}
			if row.Callers == 0 {
				t.Errorf("%s %q: nobody may call it", l, p)
			}
			switch l {
			case routetable.Internal:
				if row.Allows(routetable.Anyone|routetable.Customer|routetable.FleetTicket|routetable.Enrollment) || !row.Allows(routetable.Peer) {
					t.Errorf("internal %q: only cluster nodes reach the internal listener", p)
				}
			case routetable.Join:
				if row.Callers != routetable.Anyone {
					t.Errorf("join %q: the join listener takes no client certificate and no API token", p)
				}
			}
		}
	}
	if !maps.EqualFunc(gotOrch, orchestratorRoutes, slices.Equal) {
		t.Errorf("orchestrator allow-list = %v, want %v", gotOrch, orchestratorRoutes)
	}
	if !maps.Equal(gotTicket, fleetTicketRoutes) {
		t.Errorf("fleet-ticket routes = %v, want %v", gotTicket, fleetTicketRoutes)
	}
	// The ticket reads are GETs that take a ticket.
	for _, p := range ticketReadRoutes {
		if !strings.HasPrefix(p, http.MethodGet+" ") {
			t.Errorf("ticket read %q: the list holds only GETs", p)
		}
		if _, ok := gotTicket[p]; !ok {
			t.Errorf("ticket read %q takes no ticket: give its row one, or drop it from the list", p)
		}
	}
	// One action, one route: a ticket for one route never fits another.
	if actions := slices.Collect(maps.Values(gotTicket)); len(slices.Compact(slices.Sorted(slices.Values(actions)))) != len(actions) {
		t.Errorf("two routes share a ticket action: %v", gotTicket)
	}
	if !slices.Equal(gotServerNode, serverNodeRoutes) {
		t.Errorf("server-node routes on a remote cell = %v, want %v", gotServerNode, serverNodeRoutes)
	}
	// The rule asks only fleet.admin holders (server_node.go), so each
	// route must need fleet.admin.
	for _, p := range serverNodeRoutes {
		if all[p] != string(controlplane.PermFleetAdmin) {
			t.Errorf("%s: permission %q, want fleet.admin", p, all[p])
		}
	}
	if !slices.Equal(gotAerol, aerolOnRemoteCellRoutes) {
		t.Errorf("Aerol-only routes on a remote cell = %v, want %v", gotAerol, aerolOnRemoteCellRoutes)
	}
	if !slices.Equal(gotEnroll, enrollmentRoutes) {
		t.Errorf("enrollment routes = %v, want %v", gotEnroll, enrollmentRoutes)
	}
	// The rows and the grants in pkg/api/v1's route table name the same
	// routes: a grant with no row, or a row with no grant, fails here.
	if got := slices.Sorted(maps.Keys(granted)); !slices.Equal(got, enrollmentRoutes) {
		t.Errorf("routes that grant the enrollment credential = %v, want the table's %v", got, enrollmentRoutes)
	}

	for pattern, perm := range all {
		row, _ := routetable.Lookup(routetable.API, pattern)
		method, _, _ := strings.Cut(pattern, " ")
		switch {
		case perm == "public":
			if row.Callers != routetable.Anyone {
				t.Errorf("%q is public: its row's callers are Anyone alone", pattern)
			}
		case perm == string(controlplane.PermClusterInternal):
			if row.Allows(routetable.Anyone|routetable.Customer|routetable.FleetTicket|routetable.Enrollment) || !row.Allows(routetable.Peer) {
				t.Errorf("%q (cluster.internal) is a peer route: Peer, and Orchestrator only on the allow-list", pattern)
			}
		default:
			// Peer too only where a node calls it as itself (#2015).
			if row.Allows(routetable.Anyone|routetable.Orchestrator) || !row.Allows(routetable.Customer) ||
				row.Allows(routetable.Peer) != slices.Contains(nodeSelfCallRoutes, pattern) {
				t.Errorf("%q (%s) is the customer's: its row's callers are Customer, maybe with FleetTicket, and Peer only on nodeSelfCallRoutes", pattern, perm)
			}
		}
		// Exec, files, sessions, env and audit events are sandbox data by
		// the route's own permission.
		if strings.Contains(perm, "sandbox.exec") || strings.Contains(perm, "sandbox.secrets") ||
			strings.Contains(perm, "audit.") || strings.HasPrefix(perm, "runloop") || pattern == "/mcp" {
			if !row.SandboxData {
				t.Errorf("%q (%s) carries sandbox data; mark it", pattern, perm)
			}
		}
		// Phase 4 g: every admin write on a remote-mode cell writes an
		// action-log event, and nothing else does.
		adminWrite := (perm == string(controlplane.PermFleetAdmin) || perm == string(controlplane.PermTokenWrite)) &&
			method != http.MethodGet && method != http.MethodHead && pattern != "POST /debug/pprof/symbol"
		if row.ActionLog.Logs() != adminWrite {
			t.Errorf("%q (%s): action log %v, want %v (admin writes log, nothing else)", pattern, perm, row.ActionLog, adminWrite)
		}
	}
}

// orchestratorTLS is a peer certificate from an orchestrator node: the
// cell's servers sign theirs with the server role.
func orchestratorTLS() *tls.ConnectionState {
	return peerTLSRole("orch-1", controlplane.NodeRoleServer)
}

// The wall, route by route on a remote-mode node: an orchestrator node
// gets 421 on every route but the allow-list, before the route's own
// handler or authentication runs; the customer's gateways and workers,
// and callers with no peer certificate, pass to the route as before.
func TestOrchestratorWallOverEveryRoute(t *testing.T) {
	for _, role := range []string{config.NodeRoleWorker, config.NodeRoleIngress} {
		s := NewServer(discardLogger(), nil, nil, nil, remoteNode(role), "pat-token", nil)
		walled, allowed := 0, 0
		for pattern, h := range registeredRoutes(t, s) {
			gate, ok := h.(routeGate)
			if !ok {
				t.Errorf("%s node: %q is not behind the gate", role, pattern)
				continue
			}
			row, _ := routetable.Lookup(routetable.API, pattern)
			if gate.orchestratorOK != row.Allows(routetable.Orchestrator) {
				t.Errorf("%s node: %q orchestratorOK %v, row says %v", role, pattern, gate.orchestratorOK, row.Allows(routetable.Orchestrator))
			}
			if gate.refusesSandbox(httptest.NewRequest(http.MethodGet, "/", nil)) {
				t.Errorf("%s node: %q refuses as a D5 node", role, pattern)
			}
			for _, req := range sampleRequests(pattern) {
				req.TLS = orchestratorTLS()
				if peerRole, walled := gate.fromOrchestrator(req); !walled || peerRole != controlplane.NodeRoleServer {
					t.Fatalf("a server's certificate reads as %q, walled %v", peerRole, walled)
				}
				if gate.orchestratorOK {
					allowed++
					continue
				}
				// The handler underneath would panic on a nil service: a
				// 421 proves it never ran.
				before, labelled := orchestratorRefusals(), orchestratorRefusalsOf("orchestrator", pattern)
				rec := httptest.NewRecorder()
				gate.ServeHTTP(rec, req)
				if rec.Code != http.StatusMisdirectedRequest || !strings.Contains(rec.Body.String(), "call a gateway") {
					t.Errorf("%s node: %s %s from the cell = %d %q, want 421", role, req.Method, req.URL, rec.Code, rec.Body.String())
				}
				// Counted once, under the route's own pattern: the label
				// set is the route table, never a request's path.
				if orchestratorRefusals()-before != 1 || orchestratorRefusalsOf("orchestrator", pattern)-labelled != 1 {
					t.Errorf("%s node: %s %s: the refusal was not counted under %q", role, req.Method, req.URL, pattern)
				}
				walled++
			}
		}
		if walled < 200 || allowed != 7 {
			t.Fatalf("%s node: %d calls walled, %d allowed; want every route walled but the 7 commands", role, walled, allowed)
		}
	}
}

// orchestratorRefusals is every wall refusal so far, of either kind.
func orchestratorRefusals() int64 {
	var n int64
	root, _ := expvar.Get("aerolvm_cluster_orchestrator_calls_refused_total").(*expvar.Map)
	if root == nil {
		return 0
	}
	root.Do(func(kv expvar.KeyValue) {
		if inner, ok := kv.Value.(*expvar.Map); ok {
			inner.Do(func(kv expvar.KeyValue) {
				if v, ok := kv.Value.(*expvar.Int); ok {
					n += v.Value()
				}
			})
		}
	})
	return n
}

// orchestratorRefusalsOf is the wall's count for one kind and route.
func orchestratorRefusalsOf(kind, pattern string) int64 {
	root, _ := expvar.Get("aerolvm_cluster_orchestrator_calls_refused_total").(*expvar.Map)
	if root == nil {
		return 0
	}
	if inner, ok := root.Get(kind).(*expvar.Map); ok {
		if v, ok := inner.Get(pattern).(*expvar.Int); ok {
			return v.Value()
		}
	}
	return 0
}

// Who reads as an orchestrator node: only the TLS peer counts, and an
// unclear one is walled.
func TestFromOrchestrator(t *testing.T) {
	s := NewServer(discardLogger(), nil, nil, nil, remoteNode(config.NodeRoleWorker), "pat-token", nil)
	noNodeID := &x509.Certificate{DNSNames: []string{"role:" + controlplane.NodeRoleWorker}}
	unverified := peerTLSRole("orch-1", controlplane.NodeRoleServer)
	unverified.VerifiedChains = nil
	server := controlplane.NodeRoleServer
	for _, tc := range []struct {
		name   string
		tls    *tls.ConnectionState
		header string
		want   bool
		role   string
	}{
		{"a server", orchestratorTLS(), "", true, server},
		{"a node whose certificate names no role", peerTLSRole("old-1", ""), "", true, ""},
		{"a worker", peerTLSRole("w-2", controlplane.NodeRoleWorker), "", false, controlplane.NodeRoleWorker},
		{"a gateway", peerTLSRole("gw-1", controlplane.NodeRoleIngress), "", false, controlplane.NodeRoleIngress},
		{"no TLS: a token's call on the public listener", nil, "", false, ""},
		{"a client certificate nobody verified", unverified, "", false, ""},
		{"a verified certificate with no node id", &tls.ConnectionState{PeerCertificates: []*x509.Certificate{noNodeID}, VerifiedChains: [][]*x509.Certificate{{noNodeID}}}, "", true, ""},
		// The peer-id header disagrees with the certificate: mtlsPeer
		// fails on it, the wall does not.
		{"a server naming a worker in the peer-id header", orchestratorTLS(), "w-2", true, server},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes/sb-1/toolbox/process/execute", nil)
			req.TLS = tc.tls
			if tc.header != "" {
				req.Header.Set(cluster.PeerNodeIDHeader, tc.header)
			}
			if role, got := s.fromOrchestrator(req); got != tc.want || role != tc.role {
				t.Fatalf("fromOrchestrator = %q, %v; want %q, %v", role, got, tc.role, tc.want)
			}
		})
	}
}

// A walled certificate that names no role is most likely one of the
// customer's own nodes, from an external CA that left the role out: its
// refusal says so, and counts apart from the cell's (route-wall review
// P3).
func TestWallRefusalByRole(t *testing.T) {
	const exec = "/v1/sandboxes/{id}/toolbox/{path...}"
	s := NewServer(discardLogger(), nil, nil, nil, remoteNode(config.NodeRoleWorker), "pat-token", nil)
	gate, ok := registeredRoutes(t, s)[exec].(routeGate)
	if !ok {
		t.Fatal("exec is not behind the gate")
	}
	for _, tc := range []struct {
		tls        *tls.ConnectionState
		kind, text string
	}{
		{orchestratorTLS(), "orchestrator", cluster.OrchestratorCallRefusedMessage},
		{peerTLSRole("w-9", ""), "no_role", cluster.NoRoleCallRefusedMessage},
	} {
		before := orchestratorRefusalsOf(tc.kind, exec)
		req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes/sb-1/toolbox/process/execute", nil)
		req.TLS = tc.tls
		rec := httptest.NewRecorder()
		gate.ServeHTTP(rec, req)
		if rec.Code != http.StatusMisdirectedRequest || !strings.Contains(rec.Body.String(), tc.text) {
			t.Fatalf("%s: = %d %s, want 421 %q", tc.kind, rec.Code, rec.Body.String(), tc.text)
		}
		if orchestratorRefusalsOf(tc.kind, exec)-before != 1 {
			t.Fatalf("%s: not counted under %q", tc.kind, exec)
		}
	}
}

// Phase 4 d's own test: an operator token sent through the cell cannot
// reach exec. The cell's leader forwards a caller's exec to the owner
// worker over the link, with the caller's Authorization; the worker sees
// the cell's certificate. Whatever the call carries (the operator's
// token, an ordinary admin token, no token at all), it stops at the wall
// on the worker and on the gateway. The customer's own gateway forwarding
// the same call is not stopped.
func TestOperatorTokenThroughTheCellCannotReachExec(t *testing.T) {
	set, operator, ordinary := opTokens(t)
	const exec = "/v1/sandboxes/sb-1/toolbox/process/execute"
	for _, role := range []string{config.NodeRoleWorker, config.NodeRoleIngress} {
		cfg := remoteNode(role)
		svc := service.New(cfg, discardLogger(), storeWith(t, "wall-"+role), nil, nil, nil, nil, nil, nil)
		svc.AttachCluster(liveCluster{cluster.NewNoop("node-1", "http://node-1", "")})
		srv := opNode(set, cfg, svc)
		for _, tc := range []struct {
			name      string
			tls       *tls.ConnectionState
			bearer    string
			forwarded bool
			walled    bool
		}{
			{"the operator's token, forwarded by the cell", orchestratorTLS(), operator, true, true},
			{"the operator's token, the cell calling as itself", orchestratorTLS(), operator, false, true},
			{"an ordinary admin token, forwarded by the cell", orchestratorTLS(), ordinary, true, true},
			{"no token: the cell's certificate alone", orchestratorTLS(), "", false, true},
			{"a node whose certificate names no role", peerTLSRole("old-1", ""), ordinary, true, true},
			{"an ordinary token, forwarded by the customer's gateway", peerTLSRole("gw-1", controlplane.NodeRoleIngress), ordinary, true, false},
			{"an ordinary token on the public listener", nil, ordinary, false, false},
		} {
			t.Run(role+"/"+tc.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, exec, strings.NewReader(`{"command":"id"}`))
				req.RemoteAddr = "10.0.0.9:7002"
				req.TLS = tc.tls
				if tc.bearer != "" {
					req.Header.Set("Authorization", "Bearer "+tc.bearer)
				}
				if tc.forwarded {
					req.Header.Set(cluster.HeaderForwarded, "1")
				}
				before := orchestratorRefusals()
				rec := httptest.NewRecorder()
				srv.Handler().ServeHTTP(rec, req)
				walled := rec.Code == http.StatusMisdirectedRequest &&
					(strings.Contains(rec.Body.String(), cluster.OrchestratorCallRefusedMessage) || strings.Contains(rec.Body.String(), cluster.NoRoleCallRefusedMessage))
				if walled != tc.walled {
					t.Fatalf("= %d %s, want walled %v", rec.Code, rec.Body.String(), tc.walled)
				}
				// Not walled, the call reaches exec itself, which looks
				// the sandbox up.
				if !tc.walled && (rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "sandbox not found")) {
					t.Fatalf("= %d %s, want exec's own 404", rec.Code, rec.Body.String())
				}
				if moved := orchestratorRefusals() - before; (moved == 1) != tc.walled {
					t.Fatalf("refusal counter moved by %d, want walled %v", moved, tc.walled)
				}
			})
		}
		// An allow-listed command passes the wall and meets its own
		// checks (the move handler wants a call for this node, from the
		// leader).
		req := httptest.NewRequest(http.MethodPost, "/v1/cluster/nodes/node-2/move", strings.NewReader(`{}`))
		req.TLS = orchestratorTLS()
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code == http.StatusMisdirectedRequest {
			t.Fatalf("%s node: the move command was walled: %s", role, rec.Body.String())
		}
	}
}

// With remote mode off nothing changes: a single node, a flat cluster's
// server, worker and gateway mount every route as it was, with no gate, and
// a server peer's exec reaches the route's own authentication.
func TestRouteWallOffWithoutRemoteMode(t *testing.T) {
	set, _, ordinary := opTokens(t)
	for name, cfg := range map[string]config.Config{
		"single node":  {},
		"flat server":  {EnableCluster: true, NodeRole: config.NodeRoleServer},
		"flat worker":  {EnableCluster: true, NodeRole: config.NodeRoleWorker},
		"flat gateway": {EnableCluster: true, NodeRole: config.NodeRoleIngress},
		// Remote mode needs a cluster; config refuses it alone, and the
		// server does not build a wall for it either.
		"remote mode with the cluster off": {ClusterOrchestratorRemote: true},
	} {
		t.Run(name, func(t *testing.T) {
			s := opNode(set, cfg, nil)
			if s.orchestratorWall || s.noSandboxRoutes {
				t.Fatalf("gate rules on: wall %v, D5 %v", s.orchestratorWall, s.noSandboxRoutes)
			}
			for pattern, h := range registeredRoutes(t, s) {
				if _, gated := h.(routeGate); gated {
					t.Errorf("%q is behind the gate", pattern)
				}
			}
			before := orchestratorRefusals()
			req := httptest.NewRequest(http.MethodGet, "/v1/whoami", nil)
			req.TLS = orchestratorTLS()
			req.Header.Set("Authorization", "Bearer "+ordinary)
			rec := httptest.NewRecorder()
			s.Handler().ServeHTTP(rec, req)
			if rec.Code == http.StatusMisdirectedRequest || orchestratorRefusals() != before {
				t.Fatalf("a server peer's call = %d %s", rec.Code, rec.Body.String())
			}
		})
	}
}
