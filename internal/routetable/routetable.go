// Package routetable is the one route table of the managed sandbox plane
// (plans/managed-sandbox-plane.md Phase 4 d, "One route table", ER8, D28):
// one row for every route an admin or a cluster peer can reach, saying who
// may call it, whether it writes an action-log event, and whether it is a
// sandbox data route.
//
// Five checks read it, so there is one list to keep, not five:
//
//	check                  plan             built  column
//	the data-route wall    Phase 4 d        yes    Callers: Orchestrator
//	the action-log check   Phase 4 g        yes    ActionLog
//	the fleet-ticket check Phase 5 item 6   yes    Callers: FleetTicket,
//	                                               Ticket, AerolOnRemoteCell,
//	                                               AerolOnServerNode
//	the enrollment grants  Phase 5 item 3   yes    Callers: Enrollment
//	the node self-call     #2015            yes    Callers: Peer
//	check
//	the node-forward       #2406            yes    Callers: Peer,
//	check                                          LocalTool
//
// The node self-call check. A node calls a few of the customer's API
// routes as itself, with its own certificate and no forward marker:
// membership, the leader, an owner's capacity, and leaving or reading
// itself (selfCall). On every other customer route a node only carries a
// forward, which has the marker. So pkg/api/apihttp refuses a node with
// no marker on a customer route whose row does not name Peer, and DoPeer
// (internal/cluster) counts a call this node sends that a peer would
// refuse that way (PeerReaches).
//
// The node-forward check. A node joined without the admin token holds a
// token of its own for the tools on its machine (the aerolvm CLI, the SSH
// gateway). No other node knows that token, so when such a call must run
// on another node, the node drops the token and speaks for the call as
// itself (X-Cluster-Caller: node). That token works on its own node only
// (#2406): such a forward goes only to a route whose row names Peer, which
// the node reaches as itself anyway, or LocalTool, a call a node's tool
// must make on another node. Anything else stays on the node, with an
// answer that names the node to run it on (internal/cluster
// local_tool_forwards.go), and a peer refuses it too (pkg/api/apihttp
// node_forwards.go).
//
// The fleet-ticket check. Aerol's fleet manager keeps no standing token
// for any cell: each call carries a ticket that names one cell, one
// action and the exact request, and lives five minutes (pkg/fleetticket).
// A server of a remote cell (a link listener) takes one only on a row
// with FleetTicket, and only when the ticket's action is the row's Ticket
// (pkg/api fleet_ticket.go). So the row decides what Aerol may do on a
// customer's cell. The rows give Aerol the rollout, node care, the server
// join token, and taking a server out of the cell (delete, Raft removal,
// "gone"); the customer's admin keeps placement deletes, the deletes of
// their own gateways and workers, and the rest of token admin. With the
// other rows a break-in at Aerol can stop a rollout or cordon a node, but
// not delete a sandbox. The server join token is the exception, by design: it
// seats a new server, and a server holds what Aerol's own servers on the
// cell already hold (the CA key, a Raft seat). On a remote cell Aerol
// runs those servers, so it adds a machine, not a new holder of that
// power; it is still one call, for that exact request, within minutes.
//
// The wall. In remote mode (SB_CLUSTER_ORCHESTRATOR=remote) a gateway or
// worker sits in the customer's network and the orchestrator cell sits at
// Aerol. Orchestrator nodes are cluster servers, and a server is the
// operator's equal on every node it can reach (G10), so without a wall
// Aerol could run exec on a customer's sandbox with its own certificate,
// or with any token it sends. So in remote mode a node serves a call from
// an orchestrator node only on a route whose row names Orchestrator: the
// routes behind 5.3's cell-to-node rows. It is an allow-list because a
// new route must be refused until someone decides otherwise. pkg/api
// (route_gate.go) applies it on the API handler, and internal/cluster
// (route_wall.go) on the internal listener's own routes.
//
// The route test (pkg/api route_table_test.go) walks every mux below and
// fails on a route with no row, and on a row with no route. It also holds
// the rules the columns must keep, so a new route has to pick a side.
//
// What the table does not list, and why it need not:
//
//   - The ingress proxy (pkg/api/ingressproxy): a loopback listener that
//     is Caddy's upstream for preview traffic. It carries no admin or peer
//     route and no peer certificate reaches it.
//   - Local sockets: liveness (pkg/daemon/liveness.go), the audit ingest
//     (internal/service/audit_ingest.go, loopback, a per-sandbox capability),
//     the isolate bundle socket (pkg/isolate/host.go). Only this host
//     reaches them.
//   - The link's streams (internal/cluster/link*.go): "call" and "sync" go
//     from a node to the cell; "relay" lets the cell reach a node's internal
//     listener (ER11: only live workers' internal port, or the gateway's
//     own), where the Internal and API rows apply. The link adds no route.
package routetable

import (
	"net/http"
	"sort"
	"sync"

	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/fleetticket"
)

// Listener is one HTTP surface that serves rows.
type Listener string

const (
	// API is pkg/api's handler: the public API listener, and every call
	// the internal listener's catch-all hands on (internal_server.go).
	API Listener = "api"
	// Internal is the cluster's internal mTLS listener's own routes.
	Internal Listener = "internal"
	// Join is the join listener, on servers only (join_server.go): TLS,
	// no client certificate, a join token or a signed certificate in the
	// body.
	Join Listener = "join"
)

// Caller is a set of the kinds of caller a route serves.
type Caller uint8

const (
	// Anyone is a public route: no credential, or one the handler checks
	// itself (an envd token, a join token).
	Anyone Caller = 1 << iota
	// Customer is the customer's own callers holding the route's
	// permission: people, API tokens, sandbox tokens. On an admin route
	// this is the plan's "customer admin".
	Customer
	// FleetTicket is Aerol's fleet manager with a five-minute ticket for
	// one cell, one action and one request (Phase 5 item 6). Only a
	// server of a remote cell takes one, and only on these rows.
	FleetTicket
	// Peer is a cluster node calling as itself over mTLS: node to node in
	// a flat cluster, and the customer's gateways and workers to each
	// other or to the cell in remote mode. A customer row names it only
	// for a call a node makes as itself (selfCall); a node that calls
	// any other customer route with no forward marker is refused.
	Peer
	// Orchestrator is an orchestrator node calling a remote-mode node:
	// the 4 d allow-list.
	Orchestrator
	// Enrollment is a remote cell's operator, in the customer's cluster,
	// with the enrollment credential (Phase 5 item 3): the reads and node
	// actions it needs to run the customer's gateways and workers, and
	// their join tokens. Never a server node and never a server join
	// token. pkg/api/v1's routes grant it (routes.go, Deps.enrolled) and
	// the route test checks that those grants and these rows agree.
	Enrollment
	// LocalTool is a node speaking for a call a tool on its own machine
	// made with the node's own token (X-Cluster-Caller: node, #2406). That
	// token works on its own node only, so a row names this only for a
	// call such a tool must make on another node: the SSH gateway's. A
	// row that names Peer takes such a forward too: the node reaches it as
	// itself anyway. internal/cluster NodeForwardAllowed holds what each
	// of these rows also needs from the call.
	LocalTool
)

// ActionLogMode is how a route's call writes to the action log on a
// remote cell (Phase 4 g). Every call on a logged row writes its outcome
// (the status it answered) after the handler; the mode says what else.
type ActionLogMode uint8

const (
	// NoActionLog: a read, a sandbox call or a peer route; nothing is
	// written.
	NoActionLog ActionLogMode = iota
	// InApply: the route makes one raft write, and that write carries the
	// call, so the apply that makes the change writes the event in the
	// same entry. A leader change cannot lose it.
	InApply
	// IntentOutcome: the route makes no raft write (a file, a goroutine, a
	// raft RPC) or many (evacuate's moves), so the edge writes the call's
	// intent before the handler. An intent with no outcome reads as
	// "outcome unknown".
	IntentOutcome
	// OutcomeOnly: the route makes no raft write and does its whole work
	// in the leader's memory before it answers (the edge state report).
	// There is no apply to carry the call and no step left half done to
	// mark with an intent, so the edge writes the outcome only.
	OutcomeOnly
)

// Logs reports whether a call on the row writes anything.
func (m ActionLogMode) Logs() bool { return m != NoActionLog }

// Row is one route's entry.
type Row struct {
	Callers Caller
	// ActionLog: on a remote-mode cell the call writes to the log the
	// customer reads (Phase 4 g), in this mode. Every admin write does.
	ActionLog ActionLogMode
	// SandboxData: the call carries a sandbox's own data, or a way in to
	// it: exec, file, session and code-interpreter bytes, env values and
	// sealed secrets, the create body (env in plain text), snapshot and
	// WASM checkpoint bytes, uploaded code, audit events, and the tokens
	// that open any of these. 5.3 keeps all of it off the link.
	SandboxData bool
	// Why says, for an Orchestrator row, which 5.3 cell-to-node row the
	// route serves.
	Why string
	// Ticket is, on a FleetTicket row, the action a ticket must name to be
	// taken here ("node.drain"). One action per route, so a ticket to
	// cordon a node cannot uncordon it.
	Ticket string
	// AerolOnRemoteCell: on a server of a remote cell, the route is
	// Aerol's, because it changes the servers Aerol runs (rollouts, the
	// leader). The customer's people and tokens are refused there; a
	// ticket, the cell's PAT (break-glass) and the cell's Kubernetes
	// operator token, which lives with Aerol's servers, are taken. A flat
	// cluster and a single node keep the row's Callers as they are.
	AerolOnRemoteCell bool
	// AerolOnServerNode: on a server of a remote cell, the route is
	// Aerol's when its {id} names one of the cell's servers, because it
	// takes that server out of the cell or fences it (delete, Raft
	// removal, "gone"). The leader decides which node is a server, from
	// the cell's own records (internal/cluster server_node.go); a
	// follower sends the customer's call there. Gateways and workers
	// stay the customer admin's, and a ticket on such a row acts on a
	// server only. A flat cluster and a single node keep the row's
	// Callers as they are.
	AerolOnServerNode bool
	// BodyInPath: the route's {sha256} names the body's SHA-256 and the
	// handler refuses any other bytes (a release file upload). A ticket's
	// body hash is then checked against the path, so a file of up to
	// 256 MiB streams to the handler instead of being read first.
	BodyInPath bool
}

// Allows reports whether c may call the route.
func (r Row) Allows(c Caller) bool { return r.Callers&c != 0 }

// Lookup returns pattern's row on l. A pattern with no row is not allowed
// to anyone the wall checks: callers treat !ok as a refusal.
func Lookup(l Listener, pattern string) (Row, bool) {
	row, ok := tables[l][pattern]
	return row, ok
}

// PeerReaches finds the row a request reaches when a node sends it to
// another node's internal listener: that listener's own route, or,
// through its catch-all ("/"), the API route the API mux picks for the
// method and path, by the mux's own rules. A sender has no r.Pattern to
// read (only the mux that serves a request sets it), so DoPeer asks this
// before a call goes. ok is false when no row matches: the peer answers
// 404 or 405 there, and no route runs.
func PeerReaches(r *http.Request) (l Listener, pattern string, row Row, ok bool) {
	if pattern, row, ok = matchRow(internalMux(), internalRows, r); ok && pattern != "/" {
		return Internal, pattern, row, true
	}
	if pattern, row, ok = matchRow(apiMux(), apiRows, r); ok {
		return API, pattern, row, true
	}
	return "", "", Row{}, false
}

// internalMux and apiMux hold the internal and API rows' patterns, only to
// match a request against them; their handlers never run.
var (
	internalMux = sync.OnceValue(func() *http.ServeMux { return rowMux(internalRows) })
	apiMux      = sync.OnceValue(func() *http.ServeMux { return rowMux(apiRows) })
)

// rowMux is a mux with every pattern of rows. ServeMux panics on a pattern
// it cannot take; the route test registers each row's pattern on the real
// mux, so that is a broken table, and the answer is nil (nothing matches)
// rather than a panic in every peer call. TestPeerReaches fails on it.
func rowMux(rows map[string]Row) (mux *http.ServeMux) {
	defer func() {
		if recover() != nil {
			mux = nil
		}
	}()
	mux = http.NewServeMux()
	for p := range rows {
		mux.Handle(p, http.NotFoundHandler())
	}
	return mux
}

// matchRow is the row of the pattern mux picks for r.
func matchRow(mux *http.ServeMux, rows map[string]Row, r *http.Request) (string, Row, bool) {
	if mux == nil || r == nil || r.URL == nil {
		return "", Row{}, false
	}
	_, pattern := mux.Handler(r)
	row, ok := rows[pattern]
	return pattern, row, ok
}

// Patterns lists l's rows, sorted, for the route test.
func Patterns(l Listener) []string {
	out := make([]string, 0, len(tables[l]))
	for p := range tables[l] {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// Listeners lists every listener with rows.
func Listeners() []Listener { return []Listener{API, Internal, Join} }

// The kinds of row the tables use. Admin writes carry ActionLog; reads do
// not (4 g covers actions, not lookups).
var (
	public     = Row{Callers: Anyone}
	publicData = Row{Callers: Anyone, SandboxData: true}
	call       = Row{Callers: Customer}
	data       = Row{Callers: Customer, SandboxData: true}
	admin      = Row{Callers: Customer, ActionLog: InApply}
	adminData  = Row{Callers: Customer, ActionLog: InApply, SandboxData: true}
	peer       = Row{Callers: Peer}
	peerData   = Row{Callers: Peer, SandboxData: true}
	joinLog    = Row{Callers: Anyone, ActionLog: InApply}
)

// fleet is an admin write the customer's admin and a fleet ticket for
// action may both make.
func fleet(action string) Row {
	return Row{Callers: Customer | FleetTicket, ActionLog: InApply, Ticket: action}
}

// ticketRead is a read the customer's admin and a fleet ticket for action
// may both make. A read logs no action, so a ticket read is the one ticket
// row with no action log; the route test keeps a list of them, and takes
// only a GET on it.
func ticketRead(action string) Row {
	return Row{Callers: Customer | FleetTicket, Ticket: action}
}

// aerol is fleet, but on a remote cell the route is Aerol's
// (AerolOnRemoteCell).
func aerol(action string) Row {
	r := fleet(action)
	r.AerolOnRemoteCell = true
	return r
}

// aerolRead is ticketRead, but on a remote cell the route is Aerol's
// (AerolOnRemoteCell): what Aerol's side reads of its own work there,
// which the customer reads at their gateways instead.
func aerolRead(action string) Row {
	r := ticketRead(action)
	r.AerolOnRemoteCell = true
	return r
}

// aerolServerNode is fleet, but on a remote cell the route is Aerol's
// when it names a server (AerolOnServerNode), and a ticket for action
// acts on a server only.
func aerolServerNode(action string) Row {
	r := fleet(action)
	r.AerolOnServerNode = true
	return r
}

// steps marks r as a route that logs its intent and its outcome
// (IntentOutcome): it makes no raft write, or many.
func steps(r Row) Row {
	r.ActionLog = IntentOutcome
	return r
}

// outcomeOnly marks r as a route that logs its outcome only
// (OutcomeOnly): it makes no raft write and acts in memory.
func outcomeOnly(r Row) Row {
	r.ActionLog = OutcomeOnly
	return r
}

// bodyInPath marks r's {sha256} as its body's hash (Row.BodyInPath).
func bodyInPath(r Row) Row {
	r.BodyInPath = true
	return r
}

// ServerJoinTokenAction is the action a fleet ticket names to make a
// server join token (POST /v1/cluster/join-tokens). The join-token handler
// checks it again, apart from the row (pkg/api/v1 enrollment.go): a server
// token is the one call that hands out the cell's CA key and a Raft seat.
const ServerJoinTokenAction = "cluster.server-join-token"

// EnrollmentCredentialAction and EnrollmentCredentialRevokeAction are the
// actions a fleet ticket names to make an enrollment token (POST
// /v1/tokens) and to revoke one (DELETE /v1/tokens/{id}). On a remote cell
// Aerol makes the customer's operator its enrollment credential, and Aerol's
// fleet manager holds no standing token for the cell to do it with. The
// token handlers check them again, apart from the rows (pkg/api/v1
// tokens.go): a ticket makes or revokes an enrollment token and nothing
// else, never a token that could act for the customer's people.
const (
	EnrollmentCredentialAction       = controlplane.TicketMakeEnrollmentCredential
	EnrollmentCredentialRevokeAction = controlplane.TicketRevokeEnrollmentCredential
)

// EnrollmentCredentialStatusAction is the action a fleet ticket names to
// read one enrollment token (GET /v1/tokens/{id}): its first use tells the
// fleet manager a replacement has worked. The handler checks the token's
// role again, apart from the row: a ticket reads an enrollment token and
// no other.
const EnrollmentCredentialStatusAction = controlplane.TicketReadEnrollmentCredential

// enrolled is r for a route the enrollment credential may call too.
func enrolled(r Row) Row {
	r.Callers |= Enrollment
	return r
}

// selfCall is r for a customer route that a node also calls as itself,
// with its certificate and no forward marker (#2015). The grants in
// pkg/api/v1 still decide what each node role may do there. Adding a row
// here lets every node reach the route that way: name the call that needs
// it.
func selfCall(r Row) Row {
	r.Callers |= Peer
	return r
}

// localTool is r for a call a node's own tool must make on another node,
// which the node then speaks for (LocalTool, #2406). Adding a row here
// lets a tool holding any node's own token reach the route on every node:
// name the tool and the call that needs it. The rows today are the SSH
// gateway's, for a sandbox another node runs: its key check, GET
// /v1/sandboxes/{id} (pkg/sshgateway fetchRemoteSandbox; the row is data
// for its env, which only include_env returns and the gateway never asks
// for), and the session it bridges, the two sessions rows
// (remoteSessionEndpoint).
func localTool(r Row) Row {
	r.Callers |= LocalTool
	return r
}

// command is a cell-to-node command (5.3): the leader calls it on a node,
// so in remote mode the orchestrator does.
func command(why string) Row { return Row{Callers: Peer | Orchestrator, Why: why} }

var tables = map[Listener]map[string]Row{
	API:      apiRows,
	Internal: internalRows,
	Join:     joinRows,
}

// internalRows are internal_server.go's own routes.
var internalRows = map[string]Row{
	"POST /internal/apply":     peer, // a Raft apply a node forwards to the leader
	"GET /internal/read-index": peer, // a restarted follower asks the leader
	// a node asks the leader whether to adopt the cell's generation id or
	// reset its copy; no data, only the verdict
	"GET /internal/cell-generation": peer,
	"POST /internal/capacity":       peer, // a node behind the link pushes its capacity to the cell
	// a data plane's gateway sends the edge state report to the leader
	// over the link; the handler takes it from a pinned gateway only
	// (internal/cluster edge_state_link.go)
	"POST /internal/edge-state": peer,
	"/": {
		Callers: Peer | Orchestrator,
		Why:     "hands every other call to the API handler, where the call's own API row decides",
	},
}

// joinRows are join_server.go's routes. Servers only, so the wall never
// meets them; 4 g logs node admissions.
var joinRows = map[string]Row{
	"GET /v1/join/cluster-info":    public,
	"POST /v1/join":                joinLog,
	"POST /v1/join/preflight":      public,
	"POST /v1/join/by-certificate": joinLog,
	"/":                            public, // 404 for every other path
}

// apiRows are pkg/api's routes: v1, the SDK facades, /mcp, the dashboard,
// sign-in discovery and pprof.
var apiRows = map[string]Row{
	// Public by design (route_registry_test.go publicRoutes).
	"GET /health":                                   public,
	"GET /ready":                                    public,
	"GET /ui":                                       public,
	"GET /ui/":                                      public,
	"GET /.well-known/aerolvm-auth":                 public,
	"GET /.well-known/openid-configuration":         public,
	"GET /.well-known/jwks.json":                    public,
	"GET /.well-known/oauth-protected-resource":     public,
	"GET /.well-known/oauth-protected-resource/mcp": public,
	"/e2b/runtime":                                  publicData, // envd proxy: exec and files, guarded by the envd token
	"/e2b/runtime/":                                 publicData,

	// Who is calling, and the MCP surface (every tool runs in a sandbox).
	"GET /v1/whoami": enrolled(call),
	"/mcp":           data,

	// Sandbox data: exec, files, sessions, the toolbox.
	"/v1/sandboxes/{id}/toolbox":                          data,
	"/v1/sandboxes/{id}/toolbox/{path...}":                data,
	"/v1/sandboxes/{id}/sessions":                         localTool(data),
	"/v1/sandboxes/{id}/sessions/{path...}":               localTool(data),
	"POST /v1/sandboxes/{id}/tokens":                      data, // mints an exec credential
	"POST /v1/sandboxes/{id}/tokens/revoke":               data,
	"GET /v1/sandboxes/{id}/audit":                        data, // the customer's audit events
	"POST /v1/audit/verify":                               data, // reads the audit events to check them
	"POST /v1/sandboxes":                                  data, // the create body holds env in plain text
	"GET /v1/sandboxes":                                   data, // env with include_env
	"GET /v1/sandboxes/{id}":                              localTool(data),
	"POST /v1/images/build":                               data, // the build context
	"POST /v1/wasm-modules":                               data, // the customer's code
	"POST /v1/wasm-modules/push":                          data,
	"POST /v1/js-bundles":                                 data,
	"DELETE /v1/sandboxes/{id}":                           call,
	"POST /v1/sandboxes/{id}/start":                       call,
	"POST /v1/sandboxes/{id}/stop":                        call,
	"POST /v1/sandboxes/{id}/resize":                      call,
	"POST /v1/sandboxes/{id}/snapshot":                    call, // the bytes stay on the node
	"PUT /v1/sandboxes/{id}/lifecycle":                    call,
	"POST /v1/sandboxes/{id}/ports/{port}":                call,
	"DELETE /v1/sandboxes/{id}/ports/{port}":              call,
	"GET /v1/sandboxes/{id}/custom-domains":               call,
	"POST /v1/sandboxes/{id}/custom-domains":              call,
	"GET /v1/sandboxes/{id}/custom-domains/dns":           call,
	"DELETE /v1/sandboxes/{id}/custom-domains/{hostname}": call,
	"GET /v1/sandboxes/{id}/mounts":                       call,
	"GET /v1/sandboxes/{id}/network/learned":              call,
	"GET /v1/sandboxes/{id}/network/usage":                call,
	"PATCH /v1/sandboxes/{id}/network/limits":             call,
	"PUT /v1/sandboxes/{id}/network/policy":               call,
	"POST /v1/network/policy/check":                       call,
	"GET /v1/snapshots":                                   call,
	"POST /v1/snapshots":                                  call,
	"GET /v1/snapshots/{id}":                              call,
	"DELETE /v1/snapshots/{id}":                           call,
	"GET /v1/wasm-modules":                                call,
	"GET /v1/wasm-modules/{id}":                           call,
	"DELETE /v1/wasm-modules/{id}":                        call,
	"GET /v1/js-bundles":                                  call,
	"GET /v1/js-bundles/{id}":                             call,
	"DELETE /v1/js-bundles/{id}":                          call,
	"GET /v1/egress-profiles":                             call,
	"GET /v1/egress-profiles/{name}":                      call,
	"PUT /v1/egress-profiles/{name}":                      call,
	"DELETE /v1/egress-profiles/{name}":                   call,
	"GET /v1/runtimes":                                    call,
	"GET /v1/capacity":                                    selfCall(call), // a server's capacity-lease loop reads each owner's capacity
	"GET /v1/confidential":                                call,
	"GET /v1/metrics":                                     call,

	// Daytona facade.
	"/daytona/toolbox/{id}":                                    data,
	"/daytona/toolbox/{id}/{path...}":                          data,
	"POST /daytona/sandbox":                                    data, // create: env in plain text
	"GET /daytona/sandbox/{idOrName}":                          data, // env with include_env
	"GET /daytona/sandbox":                                     call,
	"GET /daytona/sandbox/paginated":                           call,
	"DELETE /daytona/sandbox/{idOrName}":                       call,
	"GET /daytona/sandbox/{idOrName}/ports/{port}/preview-url": call, // a URL; the token is empty
	"GET /daytona/sandbox/{id}/toolbox-proxy-url":              call,
	"POST /daytona/sandbox/{idOrName}/autoarchive/{interval}":  call,
	"POST /daytona/sandbox/{idOrName}/autodelete/{interval}":   call,
	"POST /daytona/sandbox/{idOrName}/autostop/{interval}":     call,
	"POST /daytona/sandbox/{idOrName}/resize":                  call,
	"POST /daytona/sandbox/{idOrName}/snapshot":                call,
	"POST /daytona/sandbox/{idOrName}/start":                   call,
	"POST /daytona/sandbox/{idOrName}/stop":                    call,
	"PUT /daytona/sandbox/{idOrName}/labels":                   call,
	"GET /daytona/snapshots":                                   call,
	"POST /daytona/snapshots":                                  call,
	"GET /daytona/snapshots/{id}":                              call,
	"DELETE /daytona/snapshots/{id}":                           call,
	"GET /daytona/volumes":                                     call,
	"POST /daytona/volumes":                                    call,
	"GET /daytona/volumes/by-name/{name}":                      call,
	"GET /daytona/volumes/{volumeId}":                          call,
	"DELETE /daytona/volumes/{volumeId}":                       call,

	// E2B facade.
	"POST /e2b/sandboxes":                 data, // create: env in plain text
	"POST /e2b/v2/sandboxes":              data,
	"POST /e2b/sandboxes/{id}/connect":    data, // hands out the envd token
	"POST /e2b/v2/sandboxes/{id}/connect": data,
	"GET /e2b/sandboxes":                  call,
	"GET /e2b/v2/sandboxes":               call,
	"GET /e2b/sandboxes/{id}":             call,
	"DELETE /e2b/sandboxes/{id}":          call,
	"POST /e2b/sandboxes/{id}/pause":      call,
	"POST /e2b/sandboxes/{id}/snapshots":  call,
	"POST /e2b/sandboxes/{id}/timeout":    call,
	"PUT /e2b/sandboxes/{id}/network":     call,
	"GET /e2b/snapshots":                  call,
	"DELETE /e2b/templates/{id}":          call,

	// Runloop facade: one pattern each, dispatched by hand (create, exec
	// and files among them).
	"/runloop/v1/devboxes":  data,
	"/runloop/v1/devboxes/": data,

	// Tokens and identity (customer admin; 4 g logs every change). A
	// ticket may make or revoke the enrollment credential only; the
	// handlers refuse it any other token (EnrollmentCredentialAction).
	"GET /v1/tokens":                  call,
	"GET /v1/tokens/{id}":             ticketRead(EnrollmentCredentialStatusAction), // the fleet manager reads an enrollment credential's first use (#2309)
	"POST /v1/tokens":                 fleet(EnrollmentCredentialAction),
	"POST /v1/tokens/renew":           enrolled(admin), // the customer's operator renews its own credential (#2300); the handler takes the enrollment credential only
	"DELETE /v1/tokens/{id}":          fleet(EnrollmentCredentialRevokeAction),
	"GET /v1/identity/roles":          call,
	"PUT /v1/identity/roles/{tag}":    admin,
	"DELETE /v1/identity/roles/{tag}": admin,
	"POST /v1/identity/keys/rotate":   admin,
	// The customer's approval of a remote cell's identity file, at the
	// signer gateway that keeps the approval key: never a ticket, never
	// the cell (internal/service identity_approval.go).
	"GET /v1/identity/signin/proposals":               call,
	"GET /v1/identity/signin/proposals/{id}":          call,
	"POST /v1/identity/signin/proposals/{id}/approve": admin,
	"GET /v1/identity/signin/file":                    call,
	"GET /v1/identity/signin/helm":                    call,
	"POST /v1/identity/signin/helm/approve":           admin,
	// The other side, on a remote cell's servers: Aerol proposes a file
	// and withdraws it, and reads where its proposals stand (Aerol's side
	// that calls these is planned, Phase 4i). Each
	// is Aerol's there (a ticket, the cell's PAT, the cell's operator
	// token), never the customer's, who reads and approves at a gateway
	// (pkg/api/v1 signin_console.go). One proposal is one raft write.
	"GET /v1/cluster/signin/proposals":         aerolRead(fleetticket.ActionSignInProposals),
	"GET /v1/cluster/signin/file":              aerolRead(fleetticket.ActionSignInFile),
	"POST /v1/cluster/signin/proposals":        aerol("signin.propose"),
	"DELETE /v1/cluster/signin/proposals/{id}": aerol("signin.withdraw"),
	// A new acme-dns login for the data plane (pkg/edgedns next_login.go).
	// Aerol offers it, withdraws it and reads the operator's ack: Aerol runs
	// acme-dns and the Aerol name's zone. Only the data plane's operator
	// reads the login and acks it, with its enrollment credential (pkg/api/v1
	// next_login.go refuses the customer's people, whom these rows let by).
	// The leader keeps it in memory, so the writes log their outcome only.
	"PUT /v1/cluster/edge-acme-dns/next-login":        outcomeOnly(aerol("cluster.edge-acme-dns.offer")),
	"DELETE /v1/cluster/edge-acme-dns/next-login":     outcomeOnly(aerol("cluster.edge-acme-dns.withdraw")),
	"GET /v1/cluster/edge-acme-dns/next-login/status": aerolRead(fleetticket.ActionNextLoginStatus),
	"GET /v1/cluster/edge-acme-dns/next-login":        enrolled(call),
	"POST /v1/cluster/edge-acme-dns/next-login/ack":   outcomeOnly(enrolled(admin)),

	// Fleet admin: reads.
	"GET /v1/cluster/brake":    call,
	"GET /v1/cluster/unplaced": call,
	// The deleted nodes, for the admin's check after a restore.
	"GET /v1/cluster/denied-nodes": call,
	// The admin's keep and delete after a restore: the customer's people
	// only, never a fleet ticket (a delete destroys a tenant's sandbox).
	// One call decides many rows, each its own write.
	"POST /v1/cluster/unplaced/keep":                steps(admin),
	"POST /v1/cluster/unplaced/delete":              steps(admin),
	"GET /v1/cluster/create-control":                call,
	"GET /v1/cluster/edge-state":                    ticketRead(fleetticket.ActionEdgeState),  // the fleet manager reads it to point an Aerol name at the edge
	"GET /v1/cluster/leader":                        selfCall(call),                           // Agent.Leader
	"GET /v1/cluster/link-status":                   ticketRead(fleetticket.ActionLinkStatus), // the enrollment service reads that the new data plane linked (Phase 5 Q7)
	"GET /v1/cluster/members":                       selfCall(enrolled(call)),                 // Agent.Members
	"GET /v1/cluster/join-tokens":                   call,
	"GET /v1/cluster/nodes/{id}":                    selfCall(enrolled(call)), // Agent.NodeDetail, its own id
	"GET /v1/cluster/nodes/{id}/audit-export":       enrolled(call),
	"GET /v1/cluster/nodes/{id}/upgrade-prepare":    enrolled(call),
	"GET /v1/cluster/placements/{id}":               call,
	"GET /v1/cluster/sandbox-index":                 call,
	"GET /v1/cluster/sandboxes/{id}/secret-holders": call,
	"GET /v1/cluster/storage-retirements":           call,
	"GET /v1/cluster/ingress-route/{id}":            call,
	"GET /v1/cluster/upgrade":                       enrolled(call),
	"GET /v1/cluster/sub-ca-renewal":                enrolled(call),
	"GET /v1/cluster/upgrade/signing":               call,
	"HEAD /v1/cluster/upgrade/files/{sha256}":       call,
	"GET /v1/node/upgrade":                          call,
	"GET /v1/node/upgrade-prepare":                  call,
	"HEAD /v1/node/upgrade/files/{sha256}":          call,
	"GET /v1/ingress/dns":                           call,
	"GET /v1/teams/{team}/quota":                    call,
	"GET /v1/templates":                             call,
	"GET /v1/templates/{id}":                        call,
	"GET /v1/warm-pools":                            call,
	"GET /v1/warm-pools/{image...}":                 call,
	"GET /debug/vars":                               call,
	"GET /debug/pprof/":                             call,
	"GET /debug/pprof/cmdline":                      call,
	"GET /debug/pprof/profile":                      call,
	"GET /debug/pprof/symbol":                       call,
	"POST /debug/pprof/symbol":                      call, // a read sent as POST
	"GET /debug/pprof/trace":                        call,

	// Fleet admin: writes the fleet manager may make with a ticket
	// (Phase 5 item 6), one action per route. Node care (drain, cordon,
	// evacuate, fetching a new version ahead) stays the customer's
	// admin's too. Uncordon undoes a cordon, so it goes with it.
	"POST /v1/cluster/nodes/{id}/upgrade-prepare": steps(enrolled(fleet("node.upgrade-prepare"))),
	"POST /v1/cluster/nodes/{id}/drain":           fleet("node.drain"),
	"POST /v1/cluster/nodes/{id}/cordon":          enrolled(fleet("node.cordon")),
	"POST /v1/cluster/nodes/{id}/uncordon":        fleet("node.uncordon"),
	"POST /v1/cluster/nodes/{id}/evacuate":        steps(enrolled(fleet("node.evacuate"))),
	// Rollouts and the leader change the servers, which on a remote cell
	// Aerol runs: there they are Aerol's, with the cell's PAT kept for
	// break-glass (AerolOnRemoteCell). Anywhere else the customer's admin
	// keeps them. The file upload's ticket names the file by the hash in
	// its path, so the file is not read twice.
	"POST /v1/cluster/upgrade":               aerol("rollout.start"),
	"POST /v1/cluster/upgrade/stop":          aerol("rollout.stop"),
	"POST /v1/cluster/upgrade/resume":        aerol("rollout.resume"),
	"POST /v1/cluster/upgrade/finalize":      aerol("rollout.finalize"),
	"POST /v1/cluster/upgrade/rollback":      aerol("rollout.rollback"),
	"PUT /v1/cluster/upgrade/files/{sha256}": steps(bodyInPath(aerol("rollout.upload-file"))),
	"POST /v1/cluster/leader/transfer":       steps(aerol("cluster.leader-transfer")),
	// A server join token makes a machine one of the cell's servers. On a
	// remote cell Aerol runs the servers, so a ticket may make one
	// (ServerJoinTokenAction); the join-token handler gives a ticket a
	// server token only, and on a cell that takes links gives a server
	// token only to Aerol's own credentials (pkg/api/v1 enrollment.go).
	// Worker and gateway tokens stay the customer's admin's and the
	// enrollment credential's.
	"POST /v1/cluster/join-tokens": enrolled(fleet(ServerJoinTokenAction)),
	// Taking a node out of the cell, or fencing it: a delete (a deny
	// record, and Raft removal for a server), a Raft removal, and "gone"
	// (its sandboxes may fail over while it may still run). On a remote
	// cell these are Aerol's for a server, which Aerol runs, and the
	// customer admin's for their gateways and workers (AerolOnServerNode);
	// a ticket acts on a server only. Anywhere else the customer's admin
	// keeps them for every node. The customer's own kill switch is the
	// link itself (outbound 443), which they always hold.
	// A follower sends the two deletes on to the leader as itself
	// (forwardDeleteNodeToLeader, forwardRemoveMemberToLeader), and a
	// node removes itself (Agent.RemoveMember): selfCall.
	"DELETE /v1/cluster/nodes/{id}":    selfCall(steps(enrolled(aerolServerNode("server.delete")))),
	"POST /v1/cluster/nodes/{id}/gone": steps(enrolled(aerolServerNode("server.gone"))),
	"DELETE /v1/cluster/members/{id}":  selfCall(steps(aerolServerNode("server.remove"))),
	// The brake release (D23): the customer's admin, or the fleet manager
	// with a ticket for cluster.brake-release. It frees only the nodes held
	// at that moment, by ID, and is audited with its caller.
	"POST /v1/cluster/brake/release": fleet("cluster.brake-release"),
	// The create control: pause or resume every new create, and set the
	// cut-off grant. On a remote cell it is Aerol's, since the grant is
	// Aerol's to give; on a flat cluster the customer's admin pauses for
	// maintenance. Audited with its caller.
	"PUT /v1/cluster/create-control": aerol("cluster.create-control"),

	// Fleet admin: writes that need the customer's admin. Placement
	// deletes, token admin (except a server join token) and the deletes of
	// gateways and workers are on this side by Phase 5 item 6's rule.
	"DELETE /v1/cluster/orphans/{id}":                 admin, // placement delete
	"POST /v1/cluster/orphans/{id}/reclaim-local":     admin,
	"DELETE /v1/cluster/join-tokens/{id}":             admin,
	"POST /v1/cluster/adopt":                          steps(admin), // node admissions
	"POST /v1/cluster/nodes/{id}/storage-retired":     admin,
	"DELETE /v1/cluster/nodes/{id}/storage-retired":   admin,
	"POST /v1/cluster/upgrade/signing/start":          admin,
	"POST /v1/cluster/upgrade/signing/end-old-tokens": admin,
	"POST /v1/cluster/sub-ca-renewal":                 admin,           // the cell's own operator opens a renewal of its orchestrator sub-CA
	"POST /v1/cluster/sub-ca-renewal/certificate":     enrolled(admin), // the customer's operator hands in what its root signed (ER20)
	"POST /v1/cluster/sub-ca-renewal/installed":       admin,
	"POST /v1/cluster/upgrade/operator":               enrolled(admin),              // the customer's operator's own release (operator skew, ER20): no ticket sets it
	"POST /v1/cluster/tokens/uncarry":                 admin,                        // token admin: it lets revoked tokens work again, so no ticket may
	"POST /v1/cluster/edge-state":                     outcomeOnly(enrolled(admin)), // takes no report since #2268 (403 not_operator: the gateways send it over the link); kept so an operator from before hears why
	"POST /v1/cluster/wasm-migrate":                   steps(adminData),             // the checkpoint passes through the server
	"POST /v1/cluster/nodes/{id}/backup":              steps(adminData),             // the server's whole state, keys included, so no ticket (a ticket moves no sandbox data); on a cell that takes links, Aerol's own credentials only (pkg/api/v1 cluster_backup.go)
	"POST /v1/node/upgrade":                           steps(admin),
	"POST /v1/node/upgrade-prepare":                   steps(admin),
	"PUT /v1/node/upgrade/files/{sha256}":             steps(admin),
	"PUT /v1/teams/{team}/quota":                      admin,
	"DELETE /v1/teams/{team}/quota":                   admin,
	"POST /v1/templates":                              steps(admin),
	"POST /v1/templates/{id}/rebuild":                 steps(admin),
	"DELETE /v1/templates/{id}":                       steps(admin),
	"PUT /v1/warm-pools/{image...}":                   admin,
	"DELETE /v1/warm-pools/{image...}":                admin,
	"POST /v1/admin/reconcile":                        steps(admin),

	// The approval key's rotation ends every API token a remote cell's
	// gateways made: the gateway's own operator only, never a ticket
	// (internal/service gateway_approval_key.go).
	"GET /v1/cluster/gateway-signer/approval-key":         call,
	"POST /v1/cluster/gateway-signer/approval-key/rotate": admin,
	"POST /v1/cluster/gateway-signer/reset/ack":           admin,
	// A remote cell node's identity floor and its break-glass reset
	// (#2228): the node's own operator only (internal/service
	// identity_floor_reset.go).
	"GET /v1/identity/floor":        call,
	"POST /v1/identity/floor/reset": admin,
	// A remote cell node's command-call gates and the lowering of one's
	// latch (#2691): the node's own operator only (internal/service
	// action_log_match.go).
	"GET /v1/action-log/command-gates":        call,
	"POST /v1/action-log/command-gates/lower": admin,

	// Cell-to-node commands (5.3): the only routes an orchestrator node
	// may call on a remote-mode node. Each handler also checks that the
	// caller is a server (and, for move, the leader).
	//
	// The two upgrade writes run what the leader names: today only the
	// root helper's signature is checked, and sandboxd and release.json
	// by the hashes the leader sends, so the cell could install a sandboxd
	// of its own. Phase 0 item 1 (PR #1934, signed checksums) closes that;
	// the wall's exit (4d) depends on it.
	"POST /v1/cluster/nodes/{id}/upgrade":       command("rollout steps: the leader tells this node to upgrade; safe from the cell only with signed checksums (PR #1934)"),
	"GET /v1/cluster/nodes/{id}/upgrade":        command("rollout steps: the leader reads this node's upgrade state"),
	"POST /v1/cluster/nodes/{id}/move":          command("evacuate: the leader's move actions on this node; the sandbox bytes go worker to worker"),
	"POST /v1/cluster/internal/upgrade-prepare": command("upgrade prepare: the leader asks this node to fetch the new version; checked by signed checksums only with PR #1934"),
	"GET /v1/cluster/internal/upgrade-prepare":  command("upgrade prepare: the leader reads this node's prepare state"),
	"GET /v1/cluster/internal/audit-export":     command("export status: how far this node's audit export has got, counts only"),
	// The customer admin's keep or delete of a copy this node holds after
	// a restore. The node acts only on its own open hold of that copy
	// under the cell's id, and deletes only a copy a strict read of the
	// cell does not place here; it logs every call. A cell could delete a
	// held copy it claims is not placed: the power move release has.
	"POST /v1/cluster/nodes/{id}/restore-holds": command("after a restore: the admin's keep or delete of a copy this node holds (aerolvm unplaced keep|delete); the node checks its own hold and the cell first, and logs every call"),

	// Node-to-node and node-to-cell calls. Servers answer most; on a
	// remote-mode node the cell never needs them.
	"POST /v1/cluster/internal/apply":                     peer,
	"GET /v1/cluster/internal/action-log":                 peer, // a gateway only (the handler checks its role)
	"GET /v1/cluster/internal/active-version":             peer,
	"GET /v1/cluster/internal/audit-acl/{id}":             peer,
	"GET /v1/cluster/internal/delete-proofs":              peer, // a node reads the delete records that wait for it
	"GET /v1/cluster/internal/denied-nodes":               peer,
	"GET /v1/cluster/internal/drain/{id}":                 peer,
	"GET /v1/cluster/internal/drained-nodes":              peer,
	"GET /v1/cluster/internal/enrollment-node/{id}":       peer,
	"GET /v1/cluster/internal/gateway-keys":               peer,
	"GET /v1/cluster/internal/node-detail/{id}":           peer,
	"GET /v1/cluster/internal/node-storage-retirements":   peer,
	"GET /v1/cluster/internal/placement-by-name/{name}":   peer,
	"GET /v1/cluster/internal/placement/{id}":             peer,
	"GET /v1/cluster/internal/placements":                 peer,
	"GET /v1/cluster/internal/placements/changes":         peer,
	"GET /v1/cluster/internal/signin":                     peer, // a gateway or a server (the handler checks its role)
	"GET /v1/cluster/internal/signing-keys":               peer,
	"GET /v1/cluster/internal/snapshot-index":             peer,
	"GET /v1/cluster/internal/snapshot-node":              peer,
	"GET /v1/cluster/internal/storage-obligations":        peer,
	"GET /v1/cluster/internal/tokens":                     peer,
	"GET /v1/cluster/internal/tokens/page":                peer,
	"GET /v1/cluster/internal/upgrade/fence":              peer,
	"GET /v1/cluster/internal/upgrade/files/{sha256}":     peer,
	"GET /v1/cluster/internal/volume":                     peer,
	"POST /v1/cluster/internal/action-log/confirm":        peer, // a gateway only (the handler checks its role)
	"POST /v1/cluster/internal/action-log/match":          peer, // a node asks a gateway about its commands' calls; never the cell, whose log it checks
	"POST /v1/cluster/internal/artifact-catalog":          peer,
	"POST /v1/cluster/internal/artifact-catalog/epoch":    peer,
	"POST /v1/cluster/internal/ca-key":                    peer,
	"POST /v1/cluster/internal/egress-profiles/read":      peer,
	"POST /v1/cluster/internal/egress-profiles/write":     peer,
	"POST /v1/cluster/internal/gateway-keys":              peer, // a gateway only (the handler checks its role)
	"POST /v1/cluster/internal/signin/approve":            peer, // a gateway only (the handler checks its role)
	"POST /v1/cluster/internal/identity/read":             peer,
	"POST /v1/cluster/internal/identity/write":            peer,
	"POST /v1/cluster/internal/join/write":                peer,
	"POST /v1/cluster/internal/placements-by-ids":         peer,
	"POST /v1/cluster/internal/placements/owned-recovery": peer,
	"POST /v1/cluster/internal/placements/page":           peer,
	"POST /v1/cluster/internal/placements/query":          peer,
	"POST /v1/cluster/internal/placements/reassign-stuck": peer,
	"POST /v1/cluster/internal/placements/spec-summaries": peer,
	"POST /v1/cluster/internal/renew-cert":                peer,
	"POST /v1/cluster/internal/run-states":                peer,
	"POST /v1/cluster/internal/select-placement":          peer,
	"POST /v1/cluster/internal/team-quotas/read":          peer,
	"POST /v1/cluster/internal/team-quotas/write":         peer,
	"POST /v1/cluster/internal/tokens/write":              peer,
	"POST /v1/cluster/internal/warm-pools/read":           peer,
	"POST /v1/cluster/internal/warm-pools/write":          peer,
	"POST /v1/cluster/internal/secrets":                   peerData, // sealed env
	"HEAD /v1/cluster/internal/secrets/{sandboxID}":       peerData,
	"DELETE /v1/cluster/internal/secrets/{sandboxID}":     peerData,
	"GET /v1/cluster/internal/move/{id}/bundle":           peerData, // snapshot bytes, worker to worker
	"GET /v1/cluster/internal/recovery/{ref}":             peerData, // a spec and its secret reference
	"GET /v1/cluster/internal/sandboxes/{id}/audit":       peerData,
	"GET /v1/cluster/internal/wasm-migrate/{id}/export":   peerData, // a WASM checkpoint
	"PUT /v1/cluster/internal/wasm-migrate/{id}/import":   peerData,
	"POST /v1/cluster/internal/sandbox-tokens/sign":       peerData, // signs exec credentials
	"POST /v1/cluster/internal/identity/sign":             peerData, // a sandbox's cloud credentials
	"POST /v1/cluster/internal/identity/release":          peerData,
	"POST /v1/cluster/internal/identity/release-nonce":    peerData,
}
