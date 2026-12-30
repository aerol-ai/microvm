package routetable

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// The route test that walks every mux is in pkg/api (route_table_test.go),
// next to the muxes. This one checks the table's own reads.
func TestLookup(t *testing.T) {
	for _, tc := range []struct {
		listener Listener
		pattern  string
		found    bool
		allows   Caller
		refuses  Caller
		data     bool
		log      bool
	}{
		{API, "/v1/sandboxes/{id}/toolbox/{path...}", true, Customer, Orchestrator | Peer | Anyone, true, false},
		{API, "POST /v1/cluster/nodes/{id}/move", true, Orchestrator | Peer, Customer, false, false},
		{API, "POST /v1/cluster/nodes/{id}/drain", true, Customer | FleetTicket, Orchestrator, false, true},
		{API, "DELETE /v1/cluster/nodes/{id}", true, Customer | FleetTicket, Orchestrator, false, true},
		{API, "DELETE /v1/cluster/orphans/{id}", true, Customer, FleetTicket | Orchestrator, false, true},
		// An online backup is the server's whole state: no ticket, no peer.
		{API, "POST /v1/cluster/nodes/{id}/backup", true, Customer, FleetTicket | Orchestrator | Peer | Anyone, true, true},
		{API, "GET /health", true, Anyone, Orchestrator, false, false},
		{API, "GET /v1/cluster/internal/move/{id}/bundle", true, Peer, Orchestrator, true, false},
		{Internal, "/", true, Orchestrator | Peer, Customer, false, false},
		{Internal, "POST /internal/apply", true, Peer, Orchestrator, false, false},
		{Join, "POST /v1/join", true, Anyone, Orchestrator, false, true},
		// No row: a caller that the wall checks is refused.
		{API, "GET /v1/no-such-route", false, 0, Orchestrator, false, false},
		{"other", "/", false, 0, Orchestrator, false, false},
	} {
		row, ok := Lookup(tc.listener, tc.pattern)
		if ok != tc.found {
			t.Errorf("%s %q: found %v, want %v", tc.listener, tc.pattern, ok, tc.found)
			continue
		}
		for c := Anyone; c <= Orchestrator; c <<= 1 {
			if tc.allows&c != 0 && !row.Allows(c) {
				t.Errorf("%s %q: refuses caller %d", tc.listener, tc.pattern, c)
			}
			if tc.refuses&c != 0 && row.Allows(c) {
				t.Errorf("%s %q: allows caller %d", tc.listener, tc.pattern, c)
			}
		}
		if row.SandboxData != tc.data || row.ActionLog.Logs() != tc.log {
			t.Errorf("%s %q: data %v log %v, want %v %v", tc.listener, tc.pattern, row.SandboxData, row.ActionLog.Logs(), tc.data, tc.log)
		}
	}
}

func TestPatternsAndListeners(t *testing.T) {
	if got := Listeners(); !slices.Equal(got, []Listener{API, Internal, Join}) {
		t.Fatalf("Listeners() = %v", got)
	}
	for _, l := range Listeners() {
		ps := Patterns(l)
		if len(ps) == 0 || !slices.IsSorted(ps) {
			t.Fatalf("Patterns(%s) = %v, want sorted and not empty", l, ps)
		}
		for _, p := range ps {
			if _, ok := Lookup(l, p); !ok {
				t.Fatalf("Patterns(%s) lists %q, which has no row", l, p)
			}
		}
	}
	if got := Patterns(Internal); !slices.Equal(got, []string{"/", "GET /internal/cell-generation", "GET /internal/read-index", "POST /internal/apply", "POST /internal/capacity", "POST /internal/edge-state"}) {
		t.Fatalf("Patterns(internal) = %v", got)
	}
	if got := Patterns("other"); len(got) != 0 {
		t.Fatalf("Patterns of an unknown listener = %v", got)
	}
}

func TestCommandRows(t *testing.T) {
	row := command("rollout steps")
	if !row.Allows(Orchestrator) || !row.Allows(Peer) || row.Allows(Customer) || row.Why != "rollout steps" || row.SandboxData || row.ActionLog.Logs() {
		t.Fatalf("command() = %+v", row)
	}
	// The upgrade writes run what the leader names until signed checksums
	// land (route-wall review P1-3), so their rows keep that dependency in
	// sight of anyone who reads the allow-list.
	for _, p := range []string{"POST /v1/cluster/nodes/{id}/upgrade", "POST /v1/cluster/internal/upgrade-prepare"} {
		if row, ok := Lookup(API, p); !ok || !row.Allows(Orchestrator) || !strings.Contains(row.Why, "PR #1934") {
			t.Fatalf("%s = %+v, %v; want a command row naming PR #1934", p, row, ok)
		}
	}
}

// The ticket columns: the action a ticket must name, the rows that are
// Aerol's on a remote cell, and the one row whose path holds its body's
// hash. The full lists are pinned in pkg/api's route test.
func TestTicketRows(t *testing.T) {
	for _, tc := range []struct {
		pattern    string
		ticket     string
		aerol      bool
		serverNode bool
		bodyInPath bool
	}{
		{"POST /v1/cluster/nodes/{id}/drain", "node.drain", false, false, false},
		{"POST /v1/cluster/nodes/{id}/upgrade-prepare", "node.upgrade-prepare", false, false, false},
		{"POST /v1/cluster/upgrade", "rollout.start", true, false, false},
		{"POST /v1/cluster/leader/transfer", "cluster.leader-transfer", true, false, false},
		// A server join token: the customer's admin keeps worker and gateway
		// tokens, so the row is not Aerol's (the handler limits a ticket).
		{"POST /v1/cluster/join-tokens", ServerJoinTokenAction, false, false, false},
		// The enrollment credential: the customer's admin keeps every other
		// token, so the rows are not Aerol's (the handlers limit a ticket).
		{"POST /v1/tokens", EnrollmentCredentialAction, false, false, false},
		{"DELETE /v1/tokens/{id}", EnrollmentCredentialRevokeAction, false, false, false},
		// The brake release (D23): the customer's admin, or a ticket.
		{"POST /v1/cluster/brake/release", "cluster.brake-release", false, false, false},
		// The create control: Aerol's on a remote cell (the cut-off grant).
		{"PUT /v1/cluster/create-control", "cluster.create-control", true, false, false},
		{"PUT /v1/cluster/upgrade/files/{sha256}", "rollout.upload-file", true, false, true},
		// The console's sign-in proposals (#2168 part 1): Aerol's word to
		// the customer, who approves at their gateways.
		{"POST /v1/cluster/signin/proposals", "signin.propose", true, false, false},
		{"DELETE /v1/cluster/signin/proposals/{id}", "signin.withdraw", true, false, false},
		// Aerol's for a server, the customer's admin's for the rest.
		{"DELETE /v1/cluster/nodes/{id}", "server.delete", false, true, false},
		{"POST /v1/cluster/nodes/{id}/gone", "server.gone", false, true, false},
		{"DELETE /v1/cluster/members/{id}", "server.remove", false, true, false},
		// The customer's admin's alone: no ticket, and nothing Aerol's.
		{"DELETE /v1/cluster/orphans/{id}", "", false, false, false},
		{"DELETE /v1/cluster/join-tokens/{id}", "", false, false, false},
		{"POST /v1/cluster/nodes/{id}/storage-retired", "", false, false, false},
		{"POST /v1/cluster/upgrade/signing/start", "", false, false, false},
		{"POST /v1/cluster/tokens/uncarry", "", false, false, false},
		{"POST /v1/node/upgrade", "", false, false, false},
	} {
		row, ok := Lookup(API, tc.pattern)
		if !ok || row.Ticket != tc.ticket || row.AerolOnRemoteCell != tc.aerol || row.AerolOnServerNode != tc.serverNode || row.BodyInPath != tc.bodyInPath ||
			row.Allows(FleetTicket) != (tc.ticket != "") || !row.Allows(Customer) || !row.ActionLog.Logs() {
			t.Errorf("%s = %+v, %v; want ticket %q, Aerol's %v, Aerol's for a server %v, body in path %v", tc.pattern, row, ok, tc.ticket, tc.aerol, tc.serverNode, tc.bodyInPath)
		}
	}
	if r := bodyInPath(aerol("x")); r != (Row{Callers: Customer | FleetTicket, ActionLog: InApply, Ticket: "x", AerolOnRemoteCell: true, BodyInPath: true}) {
		t.Fatalf("bodyInPath(aerol) = %+v", r)
	}
	if r := aerolServerNode("x"); r != (Row{Callers: Customer | FleetTicket, ActionLog: InApply, Ticket: "x", AerolOnServerNode: true}) {
		t.Fatalf("aerolServerNode = %+v", r)
	}
	// A read Aerol alone makes on a remote cell: a ticket opens it, and no
	// read logs.
	if r := aerolRead("x"); r != (Row{Callers: Customer | FleetTicket, Ticket: "x", AerolOnRemoteCell: true}) {
		t.Fatalf("aerolRead = %+v", r)
	}
	for pattern, ticket := range map[string]string{
		"GET /v1/cluster/signin/proposals": "signin.proposals",
		"GET /v1/cluster/signin/file":      "signin.file",
	} {
		if row, ok := Lookup(API, pattern); !ok || row != aerolRead(ticket) {
			t.Errorf("%s = %+v, %v; want aerolRead(%q)", pattern, row, ok, ticket)
		}
	}
}

// TestActionLogModes: a route with one raft write logs in its apply, a
// route with none or many logs its intent and outcome, a route that only
// acts in memory logs its outcome, and a read logs nothing.
func TestActionLogModes(t *testing.T) {
	for _, tc := range []struct {
		listener Listener
		pattern  string
		want     ActionLogMode
	}{
		{API, "POST /v1/cluster/nodes/{id}/drain", InApply},
		{API, "POST /v1/cluster/brake/release", InApply},
		{API, "POST /v1/tokens", InApply},
		{API, "DELETE /v1/cluster/orphans/{id}", InApply},
		{API, "POST /v1/cluster/signin/proposals", InApply},
		{API, "DELETE /v1/cluster/signin/proposals/{id}", InApply},
		{API, "GET /v1/cluster/signin/proposals", NoActionLog},
		{API, "GET /v1/cluster/signin/file", NoActionLog},
		{Join, "POST /v1/join", InApply},
		{API, "POST /v1/cluster/nodes/{id}/evacuate", IntentOutcome},
		{API, "DELETE /v1/cluster/nodes/{id}", IntentOutcome},
		{API, "PUT /v1/cluster/upgrade/files/{sha256}", IntentOutcome},
		{API, "POST /v1/cluster/leader/transfer", IntentOutcome},
		{API, "POST /v1/cluster/nodes/{id}/backup", IntentOutcome}, // a snapshot and a file, no raft write
		{API, "POST /v1/templates", IntentOutcome},
		{API, "POST /v1/cluster/edge-state", OutcomeOnly},
		// The new acme-dns login lives in the leader's memory: an offer,
		// a withdrawal and an ack make no raft write, so no apply would
		// carry an InApply call. Each logs its outcome only.
		{API, "PUT /v1/cluster/edge-acme-dns/next-login", OutcomeOnly},
		{API, "DELETE /v1/cluster/edge-acme-dns/next-login", OutcomeOnly},
		{API, "POST /v1/cluster/edge-acme-dns/next-login/ack", OutcomeOnly},
		{API, "GET /v1/cluster/edge-acme-dns/next-login", NoActionLog},
		{API, "GET /v1/cluster/edge-acme-dns/next-login/status", NoActionLog},
		{API, "GET /v1/cluster/brake", NoActionLog},
	} {
		row, ok := Lookup(tc.listener, tc.pattern)
		if !ok || row.ActionLog != tc.want || row.ActionLog.Logs() != (tc.want != NoActionLog) {
			t.Errorf("%s %q: mode %d (found %v), want %d", tc.listener, tc.pattern, row.ActionLog, ok, tc.want)
		}
	}
	// steps keeps everything else a row says.
	r := steps(enrolled(fleet("node.evacuate")))
	if r.ActionLog != IntentOutcome || r.Ticket != "node.evacuate" || !r.Allows(Enrollment) || !r.Allows(FleetTicket) {
		t.Fatalf("steps changed more than the mode: %+v", r)
	}
	if r := outcomeOnly(enrolled(admin)); r.ActionLog != OutcomeOnly || !r.ActionLog.Logs() || !r.Allows(Enrollment) || !r.Allows(Customer) || r.Allows(FleetTicket) {
		t.Fatalf("outcomeOnly changed more than the mode: %+v", r)
	}
}

// The node self-call rows (#2015): the customer routes a node calls as
// itself name Peer and keep every other column; the full list is pinned
// in pkg/api's route test, against the routes and their grants.
func TestSelfCallRows(t *testing.T) {
	for pattern, want := range map[string]Row{
		"GET /v1/capacity":                call,
		"GET /v1/cluster/leader":          call,
		"GET /v1/cluster/members":         enrolled(call),
		"GET /v1/cluster/nodes/{id}":      enrolled(call),
		"DELETE /v1/cluster/nodes/{id}":   steps(enrolled(aerolServerNode("server.delete"))),
		"DELETE /v1/cluster/members/{id}": steps(aerolServerNode("server.remove")),
	} {
		want.Callers |= Peer
		if row, ok := Lookup(API, pattern); !ok || row != want {
			t.Errorf("%s = %+v, %v; want %+v", pattern, row, ok, want)
		}
	}
	// A customer route next to them does not.
	for _, pattern := range []string{"GET /v1/sandboxes/{id}", "POST /v1/cluster/nodes/{id}/gone", "GET /v1/cluster/nodes/{id}/audit-export", "POST /v1/sandboxes"} {
		if row, ok := Lookup(API, pattern); !ok || row.Allows(Peer) {
			t.Errorf("%s = %+v, %v; a node does not call it as itself", pattern, row, ok)
		}
	}
	if r := selfCall(enrolled(admin)); r != (Row{Callers: Customer | Enrollment | Peer, ActionLog: InApply}) {
		t.Fatalf("selfCall changed more than the callers: %+v", r)
	}
}

// The node-forward rows (#2406): the SSH gateway's three calls name
// LocalTool and keep every other column; no other row does. And every row
// that names Orchestrator names Peer, so a forward from Aerol's cell to a
// link node, which the 4 d wall keeps to those rows and which also speaks
// for itself (X-Cluster-Caller: node), is never refused by the
// node-forward check: that path stays as it was.
func TestLocalToolRows(t *testing.T) {
	want := []string{
		"/v1/sandboxes/{id}/sessions",
		"/v1/sandboxes/{id}/sessions/{path...}",
		"GET /v1/sandboxes/{id}",
	}
	var got []string
	for _, l := range Listeners() {
		for _, p := range Patterns(l) {
			row, _ := Lookup(l, p)
			if row.Allows(LocalTool) {
				got = append(got, p)
				if l != API || row.Allows(Peer) || row != localTool(data) {
					t.Errorf("%s %s = %+v, want an API row localTool(data)", l, p, row)
				}
			}
			if l == API && row.Allows(Orchestrator) && !row.Allows(Peer) {
				t.Errorf("%s names Orchestrator but not Peer: the node-forward check would refuse the cell's link forward", p)
			}
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("LocalTool rows = %v, want %v", got, want)
	}
	if r := localTool(call); r != (Row{Callers: Customer | LocalTool}) {
		t.Fatalf("localTool changed more than the callers: %+v", r)
	}
	if LocalTool == 0 || LocalTool&(Anyone|Customer|FleetTicket|Peer|Orchestrator|Enrollment) != 0 {
		t.Fatalf("LocalTool = %b shares a bit with another caller", LocalTool)
	}
}

// PeerReaches answers what the peer's muxes would: the internal
// listener's own route first, then, through its catch-all, the API route
// by the mux's precedence (a longer pattern wins, a method must fit). No
// row is not ok, whatever the path.
func TestPeerReaches(t *testing.T) {
	if internalMux() == nil || apiMux() == nil {
		t.Fatal("a listener's rows do not all register on one mux")
	}
	for _, tc := range []struct {
		method, target string
		listener       Listener
		pattern        string
		peer           bool
	}{
		{http.MethodPost, "/internal/apply", Internal, "POST /internal/apply", true},
		{http.MethodGet, "/v1/cluster/members", API, "GET /v1/cluster/members", true},
		{http.MethodHead, "/v1/cluster/members", API, "GET /v1/cluster/members", true},
		{http.MethodDelete, "/v1/cluster/members/wkr-1", API, "DELETE /v1/cluster/members/{id}", true},
		{http.MethodGet, "/v1/cluster/nodes/wkr-1", API, "GET /v1/cluster/nodes/{id}", true},
		{http.MethodDelete, "/v1/cluster/nodes/wkr%2F1", API, "DELETE /v1/cluster/nodes/{id}", true},
		{http.MethodGet, "/v1/capacity?x=1", API, "GET /v1/capacity", true},
		{http.MethodGet, "/v1/cluster/leader", API, "GET /v1/cluster/leader", true},
		// cluster.internal routes, under the prefix and outside it.
		{http.MethodGet, "/v1/cluster/internal/placements", API, "GET /v1/cluster/internal/placements", true},
		{http.MethodPost, "/v1/cluster/nodes/wkr-1/move", API, "POST /v1/cluster/nodes/{id}/move", true},
		{http.MethodGet, "/v1/cluster/nodes/wkr-1/upgrade", API, "GET /v1/cluster/nodes/{id}/upgrade", true},
		// Customer routes a node never calls as itself.
		{http.MethodGet, "/v1/sandboxes/sb-1", API, "GET /v1/sandboxes/{id}", false},
		{http.MethodPost, "/v1/sandboxes/sb-1/toolbox/process/execute", API, "/v1/sandboxes/{id}/toolbox/{path...}", false},
		{http.MethodGet, "/v1/cluster/nodes/wkr-1/audit-export", API, "GET /v1/cluster/nodes/{id}/audit-export", false},
		{http.MethodPost, "/v1/cluster/nodes/wkr-1/drain", API, "POST /v1/cluster/nodes/{id}/drain", false},
		{http.MethodPost, "/daytona/sandbox", API, "POST /daytona/sandbox", false},
		// No row: no route runs on the peer.
		{http.MethodGet, "/v1/no-such-route", "", "", false},
		{http.MethodPut, "/v1/cluster/members", "", "", false},
		{http.MethodPost, "/v1/join", "", "", false},
	} {
		req := httptest.NewRequest(tc.method, tc.target, nil)
		l, pattern, row, ok := PeerReaches(req)
		if l != tc.listener || pattern != tc.pattern || ok != (tc.listener != "") || row.Allows(Peer) != tc.peer {
			t.Errorf("%s %s = %s %q %v (Peer %v), want %s %q (Peer %v)", tc.method, tc.target, l, pattern, ok, row.Allows(Peer), tc.listener, tc.pattern, tc.peer)
		}
	}
	if _, _, _, ok := PeerReaches(nil); ok {
		t.Fatal("PeerReaches(nil) matched")
	}
	if _, _, ok := matchRow(nil, apiRows, httptest.NewRequest(http.MethodGet, "/v1/capacity", nil)); ok {
		t.Fatal("a nil mux matched")
	}
	// A pattern the mux cannot take leaves nothing to match, not a panic.
	if rowMux(map[string]Row{"GET /a/{x}": call, "GET /a/{y}": call}) != nil {
		t.Fatal("rowMux took two patterns that conflict")
	}
}

// TestDeniedNodesRowIsCustomerOnly pins the list of deleted nodes
// (aerolvm get deniednodes) as a plain customer read: no fleet ticket opens
// it, no peer or enrollment reaches it, and as a read it writes no action
// log. Nothing else pinned the row, so a change to its callers went
// unseen.
func TestDeniedNodesRowIsCustomerOnly(t *testing.T) {
	row, ok := Lookup(API, "GET /v1/cluster/denied-nodes")
	if !ok || row != call || row.Callers != Customer || row.Ticket != "" || row.ActionLog.Logs() {
		t.Fatalf("GET /v1/cluster/denied-nodes = %+v, %v; want call (Customer only, no ticket, no action log)", row, ok)
	}
}
