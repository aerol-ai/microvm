package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/internal/routetable"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// leaderService is a service whose cluster client leads its own cell and
// records servers (and itself, "s-1") as the cell's servers. It has led
// for an hour, so the ticket term fence passes.
func leaderService(cfg config.Config, servers ...string) *service.Service {
	leader := "s-1"
	roles := map[string]bool{leader: true}
	for _, id := range servers {
		roles[id] = true
	}
	svc := service.New(cfg, discardLogger(), nil, nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(cellCluster{Noop: cluster.NewNoop(leader, "", ""), leader: &leader, servers: roles,
		since: map[string]time.Time{leader: time.Now().Add(-time.Hour)}})
	return svc
}

// serverNodeCallers are the customer's and Aerol's callers on a server-node
// route: the tokens, and an OIDC sign-in by an admin.
type serverNodeCallers struct {
	operator, admin, viewer string
	opts                    []ServerOption
}

func newServerNodeCallers(t *testing.T) serverNodeCallers {
	set, operator, admin := opTokens(t)
	viewer := mintToken(t, set, "ci-viewer", controlplane.FleetTeam, controlplane.RoleViewer, time.Now().Add(time.Hour))
	opNamed := oidcAccess(controlplane.FleetTeam, controlplane.RoleAdmin)
	opNamed.Principal.Name = identitywire.OperatorTokenPrefix + "1766534400000000000"
	oidc := stubCredential{prefix: "eyJ", kind: controlplane.PrincipalOIDC, accept: map[string]controlplane.Access{
		"eyJadmin":   oidcAccess(controlplane.FleetTeam, controlplane.RoleAdmin),
		"eyJopnamed": opNamed,
	}}
	return serverNodeCallers{operator: operator, admin: admin, viewer: viewer, opts: []ServerOption{
		WithCredentialAuthenticator(controlplane.PrincipalToken, identity.NewTokenAuthenticator(set, discardLogger())),
		WithCredentialAuthenticator(controlplane.PrincipalOIDC, oidc),
	}}
}

// newServerNodeCell is a remote cell of three servers led by s-1, whose
// records know s-1, s-2 and s-3 as servers and nothing else as one.
func newServerNodeCell(cfg config.Config, callers serverNodeCallers) *testCell {
	cfg.IdentityEnabled, cfg.MCPEnabled = true, true
	c := newTestCell(cfg, "s-1", "s-1", "s-2", "s-3")
	c.opts = callers.opts
	for id := range c.members {
		c.start(id)
	}
	return c
}

// serverNodeTargets is each server-node route's request for node id.
func serverNodeTargets(id string) map[string]string {
	return map[string]string{
		"DELETE /v1/cluster/nodes/{id}":    "/v1/cluster/nodes/" + id,
		"POST /v1/cluster/nodes/{id}/gone": "/v1/cluster/nodes/" + id + "/gone",
		"DELETE /v1/cluster/members/{id}":  "/v1/cluster/members/" + id,
	}
}

func serverNodeFailures(kinds ...string) int64 {
	var n int64
	for _, k := range kinds {
		n += authCounter(authFailures, k, "server_node")
	}
	return n
}

// On the leader of a remote cell, the routes that take a node out of the
// cell are Aerol's for a server and the customer admin's for anything else:
//   - a customer admin (an admin token, an OIDC sign-in, one named like
//     the operator) is refused for each server, the leader included, with
//     a 403 counted under server_node, and allowed for a gateway, a worker
//     and a node the cell does not know;
//   - the PAT, the operator token and a server calling as itself act on
//     any node;
//   - a caller without fleet.admin is refused by the route, and the leader
//     reads no record for it.
func TestServerNodeRule(t *testing.T) {
	callers := newServerNodeCallers(t)
	cell := newServerNodeCell(remoteCellConfig(ticketKey(1)), callers)
	h := cell.handlers["s-1"]
	if len(serverNodeTargets("x")) != len(serverNodeRoutes) {
		t.Fatalf("the test covers %d routes, the table has %d", len(serverNodeTargets("x")), len(serverNodeRoutes))
	}
	type caller struct {
		name     string
		bearer   string
		peer     bool
		customer bool
		kind     string
	}
	for _, c := range []caller{
		{name: "customer admin token", bearer: callers.admin, customer: true, kind: "token"},
		{name: "customer admin signed in (OIDC)", bearer: "eyJadmin", customer: true, kind: "oidc"},
		{name: "customer admin signed in with the operator's name", bearer: "eyJopnamed", customer: true, kind: "oidc"},
		{name: "PAT", bearer: "pat-token", kind: "operator"},
		{name: "PAT from a server", bearer: "pat-token", peer: true, kind: "node"},
		{name: "operator token", bearer: callers.operator, kind: "token"},
	} {
		for _, id := range []string{"s-1", "s-2", "s-3", "w-1", "gw-1", "unknown-9"} {
			for pattern, target := range serverNodeTargets(id) {
				method, _, _ := strings.Cut(pattern, " ")
				req := newTicketRequest(method, target, "")
				req.Header.Set("Authorization", "Bearer "+c.bearer)
				if c.peer {
					req.TLS = peerTLSRole("s-2", controlplane.NodeRoleServer)
				}
				before, ran := serverNodeFailures(c.kind), len(cell.ran["s-1"]())
				rec := serveReq(h, req)
				refused := c.customer && cell.roles[id]
				// The PAT over mTLS with no forward is the server acting for
				// itself: only the routes a node calls that way let it in
				// (#2015); a server reaches the rest as a forward.
				selfRefused := c.kind == "node" && !slices.Contains(nodeSelfCallRoutes, pattern)
				switch {
				case refused:
					if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "servers are Aerol's") ||
						serverNodeFailures(c.kind)-before != 1 || len(cell.ran["s-1"]()) != ran {
						t.Errorf("%s on %s by %s: %d %s, want a counted 403", pattern, id, c.name, rec.Code, rec.Body.String())
					}
				case selfRefused:
					if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), nodeSelfCallRefusal) || len(cell.ran["s-1"]()) != ran {
						t.Errorf("%s on %s by %s: %d %s, want the self-call 403", pattern, id, c.name, rec.Code, rec.Body.String())
					}
				case rec.Code != http.StatusAccepted || len(cell.ran["s-1"]()) != ran+1:
					t.Errorf("%s on %s by %s: %d %s, want 202", pattern, id, c.name, rec.Code, rec.Body.String())
				}
			}
		}
	}
	if len(cell.forwards) != 0 {
		t.Fatalf("the leader forwarded %v", cell.forwards)
	}
	// A viewer is refused by the route, as before, and costs the leader
	// no read of its records (no Raft barrier).
	asked := cell.asked
	req := newTicketRequest(http.MethodDelete, "/v1/cluster/nodes/s-2", "")
	req.Header.Set("Authorization", "Bearer "+callers.viewer)
	if rec := serveReq(h, req); rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "Aerol") || cell.asked != asked {
		t.Fatalf("viewer: %d %s, %d reads", rec.Code, rec.Body.String(), cell.asked-asked)
	}
	// A gateway or worker calling as itself holds no fleet.admin: the rule
	// does not read for it either, and the route decides.
	req = newTicketRequest(http.MethodDelete, "/v1/cluster/members/s-2", "")
	req.Header.Set("Authorization", "Bearer pat-token")
	req.TLS = peerTLSRole("w-1", controlplane.NodeRoleWorker)
	if rec := serveReq(h, req); rec.Code != http.StatusForbidden || cell.asked != asked {
		t.Fatalf("worker node: %d %s, %d reads", rec.Code, rec.Body.String(), cell.asked-asked)
	}
}

// A ticket on a server-node route acts on a server only, and only on the
// one it names: a ticket for s-2 cannot act on s-3, and a ticket for a
// worker is refused (its route is the customer admin's). Neither is spent.
func TestServerNodeTicket(t *testing.T) {
	key := ticketKey(1)
	callers := newServerNodeCallers(t)
	cell := newServerNodeCell(remoteCellConfig(key), callers)
	h := cell.handlers["s-1"]
	for pattern, action := range map[string]string{
		"DELETE /v1/cluster/nodes/{id}":    "server.delete",
		"POST /v1/cluster/nodes/{id}/gone": "server.gone",
		"DELETE /v1/cluster/members/{id}":  "server.remove",
	} {
		method, _, _ := strings.Cut(pattern, " ")
		send := func(target, bearer string) *httptest.ResponseRecorder {
			req := newTicketRequest(method, target, "")
			req.Header.Set("Authorization", "Bearer "+bearer)
			return serveReq(h, req)
		}
		forS2 := bearerOf(t, key, ticketFor(t, newTicketRequest(method, serverNodeTargets("s-2")[pattern], ""), "", action))
		before := authCounter(authFailures, "fleet_ticket", "wrong_request")
		if rec := send(serverNodeTargets("s-3")[pattern], forS2); rec.Code != http.StatusForbidden ||
			authCounter(authFailures, "fleet_ticket", "wrong_request")-before != 1 {
			t.Fatalf("%s: a ticket for s-2 on s-3: %d %s", pattern, rec.Code, rec.Body.String())
		}
		// Not spent by the refusal: it still acts on the server it names.
		if rec := send(serverNodeTargets("s-2")[pattern], forS2); rec.Code != http.StatusAccepted {
			t.Fatalf("%s: a ticket for s-2 on s-2: %d %s", pattern, rec.Code, rec.Body.String())
		}
		forW1 := bearerOf(t, key, ticketFor(t, newTicketRequest(method, serverNodeTargets("w-1")[pattern], ""), "", action))
		before = authCounter(authFailures, "fleet_ticket", "not_server")
		ran := len(cell.ran["s-1"]())
		if rec := send(serverNodeTargets("w-1")[pattern], forW1); rec.Code != http.StatusForbidden ||
			!strings.Contains(rec.Body.String(), "servers only") || authCounter(authFailures, "fleet_ticket", "not_server")-before != 1 ||
			len(cell.ran["s-1"]()) != ran {
			t.Fatalf("%s: a ticket for w-1: %d %s", pattern, rec.Code, rec.Body.String())
		}
		// The leader cannot read its records: a 503, nothing spent, and
		// the same ticket works once it can.
		forS3 := bearerOf(t, key, ticketFor(t, newTicketRequest(method, serverNodeTargets("s-3")[pattern], ""), "", action))
		cell.roleErr = errors.New("barrier timed out")
		rec := send(serverNodeTargets("s-3")[pattern], forS3)
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "1" || !strings.Contains(rec.Body.String(), "retry with the same ticket") {
			t.Fatalf("%s: a ticket while the records cannot be read: %d %s", pattern, rec.Code, rec.Body.String())
		}
		// The leadership moved between the edge's check and the read.
		cell.roleErr = cluster.ErrNotLeader
		if rec := send(serverNodeTargets("s-3")[pattern], forS3); rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "leader changed") {
			t.Fatalf("%s: a ticket as the leadership moves: %d %s", pattern, rec.Code, rec.Body.String())
		}
		cell.roleErr = nil
		if rec := send(serverNodeTargets("s-3")[pattern], forS3); rec.Code != http.StatusAccepted {
			t.Fatalf("%s: the same ticket once the records can be read: %d %s", pattern, rec.Code, rec.Body.String())
		}
	}
}

// A follower does not decide: it sends a customer's call on a server-node
// route to the leader with the caller's own credential, before any handler
// runs, and the leader decides and counts once. A call forwarded to a
// server that no longer leads, a cell with no leader, and a leader the
// follower cannot reach are 503s that run nothing. A leader that cannot
// read its records fails closed.
func TestServerNodeRuleAtTheLeader(t *testing.T) {
	callers := newServerNodeCallers(t)
	cell := newServerNodeCell(remoteCellConfig(), callers)
	send := func(to, target string) *httptest.ResponseRecorder {
		req := newTicketRequest(http.MethodDelete, target, "")
		req.Header.Set("Authorization", "Bearer "+callers.admin)
		return serveReq(cell.handlers[to], req)
	}
	ran := func(id string) int { return len(cell.ran[id]()) }

	// A worker: the leader runs it, as the customer's admin.
	if rec := send("s-2", "/v1/cluster/nodes/w-1"); rec.Code != http.StatusAccepted || ran("s-1") != 1 || ran("s-2") != 0 ||
		strings.Join(cell.forwards, ",") != "s-2>s-1" {
		t.Fatalf("worker through a follower: %d %s, forwards %v", rec.Code, rec.Body.String(), cell.forwards)
	}
	if got := cell.ran["s-1"]()[0].access; got.Principal.Kind != controlplane.PrincipalToken {
		t.Fatalf("the leader ran it as %+v, want the customer's token", got.Principal)
	}
	// A server: the leader refuses it, and counts it once.
	before := serverNodeFailures("token")
	if rec := send("s-3", "/v1/cluster/members/s-2"); rec.Code != http.StatusForbidden || ran("s-1") != 1 || ran("s-3") != 0 ||
		serverNodeFailures("token")-before != 1 || len(cell.forwards) != 2 {
		t.Fatalf("server through a follower: %d %s, forwards %v", rec.Code, rec.Body.String(), cell.forwards)
	}

	for _, tc := range []struct {
		name    string
		setup   func()
		to      string
		forward bool
		reason  string
		message string
	}{
		{name: "no leader", setup: func() { cell.leader = "" }, to: "s-2", reason: "no_leader", message: "no leader"},
		{name: "a forward that reaches a server that no longer leads", setup: func() { cell.leader = "s-1" }, to: "s-2", forward: true,
			reason: "not_leader", message: "leader changed"},
		{name: "a leader the follower cannot reach", setup: func() {
			m := cell.members["s-1"]
			m.Alive = false
			cell.members["s-1"] = m
		}, to: "s-2", message: "cannot be reached"},
		{name: "a leader that cannot read its records", setup: func() {
			m := cell.members["s-1"]
			m.Alive = true
			cell.members["s-1"] = m
			cell.roleErr = errors.New("barrier timed out")
		}, to: "s-1", reason: "role_unavailable", message: "could not read"},
		{name: "a leader that lost the lead while it read", setup: func() { cell.roleErr = cluster.ErrNotLeader }, to: "s-1",
			reason: "not_leader", message: "leader changed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.setup()
			req := newTicketRequest(http.MethodDelete, "/v1/cluster/nodes/w-1", "")
			req.Header.Set("Authorization", "Bearer "+callers.admin)
			if tc.forward {
				req.TLS = peerTLSRole("s-3", controlplane.NodeRoleServer)
				req.Header.Set(cluster.HeaderForwarded, "1")
			}
			before, forwards, total := authCounter(authFailures, "token", tc.reason), len(cell.forwards), ran("s-1")+ran("s-2")
			rec := serveReq(cell.handlers[tc.to], req)
			if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "1" || !strings.Contains(rec.Body.String(), tc.message) {
				t.Fatalf("%d %q %s", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
			}
			if ran("s-1")+ran("s-2") != total {
				t.Fatal("a handler ran")
			}
			if tc.reason != "" && authCounter(authFailures, "token", tc.reason)-before != 1 {
				t.Fatalf("not counted under %s", tc.reason)
			}
			if tc.reason == "" && len(cell.forwards) != forwards {
				t.Fatalf("forwarded %v", cell.forwards[forwards:])
			}
		})
	}
}

// Off a remote cell nothing changes: on a flat cluster a follower runs a
// customer admin's call on a server itself, forwards nothing and reads no
// record, and a server with no link takes no part. A remote cell with no
// Raft view (no cluster, or the Noop before the real client is attached)
// fails closed.
func TestServerNodeRuleOffARemoteCell(t *testing.T) {
	callers := newServerNodeCallers(t)
	flat := newServerNodeCell(config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer}, callers)
	for pattern, target := range serverNodeTargets("s-3") {
		method, _, _ := strings.Cut(pattern, " ")
		req := newTicketRequest(method, target, "")
		req.Header.Set("Authorization", "Bearer "+callers.admin)
		if rec := serveReq(flat.handlers["s-2"], req); rec.Code != http.StatusAccepted {
			t.Errorf("flat cluster: %s: %d %s", pattern, rec.Code, rec.Body.String())
		}
	}
	if len(flat.ran["s-2"]()) != len(serverNodeRoutes) || len(flat.forwards) != 0 || flat.asked != 0 {
		t.Fatalf("flat cluster: ran %d, forwards %v, %d reads", len(flat.ran["s-2"]()), flat.forwards, flat.asked)
	}

	cfg := remoteCellConfig()
	cfg.IdentityEnabled = true
	noop := service.New(cfg, discardLogger(), nil, nil, nil, nil, nil, nil, nil)
	for name, svc := range map[string]*service.Service{"no cluster": nil, "the Noop": noop} {
		s := NewServer(discardLogger(), svc, nil, nil, cfg, "pat-token", nil, callers.opts...)
		h, ran := ticketProbe(s)
		req := newTicketRequest(http.MethodDelete, "/v1/cluster/nodes/w-1", "")
		req.Header.Set("Authorization", "Bearer "+callers.admin)
		if rec := serveReq(h, req); rec.Code != http.StatusServiceUnavailable || len(ran()) != 0 {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
	if _, ok := any(cluster.NewNoop("s-1", "", "")).(cluster.ServerNodeChecker); ok {
		t.Fatal("the Noop answers the server-node rule")
	}
	// The rows the rule reads.
	for _, p := range serverNodeRoutes {
		if row, ok := routetable.Lookup(routetable.API, p); !ok || !row.AerolOnServerNode {
			t.Fatalf("%s: %+v", p, row)
		}
	}
}

// mapAuthFailure maps each of the rule's answers to its status, metric
// reason and Retry-After.
func TestServerNodeFailureMapping(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		reason string
		retry  int
		leader bool
	}{
		{errAerolServerNode, http.StatusForbidden, "server_node", 0, false},
		{errServerNodeNoLeader, http.StatusServiceUnavailable, "no_leader", 1, false},
		{errServerNodeNotLeader, http.StatusServiceUnavailable, "not_leader", 1, false},
		{errServerNodeUnknown, http.StatusServiceUnavailable, "role_unavailable", 1, false},
		{errServerNodeToLeader, 0, "", 0, true},
	} {
		f := mapAuthFailure("token", tc.err)
		if f.status != tc.status || f.reason != tc.reason || f.retryAfter != tc.retry || f.toLeader != tc.leader {
			t.Errorf("%v: %+v", tc.err, f)
		}
	}
	for reason, text := range map[string]string{"not_server": "servers only", "role_unavailable": "could not read"} {
		e := &fleetTicketRefusal{reason: reason}
		if !strings.Contains(e.message(), text) {
			t.Errorf("%s: %q", reason, e.message())
		}
	}
	if f := mapTicketRefusal("fleet_ticket", &fleetTicketRefusal{status: 503, reason: "role_unavailable"}); f.retryAfter != 1 {
		t.Errorf("role_unavailable: Retry-After %d", f.retryAfter)
	}
}

// A follower forwards a server-node call or a ticket to the leader through
// the real peer proxy, which keeps its forward marker whatever the client's
// Connection header names. A call that drops its own credential that way
// reaches the leader as a forward with no credential: 401, and nothing
// runs. The control shows the leader would run a call from s-2's
// certificate alone as the server it is.
func TestServerNodeForwardKeepsItsMarker(t *testing.T) {
	callers := newServerNodeCallers(t)
	cell := newServerNodeCell(remoteCellConfig(ticketKey(1)), callers)
	control := newTicketRequest(http.MethodDelete, "/v1/cluster/nodes/s-3", "")
	control.TLS = peerTLSRole("s-2", controlplane.NodeRoleServer)
	control = control.WithContext(cluster.ContextWithInternalPeer(control.Context(), "s-2"))
	if rec := serveReq(cell.handlers["s-1"], control); rec.Code != http.StatusAccepted {
		t.Fatalf("control: a certificate-only call from s-2: %d %s, want 202", rec.Code, rec.Body.String())
	}
	ran := len(cell.ran["s-1"]())
	ticket := bearerOf(t, ticketKey(1), ticketFor(t, newTicketRequest(http.MethodDelete, "/v1/cluster/nodes/s-3", ""), "", "server.delete"))
	for _, bearer := range []string{callers.admin, ticket} {
		for _, conn := range []string{"Authorization, X-Cluster-Forwarded", "authorization, x-cluster-forwarded, " + cluster.PeerNodeIDHeader} {
			req := newTicketRequest(http.MethodDelete, "/v1/cluster/nodes/s-3", "")
			req.Header.Set("Authorization", "Bearer "+bearer)
			req.Header.Set("Connection", conn)
			if rec := serveReq(cell.handlers["s-2"], req); rec.Code != http.StatusUnauthorized {
				t.Errorf("Connection %q: %d %s, want 401 at the leader", conn, rec.Code, rec.Body.String())
			}
		}
	}
	if len(cell.ran["s-1"]()) != ran || len(cell.ran["s-2"]()) != 0 {
		t.Fatalf("a call ran: leader %d, follower %d", len(cell.ran["s-1"]())-ran, len(cell.ran["s-2"]()))
	}
	if len(cell.forwards) == 0 {
		t.Fatal("nothing went through the peer proxy")
	}
}
