package apihttp

import (
	"bytes"
	"encoding/json"
	"expvar"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// count reads one key of a counter map.
func count(m *expvar.Map, key string) int64 {
	if v, ok := m.Get(key).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

// selfCallCase is one call the node self-call rule sees.
type selfCallCase struct {
	name    string
	pattern string // the mux pattern the route is served on; "" serves it with no mux
	target  string
	perm    controlplane.Permission
	grant   NodeGrant
	access  controlplane.Access
	marker  string // X-Cluster-Forwarded
	want    int
	refused bool // refused by the self-call rule (counted, its own 403)
}

var (
	serverNode = controlplane.NodeAccess("s1", controlplane.NodeRoleServer)
	workerNode = controlplane.NodeAccess("w1", controlplane.NodeRoleWorker)
	grantAll   = func(*http.Request, controlplane.Access) bool { return true }
)

// The rule (#2015): a node principal with no forward marker reaches a
// customer route only when its row names Peer; cluster.internal routes, a
// forward, and every other principal are left as they were. It runs after
// the role, so it never opens what the role refused.
func TestNodeSelfCalls(t *testing.T) {
	SetNodeSelfCalls(false, slog.New(slog.DiscardHandler))
	t.Cleanup(func() { SetNodeSelfCalls(false, nil) })
	for _, tc := range []selfCallCase{
		{"server, a customer route", "POST /v1/sandboxes", "/v1/sandboxes", controlplane.PermSandboxWrite, nil, serverNode, "", http.StatusForbidden, true},
		// A forward is not this rule's: on a route its own rule takes too
		// (node_forwards.go), it goes.
		{"server, a forward", "GET /v1/sandboxes/{id}", "/v1/sandboxes/sb-1", controlplane.PermSandboxRead, nil, serverNode, "1", http.StatusNoContent, false},
		{"server, a marker that is not 1", "POST /v1/sandboxes", "/v1/sandboxes", controlplane.PermSandboxWrite, nil, serverNode, "true", http.StatusForbidden, true},
		{"server, exec", "/v1/sandboxes/{id}/toolbox/{path...}", "/v1/sandboxes/sb-1/toolbox/process/execute", controlplane.PermSandboxExec, nil, serverNode, "", http.StatusForbidden, true},
		{"server, a facade", "POST /daytona/sandbox", "/daytona/sandbox", controlplane.PermSandboxWrite, nil, serverNode, "", http.StatusForbidden, true},
		{"server, a fleet route", "POST /v1/cluster/nodes/{id}/drain", "/v1/cluster/nodes/w1/drain", controlplane.PermFleetAdmin, nil, serverNode, "", http.StatusForbidden, true},
		{"server, no mux pattern", "", "/v1/cluster/members", controlplane.PermFleetAdmin, nil, serverNode, "", http.StatusForbidden, true},
		{"server, listed: members", "GET /v1/cluster/members", "/v1/cluster/members", controlplane.PermFleetAdmin, nil, serverNode, "", http.StatusNoContent, false},
		{"server, listed: capacity", "GET /v1/capacity", "/v1/capacity", controlplane.PermSandboxRead, nil, serverNode, "", http.StatusNoContent, false},
		{"server, listed: delete a node", "DELETE /v1/cluster/nodes/{id}", "/v1/cluster/nodes/w1", controlplane.PermFleetAdmin, nil, serverNode, "", http.StatusNoContent, false},
		{"server, listed: remove a member", "DELETE /v1/cluster/members/{id}", "/v1/cluster/members/w1", controlplane.PermFleetAdmin, nil, serverNode, "", http.StatusNoContent, false},
		{"server, cluster.internal with no row", "GET /x/internal", "/x/internal", controlplane.PermClusterInternal, nil, serverNode, "", http.StatusNoContent, false},
		{"server, cluster.internal served with no mux", "", "/x/internal", controlplane.PermClusterInternal, nil, serverNode, "", http.StatusNoContent, false},
		{"worker, granted but not listed", "GET /v1/sandboxes/{id}", "/v1/sandboxes/sb-1", controlplane.PermSandboxRead, grantAll, workerNode, "", http.StatusForbidden, true},
		{"worker, granted, a forward", "GET /v1/sandboxes/{id}", "/v1/sandboxes/sb-1", controlplane.PermSandboxRead, grantAll, workerNode, "1", http.StatusNoContent, false},
		{"worker, granted and listed", "GET /v1/cluster/leader", "/v1/cluster/leader", controlplane.PermFleetAdmin, grantAll, workerNode, "", http.StatusNoContent, false},
		// The role refuses first, with its own text, and the rule counts
		// nothing.
		{"worker, not granted", "POST /v1/sandboxes", "/v1/sandboxes", controlplane.PermSandboxWrite, nil, workerNode, "", http.StatusForbidden, false},
		{"operator", "POST /v1/sandboxes", "/v1/sandboxes", controlplane.PermSandboxWrite, nil, controlplane.OperatorAccess(), "", http.StatusNoContent, false},
		{"fleet admin token", "POST /v1/sandboxes", "/v1/sandboxes", controlplane.PermSandboxWrite, nil, tokenOn(controlplane.FleetTeam, controlplane.RoleAdmin), "", http.StatusNoContent, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := tc.pattern
			if key == "" {
				key = "unknown"
			}
			before, observedBefore := count(nodeUnforwardedRefused, key), count(nodeUnforwardedObserved, key)
			rec, reached, audited := serveSelfCall(tc)
			if rec.Code != tc.want || (reached == 1) != (tc.want == http.StatusNoContent) {
				t.Fatalf("%d (reached %d) %s, want %d", rec.Code, reached, rec.Body.String(), tc.want)
			}
			if got := count(nodeUnforwardedRefused, key) - before; got != map[bool]int64{true: 1}[tc.refused] {
				t.Fatalf("refusals counted for %q: %d, refused %v", key, got, tc.refused)
			}
			if count(nodeUnforwardedObserved, key) != observedBefore {
				t.Fatal("an enforced refusal was counted as observed")
			}
			if audited.Allowed != (tc.want == http.StatusNoContent) {
				t.Fatalf("the audit seam saw allowed=%v", audited.Allowed)
			}
			if rec.Code == http.StatusForbidden {
				var body models.ErrorResponse
				_ = json.Unmarshal(rec.Body.Bytes(), &body)
				selfCallText := strings.Contains(body.Error, "no node calls this route for itself")
				if selfCallText != tc.refused || (tc.refused && !strings.Contains(body.Error, tc.access.Principal.ID)) {
					t.Fatalf("refusal %q, self-call refusal %v", body.Error, tc.refused)
				}
			}
		})
	}
}

// serveSelfCall serves tc through a Router (on a mux when it has a
// pattern) and reports the answer, how often the handler ran, and what
// the audit seam saw.
func serveSelfCall(tc selfCallCase) (*httptest.ResponseRecorder, int, RouteCall) {
	var c reached
	var audited RouteCall
	rt := Router{Authenticate: as(tc.access), Audit: func(w http.ResponseWriter, r *http.Request, call RouteCall, next http.Handler) {
		audited = call
		if next != nil {
			next.ServeHTTP(w, r)
		}
	}}
	var h http.Handler
	if tc.grant != nil {
		h = rt.RouteForNodes(tc.perm, tc.grant, c.handler())
	} else {
		h = rt.Route(tc.perm, c.handler())
	}
	method := http.MethodGet
	if m, _, ok := strings.Cut(tc.pattern, " "); ok {
		method = m
	} else if tc.perm == controlplane.PermSandboxExec {
		method = http.MethodPost
	}
	req := httptest.NewRequest(method, tc.target, nil)
	if tc.marker != "" {
		req.Header.Set(cluster.HeaderForwarded, tc.marker)
	}
	rec := httptest.NewRecorder()
	if tc.pattern == "" {
		h.ServeHTTP(rec, req)
	} else {
		mux := http.NewServeMux()
		mux.Handle(tc.pattern, h)
		mux.ServeHTTP(rec, req)
	}
	return rec, c.n, audited
}

// Under SB_NODE_SELF_CALLS=observe the call goes through, is counted as
// observed (never as refused), and is logged; the gauge says the node is
// in observe while it is, and the log line names the node and the route.
func TestNodeSelfCallsObserve(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	gauge := func() string { return expvar.Get("aerolvm_api_node_self_calls_observe").String() }
	t.Cleanup(func() { SetNodeSelfCalls(false, nil) })

	SetNodeSelfCalls(false, logger)
	if gauge() != "0" {
		t.Fatalf("observe gauge %s when enforcing", gauge())
	}
	tc := selfCallCase{pattern: "DELETE /v1/sandboxes/{id}", target: "/v1/sandboxes/sb-1", perm: controlplane.PermSandboxWrite, access: serverNode}
	nodeSelfCallLog.Reset()
	if rec, _, _ := serveSelfCall(tc); rec.Code != http.StatusForbidden {
		t.Fatalf("enforced: %d", rec.Code)
	}
	for _, want := range []string{"refused a node's call", "node=node:s1", "node_role=server", `route="DELETE /v1/sandboxes/{id}"`, "path=/v1/sandboxes/sb-1"} {
		if !strings.Contains(logs.String(), want) {
			t.Fatalf("log %q lacks %q", logs.String(), want)
		}
	}

	SetNodeSelfCalls(true, logger)
	if gauge() != "1" {
		t.Fatalf("observe gauge %s in observe", gauge())
	}
	logs.Reset()
	nodeSelfCallLog.Reset()
	refused, observed := count(nodeUnforwardedRefused, tc.pattern), count(nodeUnforwardedObserved, tc.pattern)
	rec, reached, audited := serveSelfCall(tc)
	if rec.Code != http.StatusNoContent || reached != 1 || !audited.Allowed {
		t.Fatalf("observe: %d (reached %d, audited %v) %s", rec.Code, reached, audited.Allowed, rec.Body.String())
	}
	if count(nodeUnforwardedRefused, tc.pattern) != refused || count(nodeUnforwardedObserved, tc.pattern) != observed+1 {
		t.Fatal("observe counted a refusal, or no observation")
	}
	if !strings.Contains(logs.String(), "SB_NODE_SELF_CALLS=observe let it through") || !strings.Contains(logs.String(), "node=node:s1") {
		t.Fatalf("observe log %q", logs.String())
	}
	// Observe never opens what the role refuses.
	if rec, _, _ := serveSelfCall(selfCallCase{pattern: "POST /v1/sandboxes", target: "/v1/sandboxes", perm: controlplane.PermSandboxWrite, access: workerNode}); rec.Code != http.StatusForbidden {
		t.Fatalf("observe let a worker past its role: %d", rec.Code)
	}

	// A nil logger falls back to slog's default rather than dropping the
	// line or panicking.
	SetNodeSelfCalls(false, nil)
	nodeSelfCallLog.Reset()
	if rec, _, _ := serveSelfCall(tc); rec.Code != http.StatusForbidden {
		t.Fatalf("enforced again: %d", rec.Code)
	}
}

// The refusal's text names the node and its role, a role that cannot be
// read included, and is not the role check's text.
func TestNodeSelfCallMessage(t *testing.T) {
	for _, tc := range []struct {
		access controlplane.Access
		want   string
	}{
		{serverNode, "node:s1 (role server) may not make this call as itself: no node calls this route for itself"},
		{controlplane.NodeAccess("u1", ""), "node:u1 (role unknown) may not make this call as itself: no node calls this route for itself"},
	} {
		d := Denial{Permission: controlplane.PermSandboxRead, Access: tc.access, NodeSelfCall: true}
		if got := d.Message(); !strings.HasPrefix(got, tc.want) {
			t.Fatalf("Message() = %q, want prefix %q", got, tc.want)
		}
		if role := (Denial{Permission: controlplane.PermSandboxRead, Access: tc.access}).Message(); strings.Contains(role, "no node calls this route") {
			t.Fatalf("the role refusal took the self-call text: %q", role)
		}
	}
}
