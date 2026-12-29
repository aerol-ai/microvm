package apihttp

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/routetable"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// nodeForwardCase is one forward the node-forward rule sees.
type nodeForwardCase struct {
	name    string
	pattern string // the mux pattern the route is served on; "" serves it with no mux
	method  string
	target  string
	perm    controlplane.Permission
	grant   NodeGrant
	access  controlplane.Access
	marker  string // X-Cluster-Forwarded
	ssh     bool   // the SSH gateway bridged the call (pkg/api put it on the context)
	want    int
	refused bool // refused by the node-forward rule (counted, its own 403)
}

// serveNodeForward serves tc through a Router, on a mux when it has a
// pattern, and reports the answer, how often the handler ran, and what the
// audit seam saw.
func serveNodeForward(tc nodeForwardCase) (*httptest.ResponseRecorder, int, RouteCall) {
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
	req := httptest.NewRequest(tc.method, tc.target, nil)
	if tc.marker != "" {
		req.Header.Set(cluster.HeaderForwarded, tc.marker)
		req.Header.Set(cluster.HeaderCaller, cluster.CallerNode)
	}
	if tc.ssh {
		req = req.WithContext(auditlog.ContextWithSSHGatewayCall(req.Context(), auditlog.SSHGatewayCall{SandboxID: "sb-1"}))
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

// The rule (#2406): a forward a node speaks for itself reaches a route only
// when its row names Peer, or names LocalTool and the call is the one the
// row is for (the SSH gateway's key check with no env, its bridged
// session). A call with no marker is the self-call rule's, cluster.internal
// is left alone, and every other principal is as before. It runs after the
// role, so it never opens what the role refused.
func TestNodeForwards(t *testing.T) {
	SetNodeSelfCalls(false, slog.New(slog.DiscardHandler))
	t.Cleanup(func() { SetNodeSelfCalls(false, nil) })
	get, post, del := http.MethodGet, http.MethodPost, http.MethodDelete
	for _, tc := range []nodeForwardCase{
		{"server, exec", "/v1/sandboxes/{id}/toolbox/{path...}", post, "/v1/sandboxes/sb-1/toolbox/process/execute", controlplane.PermSandboxExec, nil, serverNode, "1", false, http.StatusForbidden, true},
		{"server, a create", "POST /v1/sandboxes", post, "/v1/sandboxes", controlplane.PermSandboxWrite, nil, serverNode, "1", false, http.StatusForbidden, true},
		{"server, a delete", "DELETE /v1/sandboxes/{id}", del, "/v1/sandboxes/sb-1", controlplane.PermSandboxWrite, nil, serverNode, "1", false, http.StatusForbidden, true},
		{"server, a facade", "POST /daytona/sandbox", post, "/daytona/sandbox", controlplane.PermSandboxWrite, nil, serverNode, "1", false, http.StatusForbidden, true},
		{"server, a drain", "POST /v1/cluster/nodes/{id}/drain", post, "/v1/cluster/nodes/w1/drain", controlplane.PermFleetAdmin, nil, serverNode, "1", false, http.StatusForbidden, true},
		{"server, a token write", "POST /v1/tokens", post, "/v1/tokens", controlplane.PermTokenWrite, nil, serverNode, "1", false, http.StatusForbidden, true},
		{"server, whoami", "GET /v1/whoami", get, "/v1/whoami", controlplane.PermSandboxRead, nil, serverNode, "1", false, http.StatusForbidden, true},
		{"server, no mux pattern", "", get, "/v1/cluster/members", controlplane.PermFleetAdmin, nil, serverNode, "1", false, http.StatusForbidden, true},
		{"server, a read with env", "GET /v1/sandboxes/{id}", get, "/v1/sandboxes/sb-1?include_env=true", controlplane.PermSandboxSecrets, nil, serverNode, "1", false, http.StatusForbidden, true},
		{"server, a session nobody bridged", "/v1/sandboxes/{id}/sessions", post, "/v1/sandboxes/sb-1/sessions", controlplane.PermSandboxExec, nil, serverNode, "1", false, http.StatusForbidden, true},
		{"server, listed: the gateway's key check", "GET /v1/sandboxes/{id}", get, "/v1/sandboxes/sb-1", controlplane.PermSandboxRead, nil, serverNode, "1", false, http.StatusNoContent, false},
		{"server, listed: the gateway's session", "/v1/sandboxes/{id}/sessions/{path...}", post, "/v1/sandboxes/sb-1/sessions/s-1/input", controlplane.PermSandboxExec, nil, serverNode, "1", true, http.StatusNoContent, false},
		{"server, listed: members (Peer)", "GET /v1/cluster/members", get, "/v1/cluster/members", controlplane.PermFleetAdmin, nil, serverNode, "1", false, http.StatusNoContent, false},
		{"server, listed: delete a node (Peer)", "DELETE /v1/cluster/nodes/{id}", del, "/v1/cluster/nodes/w1", controlplane.PermFleetAdmin, nil, serverNode, "1", false, http.StatusNoContent, false},
		{"server, listed: a command (Peer)", "POST /v1/cluster/nodes/{id}/upgrade", post, "/v1/cluster/nodes/w1/upgrade", controlplane.PermFleetAdmin, nil, serverNode, "1", false, http.StatusNoContent, false},
		{"server, cluster.internal with no row", "GET /x/internal", get, "/x/internal", controlplane.PermClusterInternal, nil, serverNode, "1", false, http.StatusNoContent, false},
		{"worker, granted: the gateway's key check", "GET /v1/sandboxes/{id}", get, "/v1/sandboxes/sb-1", controlplane.PermSandboxRead, grantAll, workerNode, "1", false, http.StatusNoContent, false},
		{"worker, granted: the gateway's session", "/v1/sandboxes/{id}/sessions", post, "/v1/sandboxes/sb-1/sessions", controlplane.PermSandboxExec, grantAll, workerNode, "1", true, http.StatusNoContent, false},
		{"worker, granted but not the gateway's", "/v1/sandboxes/{id}/sessions", post, "/v1/sandboxes/sb-1/sessions", controlplane.PermSandboxExec, grantAll, workerNode, "1", false, http.StatusForbidden, true},
		// The role refuses first, with its own text, and the rule counts
		// nothing.
		{"worker, not granted", "POST /v1/sandboxes", post, "/v1/sandboxes", controlplane.PermSandboxWrite, nil, workerNode, "1", false, http.StatusForbidden, false},
		// No marker: the self-call rule's, not this one's.
		{"server, members with no marker", "GET /v1/cluster/members", get, "/v1/cluster/members", controlplane.PermFleetAdmin, nil, serverNode, "", false, http.StatusNoContent, false},
		{"operator, a forward", "POST /v1/sandboxes", post, "/v1/sandboxes", controlplane.PermSandboxWrite, nil, controlplane.OperatorAccess(), "1", false, http.StatusNoContent, false},
		{"fleet admin token, a forward", "DELETE /v1/sandboxes/{id}", del, "/v1/sandboxes/sb-1", controlplane.PermSandboxWrite, nil, tokenOn(controlplane.FleetTeam, controlplane.RoleAdmin), "1", false, http.StatusNoContent, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := tc.pattern
			if key == "" {
				key = "unknown"
			}
			before, observedBefore := count(nodeForwardRefused, key), count(nodeForwardObserved, key)
			selfBefore := count(nodeUnforwardedRefused, key)
			rec, reached, audited := serveNodeForward(tc)
			if rec.Code != tc.want || (reached == 1) != (tc.want == http.StatusNoContent) {
				t.Fatalf("%d (reached %d) %s, want %d", rec.Code, reached, rec.Body.String(), tc.want)
			}
			if got := count(nodeForwardRefused, key) - before; got != map[bool]int64{true: 1}[tc.refused] {
				t.Fatalf("refusals counted for %q: %d, refused %v", key, got, tc.refused)
			}
			if count(nodeForwardObserved, key) != observedBefore || count(nodeUnforwardedRefused, key) != selfBefore {
				t.Fatal("an enforced refusal was counted as observed, or as a self-call")
			}
			if audited.Allowed != (tc.want == http.StatusNoContent) {
				t.Fatalf("the audit seam saw allowed=%v", audited.Allowed)
			}
			if rec.Code == http.StatusForbidden {
				var body models.ErrorResponse
				_ = json.Unmarshal(rec.Body.Bytes(), &body)
				text := strings.Contains(body.Error, "works on that node only")
				if text != tc.refused || (tc.refused && !strings.Contains(body.Error, tc.access.Principal.ID)) {
					t.Fatalf("refusal %q, node-forward refusal %v", body.Error, tc.refused)
				}
			}
		})
	}
}

// Under SB_NODE_SELF_CALLS=observe the forward goes through, is counted as
// observed (never as refused), and is logged with the node and the route.
// Observe never opens what the role refuses.
func TestNodeForwardsObserve(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	t.Cleanup(func() { SetNodeSelfCalls(false, nil) })
	tc := nodeForwardCase{pattern: "DELETE /v1/sandboxes/{id}", method: http.MethodDelete, target: "/v1/sandboxes/sb-1",
		perm: controlplane.PermSandboxWrite, access: serverNode, marker: "1"}

	SetNodeSelfCalls(false, logger)
	nodeSelfCallLog.Reset()
	if rec, _, _ := serveNodeForward(tc); rec.Code != http.StatusForbidden {
		t.Fatalf("enforced: %d", rec.Code)
	}
	for _, want := range []string{"refused a node's forward of a call its own tool made", "node=node:s1", "node_role=server", `route="DELETE /v1/sandboxes/{id}"`, "path=/v1/sandboxes/sb-1"} {
		if !strings.Contains(logs.String(), want) {
			t.Fatalf("log %q lacks %q", logs.String(), want)
		}
	}

	SetNodeSelfCalls(true, logger)
	logs.Reset()
	nodeSelfCallLog.Reset()
	refused, observed := count(nodeForwardRefused, tc.pattern), count(nodeForwardObserved, tc.pattern)
	rec, reached, audited := serveNodeForward(tc)
	if rec.Code != http.StatusNoContent || reached != 1 || !audited.Allowed {
		t.Fatalf("observe: %d (reached %d, audited %v) %s", rec.Code, reached, audited.Allowed, rec.Body.String())
	}
	if count(nodeForwardRefused, tc.pattern) != refused || count(nodeForwardObserved, tc.pattern) != observed+1 {
		t.Fatal("observe counted a refusal, or no observation")
	}
	if !strings.Contains(logs.String(), "SB_NODE_SELF_CALLS=observe let it through") || !strings.Contains(logs.String(), "node=node:s1") {
		t.Fatalf("observe log %q", logs.String())
	}
	worker := nodeForwardCase{pattern: "POST /v1/sandboxes", method: http.MethodPost, target: "/v1/sandboxes",
		perm: controlplane.PermSandboxWrite, access: workerNode, marker: "1"}
	if rec, _, _ := serveNodeForward(worker); rec.Code != http.StatusForbidden {
		t.Fatalf("observe let a worker past its role: %d", rec.Code)
	}
	// A node's own call (no marker) is the self-call rule's alone: observe
	// counts it there, once, and never as a forward.
	self := tc
	self.marker = ""
	forwards, selfCalls := count(nodeForwardObserved, self.pattern), count(nodeUnforwardedObserved, self.pattern)
	if rec, _, _ := serveNodeForward(self); rec.Code != http.StatusNoContent {
		t.Fatalf("observe, a node's own call: %d", rec.Code)
	}
	if count(nodeForwardObserved, self.pattern) != forwards || count(nodeUnforwardedObserved, self.pattern) != selfCalls+1 {
		t.Fatal("a node's own call was counted as a forward, or not as a self-call")
	}

	// A nil logger falls back to slog's default.
	SetNodeSelfCalls(false, nil)
	nodeSelfCallLog.Reset()
	if rec, _, _ := serveNodeForward(tc); rec.Code != http.StatusForbidden {
		t.Fatalf("enforced again: %d", rec.Code)
	}
}

// The refusal's text names the node and its role, a role that cannot be
// read included, says what to use instead, and is neither the role check's
// text nor the self-call rule's.
func TestNodeForwardMessage(t *testing.T) {
	for _, tc := range []struct {
		access controlplane.Access
		want   string
	}{
		{serverNode, "node:s1 (role server) sent a call a tool on that node made with the node's own token, which works on that node only"},
		{controlplane.NodeAccess("u1", ""), "node:u1 (role unknown) sent a call"},
	} {
		got := Denial{Permission: controlplane.PermSandboxRead, Access: tc.access, NodeForward: true}.Message()
		if !strings.HasPrefix(got, tc.want) || !strings.Contains(got, "use the admin token or a login (aerolvm login)") {
			t.Fatalf("Message() = %q, want prefix %q and what to use", got, tc.want)
		}
		for _, other := range []Denial{
			{Permission: controlplane.PermSandboxRead, Access: tc.access},
			{Permission: controlplane.PermSandboxRead, Access: tc.access, NodeSelfCall: true},
		} {
			if strings.Contains(other.Message(), "works on that node only") {
				t.Fatalf("another refusal took the node-forward text: %q", other.Message())
			}
		}
	}
}

// The sending node and this one read include_env the same way: the key
// check goes on exactly when the read asks for no env.
func TestNodeForwardEnvMatchesIncludeEnvRequested(t *testing.T) {
	const pattern = "GET /v1/sandboxes/{id}"
	row, ok := routetable.Lookup(routetable.API, pattern)
	if !ok {
		t.Fatal("no row for the sandbox read")
	}
	for _, v := range []string{"", "true", "TRUE", " yes ", "1", "0", "false", "no", "on", " True"} {
		r := httptest.NewRequest(http.MethodGet, "/v1/sandboxes/sb-1?include_env="+url.QueryEscape(v), nil)
		if got, env := cluster.NodeForwardAllowed(pattern, row, r), IncludeEnvRequested(r); got == env {
			t.Errorf("include_env=%q: forward allowed %v, env asked %v", v, got, env)
		}
	}
}
