package api

import (
	"expvar"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// edgeLocalToolRefusal is the text the sending node answers a local tool
// with when it keeps the tool's call (internal/cluster
// localToolForwardMessage): it names the node the call would have gone to.
const edgeLocalToolRefusal = "this node's own token works on this node only, and this call goes to node owner-1: run the command there"

// localToolRoutes are the calls a local tool's forward still makes (#2406):
// the SSH gateway's key check and the session it bridges, and a route a
// node calls as itself anyway (Peer).
var localToolRoutes = map[string]bool{"a read of a sandbox": true, "the SSH gateway's session": true, "a node delete at the leader": true}

// nodeForwardRefusals sums the receiver's node-forward refusals over every
// route, or its observations.
func nodeForwardRefusals(name string) int64 {
	var n int64
	expvar.Get(name).(*expvar.Map).Do(func(kv expvar.KeyValue) { n += kv.Value.(*expvar.Int).Value() })
	return n
}

// sendLocalToolThroughPeerProxy forwards rt from edge-1 to target through
// the real peer proxy as the edge's handler does for a local tool: the
// node's own token, the operator's access, the local mark pkg/api's auth
// sets for that token, and the SSH gateway's call when the gateway
// bridged it.
func sendLocalToolThroughPeerProxy(target *httptest.Server, rt hopRoute) *httptest.ResponseRecorder {
	in := httptest.NewRequest(rt.method, rt.path, strings.NewReader(rt.body))
	in.RemoteAddr = "127.0.0.1:40000"
	if rt.body != "" {
		in.Header.Set("Content-Type", "application/json")
	}
	in.Header.Set("Authorization", "Bearer "+nodeLocalToken)
	for k, v := range rt.header {
		in.Header.Set(k, v)
	}
	ctx := cluster.ContextWithLocalCaller(controlplane.ContextWithAccess(in.Context(), controlplane.OperatorAccess()))
	if rt.name == "the SSH gateway's session" {
		ctx = auditlog.ContextWithSSHGatewayCall(ctx, auditlog.SSHGatewayCall{SandboxID: "sb-1"})
	}
	forward := cluster.NewPeerForwarder("edge-1", func(string) *http.Client { return target.Client() })
	rec := httptest.NewRecorder()
	forward(cluster.Endpoint{NodeID: "owner-1", InternalURL: target.URL}, rec, in.WithContext(ctx))
	return rec
}

// localToolHopRoutes are hopRoutes plus the SSH gateway's session.
func localToolHopRoutes() []hopRoute {
	return append(append([]hopRoute(nil), hopRoutes...),
		hopRoute{"the SSH gateway's session", http.MethodPost, "/v1/sandboxes/sb-1/sessions", `{}`, nil})
}

// Through the real peer proxy, on every forward path: a call a local tool
// made with this node's own token goes to another node only when it is
// one the list takes (#2406). Every other one is answered on this node
// with a 403 that names the node to run it on, and the owner never sees
// it, so it is not the receiver's refusal. A listed one reaches the owner
// as the node and is not refused there.
func TestLocalToolForwardsThroughThePeerProxy(t *testing.T) {
	_, target := hopTarget(t)
	for _, rt := range localToolHopRoutes() {
		receiver := nodeForwardRefusals("aerolvm_api_node_forward_refused_total")
		rec := sendLocalToolThroughPeerProxy(target, rt)
		body := rec.Body.String()
		if nodeForwardRefusals("aerolvm_api_node_forward_refused_total") != receiver {
			t.Errorf("%s: the owner refused a forward the edge should have kept or let pass: %d %s", rt.name, rec.Code, body)
		}
		if localToolRoutes[rt.name] {
			if strings.Contains(body, edgeLocalToolRefusal) || strings.Contains(body, nodeForwardRefusal) || rec.Code == http.StatusUnauthorized {
				t.Errorf("%s: a listed call was refused: %d %s", rt.name, rec.Code, body)
			}
			continue
		}
		if rec.Code != http.StatusForbidden || !strings.Contains(body, edgeLocalToolRefusal) || !strings.Contains(body, "aerolvm login") {
			t.Errorf("%s: %d %s, want the edge's 403 naming owner-1", rt.name, rec.Code, body)
		}
	}
}

// The owner's own fence, for a forward the edge did not keep: an edge
// from before #2406, or a peer that sets the headers itself. A forward a
// node speaks for (X-Cluster-Caller: node, no token) reaches only the
// listed calls; every other one is a 403 that names the node, counted, and
// no handler runs. Under SB_NODE_SELF_CALLS=observe it runs, counted as
// observed.
func TestNodeForwardRefusedAtTheOwner(t *testing.T) {
	_, target := hopTarget(t)
	send := func(rt hopRoute) (int, string) {
		t.Helper()
		req, err := http.NewRequest(rt.method, target.URL+rt.path, strings.NewReader(rt.body))
		if err != nil {
			t.Fatal(err)
		}
		if rt.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range rt.header {
			req.Header.Set(k, v)
		}
		req.Header.Set(cluster.HeaderForwarded, "1")
		req.Header.Set(cluster.HeaderCaller, cluster.CallerNode)
		if rt.name == "the SSH gateway's session" {
			req.Header.Set(cluster.HeaderSSHGateway, auditlog.SSHGatewayCall{SandboxID: "sb-1"}.Encode())
		}
		resp, err := target.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		return resp.StatusCode, string(b)
	}
	routes := append(localToolHopRoutes(), hopRoute{"a session nobody bridged", http.MethodPost, "/v1/sandboxes/sb-1/sessions", `{}`, nil})
	for _, rt := range routes {
		before := nodeForwardRefusals("aerolvm_api_node_forward_refused_total")
		code, body := send(rt)
		counted := nodeForwardRefusals("aerolvm_api_node_forward_refused_total") - before
		if localToolRoutes[rt.name] {
			if counted != 0 || strings.Contains(body, nodeForwardRefusal) || code == http.StatusUnauthorized {
				t.Errorf("%s: a listed forward was refused: %d %s (counted %d)", rt.name, code, body, counted)
			}
			continue
		}
		if code != http.StatusForbidden || counted != 1 || !strings.Contains(body, "node:edge-1 (role server)") || !strings.Contains(body, nodeForwardRefusal) {
			t.Errorf("%s: %d %s (counted %d), want the owner's 403 naming edge-1, counted once", rt.name, code, body, counted)
		}
	}

	// Observe: the same forward runs (the handler answers as it always
	// did), counted as observed only.
	apihttp.SetNodeSelfCalls(true, discardLogger())
	t.Cleanup(func() { apihttp.SetNodeSelfCalls(false, nil) })
	refused, observed := nodeForwardRefusals("aerolvm_api_node_forward_refused_total"), nodeForwardRefusals("aerolvm_api_node_forward_observed_total")
	code, body := send(hopRoute{"a delete of a sandbox", http.MethodDelete, "/v1/sandboxes/sb-1", "", nil})
	if strings.Contains(body, nodeForwardRefusal) || code == http.StatusUnauthorized {
		t.Fatalf("observe: %d %s", code, body)
	}
	if nodeForwardRefusals("aerolvm_api_node_forward_refused_total") != refused || nodeForwardRefusals("aerolvm_api_node_forward_observed_total") != observed+1 {
		t.Fatal("observe counted a refusal, or no observation")
	}
}

// A single node has no peers: nothing on it is a node, so a request that
// claims to be a forward a node speaks for is never the node-forward
// rule's, and nothing is counted.
func TestNodeForwardsSingleNodeUnchanged(t *testing.T) {
	srv := NewServer(discardLogger(), nil, nil, nil, config.Config{IdentityEnabled: true}, "pat-token", nil,
		WithCredentialAuthenticator(controlplane.PrincipalToken, stubTokens()))
	before := nodeForwardRefusals("aerolvm_api_node_forward_refused_total")
	for _, bearer := range []string{"", "pat-token"} {
		req := httptest.NewRequest(http.MethodGet, "/v1/whoami", nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		req.Header.Set(cluster.HeaderForwarded, "1")
		req.Header.Set(cluster.HeaderCaller, cluster.CallerNode)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if strings.Contains(rec.Body.String(), nodeForwardRefusal) || (bearer != "" && rec.Code != http.StatusOK) {
			t.Errorf("bearer %q: a single node answered with the node-forward rule: %d %s", bearer, rec.Code, rec.Body.String())
		}
	}
	if nodeForwardRefusals("aerolvm_api_node_forward_refused_total") != before {
		t.Error("a single node counted a node-forward refusal")
	}
}

// SandboxdNodeForwardRefused (critical) counts only a server's forward. A
// worker's or gateway's, or one whose role this node cannot read, meets its
// role first: a call its role does not grant gets the node's 403, and a
// call its role grants is one the rule lets through (a Peer or LocalTool
// row, TestNodeSelfCallRoutes). So in a rolling upgrade from v0.7.8 or
// later, an older worker or gateway that still sends its tools' calls on
// gets the answer it got before and never moves the counter.
func TestNodeForwardRuleNeverCountsAWorkerOrGateway(t *testing.T) {
	h := serverNodeHandler(t, config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer, PATToken: "operator-pat-token", IdentityEnabled: true})
	marker := func(r *http.Request) {
		r.Header.Set(cluster.HeaderForwarded, "1")
		r.Header.Set(cluster.HeaderCaller, cluster.CallerNode)
	}
	bridge := func(r *http.Request) {
		marker(r)
		r.Header.Set(cluster.HeaderSSHGateway, auditlog.SSHGatewayCall{SandboxID: "sb-1"}.Encode())
	}
	type call struct {
		method, path, body string
		set                func(*http.Request)
		granted            bool
	}
	var calls []call
	for _, c := range fleetCalls {
		calls = append(calls, call{c.method, c.path, c.body, marker, false})
	}
	calls = append(calls,
		call{http.MethodGet, "/v1/cluster/members", "", marker, true},
		call{http.MethodGet, "/v1/cluster/leader", "", marker, true},
		call{http.MethodGet, "/v1/capacity", "", marker, true},
		call{http.MethodGet, "/v1/sandboxes/sb-1", "", marker, true},
		call{http.MethodPost, "/v1/sandboxes/sb-1/sessions", "{}", bridge, true},
		call{http.MethodDelete, "/v1/cluster/members/SELF", "", marker, true},
		call{http.MethodGet, "/v1/cluster/nodes/SELF", "", marker, true},
		call{http.MethodGet, "/v1/sandboxes/sb-1?include_env=true", "", marker, false},
		call{http.MethodPost, "/v1/sandboxes/sb-2/sessions", "{}", bridge, false},
		call{http.MethodPost, "/v1/sandboxes/sb-1/sessions", "{}", marker, false},
	)
	before := nodeForwardRefusals("aerolvm_api_node_forward_refused_total")
	for _, peer := range []struct{ id, role string }{
		{"wkr-1", controlplane.NodeRoleWorker}, {"gw-1", controlplane.NodeRoleIngress}, {"old-1", ""},
	} {
		for _, c := range calls {
			path := strings.ReplaceAll(c.path, "SELF", peer.id)
			name := peer.id + " " + c.method + " " + path
			req := asNode(httptest.NewRequest(c.method, path, strings.NewReader(c.body)), peer.id, peer.role)
			req.RemoteAddr = "10.0.0.9:7002"
			c.set(req)
			rec, panicked := serveRecover(h, req)
			body := rec.Body.String()
			if strings.Contains(body, nodeForwardRefusal) {
				t.Errorf("%s: the node-forward rule answered a %q node: %d %s", name, peer.role, rec.Code, body)
			}
			roleRefused := rec.Code == http.StatusForbidden && strings.Contains(body, nodeRefusal)
			if roleRefused == c.granted || (roleRefused && panicked) {
				t.Errorf("%s: %d %s (a handler ran: %v), want granted=%v", name, rec.Code, body, panicked, c.granted)
			}
		}
	}
	if n := nodeForwardRefusals("aerolvm_api_node_forward_refused_total") - before; n != 0 {
		t.Errorf("a worker's or gateway's forward moved the critical alert's counter by %d", n)
	}
}
