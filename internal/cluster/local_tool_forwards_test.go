package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"expvar"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/routetable"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// localToolRequest is a call a local tool made with this node's own token,
// as pkg/api hands it on: the operator's access, the local mark, and the
// SSH gateway's attested call when ssh is set.
func localToolRequest(method, target string, ssh bool) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	r.Header.Set("Authorization", "Bearer node-own-token")
	ctx := ContextWithLocalCaller(controlplane.ContextWithAccess(r.Context(), controlplane.OperatorAccess()))
	if ssh {
		ctx = auditlog.ContextWithSSHGatewayCall(ctx, auditlog.SSHGatewayCall{SandboxID: "sb-1"})
	}
	return r.WithContext(ctx)
}

// localToolCount reads one route's count in m.
func localToolCount(m *expvar.Map, route string) int64 {
	if v, ok := m.Get(route).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

// The rule (#2406): a forward a node speaks for itself reaches a row that
// names Peer, or a LocalTool row with what that row asks of the call, and
// nothing else.
func TestNodeForwardAllowed(t *testing.T) {
	for _, tc := range []struct {
		name, method, target string
		ssh                  bool
		want                 bool
	}{
		{"membership (Peer)", http.MethodGet, "/v1/cluster/members", false, true},
		{"the leader (Peer)", http.MethodGet, "/v1/cluster/leader", false, true},
		{"a node removing itself (Peer)", http.MethodDelete, "/v1/cluster/members/w-1", false, true},
		{"a command row (Peer)", http.MethodPost, "/v1/cluster/nodes/w-1/upgrade", false, true},
		{"the gateway's key check", http.MethodGet, "/v1/sandboxes/sb-1", false, true},
		{"the key check with include_env=false", http.MethodGet, "/v1/sandboxes/sb-1?include_env=false", false, true},
		{"a read with env", http.MethodGet, "/v1/sandboxes/sb-1?include_env=true", false, false},
		{"a read with env, in capitals", http.MethodGet, "/v1/sandboxes/sb-1?include_env=%20YES%20", false, false},
		{"a read with env as 1", http.MethodGet, "/v1/sandboxes/sb-1?include_env=1", false, false},
		{"a bridged session", http.MethodPost, "/v1/sandboxes/sb-1/sessions", true, true},
		{"a bridged session's input", http.MethodPost, "/v1/sandboxes/sb-1/sessions/s-1/input", true, true},
		{"a session nobody bridged", http.MethodPost, "/v1/sandboxes/sb-1/sessions", false, false},
		{"a session's input nobody bridged", http.MethodGet, "/v1/sandboxes/sb-1/sessions/s-1/ws", false, false},
		{"exec", http.MethodPost, "/v1/sandboxes/sb-1/toolbox/process/execute", true, false},
		{"a create", http.MethodPost, "/v1/sandboxes", false, false},
		{"a delete", http.MethodDelete, "/v1/sandboxes/sb-1", false, false},
		{"the list", http.MethodGet, "/v1/sandboxes", false, false},
		{"a drain", http.MethodPost, "/v1/cluster/nodes/w-2/drain", false, false},
		{"a token write", http.MethodPost, "/v1/tokens", false, false},
		{"whoami", http.MethodGet, "/v1/whoami", false, false},
		{"a facade create", http.MethodPost, "/daytona/sandbox", false, false},
		{"a public route", http.MethodGet, "/health", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := localToolRequest(tc.method, tc.target, tc.ssh)
			l, pattern, row, ok := routetable.PeerReaches(r)
			if !ok || l != routetable.API {
				t.Fatalf("%s %s reaches no API row (%s %q)", tc.method, tc.target, l, pattern)
			}
			if got := NodeForwardAllowed(pattern, row, r); got != tc.want {
				t.Fatalf("NodeForwardAllowed(%q) = %v, want %v", pattern, got, tc.want)
			}
		})
	}
	// A row that names LocalTool for a call localToolCalls does not know
	// takes nothing: the two lists must agree, and a gap refuses.
	r := localToolRequest(http.MethodGet, "/v1/whoami", false)
	if NodeForwardAllowed("GET /v1/whoami", routetable.Row{Callers: routetable.Customer | routetable.LocalTool}, r) {
		t.Fatal("a LocalTool row with no condition took the call")
	}
}

// localToolCalls holds one condition for each row that names LocalTool,
// and no other: a row added without one is refused everywhere, a
// condition left behind would never run.
func TestLocalToolCallsMatchTheRows(t *testing.T) {
	var rows []string
	for _, p := range routetable.Patterns(routetable.API) {
		if row, _ := routetable.Lookup(routetable.API, p); row.Allows(routetable.LocalTool) {
			rows = append(rows, p)
		}
	}
	if got := slices.Sorted(maps.Keys(localToolCalls)); !slices.Equal(got, rows) || len(rows) == 0 {
		t.Fatalf("localToolCalls = %v, LocalTool rows = %v", got, rows)
	}
}

// What refuseLocalToolForward leaves alone: a call that is not a local
// tool's, one to a link node (the cell's forward, which goes as before),
// a Kubernetes caller's, a public route (the peer's catch-all 404
// included), and nil.
func TestRefuseLocalToolForwardLeavesOtherCalls(t *testing.T) {
	peer := &url.URL{Scheme: "https", Host: "10.0.0.5:7443"}
	link, _ := url.Parse("https://0a1b2c.link.invalid:443")
	tokenCall := httptest.NewRequest(http.MethodDelete, "/v1/sandboxes/sb-1", nil)
	tokenCall = tokenCall.WithContext(controlplane.ContextWithAccess(tokenCall.Context(), teamToken("payments")))
	kube := localToolRequest(http.MethodDelete, "/v1/sandboxes/sb-1", false)
	kube = kube.WithContext(controlplane.ContextWithAccess(kube.Context(), controlplane.Access{
		Principal: controlplane.Principal{Kind: controlplane.PrincipalKubernetes, ID: "kubernetes:alice"},
	}))
	for _, tc := range []struct {
		name   string
		r      *http.Request
		target *url.URL
		want   bool
	}{
		{"a local tool's delete to a peer", localToolRequest(http.MethodDelete, "/v1/sandboxes/sb-1", false), peer, true},
		{"the same with no target URL (a server)", localToolRequest(http.MethodDelete, "/v1/sandboxes/sb-1", false), nil, true},
		{"the same to a link node", localToolRequest(http.MethodDelete, "/v1/sandboxes/sb-1", false), link, false},
		{"a token's delete", tokenCall, peer, false},
		{"a Kubernetes caller's delete", kube, peer, false},
		{"a path only the public catch-all takes", localToolRequest(http.MethodGet, "/nowhere", false), peer, false},
		{"a public route", localToolRequest(http.MethodGet, "/health", false), peer, false},
		{"no request", nil, peer, false},
	} {
		if got := refuseLocalToolForward(tc.r, tc.target); got != tc.want {
			t.Errorf("%s: refused %v, want %v", tc.name, got, tc.want)
		}
	}
}

// errorText decodes the API's JSON error envelope.
func errorText(t *testing.T, body []byte) string {
	t.Helper()
	var e models.ErrorResponse
	if err := json.Unmarshal(body, &e); err != nil {
		t.Fatalf("not the API's error envelope: %q", body)
	}
	return e.Error
}

// Through the real peer proxy (NewPeerForwarder, as pkg/api's tests use
// it, and Cluster.ForwardHTTP): a local tool's call the list does not take
// never reaches the peer. The tool gets a 403 that names the node to run
// it on, counted under its route. The SSH gateway's calls and a call the
// node makes as itself anyway go, as the node (X-Cluster-Caller: node,
// no token). A token's call is untouched. Observe lets a refused one go,
// counted and logged as observed.
func TestLocalToolForwardThroughThePeerProxy(t *testing.T) {
	var logs bytes.Buffer
	old := localToolForwardLogger
	localToolForwardLogger = func() *slog.Logger { return slog.New(slog.NewTextHandler(&logs, nil)) }
	t.Cleanup(func() { localToolForwardLogger = old; SetLocalToolForwardsObserve(false) })
	localToolForwardLog.Reset()

	seen := make(chan *http.Request, 1)
	srv, client := newNodeBoundForwardServer(t, "edge-1", "owner-1", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r
		w.WriteHeader(http.StatusNoContent)
	}))
	c := newForwardingCluster(t, client.Transport)
	c.nodeID = "edge-1"
	forwards := map[string]func(Endpoint, http.ResponseWriter, *http.Request){
		"NewPeerForwarder":    NewPeerForwarder("edge-1", func(string) *http.Client { return client }),
		"Cluster.ForwardHTTP": c.ForwardHTTP,
	}
	target := Endpoint{NodeID: "owner-1", InternalURL: srv.URL}
	for via, forward := range forwards {
		for _, tc := range []struct {
			name, method, path, route string
			ssh, local, sent          bool
		}{
			{"exec", http.MethodPost, "/v1/sandboxes/sb-1/toolbox/process/execute", "/v1/sandboxes/{id}/toolbox/{path...}", false, true, false},
			{"a delete", http.MethodDelete, "/v1/sandboxes/sb-1", "DELETE /v1/sandboxes/{id}", false, true, false},
			{"a create placed on the owner", http.MethodPost, "/v1/sandboxes", "POST /v1/sandboxes", false, true, false},
			{"a read with env", http.MethodGet, "/v1/sandboxes/sb-1?include_env=true", "GET /v1/sandboxes/{id}", false, true, false},
			{"a session nobody bridged", http.MethodPost, "/v1/sandboxes/sb-1/sessions", "/v1/sandboxes/{id}/sessions", false, true, false},
			{"the gateway's key check", http.MethodGet, "/v1/sandboxes/sb-1", "GET /v1/sandboxes/{id}", false, true, true},
			{"the gateway's session", http.MethodPost, "/v1/sandboxes/sb-1/sessions", "/v1/sandboxes/{id}/sessions", true, true, true},
			{"a node delete at the leader (Peer)", http.MethodDelete, "/v1/cluster/nodes/w-1", "DELETE /v1/cluster/nodes/{id}", false, true, true},
			{"a token's exec", http.MethodPost, "/v1/sandboxes/sb-1/toolbox/process/execute", "/v1/sandboxes/{id}/toolbox/{path...}", false, false, true},
		} {
			r := localToolRequest(tc.method, tc.path, tc.ssh)
			if !tc.local {
				r = r.WithContext(controlplane.ContextWithAccess(context.Background(), teamToken("payments")))
			}
			before := localToolCount(localToolForwardRefused, tc.route)
			rr := httptest.NewRecorder()
			forward(target, rr, r)
			counted := localToolCount(localToolForwardRefused, tc.route) - before
			if !tc.sent {
				if rr.Code != http.StatusForbidden || counted != 1 {
					t.Fatalf("%s, %s: %d (counted %d) %s, want the 403, counted once", via, tc.name, rr.Code, counted, rr.Body.String())
				}
				if msg := errorText(t, rr.Body.Bytes()); !strings.Contains(msg, "this node's own token works on this node only") ||
					!strings.Contains(msg, "goes to node owner-1: run the command there") || !strings.Contains(msg, "aerolvm login") {
					t.Fatalf("%s, %s: answer %q does not say where to run it", via, tc.name, msg)
				}
				select {
				case got := <-seen:
					t.Fatalf("%s, %s: the peer got %s %s", via, tc.name, got.Method, got.URL.Path)
				default:
				}
				continue
			}
			if rr.Code != http.StatusNoContent || counted != 0 {
				t.Fatalf("%s, %s: %d (counted %d) %s, want it sent", via, tc.name, rr.Code, counted, rr.Body.String())
			}
			got := <-seen
			if tc.local && (got.Header.Get(HeaderCaller) != CallerNode || got.Header.Get("Authorization") != "") {
				t.Fatalf("%s, %s: peer saw caller %q, Authorization %q", via, tc.name, got.Header.Get(HeaderCaller), got.Header.Get("Authorization"))
			}
		}
	}
	// One refusal's line (the limiter lets one through each 15 seconds).
	const route = "DELETE /v1/sandboxes/{id}"
	logs.Reset()
	localToolForwardLog.Reset()
	forwards["NewPeerForwarder"](target, httptest.NewRecorder(), localToolRequest(http.MethodDelete, "/v1/sandboxes/sb-1", false))
	for _, want := range []string{"kept a local tool's call on this node", `route="DELETE /v1/sandboxes/{id}"`, "path=/v1/sandboxes/sb-1"} {
		if !strings.Contains(logs.String(), want) {
			t.Fatalf("log %q lacks %q", logs.String(), want)
		}
	}

	// Observe: the same call goes, as the node, counted as observed only.
	SetLocalToolForwardsObserve(true)
	localToolForwardLog.Reset()
	refused, observed := localToolCount(localToolForwardRefused, route), localToolCount(localToolForwardObserved, route)
	rr := httptest.NewRecorder()
	forwards["NewPeerForwarder"](target, rr, localToolRequest(http.MethodDelete, "/v1/sandboxes/sb-1", false))
	if rr.Code != http.StatusNoContent {
		t.Fatalf("observe: %d %s", rr.Code, rr.Body.String())
	}
	if got := <-seen; got.Header.Get(HeaderCaller) != CallerNode {
		t.Fatalf("observe: peer saw caller %q", got.Header.Get(HeaderCaller))
	}
	if localToolCount(localToolForwardRefused, route) != refused || localToolCount(localToolForwardObserved, route) != observed+1 {
		t.Fatal("observe counted a refusal, or no observation")
	}
	if !strings.Contains(logs.String(), "SB_NODE_SELF_CALLS=observe let it through") {
		t.Fatalf("observe log %q", logs.String())
	}
}

// A worker's call to a server (ForwardToServer, pkg/api/v1 viaServers):
// a local tool's call the list does not take is refused, naming the
// servers it would have gone to, and no server is asked; one it takes
// goes.
func TestLocalToolForwardToServer(t *testing.T) {
	ca, base := tokenForwardCA(t)
	var hits atomic.Int32
	index := newGossipMemberIndex()
	for _, id := range []string{"srv-b", "srv-a"} {
		srv := tokenForwardServer(t, ca, id, JoinRoleServer, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusNoContent)
		}))
		index.upsert(Member{NodeID: id, InternalURL: srv.URL, Alive: true, Role: config.NodeRoleServer})
	}
	a := &Agent{logger: slog.New(slog.DiscardHandler), nodeID: "w-1", internalClient: base,
		gossip: &gossipNode{memberIndex: index}}

	rr := httptest.NewRecorder()
	a.ForwardToServer(rr, localToolRequest(http.MethodPost, "/v1/cluster/nodes/w-2/drain", false))
	if rr.Code != http.StatusForbidden || hits.Load() != 0 {
		t.Fatalf("a drain of another node: %d (servers asked %d) %s", rr.Code, hits.Load(), rr.Body.String())
	}
	if msg := errorText(t, rr.Body.Bytes()); !strings.Contains(msg, "goes to a server (srv-a, srv-b): run the command there") {
		t.Fatalf("answer %q does not name the servers", msg)
	}

	rr = httptest.NewRecorder()
	a.ForwardToServer(rr, localToolRequest(http.MethodDelete, "/v1/cluster/nodes/w-1", false))
	if rr.Code != http.StatusNoContent || hits.Load() == 0 {
		t.Fatalf("a node delete (Peer): %d (servers asked %d) %s", rr.Code, hits.Load(), rr.Body.String())
	}

	// With no server known, the answer still says where the call goes.
	empty := &Agent{logger: slog.New(slog.DiscardHandler), nodeID: "w-1", internalClient: base,
		gossip: &gossipNode{memberIndex: newGossipMemberIndex()}}
	if got := empty.serversNamed(); got != "a server" {
		t.Fatalf("serversNamed with none = %q", got)
	}
}

// DoPeer, for a call sent with StampForward (a list fan-out, an image
// build, a template's owner): a local tool's call the list does not take
// gets a peer's 403 without leaving this node, so a caller that reads a
// peer's answer passes it on, and a list counts the peer as missing. A
// listed forward, and a node's own call (no marker) that a local tool's
// request led to, go.
func TestDoPeerKeepsALocalToolsCall(t *testing.T) {
	var served atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		served.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	send := func(method, path string, forward bool) *http.Response {
		t.Helper()
		in := localToolRequest(method, path, false)
		req, err := http.NewRequestWithContext(in.Context(), method, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer node-own-token")
		if forward {
			StampForward(req, controlplane.OperatorAccess())
		}
		resp, err := DoPeer(srv.Client(), req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		return resp
	}

	before := localToolCount(localToolForwardRefused, "GET /v1/sandboxes")
	resp := send(http.MethodGet, "/v1/sandboxes", true)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || served.Load() != 0 || resp.Request == nil {
		t.Fatalf("a list fan-out: %d (served %d)", resp.StatusCode, served.Load())
	}
	if msg := errorText(t, body); !strings.Contains(msg, "goes to another node: run the command there") {
		t.Fatalf("answer %q", msg)
	}
	if resp.Header.Get("Content-Type") != "application/json" || resp.ContentLength != int64(len(body)) {
		t.Fatalf("headers %v, length %d of %d", resp.Header, resp.ContentLength, len(body))
	}
	if got := localToolCount(localToolForwardRefused, "GET /v1/sandboxes") - before; got != 1 {
		t.Fatalf("counted %d, want 1", got)
	}

	for _, tc := range []struct {
		method, path string
		forward      bool
	}{
		{http.MethodGet, "/v1/sandboxes/sb-1", true},  // the gateway's key check
		{http.MethodGet, "/v1/cluster/members", true}, // Peer
		{http.MethodGet, "/v1/capacity", false},       // the node's own call
	} {
		resp := send(tc.method, tc.path, tc.forward)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("%s %s (forward %v): %d", tc.method, tc.path, tc.forward, resp.StatusCode)
		}
	}
	if served.Load() != 3 {
		t.Fatalf("served %d, want 3", served.Load())
	}
}

// localToolSite is what the node does with one API path a local tool
// names: the rows it may send the call on to another node for (each must
// take a forward the node speaks for), and why.
type localToolSite struct {
	reaches []string
	why     string
}

// localToolSites is every API path the node's own tools name, as
// TestLocalToolCallSitesGuard reads them: the SSH gateway, sandboxd's own
// commands, and sandboxd's join and reset (internal/nodejoin). Each one
// either stays on this node, or reaches only rows a forward the node
// speaks for may reach (#2406). A path added to one of these tools fails
// the guard until it is added here: say where the call runs.
var localToolSites = map[string]localToolSite{
	`pkg/sshgateway "/v1/sandboxes/"`: {
		[]string{"GET /v1/sandboxes/{id}", "/v1/sandboxes/{id}/sessions", "/v1/sandboxes/{id}/sessions/{path...}"},
		"fetchRemoteSandbox (the key check, no env) and remoteSessionEndpoint (the session it bridges): this node forwards both to the sandbox's owner",
	},
	`cmd/sandboxd "/v1/cluster/members"`: {
		[]string{"GET /v1/cluster/members"},
		"key rotate and the upgrade stop guard read membership: any node answers it",
	},
	`cmd/sandboxd "/v1/cluster/gateway-signer/approval-key"`:        {nil, "a server's own gateway-signer state, served by this node"},
	`cmd/sandboxd "/v1/cluster/gateway-signer/approval-key/rotate"`: {nil, "served by this node, which writes the change through Raft as itself"},
	`cmd/sandboxd "/v1/cluster/gateway-signer/reset/ack"`:           {nil, "served by this node, which writes the change through Raft as itself"},
	`cmd/sandboxd "/v1/identity/floor"`:                             {nil, "this node's own identity floor"},
	`cmd/sandboxd "/v1/identity/floor/reset"`:                       {nil, "this node's own identity floor"},
	`cmd/sandboxd "/v1/action-log/command-gates"`:                   {nil, "this node's own command-call gates (#2691)"},
	`cmd/sandboxd "/v1/action-log/command-gates/lower"`:             {nil, "this node's own command-call gates (#2691)"},
	`cmd/sandboxd upgradewire.NodeUpgradePreparePath`:               {nil, "/v1/node/: this node's own upgrade pre-step"},
	`cmd/sandboxd upgradewire.ClusterLeaderTransferPath`: {nil, "the upgrade stop guard asks only while this node leads, so the leader serves it; " +
		"when leadership moved in between, a call made with the node's own token is refused here and the guard refuses the stop: run it again"},
	`internal/nodejoin "/v1/cluster/leader"`:         {[]string{"GET /v1/cluster/leader"}, "init and join wait for a leader: any node answers it"},
	`internal/nodejoin "/v1/cluster/members"`:        {[]string{"GET /v1/cluster/members"}, "join waits to see itself in membership: any node answers it"},
	`internal/nodejoin cluster.PublicJoinTokensPath`: {nil, "sandboxd join-command runs on a server only (ErrJoinCommandNotOnServer), which makes the token itself"},
	`internal/nodejoin cluster.PublicAdoptPath`:      {nil, "sandboxd init, on the cluster's first server, which adopts itself"},
	`internal/nodejoin cluster.PublicNodesPath`: {[]string{"DELETE /v1/cluster/nodes/{id}"},
		"sandboxd reset removes this node: a worker or gateway sends it on to a server, a row a node calls as itself"},
	`internal/nodejoin cluster.JoinPath`:            {nil, "the join listener of the server being joined, not this node's API"},
	`internal/nodejoin cluster.JoinByCertPath`:      {nil, "the join listener of the server being joined, not this node's API"},
	`internal/nodejoin cluster.JoinClusterInfoPath`: {nil, "the join listener of the server being joined, not this node's API"},
	`internal/nodejoin cluster.JoinPreflightPath`:   {nil, "the join listener of the server being joined, not this node's API"},
}

// The static half of the node-forward rule (#2406), for the tools that
// may hold the node's own token: every API path they name (a "/v1/..."
// literal, or a cluster or upgradewire ...Path constant) is reviewed in
// localToolSites, and each row such a call may reach on another node takes
// a forward the node speaks for. The aerolvm CLI is not here: run on a
// node with the node's own token, its calls about another node's
// sandboxes are refused by design (the docs say which).
func TestLocalToolCallSitesGuard(t *testing.T) {
	found := map[string][]string{}
	for _, dir := range []string{"pkg/sshgateway", "cmd/sandboxd", "internal/nodejoin"} {
		fset := token.NewFileSet()
		files, err := filepath.Glob(filepath.Join("..", "..", dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: no Go files (%v)", dir, err)
		}
		for _, name := range files {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(fset, name, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(f, func(n ast.Node) bool {
				var key string
				switch n := n.(type) {
				case *ast.BasicLit:
					if s, err := strconv.Unquote(n.Value); err == nil && n.Kind == token.STRING && strings.HasPrefix(s, "/v1/") {
						key = dir + " " + strconv.Quote(s)
					}
				case *ast.SelectorExpr:
					if x, ok := n.X.(*ast.Ident); ok && (x.Name == "cluster" || x.Name == "upgradewire") && strings.HasSuffix(n.Sel.Name, "Path") {
						key = dir + " " + x.Name + "." + n.Sel.Name
					}
				}
				if key != "" {
					found[key] = append(found[key], fset.Position(n.Pos()).String())
				}
				return true
			})
		}
	}
	for key, at := range found {
		if _, ok := localToolSites[key]; !ok {
			t.Errorf("%s: a local tool names %s; add it to localToolSites with where the call runs", strings.Join(at, ", "), key)
		}
	}
	for key, site := range localToolSites {
		if _, ok := found[key]; !ok {
			t.Errorf("localToolSites names %s, which no local tool names now: remove it", key)
		}
		if strings.TrimSpace(site.why) == "" {
			t.Errorf("localToolSites %s says nothing", key)
		}
		for _, p := range site.reaches {
			row, ok := routetable.Lookup(routetable.API, p)
			if !ok || !(row.Allows(routetable.Peer) || row.Allows(routetable.LocalTool)) {
				t.Errorf("%s reaches %s on another node, whose row takes no forward a node speaks for: the call fails there", key, p)
			}
		}
	}
}
