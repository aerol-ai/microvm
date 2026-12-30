package v1

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// nodeStubCluster is a cluster that can delete and read nodes, with the old
// servers-only RemoveMember: a worker is unknown to it, exactly as on a real
// Raft server.
type nodeStubCluster struct {
	*cluster.Noop
	deleteCalls []removeMemberCall
	deleteRes   cluster.NodeDeleteResult
	deleteErr   error
	detail      cluster.NodeDetail
	detailErr   error
	detailLimit int
	denied      cluster.DeniedNodesResponse
	deniedNews  bool
	deniedSince uint64
	deniedIDs   map[string]bool
	coveredIDs  map[string]bool
	keyErrs     map[string]error
	members     []cluster.Member
	roles       cluster.RaftRoles
	activeFV    int
}

func (c *nodeStubCluster) ActiveFSMOpsVersion() int { return c.activeFV }

func (c *nodeStubCluster) DeleteNode(_ context.Context, nodeID string, force bool) (cluster.NodeDeleteResult, error) {
	c.deleteCalls = append(c.deleteCalls, removeMemberCall{nodeID: nodeID, force: force})
	return c.deleteRes, c.deleteErr
}

func (c *nodeStubCluster) NodeDetail(_ context.Context, _ string, limit int) (cluster.NodeDetail, error) {
	c.detailLimit = limit
	return c.detail, c.detailErr
}

func (c *nodeStubCluster) DeniedNodes(since uint64) (cluster.DeniedNodesResponse, bool) {
	c.deniedSince = since
	return c.denied, c.deniedNews
}

func (c *nodeStubCluster) IsNodeDenied(id string) bool { return c.deniedIDs[id] }

// DenyCoversPeerCert: coveredIDs are the denied nodes whose deny covers
// the cert they present.
func (c *nodeStubCluster) DenyCoversPeerCert(id string, leaf *x509.Certificate) bool {
	return leaf != nil && c.coveredIDs[id]
}

// CheckPeerKey: keyErrs are the nodes whose cert key the check refuses.
func (c *nodeStubCluster) CheckPeerKey(id string, _ *x509.Certificate) error {
	return c.keyErrs[id]
}

func (c *nodeStubCluster) RemoveMember(context.Context, string, bool) error {
	return cluster.ErrUnknownMember
}

func (c *nodeStubCluster) Members() []cluster.Member {
	if c.members != nil {
		return append([]cluster.Member(nil), c.members...)
	}
	return c.Noop.Members()
}

func (c *nodeStubCluster) RaftRoles() (cluster.RaftRoles, bool) {
	return c.roles, c.roles.Servers != nil
}

func (c *nodeStubCluster) LookupMember(id string) (cluster.Member, bool) {
	return cluster.Member{NodeID: id, Alive: true}, true
}

func newNodeStub() *nodeStubCluster {
	return &nodeStubCluster{Noop: cluster.NewNoop("srv-1", "http://srv-1", "")}
}

// nodeRoutesMux serves the real v1 routes as the fleet operator.
func nodeRoutesMux(t *testing.T, c cluster.Client) *http.ServeMux {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(config.Config{}, logger, nil, nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(c)
	mux := http.NewServeMux()
	RegisterRoutes(mux, Deps{Service: svc, Logger: logger, Auth: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := controlplane.ContextWithAccess(r.Context(), controlplane.Access{Fleet: true})
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}})
	return mux
}

func serve(mux http.Handler, method, path string) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(method, path, nil))
	return rr
}

// The new any-role delete removes a worker, while the soft-frozen members
// route still answers 404 for that same worker.
func TestDeleteNodeRouteAndFrozenMembersRoute(t *testing.T) {
	stub := newNodeStub()
	stub.deleteRes = cluster.NodeDeleteResult{NodeID: "wkr-1", Role: config.NodeRoleWorker, Denied: true, Orphaned: 2}
	mux := nodeRoutesMux(t, stub)

	rr := serve(mux, http.MethodDelete, "/v1/cluster/nodes/wkr-1?force=true")
	var res cluster.NodeDeleteResult
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &res) != nil || !res.Denied || res.Orphaned != 2 {
		t.Fatalf("DELETE nodes = %d %s", rr.Code, rr.Body.String())
	}
	if len(stub.deleteCalls) != 1 || stub.deleteCalls[0] != (removeMemberCall{nodeID: "wkr-1", force: true}) {
		t.Fatalf("delete calls = %+v", stub.deleteCalls)
	}
	if rr := serve(mux, http.MethodDelete, "/v1/cluster/members/wkr-1"); rr.Code != http.StatusNotFound {
		t.Fatalf("DELETE members for a worker = %d %s, want the unchanged 404", rr.Code, rr.Body.String())
	}
}

func TestDeleteNodeRouteMapsErrors(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want int
	}{
		{cluster.ErrNotLeader, http.StatusServiceUnavailable},
		{cluster.ErrNotCaughtUp, http.StatusServiceUnavailable},
		{cluster.ErrUnknownNode, http.StatusNotFound},
		{cluster.ErrUnknownMember, http.StatusNotFound},
		{cluster.ErrNodeStillServing, http.StatusConflict},
		{cluster.ErrMemberStillAlive, http.StatusConflict},
		{cluster.ErrLastVoter, http.StatusConflict},
		{cluster.ErrClusterVersion, http.StatusConflict},
		{errors.New("boom"), http.StatusInternalServerError},
	} {
		stub := newNodeStub()
		stub.deleteErr = tc.err
		if rr := serve(nodeRoutesMux(t, stub), http.MethodDelete, "/v1/cluster/nodes/wkr-1"); rr.Code != tc.want {
			t.Fatalf("%v = %d, want %d (%s)", tc.err, rr.Code, tc.want, rr.Body.String())
		}
	}
}

func TestGetNodeRoute(t *testing.T) {
	stub := newNodeStub()
	stub.detail = cluster.NodeDetail{Member: cluster.Member{NodeID: "wkr-1", Version: "v1"}, SandboxesOwned: 3, SandboxesRunning: 2, RunningKnown: true}
	mux := nodeRoutesMux(t, stub)
	rr := serve(mux, http.MethodGet, "/v1/cluster/nodes/wkr-1?sandboxes=50")
	var got cluster.NodeDetail
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &got) != nil || got.SandboxesOwned != 3 || got.Version != "v1" {
		t.Fatalf("GET node = %d %s", rr.Code, rr.Body.String())
	}
	if stub.detailLimit != 50 {
		t.Fatalf("sandbox id limit = %d", stub.detailLimit)
	}
	stub.detailErr = cluster.ErrUnknownNode
	if rr := serve(mux, http.MethodGet, "/v1/cluster/nodes/wkr-gone"); rr.Code != http.StatusNotFound {
		t.Fatalf("GET gone node = %d", rr.Code)
	}
	stub.detailErr = cluster.ErrNotCaughtUp
	if rr := serve(mux, http.MethodGet, "/v1/cluster/nodes/wkr-1"); rr.Code != http.StatusServiceUnavailable || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("GET while catching up = %d retry-after %q", rr.Code, rr.Header().Get("Retry-After"))
	}
}

// cordon is the same admission-only mark as drain.
func TestCordonRouteSetsTheDrainMark(t *testing.T) {
	stub := &drainStubCluster{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	if rr := serve(nodeRoutesMux(t, stub), http.MethodPost, "/v1/cluster/nodes/node-b/cordon"); rr.Code != http.StatusNoContent {
		t.Fatalf("cordon = %d %s", rr.Code, rr.Body.String())
	}
	if len(stub.setCalls) != 1 || stub.setCalls[0] != (drainSetCall{"node-b", true}) {
		t.Fatalf("set calls = %+v", stub.setCalls)
	}
}

// Single-node mode has no other nodes: every node route answers 503, and
// Noop stays untouched.
func TestNodeRoutesWithoutCluster(t *testing.T) {
	mux := nodeRoutesMux(t, cluster.NewNoop("solo", "http://solo", ""))
	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		if rr := serve(mux, method, "/v1/cluster/nodes/solo"); rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s node on single-node = %d", method, rr.Code)
		}
	}
	h := &handlers{}
	rr := httptest.NewRecorder()
	h.clusterDeleteNode(rr, httptest.NewRequest(http.MethodDelete, "/v1/cluster/nodes/x", nil))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("no service = %d", rr.Code)
	}
	// A request whose {id} never reached the handler is a 400, not a call.
	stub := newNodeStub()
	h = drainTestHandler(t, stub)
	rr = httptest.NewRecorder()
	h.clusterGetNode(rr, httptest.NewRequest(http.MethodGet, "/v1/cluster/nodes/", nil))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("empty id = %d", rr.Code)
	}
}

func TestInternalDeniedNodesRoute(t *testing.T) {
	stub := newNodeStub()
	h := drainTestHandler(t, stub)
	get := func(query string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		h.clusterInternalDeniedNodes(rr, httptest.NewRequest(http.MethodGet, cluster.PublicInternalDeniedNodesPath+query, nil))
		return rr
	}
	if rr := get("?since=9"); rr.Code != http.StatusNotModified || stub.deniedSince != 9 {
		t.Fatalf("current cursor = %d (since %d)", rr.Code, stub.deniedSince)
	}
	stub.denied, stub.deniedNews = cluster.DeniedNodesResponse{Version: 12, Nodes: []cluster.NodeDenyRecord{{NodeID: "wkr-1"}}}, true
	rr := get("?since=bogus")
	var got cluster.DeniedNodesResponse
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &got) != nil || got.Version != 12 || stub.deniedSince != 0 {
		t.Fatalf("news = %d %s (since %d)", rr.Code, rr.Body.String(), stub.deniedSince)
	}
	// A node without a deny set (a worker, or single-node) answers 404,
	// which a polling mirror reads as "none here".
	noop := drainTestHandler(t, cluster.NewNoop("solo", "http://solo", ""))
	rr = httptest.NewRecorder()
	noop.clusterInternalDeniedNodes(rr, httptest.NewRequest(http.MethodGet, cluster.PublicInternalDeniedNodesPath, nil))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("no deny set = %d", rr.Code)
	}
	rr = httptest.NewRecorder()
	(&handlers{}).clusterInternalDeniedNodes(rr, httptest.NewRequest(http.MethodGet, cluster.PublicInternalDeniedNodesPath, nil))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("no service = %d", rr.Code)
	}
}

// TestClusterDeniedNodesRoute: the admin's list of deleted nodes, through
// the real mux, reads the whole set (since 0) and turns its times into
// RFC 3339. A record from before the expiry field has no expires_at. A set
// never written, a node with no deny set (single-node) and no service all
// answer an empty list, never 404 or 304.
func TestClusterDeniedNodesRoute(t *testing.T) {
	type view struct {
		Nodes []struct {
			NodeID    string     `json:"node_id"`
			Role      string     `json:"role"`
			DeniedAt  time.Time  `json:"denied_at"`
			ExpiresAt *time.Time `json:"expires_at"`
		} `json:"nodes"`
		Version uint64 `json:"version"`
	}
	denied := time.Date(2026, 12, 28, 3, 10, 0, 0, time.UTC)
	expires := denied.Add(90 * 24 * time.Hour)
	stub := newNodeStub()
	stub.deniedSince = 99
	stub.denied, stub.deniedNews = cluster.DeniedNodesResponse{Version: 41, Nodes: []cluster.NodeDenyRecord{
		{NodeID: "wkr-1", Role: config.NodeRoleWorker, DeniedUnixNano: denied.UnixNano(), ExpiresUnixNano: expires.UnixNano()},
		{NodeID: "wkr-old", DeniedUnixNano: denied.UnixNano()},
	}}, true
	rr := serve(nodeRoutesMux(t, stub), http.MethodGet, "/v1/cluster/denied-nodes")
	var got view
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &got) != nil {
		t.Fatalf("GET denied-nodes = %d %s", rr.Code, rr.Body.String())
	}
	if stub.deniedSince != 0 || got.Version != 41 || len(got.Nodes) != 2 {
		t.Fatalf("read since %d, answer %+v", stub.deniedSince, got)
	}
	if n := got.Nodes[0]; n.NodeID != "wkr-1" || n.Role != config.NodeRoleWorker || !n.DeniedAt.Equal(denied) || n.ExpiresAt == nil || !n.ExpiresAt.Equal(expires) {
		t.Fatalf("first record = %+v", n)
	}
	if n := got.Nodes[1]; n.NodeID != "wkr-old" || n.Role != "" || n.ExpiresAt != nil || strings.Contains(rr.Body.String(), `"role":""`) {
		t.Fatalf("record without an expiry = %+v in %s", n, rr.Body.String())
	}

	empty := func(name string, h *handlers) {
		t.Helper()
		rr := httptest.NewRecorder()
		h.clusterDeniedNodes(rr, httptest.NewRequest(http.MethodGet, "/v1/cluster/denied-nodes", nil))
		if rr.Code != http.StatusOK || strings.TrimSpace(rr.Body.String()) != `{"nodes":[],"version":0}` {
			t.Fatalf("%s = %d %s", name, rr.Code, rr.Body.String())
		}
	}
	stub.deniedNews = false
	empty("a set never written", drainTestHandler(t, stub))
	empty("single-node", drainTestHandler(t, cluster.NewNoop("solo", "http://solo", "")))
	empty("no service", &handlers{})
}

// A deleted node's cert still verifies, but the public API's internal
// routes refuse it with the "deleted" 403, before the membership check.
func TestWithInternalMTLSRefusesDeletedPeer(t *testing.T) {
	stub := newNodeStub()
	stub.deniedIDs = map[string]bool{"wkr-gone": true, "wkr-rejoined": true}
	// wkr-rejoined: this server still denies the ID, but the node joined
	// again since, so the deny does not cover its cert (#2010).
	stub.coveredIDs = map[string]bool{"wkr-gone": true, "wkr-old-life": true, "wkr-rekeying": true}
	// After a fresh join of the ID, an old process is refused for its
	// cert, marked only when a delete covers it (#2403). A key this server
	// has not seen yet is never marked.
	stub.keyErrs = map[string]error{
		"wkr-old-life":  cluster.ErrPeerKeyRevoked,
		"wkr-other-key": cluster.ErrPeerKeyRevoked,
		"wkr-rekeying":  cluster.ErrPeerKeyNotAdmitted,
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(config.Config{}, logger, nil, nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(stub)
	calls := 0
	guarded := withInternalMTLS(Deps{Service: svc, Logger: logger}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusNoContent)
	}))
	cases := []struct {
		id     string
		want   int
		body   string
		marked bool
	}{
		{"wkr-gone", http.StatusForbidden, "was deleted", true},
		{"wkr-rejoined", http.StatusForbidden, "was deleted", false},
		{"wkr-old-life", http.StatusForbidden, cluster.ErrPeerKeyRevoked.Error(), true},
		{"wkr-other-key", http.StatusForbidden, cluster.ErrPeerKeyRevoked.Error(), false},
		{"wkr-rekeying", http.StatusForbidden, cluster.ErrPeerKeyNotAdmitted.Error(), false},
		{"wkr-ok", http.StatusNoContent, "", false},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "https://internal/v1/cluster/internal/secrets", nil)
		addVerifiedClientCertificate(req, &x509.Certificate{DNSNames: []string{"node:" + tc.id}})
		rr := httptest.NewRecorder()
		guarded.ServeHTTP(rr, req)
		if rr.Code != tc.want {
			t.Fatalf("%s = %d, want %d", tc.id, rr.Code, tc.want)
		}
		if !strings.Contains(rr.Body.String(), tc.body) {
			t.Fatalf("%s: body = %q, want %q", tc.id, rr.Body.String(), tc.body)
		}
		if marked := rr.Header().Get(cluster.HeaderPeerDeletedCert) != ""; marked != tc.marked {
			t.Fatalf("%s: marked %v, want %v", tc.id, marked, tc.marked)
		}
	}
	if calls != 1 {
		t.Fatalf("handler calls = %d, want only the live peer", calls)
	}
	if peerDenied(Deps{}, "wkr-gone") || peerDeleteCovered(Deps{}, httptest.NewRequest(http.MethodGet, "/", nil), "wkr-gone") {
		t.Fatal("no service denied or marked a peer")
	}
}

// The members list carries version, voter and leader.
func TestClusterMembersCarriesRaftRoles(t *testing.T) {
	stub := newNodeStub()
	stub.members = []cluster.Member{{NodeID: "srv-1", Alive: true, Version: "v0.6.12"}, {NodeID: "wkr-1", Alive: true}}
	stub.roles = cluster.RaftRoles{Servers: map[string]bool{"srv-1": true}, Leader: "srv-1"}
	rr := serve(nodeRoutesMux(t, stub), http.MethodGet, "/v1/cluster/members")
	var body struct {
		Members []cluster.Member `json:"members"`
	}
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &body) != nil || len(body.Members) != 2 {
		t.Fatalf("members = %d %s", rr.Code, rr.Body.String())
	}
	srv, wkr := body.Members[0], body.Members[1]
	if !srv.Voter || !srv.Leader || srv.Version != "v0.6.12" || wkr.Voter || wkr.Leader {
		t.Fatalf("members = %+v", body.Members)
	}
}

// raft_voters lists the Raft configuration's voters, including the ones
// gossip forgot (J2: the hand-run quorum guard counts from it); a node
// with no Raft view leaves the field out.
func TestClusterMembersListsRaftVoters(t *testing.T) {
	stub := newNodeStub()
	stub.members = []cluster.Member{{NodeID: "srv-1", Alive: true}, {NodeID: "srv-2", Alive: true}, {NodeID: "srv-3", Alive: true}}
	stub.roles = cluster.RaftRoles{Servers: map[string]bool{"srv-1": true, "srv-2": true, "srv-3": true, "srv-4": true, "srv-5": true, "learner": false}, Leader: "srv-1"}
	rr := serve(nodeRoutesMux(t, stub), http.MethodGet, "/v1/cluster/members")
	var body struct {
		Members    []cluster.Member `json:"members"`
		RaftVoters []string         `json:"raft_voters"`
	}
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &body) != nil {
		t.Fatalf("members = %d %s", rr.Code, rr.Body.String())
	}
	if got := strings.Join(body.RaftVoters, ","); got != "srv-1,srv-2,srv-3,srv-4,srv-5" || len(body.Members) != 3 {
		t.Fatalf("raft_voters = %q, members = %+v", got, body.Members)
	}
	stub.roles = cluster.RaftRoles{}
	rr = serve(nodeRoutesMux(t, stub), http.MethodGet, "/v1/cluster/members")
	if rr.Code != http.StatusOK || strings.Contains(rr.Body.String(), "raft_voters") {
		t.Fatalf("no Raft view = %d %s", rr.Code, rr.Body.String())
	}
}

// raft_servers lists every Raft server, voter or not, as the rollout
// leader puts each one in its server tier (`aerolvm upgrade plan` reads
// it): one gossip forgot too, but not a deleted one. A node with no Raft
// view leaves it out, so the CLI can tell an answer without it.
func TestClusterMembersListsRaftServers(t *testing.T) {
	stub := newNodeStub()
	stub.members = []cluster.Member{{NodeID: "srv-1", Alive: true}, {NodeID: "mix-6", Alive: true, Role: "mixed"}, {NodeID: "wkr-1", Alive: true}}
	stub.roles = cluster.RaftRoles{Servers: map[string]bool{"srv-1": true, "srv-2": true, "mix-6": false, "srv-gone": false, "srv-deleted": true}, Leader: "srv-1"}
	stub.deniedIDs = map[string]bool{"srv-deleted": true}
	rr := serve(nodeRoutesMux(t, stub), http.MethodGet, "/v1/cluster/members")
	var body struct {
		RaftServers []string `json:"raft_servers"`
	}
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &body) != nil {
		t.Fatalf("members = %d %s", rr.Code, rr.Body.String())
	}
	if got := strings.Join(body.RaftServers, ","); got != "mix-6,srv-1,srv-2,srv-gone" {
		t.Fatalf("raft_servers = %q, want every Raft server but the deleted one", got)
	}
	stub.roles = cluster.RaftRoles{}
	rr = serve(nodeRoutesMux(t, stub), http.MethodGet, "/v1/cluster/members")
	if rr.Code != http.StatusOK || strings.Contains(rr.Body.String(), "raft_servers") {
		t.Fatalf("no Raft view = %d %s", rr.Code, rr.Body.String())
	}
}

// active_fsm_ops_version is the server's active cluster version, which
// `sandboxd upgrade node` reads to refuse a build below it (issue #1795).
// A node with no Raft view, and a version never written, leave it out.
func TestClusterMembersCarriesTheActiveVersion(t *testing.T) {
	for _, tc := range []struct {
		name   string
		roles  cluster.RaftRoles
		active int
		want   int
	}{
		{"a server gives its active version", cluster.RaftRoles{Servers: map[string]bool{"srv-1": true}, Leader: "srv-1"}, 27, 27},
		{"a version never written is left out", cluster.RaftRoles{Servers: map[string]bool{"srv-1": true}, Leader: "srv-1"}, 0, 0},
		{"a node with no Raft view leaves it out", cluster.RaftRoles{}, 27, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := newNodeStub()
			stub.members = []cluster.Member{{NodeID: "srv-1", Alive: true}}
			stub.roles, stub.activeFV = tc.roles, tc.active
			rr := serve(nodeRoutesMux(t, stub), http.MethodGet, "/v1/cluster/members")
			var body struct {
				Active *int `json:"active_fsm_ops_version"`
			}
			if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &body) != nil {
				t.Fatalf("members = %d %s", rr.Code, rr.Body.String())
			}
			got := 0
			if body.Active != nil {
				got = *body.Active
			}
			if got != tc.want || (tc.want == 0 && body.Active != nil) {
				t.Fatalf("active_fsm_ops_version = %d (sent: %t) in %s, want %d", got, body.Active != nil, rr.Body.String(), tc.want)
			}
		})
	}
}

// A deleted node may still be running and gossiping until someone stops the
// machine. It is not a member any more: the members list leaves it out, so
// `aerolvm get nodes` stops showing it the moment the delete returns.
func TestMembersListLeavesOutDeletedNodes(t *testing.T) {
	stub := newNodeStub()
	stub.members = []cluster.Member{{NodeID: "srv-1", Alive: true}, {NodeID: "wkr-gone", Alive: true}, {NodeID: "wkr-2", Alive: true}}
	stub.deniedIDs = map[string]bool{"wkr-gone": true}
	rr := serve(nodeRoutesMux(t, stub), http.MethodGet, "/v1/cluster/members")
	var got struct {
		Members []cluster.Member `json:"members"`
	}
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &got) != nil {
		t.Fatalf("GET members = %d %s", rr.Code, rr.Body.String())
	}
	var ids []string
	for _, m := range got.Members {
		ids = append(ids, m.NodeID)
	}
	if strings.Join(ids, ",") != "srv-1,wkr-2" {
		t.Fatalf("members = %v, want the deleted wkr-gone left out", ids)
	}
}

// A read of a deleted node is a 404 that says why, with a code the operator
// acts on: it ends that worker's decommission at once instead of waiting for
// its deadline (live, EKS, run fu2). The status stays 404, which the
// operator's observe pass and older operators read as "not a member". A node
// the cluster has no trace of is a plain 404, with no code: it may be one
// that has not joined yet.
func TestGetNodeRouteDeletedNode(t *testing.T) {
	for _, tc := range []struct {
		name     string
		err      error
		wantCode string
	}{
		{name: "deleted", err: cluster.ErrNodeDeleted, wantCode: models.ErrorCodeNodeDeleted},
		{name: "no trace of it", err: cluster.ErrUnknownNode},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := newNodeStub()
			stub.detailErr = tc.err
			rr := serve(nodeRoutesMux(t, stub), http.MethodGet, "/v1/cluster/nodes/wkr-gone")
			var body models.ErrorResponse
			if rr.Code != http.StatusNotFound || json.Unmarshal(rr.Body.Bytes(), &body) != nil || body.Error != tc.err.Error() {
				t.Fatalf("GET = %d %s, want 404 saying %q", rr.Code, rr.Body.String(), tc.err)
			}
			if body.Code != tc.wantCode {
				t.Fatalf("code = %q, want %q", body.Code, tc.wantCode)
			}
		})
	}
}

// auditExportStubCluster is a server that can ask another node for its
// audit export status.
type auditExportStubCluster struct {
	*nodeStubCluster
	status cluster.AuditExportStatus
	err    error
	asked  []string
}

func (c *auditExportStubCluster) FetchAuditExportStatusFromPeer(_ context.Context, nodeID string) (cluster.AuditExportStatus, error) {
	c.asked = append(c.asked, nodeID)
	return c.status, c.err
}

// GET /v1/cluster/nodes/{id}/audit-export: a server asks the node, this
// node answers for itself, and a node that cannot be asked (not running, or
// from before the route) is a 404, which the operator reads as nothing to
// wait for.
func TestNodeAuditExportRoute(t *testing.T) {
	behind := cluster.AuditExportStatus{Configured: true, Backend: "s3", LagBytes: 9}
	for _, tc := range []struct {
		name   string
		c      cluster.Client
		path   string
		want   int
		status cluster.AuditExportStatus
	}{
		{name: "another node, behind", c: &auditExportStubCluster{nodeStubCluster: newNodeStub(), status: behind},
			path: "/v1/cluster/nodes/wkr-1/audit-export", want: http.StatusOK, status: behind},
		{name: "another node, not running", c: &auditExportStubCluster{nodeStubCluster: newNodeStub(), err: cluster.ErrUnknownMember},
			path: "/v1/cluster/nodes/wkr-1/audit-export", want: http.StatusNotFound},
		{name: "another node, an older build", c: &auditExportStubCluster{nodeStubCluster: newNodeStub(), err: cluster.ErrAuditExportStatusUnsupported},
			path: "/v1/cluster/nodes/wkr-1/audit-export", want: http.StatusNotFound},
		{name: "another node, unreachable", c: &auditExportStubCluster{nodeStubCluster: newNodeStub(), err: errors.New("dial: refused")},
			path: "/v1/cluster/nodes/wkr-1/audit-export", want: http.StatusBadGateway},
		{name: "this node answers for itself: no export set up", c: newNodeStub(),
			path: "/v1/cluster/nodes/srv-1/audit-export", want: http.StatusOK},
		{name: "a node that cannot ask another", c: newNodeStub(),
			path: "/v1/cluster/nodes/wkr-1/audit-export", want: http.StatusServiceUnavailable},
		{name: "single-node mode", c: cluster.NewNoop("solo", "http://solo", ""),
			path: "/v1/cluster/nodes/solo/audit-export", want: http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rr := serve(nodeRoutesMux(t, tc.c), http.MethodGet, tc.path)
			if rr.Code != tc.want {
				t.Fatalf("GET %s = %d %s, want %d", tc.path, rr.Code, rr.Body.String(), tc.want)
			}
			if tc.want != http.StatusOK {
				return
			}
			var got cluster.AuditExportStatus
			if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil || got != tc.status {
				t.Fatalf("body = %s (%v), want %+v", rr.Body.String(), err, tc.status)
			}
			if stub, ok := tc.c.(*auditExportStubCluster); ok && (len(stub.asked) != 1 || stub.asked[0] != "wkr-1") {
				t.Fatalf("asked %v", stub.asked)
			}
		})
	}

	// The peer half answers a server for this node, and refuses any other
	// node; an {id} that never reached the handler is a 400, and no service
	// a 503.
	h := drainTestHandler(t, newNodeStub())
	for _, tc := range []struct {
		name string
		req  *http.Request
		want int
	}{
		{"a server", peerRequest("srv-2", "server"), http.StatusOK},
		{"a worker", peerRequest("wkr-2", "worker"), http.StatusForbidden},
		{"a gateway", peerRequest("gw-1", "ingress"), http.StatusForbidden},
		{"a certificate naming no role", peerRequest("old-1", ""), http.StatusForbidden},
		{"no peer at all", httptest.NewRequest(http.MethodGet, cluster.PublicInternalAuditExportPath, nil), http.StatusForbidden},
	} {
		rr := httptest.NewRecorder()
		h.clusterInternalAuditExport(rr, tc.req)
		if rr.Code != tc.want || (tc.want == http.StatusOK) != strings.Contains(rr.Body.String(), `"configured":false`) {
			t.Fatalf("internal route, %s = %d %s, want %d", tc.name, rr.Code, rr.Body.String(), tc.want)
		}
	}
	rr := httptest.NewRecorder()
	h.clusterNodeAuditExport(rr, httptest.NewRequest(http.MethodGet, "/v1/cluster/nodes//audit-export", nil))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("empty id = %d", rr.Code)
	}
	rr = httptest.NewRecorder()
	(&handlers{}).clusterNodeAuditExport(rr, httptest.NewRequest(http.MethodGet, "/v1/cluster/nodes/x/audit-export", nil))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("no service = %d", rr.Code)
	}
}

type okAuditExporter struct{}

func (okAuditExporter) ExportEvents(_ context.Context, b controlplane.AuditEventBatch) (string, error) {
	return b.Offset, nil
}

// A node whose audit file cannot be read answers 500, never "caught up":
// the operator then keeps waiting until its bound instead of deleting the
// pod on a guess.
func TestNodeAuditExportRouteUnreadableFile(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	dir := t.TempDir()
	svc := service.New(config.Config{DBPath: filepath.Join(dir, "state.db")}, logger, nil, nil, nil, nil, nil, nil, nil)
	svc.SetAuditExporter(okAuditExporter{})
	svc.CloseSecretAuditSink()
	auditFile := filepath.Join(dir, "audit", "secrets.jsonl")
	_ = os.Rename(auditFile, auditFile+".moved")
	if err := os.Mkdir(auditFile, 0o700); err != nil {
		t.Fatal(err)
	}
	h := &handlers{deps: Deps{Service: svc, Logger: logger}}
	rr := httptest.NewRecorder()
	h.clusterInternalAuditExport(rr, peerRequest("srv-2", "server"))
	if rr.Code != http.StatusInternalServerError || !strings.Contains(rr.Body.String(), "audit export status") {
		t.Fatalf("unreadable audit file = %d %s", rr.Code, rr.Body.String())
	}
}

// peerRequest is the internal route's request from a verified peer: its
// node id, as withInternalMTLS records it, and a certificate naming role.
func peerRequest(nodeID, role string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, cluster.PublicInternalAuditExportPath, nil)
	names := []string{"node:" + nodeID}
	if role != "" {
		names = append(names, "role:"+role)
	}
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{DNSNames: names}}}
	return r.WithContext(context.WithValue(r.Context(), clusterPeerNodeIDContextKey{}, nodeID))
}

// A member's recent creates (Snapshot.Admitting) are for the placing
// server's own count: neither the members list, which every agent fetches,
// nor a node's detail carries them, and the rest of the heartbeat stays.
func TestMemberAnswersLeaveOutRecentCreates(t *testing.T) {
	heartbeat := capacity.Snapshot{CPUBudget: 24, ReservedCPU: 4,
		Admitting: []capacity.AdmittingReservation{{ID: "sb-recent-create", CPU: 4}}}
	stub := newNodeStub()
	stub.members = []cluster.Member{{NodeID: "wkr-1", Alive: true, Capacity: heartbeat}}
	stub.detail = cluster.NodeDetail{Member: cluster.Member{NodeID: "wkr-1", Capacity: heartbeat}}
	mux := nodeRoutesMux(t, stub)
	for _, path := range []string{"/v1/cluster/members", "/v1/cluster/nodes/wkr-1"} {
		rr := serve(mux, http.MethodGet, path)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, rr.Code, rr.Body.String())
		}
		if body := rr.Body.String(); strings.Contains(body, "admitting") || strings.Contains(body, "sb-recent-create") || !strings.Contains(body, `"reserved_cpu":4`) {
			t.Fatalf("GET %s = %s, want the heartbeat without its recent creates", path, body)
		}
	}
	if got := stub.members[0].Capacity.Admitting; len(got) != 1 {
		t.Fatalf("the cluster's own member record lost its list: %+v", got)
	}
}
