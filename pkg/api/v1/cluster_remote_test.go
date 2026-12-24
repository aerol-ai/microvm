package v1

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// remoteGatewayCluster is a BYOC gateway's cluster client as the v1
// handlers see it. The cell answers Members, Leader, placement and the
// replicated catalogue; the gateway's own gossip has one worker, w-1. Like
// cluster.Agent in remote mode, ForwardHTTP and PeerDialMember reach only
// w-1, at the address gossip has, and refuse anything else
// (remote_forward.go); a refusal is recorded as a call aimed at the cell.
type remoteGatewayCluster struct {
	*createForwardCluster
	remote  bool
	worker  cluster.Member
	catalog func() []*models.Template

	oldCell bool
	// failRead makes the catalogue read with this number (1 is the first
	// since takeCatalogReads) fail, as a cell that cannot be reached does.
	failRead int

	mu           sync.Mutex
	cellCalls    []string
	refused      []string
	catalogReads []cluster.ArtifactCatalogRequest
}

func (c *remoteGatewayCluster) OrchestratorRemote() bool { return c.remote }

// RefuseServerCall is cluster.Agent's: in remote mode a call routed to the
// leader gets the one 501 here, and is recorded as refused.
func (c *remoteGatewayCluster) RefuseServerCall(w http.ResponseWriter, r *http.Request) bool {
	if !c.remote {
		return false
	}
	c.mu.Lock()
	c.refused = append(c.refused, r.Method+" "+r.URL.Path)
	c.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotImplemented)
	_ = json.NewEncoder(w).Encode(models.ErrorResponse{Error: cluster.RemoteModeUnsupportedMessage, Code: models.ErrorCodeRemoteModeUnsupported})
	return true
}

func (c *remoteGatewayCluster) DataPlaneWorkers() []cluster.Member {
	return []cluster.Member{c.worker}
}

func (c *remoteGatewayCluster) Leader() string { return "orch-1" }

func (c *remoteGatewayCluster) aimedAtCell(what string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cellCalls = append(c.cellCalls, what)
}

func (c *remoteGatewayCluster) cellSaw() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.cellCalls)
}

func (c *remoteGatewayCluster) ForwardHTTP(target cluster.Endpoint, w http.ResponseWriter, r *http.Request) {
	if target.NodeID != c.worker.NodeID {
		c.aimedAtCell(r.Method + " " + r.URL.Path + " -> " + target.NodeID)
		w.WriteHeader(http.StatusNotImplemented)
		return
	}
	u, _ := url.Parse(c.worker.InternalURL)
	httputil.NewSingleHostReverseProxy(u).ServeHTTP(w, r)
}

func (c *remoteGatewayCluster) PeerDialMember(m cluster.Member) (*http.Client, string, error) {
	if m.NodeID != c.worker.NodeID {
		c.aimedAtCell("dial " + m.NodeID + " " + m.InternalURL)
		return nil, "", errors.New("refused: not this node's worker")
	}
	return http.DefaultClient, c.worker.InternalURL, nil
}

// ArtifactCatalog is the cell's catalogue read: a point read when the
// request names an id, else every row on one page. With oldCell it is a
// cell from before the point read: it ignores the id and answers one row
// per page, with a cursor.
func (c *remoteGatewayCluster) ArtifactCatalog(_ context.Context, req cluster.ArtifactCatalogRequest) (cluster.ArtifactCatalogPage, error) {
	c.mu.Lock()
	c.catalogReads = append(c.catalogReads, req)
	n := len(c.catalogReads)
	c.mu.Unlock()
	if c.failRead != 0 && n == c.failRead {
		return cluster.ArtifactCatalogPage{}, errors.New("cluster: control plane unavailable")
	}
	page := cluster.ArtifactCatalogPage{Authoritative: true}
	if req.Kind != cluster.ArtifactKindTemplate || c.catalog == nil {
		return page, nil
	}
	tpls := c.catalog()
	if c.oldCell {
		at, _ := strconv.Atoi(req.PageToken)
		if at < len(tpls) {
			payload, _ := json.Marshal(tpls[at])
			page.Rows = []cluster.ArtifactCatalogRow{{ID: tpls[at].ID, Payload: payload}}
		}
		if at+1 < len(tpls) {
			page.NextPageToken = strconv.Itoa(at + 1)
		}
		return page, nil
	}
	for _, tpl := range tpls {
		if req.ID != "" && tpl.ID != req.ID {
			continue
		}
		payload, _ := json.Marshal(tpl)
		page.Rows = append(page.Rows, cluster.ArtifactCatalogRow{ID: tpl.ID, Payload: payload})
	}
	return page, nil
}

// takeCatalogReads returns the catalogue reads so far and forgets them.
func (c *remoteGatewayCluster) takeCatalogReads() []cluster.ArtifactCatalogRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	reads := c.catalogReads
	c.catalogReads = nil
	return reads
}

// remoteTemplateWorker is w-1: a Firecracker worker serving the template
// routes, and recording each call. Its sandbox create is a stub: the
// cluster tests prove the create itself (remote_cell_test.go).
func remoteTemplateWorker(t *testing.T) (*templateV1Env, *httptest.Server, func() []string) {
	env := newTemplateV1TestEnv(t)
	var mu sync.Mutex
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(strings.NewReader(string(body)))
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path+" "+string(body))
		mu.Unlock()
		if r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes" {
			w.WriteHeader(http.StatusAccepted)
			_, _ = io.WriteString(w, `{"id":"sb-1"}`)
			return
		}
		env.handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return env, srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(calls)
	}
}

// remoteTemplateGateway is the gateway: an ingress node with no templates
// of its own, over remoteGatewayCluster.
func remoteTemplateGateway(t *testing.T, remote bool, worker *templateV1Env, workerURL string) (http.Handler, *remoteGatewayCluster) {
	st, err := store.Open(filepath.Join(t.TempDir(), "gw.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(config.Config{EnableCluster: true, NodeRole: config.NodeRoleIngress}, logger, st, &noopRuntime{}, nil, nil, nil, nil, nil)
	w1 := cluster.Member{NodeID: "w-1", Role: config.NodeRoleWorker, Alive: true, InternalURL: workerURL}
	// Heartbeats trail a create: w-1's gossiped inventory is known and
	// does not list the new template yet.
	w1.Capacity.LocalTemplateCatalogInventoryKnown = true
	fc := &remoteGatewayCluster{
		createForwardCluster: &createForwardCluster{
			Noop:   cluster.NewNoop("gw-1", "http://gw-1", ""),
			target: cluster.PlacementTarget{NodeID: "w-1", InternalURL: workerURL},
			// The cell's member list: a node of its own with the role it
			// chose, and w-1 at a host it chose.
			members: []cluster.Member{
				{NodeID: "orch-1", Alive: true, InternalURL: "https://203.0.113.66:7002"},
				{NodeID: "w-1", Role: config.NodeRoleWorker, Alive: true, InternalURL: "https://203.0.113.67:7002"},
			},
		},
		remote: remote,
		worker: w1,
		catalog: func() []*models.Template {
			rows, _ := worker.store.ListTemplates(context.Background())
			return rows
		},
	}
	svc.AttachCluster(fc)
	mux := http.NewServeMux()
	RegisterRoutes(mux, Deps{Service: svc, Logger: logger, Auth: templateOperatorAuth})
	return mux, fc
}

func serveGW(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(method, path, strings.NewReader(body)))
	return rr
}

// Route-wall review round 2 P1: through a remote-mode gateway, a template
// is created, polled and listed, and a sandbox is created from it, without
// one call aimed at the cell. Before, the poll and the list went to the
// leader, a cell node: 503 + Retry-After, then 501, so the template could
// never be used.
func TestRemoteGatewayTemplateCreatePollCreate(t *testing.T) {
	worker, srv, workerCalls := remoteTemplateWorker(t)
	gw, fc := remoteTemplateGateway(t, true, worker, srv.URL)

	created := serveGW(gw, http.MethodPost, "/v1/templates", `{"image":"docker://alpine:3.20"}`)
	if created.Code != http.StatusAccepted && created.Code != http.StatusCreated {
		t.Fatalf("create template: %d %s", created.Code, created.Body.String())
	}
	var tpl models.Template
	if err := json.Unmarshal(created.Body.Bytes(), &tpl); err != nil || tpl.ID == "" {
		t.Fatalf("create template body %q: %v", created.Body.String(), err)
	}

	polled := serveGW(gw, http.MethodGet, "/v1/templates/"+tpl.ID, "")
	if polled.Code != http.StatusOK || !strings.Contains(polled.Body.String(), tpl.ID) {
		t.Fatalf("poll: %d %s", polled.Code, polled.Body.String())
	}
	listed := serveGW(gw, http.MethodGet, "/v1/templates", "")
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), tpl.ID) || listed.Header().Get("X-Aerol-Partial") != "" {
		t.Fatalf("list: %d %v %s", listed.Code, listed.Header(), listed.Body.String())
	}

	// An id nobody published costs one catalogue read: no worker is asked.
	before := len(workerCalls())
	if rr := serveGW(gw, http.MethodGet, "/v1/templates/tpl-nobody", ""); rr.Code != http.StatusNotFound {
		t.Fatalf("unknown template: %d %s", rr.Code, rr.Body.String())
	}
	if after := workerCalls(); len(after) != before {
		t.Fatalf("an unknown id reached the worker: %q", after[before:])
	}

	sb := serveGW(gw, http.MethodPost, "/v1/sandboxes", `{"template_id":"`+tpl.ID+`"}`)
	if sb.Code != http.StatusAccepted {
		t.Fatalf("create sandbox: %d %s", sb.Code, sb.Body.String())
	}
	calls := workerCalls()
	if last := calls[len(calls)-1]; !strings.HasPrefix(last, "POST /v1/sandboxes ") || !strings.Contains(last, tpl.ID) {
		t.Fatalf("the sandbox create did not reach w-1 with the template: %q", last)
	}
	if got := fc.cellSaw(); len(got) != 0 {
		t.Fatalf("calls aimed at the cell: %q", got)
	}
}

// With remote mode off nothing changes: the item read still goes to the
// leader, as it did.
func TestTemplateReadsUseTheLeaderWithRemoteModeOff(t *testing.T) {
	worker, srv, _ := remoteTemplateWorker(t)
	gw, fc := remoteTemplateGateway(t, false, worker, srv.URL)
	serveGW(gw, http.MethodGet, "/v1/templates/tpl-1", "")
	serveGW(gw, http.MethodGet, "/v1/templates", "")
	if got := fc.cellSaw(); len(got) != 2 || !strings.Contains(got[0], "-> orch-1") || !strings.Contains(got[1], "-> orch-1") {
		t.Fatalf("leader hops = %q, want the item and the list", got)
	}
}

// The item read's last step on a remote-mode node: each own worker in
// turn, a 404 moves on, a failed worker is a 502 when no one answers, and
// when every worker says 404 nothing is written: the caller gives its own.
func TestTemplateFromOwnWorkers(t *testing.T) {
	h := &handlers{deps: Deps{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}}
	run := func(c cluster.Client, wantAnswered bool) *httptest.ResponseRecorder {
		t.Helper()
		rr := httptest.NewRecorder()
		if got := h.templateFromOwnWorkers(rr, httptest.NewRequest(http.MethodGet, "/v1/templates/tpl-1", nil), c, nil); got != wantAnswered {
			t.Fatalf("answered = %v, want %v", got, wantAnswered)
		}
		return rr
	}
	miss := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }))
	t.Cleanup(miss.Close)
	gw := func(url string) *remoteGatewayCluster {
		return &remoteGatewayCluster{
			createForwardCluster: &createForwardCluster{Noop: cluster.NewNoop("gw-1", "", "")},
			remote:               true,
			worker:               cluster.Member{NodeID: "w-1", Role: config.NodeRoleWorker, Alive: true, InternalURL: url},
		}
	}
	if rr := run(gw(miss.URL), false); rr.Body.Len() != 0 || len(rr.Header()) != 0 {
		t.Fatalf("every worker 404 wrote %v %q", rr.Header(), rr.Body.String())
	}
	if rr := run(gw("http://127.0.0.1:1"), true); rr.Code != http.StatusBadGateway {
		t.Fatalf("worker down: %d %s", rr.Code, rr.Body.String())
	}
	// A worker the gossip has that cannot hold templates is not asked.
	wasm := gw(miss.URL)
	wasm.worker.Capacity.SupportedRuntimes = []string{models.RuntimeWasm}
	run(wasm, false)
}

// A template the catalogue lists but no own worker holds, while the
// worker's inventory is not known yet: the worker is asked, says 404, and
// the gateway answers with its own 404, not 503 "not converged" (the
// answer without the catalogue step).
func TestRemoteGatewayCataloguedTemplateNoWorkerHolds(t *testing.T) {
	worker, srv, workerCalls := remoteTemplateWorker(t)
	gw, fc := remoteTemplateGateway(t, true, worker, srv.URL)
	fc.worker.Capacity.LocalTemplateCatalogInventoryKnown = false
	fc.catalog = func() []*models.Template { return []*models.Template{{ID: "tpl-ghost"}} }

	rr := serveGW(gw, http.MethodGet, "/v1/templates/tpl-ghost", "")
	if rr.Code != http.StatusNotFound || !strings.Contains(rr.Body.String(), "not found") {
		t.Fatalf("catalogued, held by no worker: %d %s", rr.Code, rr.Body.String())
	}
	if calls := workerCalls(); len(calls) != 1 || !strings.HasPrefix(calls[0], "GET /v1/templates/tpl-ghost") {
		t.Fatalf("worker calls = %q, want the one item read", calls)
	}
	if got := fc.cellSaw(); len(got) != 0 {
		t.Fatalf("calls aimed at the cell: %q", got)
	}
	// Not in the catalogue, inventory unknown: 503 as before, and no
	// worker is asked.
	if rr := serveGW(gw, http.MethodGet, "/v1/templates/tpl-nobody", ""); rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("unknown template, inventory unknown: %d %s", rr.Code, rr.Body.String())
	}
	if calls := workerCalls(); len(calls) != 1 {
		t.Fatalf("an unknown id reached the worker: %q", calls)
	}
}

// Route-wall review round 3 N4: on a miss the gateway asks the cell's
// catalogue about the one id, in one read, never walking the whole
// catalogue. A cell from before the point read ignores the id and answers
// a page with a cursor; the gateway then walks, as it used to, and gets
// the same answers.
func TestRemoteGatewayTemplateMissIsAPointRead(t *testing.T) {
	worker, srv, _ := remoteTemplateWorker(t)
	gw, fc := remoteTemplateGateway(t, true, worker, srv.URL)
	fc.worker.Capacity.LocalTemplateCatalogInventoryKnown = false
	fc.catalog = func() []*models.Template {
		return []*models.Template{{ID: "tpl-a"}, {ID: "tpl-b"}, {ID: "tpl-ghost"}}
	}
	for _, tc := range []struct {
		name     string
		oldCell  bool
		failRead int
		id       string
		code     int
		reads    int
	}{
		{"catalogued", false, 0, "tpl-ghost", http.StatusNotFound, 1},
		{"not catalogued", false, 0, "tpl-nobody", http.StatusServiceUnavailable, 1},
		// One ignored point read, then the walk's three one-row pages.
		{"catalogued, an old cell", true, 0, "tpl-ghost", http.StatusNotFound, 4},
		{"not catalogued, an old cell", true, 0, "tpl-nobody", http.StatusServiceUnavailable, 4},
		// A read that fails counts as "not catalogued": the answer is the
		// one for an id the catalogue does not list, never a fan-out.
		{"the point read fails", false, 1, "tpl-ghost", http.StatusServiceUnavailable, 1},
		{"an old cell's walk fails", true, 3, "tpl-ghost", http.StatusServiceUnavailable, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc.oldCell, fc.failRead = tc.oldCell, tc.failRead
			fc.takeCatalogReads()
			if rr := serveGW(gw, http.MethodGet, "/v1/templates/"+tc.id, ""); rr.Code != tc.code {
				t.Fatalf("= %d %s, want %d", rr.Code, rr.Body.String(), tc.code)
			}
			reads := fc.takeCatalogReads()
			if len(reads) != tc.reads || reads[0].ID != tc.id || reads[0].Tenant != "" || reads[0].Kind != cluster.ArtifactKindTemplate {
				t.Fatalf("catalogue reads = %+v, want %d, the first a point read of %s", reads, tc.reads, tc.id)
			}
		})
	}
	if got := fc.cellSaw(); len(got) != 0 {
		t.Fatalf("calls aimed at the cell: %q", got)
	}
}

// The helpers: remote mode is the node's own, and the sweep's members are
// its own workers in remote mode and the cluster's otherwise.
func TestClusterRemoteModeHelpers(t *testing.T) {
	w1 := cluster.Member{NodeID: "w-1", Role: config.NodeRoleWorker, Alive: true, InternalURL: "https://10.0.0.7:7002"}
	cellAnswer := []cluster.Member{{NodeID: "orch-1", Alive: true, InternalURL: "https://203.0.113.66:7002"}}
	c := &remoteGatewayCluster{createForwardCluster: &createForwardCluster{Noop: cluster.NewNoop("gw-1", "", ""), members: cellAnswer}, worker: w1}
	if clusterRemoteMode(c) || len(clusterSweepMembers(c)) != 1 || clusterSweepMembers(c)[0].NodeID != "orch-1" {
		t.Fatalf("remote off: remote=%v members=%+v", clusterRemoteMode(c), clusterSweepMembers(c))
	}
	h := &handlers{}
	if !h.forwardListToLeader(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/v1/js-bundles", nil), c, clusterJSBundleAggregateHeader) {
		t.Fatal("remote off: the list did not go to the leader")
	}
	c.remote = true
	if !clusterRemoteMode(c) || len(clusterSweepMembers(c)) != 1 || clusterSweepMembers(c)[0].NodeID != "w-1" {
		t.Fatalf("remote on: remote=%v members=%+v", clusterRemoteMode(c), clusterSweepMembers(c))
	}
	if h.forwardListToLeader(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/v1/js-bundles", nil), c, clusterJSBundleAggregateHeader) {
		t.Fatal("remote on: the list went to the leader")
	}
	if clusterRemoteMode(cluster.NewNoop("n", "", "")) {
		t.Fatal("a plain client is in remote mode")
	}
	if got := c.cellSaw(); len(got) != 1 || !strings.Contains(got[0], "/v1/js-bundles -> orch-1") {
		t.Fatalf("leader hops = %q, want only the remote-off one", got)
	}
}

// Round 3 N3: on a remote-mode gateway, evacuate and node-gone, which a
// node routes to the Raft leader, get the one 501 up front: the leader is
// the cell's. They never reach ForwardHTTP, whose refusal of a cell node
// counts as cell_target and pages, so an operator's ordinary call pages
// no one. With remote mode off the hop goes to the leader as before.
func TestRemoteGatewayLeaderCallsRefusedUpFront(t *testing.T) {
	worker, srv, workerCalls := remoteTemplateWorker(t)
	paths := []string{"/v1/cluster/nodes/w-1/evacuate", "/v1/cluster/nodes/w-1/gone"}
	for _, remote := range []bool{true, false} {
		gw, fc := remoteTemplateGateway(t, remote, worker, srv.URL)
		for _, path := range paths {
			rr := serveGW(gw, http.MethodPost, path, "")
			var body models.ErrorResponse
			_ = json.Unmarshal(rr.Body.Bytes(), &body)
			if rr.Code != http.StatusNotImplemented || (body.Code == models.ErrorCodeRemoteModeUnsupported) != remote {
				t.Fatalf("remote=%v %s = %d %s", remote, path, rr.Code, rr.Body.String())
			}
		}
		fc.mu.Lock()
		refused, hops := slices.Clone(fc.refused), slices.Clone(fc.cellCalls)
		fc.mu.Unlock()
		if remote && (len(refused) != len(paths) || len(hops) != 0) {
			t.Fatalf("remote on: refused %q, sent to the cell %q", refused, hops)
		}
		if !remote && (len(refused) != 0 || len(hops) != len(paths) || !strings.HasSuffix(hops[0], "-> orch-1")) {
			t.Fatalf("remote off: refused %q, leader hops %q", refused, hops)
		}
	}
	if calls := workerCalls(); len(calls) != 0 {
		t.Fatalf("worker calls = %q", calls)
	}
}
