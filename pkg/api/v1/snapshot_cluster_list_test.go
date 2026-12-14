package v1

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/api/clusterlist"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// snapListStub is a cluster whose snapshot index and members the test sets,
// with fake peer nodes answering /v1/snapshots over TLS.
type snapListStub struct {
	*cluster.Noop
	index    []cluster.SnapshotIndexEntry // sorted by name, then owner
	ready    bool
	indexErr error
	members  map[string]cluster.Member
	peers    map[string]*http.Client

	mu    sync.Mutex
	asked []string // "owner|all|after|limit" per index read
}

func (c *snapListStub) SnapshotIndexPage(_ context.Context, owner string, all bool, after string, limit int) ([]cluster.SnapshotIndexEntry, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.asked = append(c.asked, fmt.Sprintf("%s|%v|%s|%d", owner, all, after, limit))
	var out []cluster.SnapshotIndexEntry
	for _, e := range c.index {
		if (all || e.Owner == owner) && e.Name > after && len(out) < limit {
			out = append(out, e)
		}
	}
	return out, c.ready, c.indexErr
}
func (c *snapListStub) LookupMember(id string) (cluster.Member, bool) {
	m, ok := c.members[id]
	return m, ok
}
func (c *snapListStub) PeerInternalHTTPClient() *http.Client { return http.DefaultClient }
func (c *snapListStub) ClientForPeer(id string) *http.Client {
	if p, ok := c.peers[id]; ok {
		return p
	}
	return http.DefaultClient
}

// snapPeer answers /v1/snapshots as a peer node holding names, paged like
// the store (name > starting_after, limit, has_more), and records what it
// was asked.
type snapPeer struct {
	srv   *httptest.Server
	names []string
	mu    sync.Mutex
	reqs  []*http.Request
}

func newSnapPeer(t *testing.T, names ...string) *snapPeer {
	t.Helper()
	p := &snapPeer{names: names}
	p.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.reqs = append(p.reqs, r.Clone(context.Background()))
		p.mu.Unlock()
		after := r.URL.Query().Get("starting_after")
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		var rows []*models.SandboxSnapshot
		for _, n := range p.names {
			if n > after {
				rows = append(rows, &models.SandboxSnapshot{Name: n, Image: "peer/" + n})
			}
		}
		more := len(rows) > limit
		if more {
			rows = rows[:limit]
		}
		apihttp.WriteJSON(w, http.StatusOK, snapshotListResponse{Snapshots: rows, HasMore: more})
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *snapPeer) askedCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.reqs)
}

// tenantIndex indexes owner's names on nodes, in name order.
func tenantIndex(owner string, nodeOf map[string]string) []cluster.SnapshotIndexEntry {
	out := make([]cluster.SnapshotIndexEntry, 0, len(nodeOf))
	for name, node := range nodeOf {
		out = append(out, cluster.SnapshotIndexEntry{Owner: owner, Name: name, Node: node})
	}
	slices.SortFunc(out, func(a, b cluster.SnapshotIndexEntry) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func newSnapListHarness(t *testing.T, stub *snapListStub, owner string) *handlers {
	t.Helper()
	h, st := newClusterCreateHarness(t, &apiRecordingRuntime{}, stub)
	h.deps.Service.AttachCluster(stub)
	now := time.Now().UTC()
	for _, name := range []string{"a", "d"} {
		if err := st.CreateSnapshot(context.Background(), &models.SandboxSnapshot{Name: name, Image: "self/" + name, CreatedAt: now, OwnerRef: owner}); err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}
	}
	return h
}

func snapTenantRequest(target, owner string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, target, nil)
	r.Header.Set("Authorization", "Bearer tenant-token")
	return r.WithContext(controlplane.ContextWithAccess(r.Context(), controlplane.Access{
		Identity: controlplane.Identity{ExternalID: "user-" + owner, OwnerRef: owner},
	}))
}

func listSnapshotsJSON(t *testing.T, h *handlers, r *http.Request) (snapshotListResponse, *httptest.ResponseRecorder) {
	t.Helper()
	rr := httptest.NewRecorder()
	h.listSnapshots(rr, r)
	if rr.Code != http.StatusOK {
		t.Fatalf("list status = %d, body=%s", rr.Code, rr.Body.String())
	}
	var resp snapshotListResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return resp, rr
}

func respNames(resp snapshotListResponse) []string {
	var out []string
	for _, s := range resp.Snapshots {
		out = append(out, s.Name)
	}
	return out
}

// Issue #1498: a tenant's list through any node holds the tenant's
// snapshots on every node, in name order, paged by the name cursor. The
// node reads the tenant's own index entries and asks their nodes, as a peer
// hop with the caller's token, each for its own rows plus one.
func TestV1ListSnapshotsMergesTheTenantsNodes(t *testing.T) {
	peer := newSnapPeer(t, "b", "c", "e")
	stub := &snapListStub{
		Noop:    cluster.NewNoop("self", "", ""),
		index:   tenantIndex("team-a", map[string]string{"a": "self", "b": "n1", "c": "n1", "d": "self", "e": "n1"}),
		ready:   true,
		members: map[string]cluster.Member{"n1": {NodeID: "n1", Alive: true, InternalURL: peer.srv.URL}},
		peers:   map[string]*http.Client{"n1": peer.srv.Client()},
	}
	h := newSnapListHarness(t, stub, "team-a")

	resp, rr := listSnapshotsJSON(t, h, snapTenantRequest("/v1/snapshots", "team-a"))
	if got := respNames(resp); !slices.Equal(got, []string{"a", "b", "c", "d", "e"}) || resp.HasMore || resp.Partial {
		t.Fatalf("list = %v more=%v partial=%v", got, resp.HasMore, resp.Partial)
	}
	if rr.Header().Get(clusterlist.HeaderPartial) != "false" {
		t.Fatalf("partial header = %q", rr.Header().Get(clusterlist.HeaderPartial))
	}
	if !slices.Equal(stub.asked, []string{"team-a|false||101"}) {
		t.Fatalf("index reads = %v, want the tenant's own, a page and one", stub.asked)
	}
	req := peer.reqs[0]
	if req.Header.Get("Authorization") != "Bearer tenant-token" || req.Header.Get(cluster.HeaderForwarded) != "1" || req.URL.Query().Get("limit") != "4" {
		t.Fatalf("peer hop %s headers = %v", req.URL, req.Header)
	}

	// Paged: two names a page, the cursor is the last name.
	var walked []string
	after := ""
	for i := 0; i < 5; i++ {
		target := "/v1/snapshots?limit=2"
		if after != "" {
			target += "&starting_after=" + after
		}
		page, _ := listSnapshotsJSON(t, h, snapTenantRequest(target, "team-a"))
		walked = append(walked, respNames(page)...)
		if !page.HasMore {
			break
		}
		after = page.Snapshots[len(page.Snapshots)-1].Name
	}
	if !slices.Equal(walked, []string{"a", "b", "c", "d", "e"}) {
		t.Fatalf("walked %v", walked)
	}
}

// A page asks only the nodes its index entries name, so its cost follows
// the page size, not the number of nodes that hold the tenant's snapshots.
func TestV1ListSnapshotsAsksOnlyThePagesNodes(t *testing.T) {
	near, far := newSnapPeer(t, "b"), newSnapPeer(t, "x")
	stub := &snapListStub{
		Noop:  cluster.NewNoop("self", "", ""),
		index: tenantIndex("team-a", map[string]string{"a": "self", "b": "n1", "d": "self", "x": "n2"}),
		ready: true,
		members: map[string]cluster.Member{
			"n1": {NodeID: "n1", Alive: true, InternalURL: near.srv.URL},
			"n2": {NodeID: "n2", Alive: true, InternalURL: far.srv.URL},
		},
		peers: map[string]*http.Client{"n1": near.srv.Client(), "n2": far.srv.Client()},
	}
	h := newSnapListHarness(t, stub, "team-a")
	resp, _ := listSnapshotsJSON(t, h, snapTenantRequest("/v1/snapshots?limit=2", "team-a"))
	if got := respNames(resp); !slices.Equal(got, []string{"a", "b"}) || !resp.HasMore || resp.Partial {
		t.Fatalf("page = %v more=%v partial=%v", got, resp.HasMore, resp.Partial)
	}
	if near.askedCount() != 1 || far.askedCount() != 0 {
		t.Fatalf("asked n1 %d times, n2 %d times; want 1 and 0", near.askedCount(), far.askedCount())
	}
}

// The fleet token sees every owner's snapshots, so it reads every owner's
// index entries.
func TestV1ListSnapshotsFleetReadsEveryOwner(t *testing.T) {
	stub := &snapListStub{Noop: cluster.NewNoop("self", "", ""), ready: true}
	h := newSnapListHarness(t, stub, "")
	r := httptest.NewRequest(http.MethodGet, "/v1/snapshots?limit=3", nil)
	r = r.WithContext(controlplane.ContextWithAccess(r.Context(), controlplane.Access{Fleet: true}))
	resp, _ := listSnapshotsJSON(t, h, r)
	if !slices.Equal(respNames(resp), []string{"a", "d"}) || !slices.Equal(stub.asked, []string{"|true||4"}) {
		t.Fatalf("list = %v, index reads %v", respNames(resp), stub.asked)
	}
}

// A node that cannot answer, an index read that fails, and a replica still
// catching up all mark the page partial, in the body and the header: a
// short list must never look whole. The rows that could be read are there.
func TestV1ListSnapshotsPartial(t *testing.T) {
	down := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer down.Close()
	onN1 := tenantIndex("team-a", map[string]string{"a": "self", "b": "n1", "d": "self"})
	for _, tc := range []struct {
		name string
		stub *snapListStub
	}{
		{name: "node down", stub: &snapListStub{
			index: onN1, ready: true, peers: map[string]*http.Client{"n1": down.Client()},
			members: map[string]cluster.Member{"n1": {NodeID: "n1", Alive: true, InternalURL: down.URL}},
		}},
		{name: "node not a live member", stub: &snapListStub{
			index: onN1, ready: true,
			members: map[string]cluster.Member{"n1": {NodeID: "n1", Alive: false, InternalURL: "https://n1"}},
		}},
		{name: "index read error", stub: &snapListStub{indexErr: errors.New("no server answered")}},
		{name: "catching up", stub: &snapListStub{ready: false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.stub.Noop = cluster.NewNoop("self", "", "")
			h := newSnapListHarness(t, tc.stub, "team-a")
			resp, rr := listSnapshotsJSON(t, h, snapTenantRequest("/v1/snapshots", "team-a"))
			if !resp.Partial || rr.Header().Get(clusterlist.HeaderPartial) != "true" {
				t.Fatalf("partial=%v header=%q", resp.Partial, rr.Header().Get(clusterlist.HeaderPartial))
			}
			if !slices.Equal(respNames(resp), []string{"a", "d"}) {
				t.Fatalf("rows = %v, want the local ones", respNames(resp))
			}
		})
	}
}

// A peer hop answers from its own store and never asks the cluster again;
// a single node (Noop) has no cluster to ask. Neither marks the page.
func TestV1ListSnapshotsLocalOnlyPaths(t *testing.T) {
	stub := &snapListStub{Noop: cluster.NewNoop("self", "", ""), ready: true, index: tenantIndex("team-a", map[string]string{"b": "n1"})}
	h := newSnapListHarness(t, stub, "team-a")
	r := snapTenantRequest("/v1/snapshots", "team-a")
	r.Header.Set(cluster.HeaderForwarded, "1")
	rr := httptest.NewRecorder()
	h.listSnapshots(rr, r)
	if len(stub.asked) != 0 || strings.Contains(rr.Body.String(), "partial") || rr.Header().Get(clusterlist.HeaderPartial) != "" {
		t.Fatalf("peer hop asked %v, body %s, headers %v", stub.asked, rr.Body.String(), rr.Header())
	}

	h2, st := newClusterCreateHarness(t, &apiRecordingRuntime{}, cluster.NewNoop("self", "", ""))
	seedSnap(t, st, "x", time.Now().UTC())
	rr = httptest.NewRecorder()
	h2.listSnapshots(rr, httptest.NewRequest(http.MethodGet, "/v1/snapshots", nil))
	if strings.Contains(rr.Body.String(), "partial") || rr.Header().Get(clusterlist.HeaderPartial) != "" {
		t.Fatalf("single node body %s headers %v", rr.Body.String(), rr.Header())
	}
}

// A full list gate answers 503 at once, before any store read or fan-out.
func TestV1ListSnapshotsTakesAListSlot(t *testing.T) {
	stub := &snapListStub{Noop: cluster.NewNoop("self", "", ""), ready: true}
	h := newSnapListHarness(t, stub, "team-a")
	h.deps.ListGate = apihttp.NewGate(1, 0, 0, apihttp.GateMetrics{})
	release, err := h.deps.ListGate.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	rr := httptest.NewRecorder()
	h.listSnapshots(rr, snapTenantRequest("/v1/snapshots", "team-a"))
	if rr.Code != http.StatusServiceUnavailable || len(stub.asked) != 0 {
		t.Fatalf("status %d, index reads %v", rr.Code, stub.asked)
	}
}

type snapIndexInternalStub struct {
	*cluster.Noop
	entries []cluster.SnapshotIndexEntry
	ready   bool
	err     error
	got     string
}

func (c *snapIndexInternalStub) SnapshotIndexPage(_ context.Context, owner string, all bool, after string, limit int) ([]cluster.SnapshotIndexEntry, bool, error) {
	c.got = fmt.Sprintf("%s|%v|%s|%d", owner, all, after, limit)
	return c.entries, c.ready, c.err
}

func TestClusterInternalSnapshotIndex(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	run := func(t *testing.T, stub cluster.Client, target string) *httptest.ResponseRecorder {
		t.Helper()
		svc := service.New(config.Config{EnableCluster: true}, logger, nil, nil, nil, nil, nil, nil, nil)
		if stub == nil {
			svc.ClearClusterForTest()
		} else {
			svc.AttachCluster(stub)
		}
		h := &handlers{deps: Deps{Service: svc, Logger: logger}}
		rr := httptest.NewRecorder()
		h.clusterInternalSnapshotIndex(rr, httptest.NewRequest(http.MethodGet, target, nil))
		return rr
	}
	newStub := func() *snapIndexInternalStub {
		return &snapIndexInternalStub{Noop: cluster.NewNoop("self", "", ""), ready: true}
	}
	path := cluster.PublicInternalSnapshotIndexPath
	t.Run("answers the owner's page", func(t *testing.T) {
		stub := newStub()
		stub.entries = []cluster.SnapshotIndexEntry{{Owner: "team-a", Name: "b", Node: "n1"}}
		rr := run(t, stub, path+"?owner=team-a&after=a&limit=3")
		var resp cluster.SnapshotIndexQueryResponse
		_ = json.Unmarshal(rr.Body.Bytes(), &resp)
		if rr.Code != http.StatusOK || !slices.Equal(resp.Entries, stub.entries) || stub.got != "team-a|false|a|3" {
			t.Fatalf("status %d resp %+v asked %q", rr.Code, resp, stub.got)
		}
	})
	t.Run("all owners, none held, limit capped", func(t *testing.T) {
		stub := newStub()
		rr := run(t, stub, path+"?all=1&limit=100000")
		want := fmt.Sprintf("|true||%d", clusterlist.MaxSnapshotIndexWindow)
		if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"entries":[]`) || stub.got != want {
			t.Fatalf("status %d body %s asked %q, want %q", rr.Code, rr.Body.String(), stub.got, want)
		}
	})
	t.Run("a bad limit is 400", func(t *testing.T) {
		for _, q := range []string{"", "?limit=0", "?limit=x"} {
			if rr := run(t, newStub(), path+q); rr.Code != http.StatusBadRequest {
				t.Fatalf("%q: status %d, want 400", q, rr.Code)
			}
		}
	})
	t.Run("catching up is 503", func(t *testing.T) {
		stub := newStub()
		stub.ready = false
		if rr := run(t, stub, path+"?limit=1"); rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("status %d, want 503", rr.Code)
		}
	})
	t.Run("read error is 500", func(t *testing.T) {
		stub := newStub()
		stub.err = errors.New("boom")
		if rr := run(t, stub, path+"?limit=1"); rr.Code != http.StatusInternalServerError {
			t.Fatalf("status %d, want 500", rr.Code)
		}
	})
	t.Run("no cluster is 503", func(t *testing.T) {
		if rr := run(t, nil, path+"?limit=1"); rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("status %d, want 503", rr.Code)
		}
	})
}
