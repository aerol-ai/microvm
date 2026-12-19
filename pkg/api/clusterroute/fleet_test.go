package clusterroute

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// fleet is an in-process cluster for routing tests. Its nodes share one
// placement table (the server tier) and forward to each other by calling the
// peer's handler, the way the reverse proxy does over mTLS: the outbound
// request is stamped by cluster.StampForward and the peer sees only headers,
// the body and the caller's re-authenticated identity, never the edge's
// context.
type fleet struct {
	t       testing.TB
	mu      sync.Mutex
	place   map[string]fleetPlacement  // sandbox id -> placement
	rows    map[string]map[string]bool // node -> sandbox ids it holds a local row for
	nodes   map[string]*fleetNode
	dead    map[string]bool // nodes gossip reports dead
	denied  map[string]bool // nodes an operator deleted (the deny set)
	lookups atomic.Int64    // control-plane reads made by every node's router
	// leaderReads counts the reads that asked for the leader's copy (also
	// counted in lookups).
	leaderReads atomic.Int64
	index       uint64 // the last "log index": every owner change takes the next one
	noLeader    bool   // leader reads fail (an election in progress)
}

type fleetPlacement struct {
	node     string
	ownerRef string
	orphaned bool
	epoch    uint64 // OwnerEpoch: the index of the last owner change
}

type fleetNode struct {
	*cluster.Noop
	f     *fleet
	id    string
	cache *cluster.OwnerCache
	svc   *service.Service
	st    *store.Store // the node's local rows, mirroring fleet.rows
	h     http.Handler
	// view, when set, replaces the shared table for this node: a lagging
	// placement view. Leader reads never use it.
	view map[string]fleetPlacement

	served   atomic.Int64 // local handler runs that found a row
	missed   atomic.Int64 // local handler runs that found no row (a 404)
	notHere  atomic.Int64 // "not here" answers this node gave
	forwards atomic.Int64 // forwards this node sent
	hinted   atomic.Int64 // forwards this node sent with a cache route hint
	// lookupHinted counts forwards sent with a lookup's route hint: ones
	// the edge can send again after a "not here".
	lookupHinted atomic.Int64
	// localAnswer, when set, is what this node's local handler writes for a
	// row it holds (the sandbox's own answer).
	localAnswer func(w http.ResponseWriter, r *http.Request)
	lastState   *auditlog.CallState // audit state of the last forward this node received
	sentEpochs  []string            // HeaderOwnerEpoch of each forward this node sent
	localEpoch  string              // HeaderOwnerEpoch the local handler last saw (must stay "")
}

// newFleet builds nodes with the given ids; withCache turns the owner cache
// on for every node, as SB_CLUSTER_OWNER_CACHE would on each worker/ingress.
func newFleet(t testing.TB, withCache bool, ids ...string) *fleet {
	t.Helper()
	return newFleetWithConfig(t, withCache, config.Config{}, ids...)
}

// newFleetWithConfig is newFleet with each node's service built from cfg
// (for example cluster mode with the owner cache flag, which turns on the
// owner's lease fast path).
func newFleetWithConfig(t testing.TB, withCache bool, cfg config.Config, ids ...string) *fleet {
	t.Helper()
	f := &fleet{
		t:      t,
		place:  map[string]fleetPlacement{},
		rows:   map[string]map[string]bool{},
		nodes:  map[string]*fleetNode{},
		dead:   map[string]bool{},
		denied: map[string]bool{},
	}
	for _, id := range ids {
		n := &fleetNode{Noop: cluster.NewNoop(id, "http://"+id, ""), f: f, id: id}
		if withCache {
			n.cache = cluster.NewOwnerCache(id, 0, 0, f.member)
		}
		st, err := store.Open(filepath.Join(t.TempDir(), id+".db"))
		if err != nil {
			t.Fatalf("store.Open(%s): %v", id, err)
		}
		t.Cleanup(func() { _ = st.Close() })
		n.st = st
		n.svc = service.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), st, nil, nil, nil, nil, nil, nil)
		n.svc.AttachCluster(n)
		mux := http.NewServeMux()
		mux.Handle("/x/{id}", Wrap(n.svc, Options{WriteError: writeErr}, http.HandlerFunc(n.serveLocal)))
		// /d/ is a sandbox delete route (Options.Destroy), as v1 and the
		// facades wrap theirs.
		mux.Handle("/d/{id}", Wrap(n.svc, Options{WriteError: writeErr, Destroy: true}, http.HandlerFunc(n.serveLocal)))
		n.h = mux
		f.nodes[id] = n
	}
	return f
}

// placeOn records sandbox id on node (with a local row there) for tenant.
func (f *fleet) placeOn(id, node, ownerRef string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.index++
	f.place[id] = fleetPlacement{node: node, ownerRef: ownerRef, epoch: f.index}
	f.holdLocked(node, id)
}

func (f *fleet) holdLocked(node, id string) {
	if f.rows[node] == nil {
		f.rows[node] = map[string]bool{}
	}
	if f.rows[node][id] {
		return
	}
	f.rows[node][id] = true
	if n := f.nodes[node]; n != nil && n.st != nil {
		now := time.Now().UTC()
		if err := n.st.Create(context.Background(), &models.Sandbox{
			ID: id, Image: "alpine:3.20", Status: models.SandboxStatusStarted,
			CPU: 1, MemoryMB: 256, DiskGB: 1, OSUser: "root",
			CreatedAt: now, UpdatedAt: now, LastActiveAt: now,
		}); err != nil {
			f.t.Fatalf("create row %s on %s: %v", id, node, err)
		}
	}
}

// destroy deletes sandbox id the way its owner does on a DELETE: the
// placement goes, and so does the owner's local row. Its lease reading, if
// any, still names it until the next read.
func (f *fleet) destroy(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.place[id]
	delete(f.place, id)
	if !ok {
		return
	}
	delete(f.rows[p.node], id)
	if n := f.nodes[p.node]; n != nil && n.st != nil {
		if err := n.st.Delete(context.Background(), id); err != nil {
			f.t.Fatalf("delete row %s on %s: %v", id, p.node, err)
		}
	}
}

// lag gives node a placement view frozen at the shared table's state now:
// a follower that has not applied anything since.
func (f *fleet) lag(node string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	view := make(map[string]fleetPlacement, len(f.place))
	for id, p := range f.place {
		view[id] = p
	}
	f.nodes[node].view = view
}

// move reassigns id to node; the old owner keeps its local row, the way a
// cut-off or slow old owner does until reconcile stops its copy.
func (f *fleet) move(id, node string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.place[id]
	f.index++
	p.node, p.epoch = node, f.index
	f.place[id] = p
	f.holdLocked(node, id)
}

func (f *fleet) remove(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.place, id)
}

func (f *fleet) orphan(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.place[id]
	f.index++
	p.node, p.orphaned, p.epoch = "", true, f.index
	f.place[id] = p
}

func (f *fleet) markDead(node string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dead[node] = true
}

func (f *fleet) member(node string) (cluster.Member, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.nodes[node]; !ok {
		return cluster.Member{}, false
	}
	return cluster.Member{NodeID: node, Alive: !f.dead[node], APIURL: "http://" + node, InternalURL: "https://" + node + ":7002"}, true
}

func (n *fleetNode) lookup(id string) (fleetPlacement, bool) {
	n.f.lookups.Add(1)
	n.f.mu.Lock()
	defer n.f.mu.Unlock()
	if n.view != nil {
		p, ok := n.view[id]
		return p, ok
	}
	p, ok := n.f.place[id]
	return p, ok
}

func (n *fleetNode) OwnerOf(id string) (cluster.OwnerInfo, error) {
	p, ok := n.lookup(id)
	switch {
	case !ok:
		return cluster.OwnerInfo{}, cluster.ErrUnknownSandbox
	case p.orphaned:
		return cluster.OwnerInfo{}, cluster.ErrOrphaned
	}
	return n.ownerInfo(p), nil
}

func (n *fleetNode) PlacementOf(id string) (cluster.Placement, bool) {
	p, ok := n.lookup(id)
	if !ok {
		return cluster.Placement{}, false
	}
	return cluster.Placement{SandboxID: id, OwnerNodeID: p.node, OwnerRef: p.ownerRef}, true
}

func (n *fleetNode) OwnerOfName(string, string) (string, cluster.OwnerInfo, error) {
	n.f.lookups.Add(1)
	return "", cluster.OwnerInfo{}, cluster.ErrUnknownSandbox
}

// LeaderOwnerOf reads the shared table (the leader's copy), never the node's
// lagging view.
func (n *fleetNode) LeaderOwnerOf(_ context.Context, id string) (cluster.Placement, cluster.OwnerInfo, error) {
	n.f.lookups.Add(1)
	n.f.leaderReads.Add(1)
	n.f.mu.Lock()
	p, ok := n.f.place[id]
	down := n.f.noLeader
	n.f.mu.Unlock()
	if down {
		return cluster.Placement{}, cluster.OwnerInfo{}, errFleet
	}
	if !ok {
		return cluster.Placement{}, cluster.OwnerInfo{}, cluster.ErrUnknownSandbox
	}
	placement := cluster.Placement{SandboxID: id, OwnerNodeID: p.node, OwnerRef: p.ownerRef, OwnerEpoch: p.epoch}
	if p.orphaned {
		return placement, cluster.OwnerInfo{}, cluster.ErrOrphaned
	}
	return placement, n.ownerInfo(p), nil
}

func (n *fleetNode) LeaderOwnerOfName(context.Context, string, string) (string, cluster.OwnerInfo, error) {
	n.f.lookups.Add(1)
	n.f.leaderReads.Add(1)
	return "", cluster.OwnerInfo{}, cluster.ErrUnknownSandbox
}

func (n *fleetNode) ownerInfo(p fleetPlacement) cluster.OwnerInfo {
	return cluster.OwnerInfo{NodeID: p.node, APIURL: "http://" + p.node, InternalURL: "https://" + p.node + ":7002", IsSelf: p.node == n.id, Epoch: p.epoch}
}

// errFleet is a failed leader read: no server is the leader right now.
var errFleet = errors.New("fleet: no leader")

func (n *fleetNode) OwnerCache() *cluster.OwnerCache { return n.cache }

func (n *fleetNode) ForwardHTTP(target cluster.Endpoint, w http.ResponseWriter, r *http.Request) {
	n.forwards.Add(1)
	peer, ok := n.f.nodes[target.NodeID]
	if !ok {
		http.Error(w, "no such node", http.StatusBadGateway)
		return
	}
	access, _ := controlplane.AccessFromContext(r.Context())
	out := r.Clone(r.Context())
	cluster.StampForward(out, access)
	if hint := out.Header.Get(cluster.HeaderRouteHint); strings.HasPrefix(hint, "lookup-") {
		n.lookupHinted.Add(1)
	} else if hint != "" {
		n.hinted.Add(1)
	}
	n.f.mu.Lock()
	n.sentEpochs = append(n.sentEpochs, out.Header.Get(cluster.HeaderOwnerEpoch))
	n.f.mu.Unlock()
	// What arrives at the peer: a fresh request context carrying only the
	// re-authenticated caller and the peer's own audit state.
	ctx := context.Background()
	if _, ok := controlplane.AccessFromContext(r.Context()); ok {
		ctx = controlplane.ContextWithAccess(ctx, access)
	}
	ctx, st := auditlog.ContextWithCallState(ctx)
	peer.lastState = st
	in := out.WithContext(ctx)
	ow := &observeWriter{ResponseWriter: w}
	peer.h.ServeHTTP(ow, in)
	if ow.notHere {
		peer.notHere.Add(1)
	}
}

func (n *fleetNode) serveLocal(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	n.f.mu.Lock()
	held := n.f.rows[n.id][id]
	n.f.mu.Unlock()
	if !held {
		n.missed.Add(1)
		http.Error(w, "sandbox not found", http.StatusNotFound)
		return
	}
	n.served.Add(1)
	n.f.mu.Lock()
	n.localEpoch = r.Header.Get(cluster.HeaderOwnerEpoch)
	n.f.mu.Unlock()
	if n.localAnswer != nil {
		n.localAnswer(w, r)
		return
	}
	body, _ := io.ReadAll(r.Body)
	w.Header().Set("X-Served-By", n.id)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// call sends one client request to node and returns the response.
func (f *fleet) call(node, method, id, body, tenant string) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.callPath(node, method, "/x/"+id, body, tenant)
}

// deleteCall sends a client's sandbox DELETE (the Destroy route) to node.
func (f *fleet) deleteCall(node, id, tenant string) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.callPath(node, http.MethodDelete, "/d/"+id, "", tenant)
}

func (f *fleet) callPath(node, method, path, body, tenant string) *httptest.ResponseRecorder {
	f.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, path, rd)
	ctx, _ := auditlog.ContextWithCallState(r.Context())
	if tenant != "" {
		ctx = controlplane.ContextWithAccess(ctx, controlplane.Access{Identity: controlplane.Identity{ExternalID: "u-" + tenant, OwnerRef: tenant}})
	}
	r = r.WithContext(ctx)
	rr := httptest.NewRecorder()
	f.nodes[node].h.ServeHTTP(rr, r)
	return rr
}

// counters is a snapshot of every node's routing counters.
type counters struct {
	lookups, leaderReads                                    int64
	served, missed, notHere, forwards, hinted, lookupHinted map[string]int64
}

func newCounters() counters {
	return counters{
		served: map[string]int64{}, missed: map[string]int64{}, notHere: map[string]int64{},
		forwards: map[string]int64{}, hinted: map[string]int64{}, lookupHinted: map[string]int64{},
	}
}

func (f *fleet) snapshot() counters {
	c := newCounters()
	c.lookups, c.leaderReads = f.lookups.Load(), f.leaderReads.Load()
	for id, n := range f.nodes {
		c.served[id] = n.served.Load()
		c.missed[id] = n.missed.Load()
		c.notHere[id] = n.notHere.Load()
		c.forwards[id] = n.forwards.Load()
		c.hinted[id] = n.hinted.Load()
		c.lookupHinted[id] = n.lookupHinted.Load()
	}
	return c
}

// since is c minus an earlier snapshot.
func (c counters) since(prev counters) counters {
	d := newCounters()
	d.lookups, d.leaderReads = c.lookups-prev.lookups, c.leaderReads-prev.leaderReads
	for id := range c.served {
		d.served[id] = c.served[id] - prev.served[id]
		d.missed[id] = c.missed[id] - prev.missed[id]
		d.notHere[id] = c.notHere[id] - prev.notHere[id]
		d.forwards[id] = c.forwards[id] - prev.forwards[id]
		d.hinted[id] = c.hinted[id] - prev.hinted[id]
		d.lookupHinted[id] = c.lookupHinted[id] - prev.lookupHinted[id]
	}
	return d
}

// observeWriter notes a peer's "not here" as it passes through.
type observeWriter struct {
	http.ResponseWriter
	notHere bool
}

func (o *observeWriter) WriteHeader(code int) {
	if code == http.StatusMisdirectedRequest && o.Header().Get(cluster.HeaderNotOwner) != "" {
		o.notHere = true
	}
	o.ResponseWriter.WriteHeader(code)
}
