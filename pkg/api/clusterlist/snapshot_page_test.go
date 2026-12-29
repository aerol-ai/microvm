package clusterlist

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/models"
)

// simRow is one snapshot in a fake node's store.
type simRow struct{ owner, name string }

// snapshotPeer is a fake node that answers /v1/snapshots from its own rows,
// paged the way the store pages them: the caller's rows, name >
// starting_after, in name order, at most limit, has_more past them.
type snapshotPeer struct {
	srv    *httptest.Server
	member cluster.Member
	mu     sync.Mutex
	asked  []*http.Request
}

// callerOwner reads the fake credential: "Bearer owner:<x>" is tenant x;
// anything else is the fleet token, which sees every owner.
func callerOwner(auth string) (string, bool) {
	owner, ok := strings.CutPrefix(auth, "Bearer owner:")
	return owner, ok
}

// simPage is a store page for a caller. Each row's Image names its owner,
// name and node, so a test can tell same-named rows apart.
func simPage(node string, rows []simRow, auth, after string, limit, rowCap int) ([]*models.SandboxSnapshot, bool) {
	owner, scoped := callerOwner(auth)
	var mine []simRow
	for _, r := range rows {
		if (!scoped || r.owner == owner) && r.name > after {
			mine = append(mine, r)
		}
	}
	sort.Slice(mine, func(i, j int) bool {
		if mine[i].name != mine[j].name {
			return mine[i].name < mine[j].name
		}
		return mine[i].owner < mine[j].owner
	})
	if rowCap > 0 && limit > rowCap {
		limit = rowCap
	}
	more := len(mine) > limit
	if more {
		mine = mine[:limit]
	}
	out := make([]*models.SandboxSnapshot, 0, len(mine))
	for _, r := range mine {
		out = append(out, &models.SandboxSnapshot{Name: r.name, Image: r.owner + "/" + r.name + "@" + node})
	}
	return out, more
}

func newSimPeer(t *testing.T, id string, rows []simRow, status, rowCap int) *snapshotPeer {
	t.Helper()
	p := &snapshotPeer{}
	p.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.asked = append(p.asked, r.Clone(context.Background()))
		p.mu.Unlock()
		if status != http.StatusOK {
			http.Error(w, "boom", status)
			return
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		page, more := simPage(id, rows, r.Header.Get("Authorization"), r.URL.Query().Get("starting_after"), limit, rowCap)
		_ = json.NewEncoder(w).Encode(snapshotPeerPage{Snapshots: page, HasMore: more})
	}))
	t.Cleanup(p.srv.Close)
	p.member = cluster.Member{NodeID: id, Alive: true, Role: config.NodeRoleWorker, InternalURL: p.srv.URL}
	return p
}

// newSnapshotPeer is a node holding owner-less snapshots of these names.
func newSnapshotPeer(t *testing.T, id string, names []string, status int) *snapshotPeer {
	t.Helper()
	rows := make([]simRow, 0, len(names))
	for _, n := range names {
		rows = append(rows, simRow{name: n})
	}
	return newSimPeer(t, id, rows, status, 0)
}

func (p *snapshotPeer) askedCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.asked)
}

// snapshotTransport dials each fake peer with its own TLS client.
func snapshotTransport(peers ...*snapshotPeer) Transport {
	byID := map[string]*http.Client{}
	for _, p := range peers {
		byID[p.member.NodeID] = p.srv.Client()
	}
	return Transport{
		InternalClient: http.DefaultClient,
		PeerClient:     func(id string) *http.Client { return byID[id] },
	}
}

func members(peers ...*snapshotPeer) []cluster.Member {
	out := make([]cluster.Member, 0, len(peers))
	for _, p := range peers {
		out = append(out, p.member)
	}
	return out
}

func snapshotNames(rows []*models.SandboxSnapshot) []string {
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.Name)
	}
	return out
}

func snapshotImages(rows []*models.SandboxSnapshot) []string {
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.Image)
	}
	return out
}

// simCluster is a fake cluster: this node ("self"), peer nodes, and the
// snapshot-home index (owner, name) → node that the FSM would hold.
type simCluster struct {
	t     *testing.T
	self  []simRow
	rows  map[string][]simRow
	peers map[string]*snapshotPeer
	index map[simRow]string
}

// newSimCluster indexes every row on its node; index entries can be added,
// dropped or changed afterwards to model a stale index.
func newSimCluster(t *testing.T, self []simRow, nodes map[string][]simRow, rowCap map[string]int) *simCluster {
	s := &simCluster{t: t, self: self, rows: nodes, peers: map[string]*snapshotPeer{}, index: map[simRow]string{}}
	for _, r := range self {
		s.index[r] = "self"
	}
	for id, rows := range nodes {
		s.peers[id] = newSimPeer(t, id, rows, http.StatusOK, rowCap[id])
		for _, r := range rows {
			s.index[r] = id
		}
	}
	return s
}

// indexPage reads the index the way placementFSM.snapshotIndexPage does.
func (s *simCluster) indexPage(owner string, all bool, after string, limit int) []cluster.SnapshotIndexEntry {
	var out []cluster.SnapshotIndexEntry
	for r, node := range s.index {
		if (all || r.owner == owner) && r.name > after {
			out = append(out, cluster.SnapshotIndexEntry{Owner: r.owner, Name: r.name, Node: node})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Owner < out[j].Owner
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (s *simCluster) transport() Transport {
	peers := make([]*snapshotPeer, 0, len(s.peers))
	for _, p := range s.peers {
		peers = append(peers, p)
	}
	return snapshotTransport(peers...)
}

type simWalk struct {
	images   []string
	pages    int
	maxAsked int
	windows  []int // every index read's window, in order
	partial  bool
}

// page lists one page the way the v1 handler does (ListSnapshotPage), for a
// caller ("" is the fleet token), recording each index read and how many
// peers each round asks.
func (s *simCluster) page(caller, after string, limit int, w *simWalk) SnapshotPage {
	scoped := caller != ""
	auth := "Bearer fleet"
	if scoped {
		auth = "Bearer owner:" + caller
	}
	local, localMore := simPage("self", s.self, auth, after, limit+1, 0)
	if len(local) > limit {
		local = local[:limit]
	}
	return ListSnapshotPage(context.Background(), local, SnapshotListOptions{
		SnapshotPageOptions: SnapshotPageOptions{
			Path: "/v1/snapshots", After: after, Limit: limit, LocalHasMore: localMore, Scoped: scoped,
			AuthHeader: auth, Transport: s.transport(), SelfNodeID: "self",
		},
		Index: func(_ context.Context, after string, window int) ([]cluster.SnapshotIndexEntry, bool, error) {
			w.windows = append(w.windows, window)
			return s.indexPage(caller, !scoped, after, window), true, nil
		},
		Peers: func(nodes []string) ([]cluster.Member, []string) {
			var peers []cluster.Member
			for _, id := range nodes {
				if p, ok := s.peers[id]; ok {
					peers = append(peers, p.member)
				}
			}
			w.maxAsked = max(w.maxAsked, len(peers))
			return peers, nil
		},
	})
}

// walk pages through the caller's snapshots, following has_more with the
// last name as the cursor.
func (s *simCluster) walk(caller string, limit int) simWalk {
	s.t.Helper()
	var w simWalk
	after := ""
	for {
		if w.pages > 200 {
			s.t.Fatalf("caller %q limit %d: the walk does not end (%v)", caller, limit, w.images)
		}
		w.pages++
		page := s.page(caller, after, limit, &w)
		w.partial = w.partial || page.Coverage.Partial
		if len(page.Snapshots) > limit {
			s.t.Fatalf("caller %q limit %d: page of %d", caller, limit, len(page.Snapshots))
		}
		w.images = append(w.images, snapshotImages(page.Snapshots)...)
		if !page.HasMore {
			return w
		}
		if len(page.Snapshots) == 0 {
			s.t.Fatalf("caller %q limit %d: has_more on an empty page", caller, limit)
		}
		after = page.Snapshots[len(page.Snapshots)-1].Name
	}
}

// want lists every row the caller should see, in page order: by name, then
// node, then owner. A tenant sees one row per name, the index's node's.
func (s *simCluster) want(caller string) []string {
	type located struct {
		simRow
		node string
	}
	var all []located
	add := func(node string, rows []simRow) {
		for _, r := range rows {
			if caller == "" || r.owner == caller {
				all = append(all, located{r, node})
			}
		}
	}
	add("self", s.self)
	for id, rows := range s.rows {
		add(id, rows)
	}
	sort.Slice(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if a.name != b.name {
			return a.name < b.name
		}
		if a.node != b.node {
			return a.node < b.node
		}
		return a.owner < b.owner
	})
	out := make([]string, 0, len(all))
	for i, r := range all {
		if caller != "" && i > 0 && all[i-1].name == r.name {
			continue
		}
		if caller != "" {
			if home, ok := s.index[r.simRow]; ok {
				r.node = home
			}
		}
		out = append(out, r.owner+"/"+r.name+"@"+r.node)
	}
	return out
}

// checkWalkShape checks a walk is in name order with no row twice.
func checkWalkShape(t *testing.T, label string, images []string) {
	t.Helper()
	seen := map[string]bool{}
	last := ""
	for _, img := range images {
		if seen[img] {
			t.Fatalf("%s: %s listed twice in %v", label, img, images)
		}
		seen[img] = true
		name := strings.SplitN(strings.SplitN(img, "/", 2)[1], "@", 2)[0]
		if name < last {
			t.Fatalf("%s: out of name order at %s in %v", label, img, images)
		}
		last = name
	}
}

func spreadCluster(t *testing.T, rowCap map[string]int) *simCluster {
	return newSimCluster(t,
		[]simRow{{"team-a", "a"}, {"team-b", "web"}, {"team-a", "k"}},
		map[string][]simRow{
			"n1": {{"team-a", "b"}, {"team-a", "web"}, {"team-c", "web"}, {"team-b", "e"}, {"team-a", "m"}},
			"n2": {{"team-a", "c"}, {"team-d", "web"}, {"team-b", "a"}, {"team-a", "z"}},
			"n3": {{"team-c", "f"}, {"team-c", "g"}},
		}, rowCap)
}

// Walking the pages with the name cursor lists every snapshot once, in name
// order, for every page size: a tenant's own, and the fleet token's, where
// four owners share the name "web" across three nodes. The fleet walk is
// whole once a page can hold every row of one name; below that the name
// cursor skips the rest of a name, as one node's store already does, but
// never repeats or reorders a row.
func TestMergeSnapshotPageWalksTheWholeCluster(t *testing.T) {
	s := spreadCluster(t, nil)
	for _, caller := range []string{"team-a", "team-b", "team-c", ""} {
		want := s.want(caller)
		for limit := 1; limit <= len(want)+1; limit++ {
			w := s.walk(caller, limit)
			label := fmt.Sprintf("caller %q limit %d", caller, limit)
			checkWalkShape(t, label, w.images)
			if w.partial {
				t.Fatalf("%s: marked partial", label)
			}
			if w.maxAsked > limit+1 {
				t.Fatalf("%s: a page asked %d nodes", label, w.maxAsked)
			}
			if (caller != "" || limit >= 4) && !slices.Equal(w.images, want) {
				t.Fatalf("%s: walked %v, want %v", label, w.images, want)
			}
		}
	}
}

// A page asks only the nodes that hold its snapshots, so its cost follows
// the page size, not the fleet: 40 nodes, each holding one of the tenant's
// snapshots and two of other owners', and a page of 5 asks at most 6 (the
// page's entries and the boundary's).
func TestMergeSnapshotPageAsksOnlyThePagesNodes(t *testing.T) {
	nodes := map[string][]simRow{}
	for i := range 40 {
		id := fmt.Sprintf("n%02d", i)
		nodes[id] = []simRow{
			{"team-a", fmt.Sprintf("snap-%02d", i)},
			{"team-b", fmt.Sprintf("snap-%02d", i)},
			{"team-c", fmt.Sprintf("other-%02d", i)},
		}
	}
	s := newSimCluster(t, nil, nodes, nil)
	asked := func() int {
		total := 0
		for _, p := range s.peers {
			total += p.askedCount()
		}
		return total
	}
	// The tenant's walk asks each node about once, for the one snapshot it
	// holds; the fleet's about once per index entry (three per node). Each
	// page also asks its boundary's node again. Asking every holder on
	// every page would be 40 per page.
	for _, tc := range []struct {
		caller   string
		maxAsked int
	}{{"team-a", 40}, {"", 3 * 40}} {
		before := asked()
		want := s.want(tc.caller)
		w := s.walk(tc.caller, 5)
		if !slices.Equal(w.images, want) {
			t.Fatalf("caller %q: walked %v, want %v", tc.caller, w.images, want)
		}
		if w.maxAsked > 6 {
			t.Fatalf("caller %q: a page asked %d nodes", tc.caller, w.maxAsked)
		}
		if n := asked() - before; n > tc.maxAsked+w.pages {
			t.Fatalf("caller %q: %d peer reads over %d pages, want at most %d", tc.caller, n, w.pages, tc.maxAsked+w.pages)
		}
	}
}

// The index is best-effort, and the walk stays whole and ends when it is
// wrong: a snapshot that moved leaves a stale row on its old node (the
// tenant sees the row of the node the index names), an entry whose snapshot
// is gone adds no row, and an unindexed snapshot shows at most once.
func TestMergeSnapshotPageStaleIndex(t *testing.T) {
	s := newSimCluster(t,
		[]simRow{{"team-a", "a"}},
		map[string][]simRow{
			"n1": {{"team-a", "b"}, {"team-a", "moved"}, {"team-a", "unindexed"}},
			"n2": {{"team-a", "c"}, {"team-a", "moved"}},
		}, nil)
	s.index[simRow{"team-a", "moved"}] = "n2"
	s.index[simRow{"team-a", "ghost"}] = "n1"
	delete(s.index, simRow{"team-a", "unindexed"})
	for limit := 1; limit <= 7; limit++ {
		w := s.walk("team-a", limit)
		label := fmt.Sprintf("limit %d", limit)
		checkWalkShape(t, label, w.images)
		var indexed []string
		for _, img := range w.images {
			if !strings.Contains(img, "/unindexed@") {
				indexed = append(indexed, img)
			}
		}
		if want := []string{"team-a/a@self", "team-a/b@n1", "team-a/c@n2", "team-a/moved@n2"}; !slices.Equal(indexed, want) {
			t.Fatalf("%s: walked %v, want %v (and the unindexed row at most once)", label, w.images, want)
		}
	}
}

// Stale entries just before a name several owners share must not make the
// fleet token's walk skip part of that name (#1498 review): the page reads
// a wider window instead of falling back to the rows it has. And a window
// that is all stale reads a wider one instead of ending the walk.
func TestListSnapshotPageWidensPastStaleEntries(t *testing.T) {
	s := newSimCluster(t, nil, map[string][]simRow{
		"n2": {{"o1", "b"}},
		"n3": {{"o2", "b"}},
		"n4": {{"o3", "b"}, {"o1", "c"}},
	}, nil)
	s.index[simRow{"o1", "a"}] = "n2"
	s.index[simRow{"o2", "a"}] = "n2"
	want := s.want("")
	for limit := 3; limit <= 6; limit++ {
		w := s.walk("", limit)
		if !slices.Equal(w.images, want) || w.partial {
			t.Fatalf("fleet limit %d: walked %v partial=%v, want %v", limit, w.images, w.partial, want)
		}
	}
	// limit 3: the first window (4 entries: a, a, b, b) is stale before b,
	// so the page reads 16.
	var w simWalk
	if page := s.page("", "", 3, &w); !slices.Equal(snapshotImages(page.Snapshots), []string{"o1/b@n2", "o2/b@n3", "o3/b@n4"}) || !slices.Equal(w.windows, []int{4, 16}) {
		t.Fatalf("page = %v windows %v", snapshotImages(page.Snapshots), w.windows)
	}

	// A tenant whose first window is all stale: ghost and m are gone.
	s = newSimCluster(t, []simRow{{"team-a", "z"}}, nil, nil)
	s.index[simRow{"team-a", "ghost"}] = "n1"
	s.index[simRow{"team-a", "m"}] = "n2"
	s.peers["n1"] = newSimPeer(t, "n1", nil, http.StatusOK, 0)
	s.peers["n2"] = newSimPeer(t, "n2", nil, http.StatusOK, 0)
	w = simWalk{}
	page := s.page("team-a", "", 1, &w)
	if got := snapshotImages(page.Snapshots); !slices.Equal(got, []string{"team-a/z@self"}) || page.HasMore || page.Coverage.Partial || !slices.Equal(w.windows, []int{2, 8}) {
		t.Fatalf("page = %v more=%v cov=%+v windows %v", got, page.HasMore, page.Coverage, w.windows)
	}
}

// The whole-cluster walk, with stale entries (snapshots that are gone)
// named just before "web", which four owners share: every caller's walk is
// still whole, for every page size, as on an index that is right.
func TestListSnapshotPageWalksPastStaleEntries(t *testing.T) {
	s := spreadCluster(t, nil)
	for _, r := range []simRow{{"team-a", "w0"}, {"team-b", "w0"}, {"team-c", "w1"}, {"team-d", "w2"}, {"team-a", "w3"}} {
		s.index[r] = "n" + strconv.Itoa(1+len(r.owner)%3)
	}
	for _, caller := range []string{"team-a", "team-b", "team-c", "team-d", ""} {
		want := s.want(caller)
		for limit := 1; limit <= len(want)+3; limit++ {
			w := s.walk(caller, limit)
			label := fmt.Sprintf("caller %q limit %d", caller, limit)
			checkWalkShape(t, label, w.images)
			if (caller != "" || limit >= 4) && !slices.Equal(w.images, want) {
				t.Fatalf("%s: walked %v, want %v", label, w.images, want)
			}
		}
	}
}

// Widening stops after two reads, four times wider each. A window still
// all stale then gives an empty page, partial, with no has_more: the caller
// is told, and is never handed has_more with no cursor.
func TestListSnapshotPageWideningIsBounded(t *testing.T) {
	s := newSimCluster(t, []simRow{{"team-a", "zz"}}, nil, nil)
	s.peers["n1"] = newSimPeer(t, "n1", nil, http.StatusOK, 0)
	for i := range MaxPageLimit + 100 {
		s.index[simRow{"team-a", fmt.Sprintf("ghost-%03d", i)}] = "n1"
	}
	var w simWalk
	page := s.page("team-a", "", 1, &w)
	if len(page.Snapshots) != 0 || page.HasMore || !page.Coverage.Partial || !slices.Equal(w.windows, []int{2, 8, 32}) {
		t.Fatalf("page = %v more=%v cov=%+v windows %v", snapshotNames(page.Snapshots), page.HasMore, page.Coverage, w.windows)
	}
	// The widest window is capped.
	w = simWalk{}
	s.page("team-a", "", MaxPageLimit, &w)
	if !slices.Equal(w.windows, []int{MaxPageLimit + 1, MaxSnapshotIndexWindow}) {
		t.Fatalf("windows %v", w.windows)
	}
}

// No wider window is read when it cannot help: a fleet window that is all
// one name (more owners share it than the window holds) falls back to that
// name's rows at once, and a missing node makes the page partial at once.
func TestListSnapshotPageDoesNotWidenInVain(t *testing.T) {
	s := newSimCluster(t, nil, map[string][]simRow{"n1": {{"x", "web"}, {"y", "web"}, {"z", "web"}}}, nil)
	var w simWalk
	page := s.page("", "", 2, &w)
	if got := snapshotImages(page.Snapshots); !slices.Equal(got, []string{"x/web@n1", "y/web@n1"}) || !page.HasMore || !slices.Equal(w.windows, []int{3}) {
		t.Fatalf("one-name page = %v more=%v windows %v", got, page.HasMore, w.windows)
	}

	s = newSimCluster(t, []simRow{{"team-a", "z"}}, nil, nil)
	s.index[simRow{"team-a", "ghost"}] = "gone"
	s.index[simRow{"team-a", "m"}] = "gone"
	windows := 0
	page = ListSnapshotPage(context.Background(), []*models.SandboxSnapshot{{Name: "z"}}, SnapshotListOptions{
		SnapshotPageOptions: SnapshotPageOptions{Limit: 1, Scoped: true, SelfNodeID: "self"},
		Index: func(_ context.Context, after string, window int) ([]cluster.SnapshotIndexEntry, bool, error) {
			windows++
			return s.indexPage("team-a", false, after, window), true, nil
		},
		Peers: func(nodes []string) ([]cluster.Member, []string) { return nil, nodes },
	})
	if windows != 1 || !page.Coverage.Partial || !slices.Equal(page.Coverage.Missing, []string{"gone"}) {
		t.Fatalf("missing node: windows %d cov %+v", windows, page.Coverage)
	}

	// A node that fails: its entries are not stale, just unread.
	bad := newSimPeer(t, "n1", nil, http.StatusInternalServerError, 0)
	s.peers = map[string]*snapshotPeer{"n1": bad}
	s.index[simRow{"team-a", "ghost"}] = "n1"
	s.index[simRow{"team-a", "m"}] = "n1"
	w = simWalk{}
	page = s.page("team-a", "", 1, &w)
	if !slices.Equal(w.windows, []int{2}) || !page.Coverage.Partial {
		t.Fatalf("failed node: windows %v cov %+v", w.windows, page.Coverage)
	}
}

// A page that read a wider window is ready only if every read was: a
// first read from a replica still catching up keeps the page marked.
func TestListSnapshotPageReadyAcrossWindows(t *testing.T) {
	s := newSimCluster(t, []simRow{{"team-a", "z"}}, nil, nil)
	s.peers["n1"] = newSimPeer(t, "n1", nil, http.StatusOK, 0)
	s.index[simRow{"team-a", "ghost"}] = "n1"
	s.index[simRow{"team-a", "m"}] = "n1"
	reads := 0
	page := ListSnapshotPage(context.Background(), []*models.SandboxSnapshot{{Name: "z"}}, SnapshotListOptions{
		SnapshotPageOptions: SnapshotPageOptions{Path: "/v1/snapshots", Limit: 1, Scoped: true, SelfNodeID: "self", Transport: s.transport()},
		Index: func(_ context.Context, after string, window int) ([]cluster.SnapshotIndexEntry, bool, error) {
			reads++
			return s.indexPage("team-a", false, after, window), reads > 1, nil
		},
		Peers: func(nodes []string) ([]cluster.Member, []string) {
			return []cluster.Member{s.peers["n1"].member}, nil
		},
	})
	if reads != 2 || page.Coverage.PlacementViewReady || !slices.Equal(snapshotNames(page.Snapshots), []string{"z"}) {
		t.Fatalf("reads %d page %v cov %+v", reads, snapshotNames(page.Snapshots), page.Coverage)
	}
}

// An index read that fails, or may be short, leaves the page to this node's
// rows and the nodes it knows of, marked not ready.
func TestListSnapshotPageIndexNotReady(t *testing.T) {
	var warned []string
	for _, tc := range []struct {
		name string
		err  error
	}{{"error", errors.New("no server answered")}, {"catching up", nil}} {
		page := ListSnapshotPage(context.Background(), []*models.SandboxSnapshot{{Name: "a"}}, SnapshotListOptions{
			SnapshotPageOptions: SnapshotPageOptions{Limit: 5, Scoped: true, SelfNodeID: "self",
				Warn: func(msg, _ string, _ error) { warned = append(warned, msg) }},
			Index: func(context.Context, string, int) ([]cluster.SnapshotIndexEntry, bool, error) {
				return nil, false, tc.err
			},
			Peers: func([]string) ([]cluster.Member, []string) { return nil, nil },
		})
		if !slices.Equal(snapshotNames(page.Snapshots), []string{"a"}) || page.Coverage.PlacementViewReady {
			t.Fatalf("%s: page %v cov %+v", tc.name, snapshotNames(page.Snapshots), page.Coverage)
		}
	}
	if len(warned) != 1 {
		t.Fatalf("warned %v, want the error once", warned)
	}
}

// A row at or before the cursor is not this page's: a peer that sent one is
// read as if it had not.
func TestMergeSnapshotPageDropsRowsBeforeTheCursor(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(snapshotPeerPage{HasMore: true, Snapshots: []*models.SandboxSnapshot{{Name: "a"}, {Name: "m"}, nil, {Name: "p"}}})
	}))
	defer srv.Close()
	m := cluster.Member{NodeID: "n1", Alive: true, InternalURL: srv.URL}
	page := MergeSnapshotPage(context.Background(), []cluster.Member{m}, nil, SnapshotPageOptions{
		Path: "/v1/snapshots", After: "m", Limit: 5, Scoped: true, SelfNodeID: "self",
		Transport: Transport{InternalClient: http.DefaultClient, PeerClient: func(string) *http.Client { return srv.Client() }},
	})
	if got := snapshotNames(page.Snapshots); !slices.Equal(got, []string{"p"}) || !page.HasMore {
		t.Fatalf("page = %v more=%v", got, page.HasMore)
	}
}

// A node that answers fewer rows than it was asked for, with has_more, is
// read only up to its last row: the page stops there, and the walk is still
// whole. (A tenant's names are unique; the fleet token waits on that last
// name too, see TestMergeSnapshotPageFleetWaitsOnAFrontierName.)
func TestMergeSnapshotPageShortPeerAnswer(t *testing.T) {
	s := spreadCluster(t, map[string]int{"n1": 1, "n2": 1})
	for _, caller := range []string{"team-a", "team-b"} {
		want := s.want(caller)
		for limit := 1; limit <= len(want)+1; limit++ {
			if w := s.walk(caller, limit); !slices.Equal(w.images, want) {
				t.Fatalf("caller %q limit %d: walked %v, want %v", caller, limit, w.images, want)
			}
		}
	}
}

// For the fleet token, a node that stopped at a name may hold more rows of
// it, so that name waits for the next page.
func TestMergeSnapshotPageFleetWaitsOnAFrontierName(t *testing.T) {
	n1 := newSimPeer(t, "n1", []simRow{{"x", "a"}, {"x", "web"}, {"y", "web"}}, http.StatusOK, 2)
	plan := SnapshotPlan{Limits: map[string]int{"n1": 3}, Homes: map[string]string{}}
	page := MergeSnapshotPage(context.Background(), members(n1), nil, SnapshotPageOptions{
		Path: "/v1/snapshots", Limit: 5, Plan: plan, Transport: snapshotTransport(n1), SelfNodeID: "self",
	})
	if got := snapshotImages(page.Snapshots); !slices.Equal(got, []string{"x/a@n1"}) || !page.HasMore {
		t.Fatalf("page = %v more=%v, want [x/a@n1] more", got, page.HasMore)
	}
	page = MergeSnapshotPage(context.Background(), members(n1), nil, SnapshotPageOptions{
		Path: "/v1/snapshots", After: "a", Limit: 5, Plan: plan, Transport: snapshotTransport(n1), SelfNodeID: "self",
	})
	if got := snapshotImages(page.Snapshots); !slices.Equal(got, []string{"x/web@n1", "y/web@n1"}) || page.HasMore {
		t.Fatalf("page = %v more=%v, want both webs, no more", got, page.HasMore)
	}
}

// A fleet page never ends inside a run of one name when it can end before
// it: the next page would start after the name and skip the run's rest.
func TestMergeSnapshotPageEndsBeforeANameRun(t *testing.T) {
	local := []*models.SandboxSnapshot{{Name: "a", Image: "a"}, {Name: "web", Image: "web-1"}, {Name: "web", Image: "web-2"}, {Name: "web", Image: "web-3"}}
	page := MergeSnapshotPage(context.Background(), nil, local, SnapshotPageOptions{Limit: 3})
	if got := snapshotImages(page.Snapshots); !slices.Equal(got, []string{"a"}) || !page.HasMore {
		t.Fatalf("page = %v more=%v, want [a] more", got, page.HasMore)
	}
	// A run longer than the page has to be cut.
	page = MergeSnapshotPage(context.Background(), nil, local[1:], SnapshotPageOptions{Limit: 2})
	if got := snapshotImages(page.Snapshots); !slices.Equal(got, []string{"web-1", "web-2"}) || !page.HasMore {
		t.Fatalf("page = %v more=%v, want the run cut at 2", got, page.HasMore)
	}
}

// When more than a page of the fleet's snapshots share the first name,
// every row waits on the boundary; the page is that name's rows rather than
// nothing, so the walk moves on.
func TestMergeSnapshotPageRunAtTheBoundary(t *testing.T) {
	n1 := newSimPeer(t, "n1", []simRow{{"x", "web"}, {"y", "web"}}, http.StatusOK, 0)
	plan := PlanSnapshotPage([]cluster.SnapshotIndexEntry{
		{Owner: "x", Name: "web", Node: "n1"}, {Owner: "y", Name: "web", Node: "n1"}, {Owner: "z", Name: "web", Node: "n2"},
	}, 2, 3, 0)
	if !plan.OneName {
		t.Fatal("a window of one name is not marked")
	}
	page := MergeSnapshotPage(context.Background(), members(n1), nil, SnapshotPageOptions{
		Path: "/v1/snapshots", Limit: 2, Plan: plan, Transport: snapshotTransport(n1), SelfNodeID: "self",
	})
	if got := snapshotImages(page.Snapshots); !slices.Equal(got, []string{"x/web@n1", "y/web@n1"}) || !page.HasMore {
		t.Fatalf("page = %v more=%v", got, page.HasMore)
	}
}

// A row past the boundary is never shown, even when nothing before it is:
// a node that was not asked may hold a name before it. With every entry
// stale, a page that may widen says so (Stalled); the last window's page is
// empty, partial, and ends the walk instead of handing back has_more with
// no cursor.
func TestMergeSnapshotPageNothingBeforeTheBoundary(t *testing.T) {
	n1 := newSnapshotPeer(t, "n1", nil, http.StatusOK)
	n2 := newSnapshotPeer(t, "n2", nil, http.StatusOK)
	plan := PlanSnapshotPage([]cluster.SnapshotIndexEntry{{Name: "ghost", Node: "n1"}, {Name: "m", Node: "n2"}}, 1, 2, 0)
	for _, scoped := range []bool{true, false} {
		opts := SnapshotPageOptions{
			Path: "/v1/snapshots", Limit: 1, Scoped: scoped, Plan: plan, Transport: snapshotTransport(n1, n2), SelfNodeID: "self",
		}
		page := MergeSnapshotPage(context.Background(), members(n1, n2), []*models.SandboxSnapshot{{Name: "z"}}, opts)
		if !page.Stalled || len(page.Snapshots) != 0 {
			t.Fatalf("scoped=%v: page = %v stalled=%v, want stalled", scoped, snapshotNames(page.Snapshots), page.Stalled)
		}
		opts.Final = true
		page = MergeSnapshotPage(context.Background(), members(n1, n2), []*models.SandboxSnapshot{{Name: "z"}}, opts)
		if len(page.Snapshots) != 0 || page.HasMore || !page.Coverage.Partial || page.Stalled {
			t.Fatalf("scoped=%v final: page = %v more=%v cov=%+v, want empty, no more, partial", scoped, snapshotNames(page.Snapshots), page.HasMore, page.Coverage)
		}
	}
}

func TestPlanSnapshotPage(t *testing.T) {
	entries := []cluster.SnapshotIndexEntry{
		{Owner: "x", Name: "a", Node: "n1"},
		{Owner: "x", Name: "b", Node: "n1"},
		{Owner: "y", Name: "b", Node: "n2"},
		{Owner: "x", Name: "c", Node: " "},
		{Owner: "x", Name: "d", Node: "n3"},
	}
	plan := PlanSnapshotPage(entries, 4, 5, 0)
	if plan.Boundary != "d" || plan.OneName {
		t.Fatalf("boundary = %q, want d", plan.Boundary)
	}
	// n1 holds 2 entries (asked 3); n2 holds 1 (asked 2); n3 holds the
	// boundary entry (asked 2); an entry with no node is skipped.
	if want := map[string]int{"n1": 3, "n2": 2, "n3": 2}; !mapsEqual(plan.Limits, want) {
		t.Fatalf("limits = %v, want %v", plan.Limits, want)
	}
	if want := map[string]string{"a": "n1", "b": "n1", "d": "n3"}; !mapsEqual(plan.Homes, want) {
		t.Fatalf("homes = %v, want %v (first entry of a name)", plan.Homes, want)
	}
	if !slices.Equal(plan.Nodes(), []string{"n1", "n2", "n3"}) {
		t.Fatalf("nodes = %v", plan.Nodes())
	}
	// Entries past limit+1 are not this page's.
	if plan = PlanSnapshotPage(append(entries, cluster.SnapshotIndexEntry{Name: "e", Node: "n4"}), 4, 5, 0); plan.Limits["n4"] != 0 {
		t.Fatalf("an entry past the window was planned: %v", plan.Limits)
	}
	// A wider window plans more entries; the ask stays at most the page
	// and one.
	if plan = PlanSnapshotPage(append(entries, cluster.SnapshotIndexEntry{Name: "e", Node: "n4"}), 1, 6, 0); plan.Boundary != "e" || plan.Limits["n1"] != 2 || plan.Limits["n4"] != 2 {
		t.Fatalf("wide plan = %+v", plan)
	}
	// A node's ask never passes the page size and one; the whole page fits.
	plan = PlanSnapshotPage(entries[:2], 2, 3, 0)
	if plan.Boundary != "" || plan.Limits["n1"] != 3 {
		t.Fatalf("plan = %+v", plan)
	}
	// A window narrower than a page and one is read as a page and one.
	if plan = PlanSnapshotPage(entries, 0, 0, 0); plan.Boundary != "" || plan.Limits["n3"] != 2 {
		t.Fatalf("default limit plan = %+v", plan)
	}
}

// The node cap moves the boundary up to the entry before the first node
// past the cap, but never into or onto the run of one name that starts the
// window (#1856 item 3).
func TestPlanSnapshotPageNodeCap(t *testing.T) {
	spread := func(names ...string) []cluster.SnapshotIndexEntry {
		out := make([]cluster.SnapshotIndexEntry, 0, len(names))
		for i, n := range names {
			out = append(out, cluster.SnapshotIndexEntry{Owner: fmt.Sprintf("o%d", i), Name: n, Node: fmt.Sprintf("n%d", i)})
		}
		return out
	}
	for _, tc := range []struct {
		name         string
		entries      []cluster.SnapshotIndexEntry
		limit, cap   int
		wantBoundary string
		wantNodes    []string
		wantCut      bool
		wantOneName  bool
	}{
		{name: "no cap", entries: spread("a", "b", "c", "d", "e"), limit: 4, cap: 0,
			wantBoundary: "e", wantNodes: []string{"n0", "n1", "n2", "n3", "n4"}},
		{name: "under the cap", entries: spread("a", "b", "c", "d", "e"), limit: 4, cap: 5,
			wantBoundary: "e", wantNodes: []string{"n0", "n1", "n2", "n3", "n4"}},
		{name: "cut before the first node past the cap", entries: spread("a", "b", "c", "d", "e"), limit: 4, cap: 2,
			wantBoundary: "b", wantNodes: []string{"n0", "n1"}, wantCut: true},
		{name: "a short window is cut too", entries: spread("a", "b", "c"), limit: 9, cap: 2,
			wantBoundary: "b", wantNodes: []string{"n0", "n1"}, wantCut: true},
		{name: "a node seen before adds nothing", entries: []cluster.SnapshotIndexEntry{
			{Name: "a", Node: "n1"}, {Name: "b", Node: "n2"}, {Name: "c", Node: "n1"}, {Name: "d", Node: " "}, {Name: "e", Node: "n3"}, {Name: "f", Node: "n2"},
		}, limit: 9, cap: 2, wantBoundary: "d", wantNodes: []string{"n1", "n2"}, wantCut: true},
		{name: "the first run is whole, and the boundary is past it", entries: spread("web", "web", "web", "web", "x", "y", "z"), limit: 9, cap: 2,
			wantBoundary: "x", wantNodes: []string{"n0", "n1", "n2", "n3", "n4"}, wantCut: true},
		{name: "a window of one name is not cut", entries: spread("web", "web", "web", "web"), limit: 3, cap: 2,
			wantBoundary: "web", wantNodes: []string{"n0", "n1", "n2", "n3"}, wantOneName: true},
		{name: "a later run may be cut: its name waits", entries: spread("a", "web", "web", "web"), limit: 9, cap: 2,
			wantBoundary: "web", wantNodes: []string{"n0", "n1"}, wantCut: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := PlanSnapshotPage(tc.entries, tc.limit, tc.limit+1, tc.cap)
			if plan.Boundary != tc.wantBoundary || plan.NodeCut != tc.wantCut || plan.OneName != tc.wantOneName {
				t.Fatalf("plan = boundary %q cut %v one-name %v, want %q %v %v", plan.Boundary, plan.NodeCut, plan.OneName, tc.wantBoundary, tc.wantCut, tc.wantOneName)
			}
			if !slices.Equal(plan.Nodes(), tc.wantNodes) {
				t.Fatalf("nodes = %v, want %v", plan.Nodes(), tc.wantNodes)
			}
		})
	}
}

// A page asks at most one wave of peers (SnapshotPageNodes) when the index
// names more nodes than that, and the walk stays whole: 100 nodes, each
// holding one of the tenant's snapshots and one of another owner's, walked
// at a page of 100 (#1856 item 3). Before the cap a page asked all 100.
func TestListSnapshotPageAsksOneWaveOfNodes(t *testing.T) {
	nodes := map[string][]simRow{}
	for i := range 100 {
		id := fmt.Sprintf("n%03d", i)
		nodes[id] = []simRow{{"team-a", fmt.Sprintf("snap-%03d", i)}, {"team-b", fmt.Sprintf("snap-%03d", i)}}
	}
	s := newSimCluster(t, []simRow{{"team-a", "snap-050x"}}, nodes, nil)
	for _, caller := range []string{"team-a", ""} {
		want := s.want(caller)
		w := s.walk(caller, 100)
		if !slices.Equal(w.images, want) || w.partial {
			t.Fatalf("caller %q: walked %d rows partial=%v, want %d", caller, len(w.images), w.partial, len(want))
		}
		if w.maxAsked > SnapshotPageNodes {
			t.Fatalf("caller %q: a page asked %d peers, want at most %d (one wave)", caller, w.maxAsked, SnapshotPageNodes)
		}
		for i, window := range w.windows {
			if window != 101 {
				t.Fatalf("caller %q: index read %d had window %d; a page widened though no entry is stale (%v)", caller, i, window, w.windows)
			}
		}
	}
}

// Stale entries spread over more nodes than the cap must not end the walk
// sooner than before the cap: a wider read grows the cap four times, and the
// last read has none (#1856 item 3).
func TestListSnapshotPageWideningGrowsTheNodeCap(t *testing.T) {
	for _, tc := range []struct {
		ghosts      int
		wantWindows []int
		wantAsked   int
	}{
		// One wider read, cap 128, reaches past 100 stale nodes.
		{ghosts: 100, wantWindows: []int{101, 404}, wantAsked: 100},
		// 150 stale nodes pass the 128 cap: only the last read, with no
		// cap, reaches the real row.
		{ghosts: 150, wantWindows: []int{101, 404, 1616}, wantAsked: 150},
	} {
		t.Run(strconv.Itoa(tc.ghosts), func(t *testing.T) {
			s := newSimCluster(t, []simRow{{"team-a", "zz"}}, nil, nil)
			for i := range tc.ghosts {
				id := fmt.Sprintf("n%03d", i)
				s.peers[id] = newSimPeer(t, id, nil, http.StatusOK, 0)
				s.index[simRow{"team-a", fmt.Sprintf("ghost-%03d", i)}] = id
			}
			var w simWalk
			page := s.page("team-a", "", 100, &w)
			if got := snapshotImages(page.Snapshots); !slices.Equal(got, []string{"team-a/zz@self"}) || page.HasMore || page.Coverage.Partial {
				t.Fatalf("page = %v more=%v cov=%+v; the stale run ended the walk", got, page.HasMore, page.Coverage)
			}
			if !slices.Equal(w.windows, tc.wantWindows) || w.maxAsked != tc.wantAsked {
				t.Fatalf("windows %v asked %d, want %v asked %d", w.windows, w.maxAsked, tc.wantWindows, tc.wantAsked)
			}
		})
	}
}

func mapsEqual[V comparable](a, b map[string]V) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// Each peer is asked as a peer hop: the cursor, its own row count from the
// plan, the caller's credential, and the forwarded marker that makes it
// answer from its own store without asking the cluster again. A peer the
// plan does not name is asked for a whole page.
func TestMergeSnapshotPageAsksPeersForTheirRows(t *testing.T) {
	p1 := newSnapshotPeer(t, "n1", []string{"b"}, http.StatusOK)
	p2 := newSnapshotPeer(t, "n2", []string{"c"}, http.StatusOK)
	MergeSnapshotPage(context.Background(), members(p1, p2), nil, SnapshotPageOptions{
		Path: "/v1/snapshots", After: "a b", Limit: 7, AuthHeader: "Bearer tok",
		Plan:      SnapshotPlan{Limits: map[string]int{"n1": 2}},
		Transport: snapshotTransport(p1, p2), SelfNodeID: "self",
	})
	for _, tc := range []struct {
		p     *snapshotPeer
		limit string
	}{{p1, "2"}, {p2, "7"}} {
		if tc.p.askedCount() != 1 {
			t.Fatalf("%s asked %d times", tc.p.member.NodeID, tc.p.askedCount())
		}
		r := tc.p.asked[0]
		if r.URL.Path != "/v1/snapshots" || r.URL.Query().Get("starting_after") != "a b" || r.URL.Query().Get("limit") != tc.limit {
			t.Fatalf("%s asked %s", tc.p.member.NodeID, r.URL.String())
		}
		if r.Header.Get("Authorization") != "Bearer tok" || r.Header.Get(cluster.HeaderForwarded) != "1" {
			t.Fatalf("%s headers %v", tc.p.member.NodeID, r.Header)
		}
	}
}

// A peer that does not answer makes the page partial and names it; the rows
// of the nodes that answered are still there.
func TestMergeSnapshotPagePeerFailureIsPartial(t *testing.T) {
	ok := newSnapshotPeer(t, "n1", []string{"b"}, http.StatusOK)
	bad := newSnapshotPeer(t, "n2", []string{"c"}, http.StatusInternalServerError)
	var warned []string
	page := MergeSnapshotPage(context.Background(), members(ok, bad), []*models.SandboxSnapshot{{Name: "a"}}, SnapshotPageOptions{
		Path: "/v1/snapshots", Limit: 10, Transport: snapshotTransport(ok, bad), SelfNodeID: "self",
		Warn: func(_, peer string, _ error) { warned = append(warned, peer) },
	})
	if !page.Coverage.Partial || !slices.Equal(page.Coverage.Missing, []string{"n2"}) || !slices.Equal(warned, []string{"n2"}) {
		t.Fatalf("coverage %+v warned %v", page.Coverage, warned)
	}
	if !slices.Equal(snapshotNames(page.Snapshots), []string{"a", "b"}) {
		t.Fatalf("rows %v", snapshotNames(page.Snapshots))
	}
}

// A tenant's name is one snapshot: when two nodes both return it (a stale
// row left after the snapshot moved), the page keeps the row of the node the
// index names, else the first by node. The fleet token sees every owner,
// where two owners may each have that name, so it keeps every row.
func TestMergeSnapshotPageDuplicateNames(t *testing.T) {
	p1 := newSnapshotPeer(t, "n1", []string{"web"}, http.StatusOK)
	p2 := newSnapshotPeer(t, "n2", []string{"web"}, http.StatusOK)
	local := []*models.SandboxSnapshot{{Name: "web", Image: "/web@self"}}
	opts := SnapshotPageOptions{Path: "/v1/snapshots", Limit: 10, Transport: snapshotTransport(p1, p2), SelfNodeID: "self"}

	scoped := opts
	scoped.Scoped = true
	scoped.Plan.Homes = map[string]string{"web": "n2"}
	page := MergeSnapshotPage(context.Background(), members(p1, p2), local, scoped)
	if got := snapshotImages(page.Snapshots); !slices.Equal(got, []string{"/web@n2"}) {
		t.Fatalf("scoped = %v", got)
	}
	scoped.Plan.Homes = nil
	page = MergeSnapshotPage(context.Background(), members(p1, p2), local, scoped)
	if got := snapshotImages(page.Snapshots); !slices.Equal(got, []string{"/web@n1"}) {
		t.Fatalf("scoped, no home = %v (want the first by node)", got)
	}
	page = MergeSnapshotPage(context.Background(), members(p1, p2), local, opts)
	if got := snapshotImages(page.Snapshots); !slices.Equal(got, []string{"/web@n1", "/web@n2", "/web@self"}) {
		t.Fatalf("fleet = %v", got)
	}
}

// With no peers the page is the local page, whole.
func TestMergeSnapshotPageLocalOnly(t *testing.T) {
	local := []*models.SandboxSnapshot{{Name: "a"}, {Name: "b"}}
	page := MergeSnapshotPage(context.Background(), nil, local, SnapshotPageOptions{Limit: 2, LocalHasMore: true, Scoped: true})
	if !slices.Equal(snapshotNames(page.Snapshots), []string{"a", "b"}) || !page.HasMore || page.Coverage.Partial {
		t.Fatalf("page %v more=%v cov=%+v", snapshotNames(page.Snapshots), page.HasMore, page.Coverage)
	}
	page = MergeSnapshotPage(context.Background(), nil, []*models.SandboxSnapshot{nil, {Name: "x"}}, SnapshotPageOptions{})
	if !slices.Equal(snapshotNames(page.Snapshots), []string{"x"}) || page.HasMore {
		t.Fatalf("default limit page %v more=%v", snapshotNames(page.Snapshots), page.HasMore)
	}
}

// A page that says has_more with no rows says nothing about where its node
// stopped, so it sets no frontier.
func TestFrontierIgnoresMoreWithNoRows(t *testing.T) {
	var f frontier
	f.note(nil, true)
	f.note([]*models.SandboxSnapshot{nil}, true)
	f.note([]*models.SandboxSnapshot{{Name: "a"}}, false)
	if f.set {
		t.Fatalf("frontier set to %q", f.name)
	}
	f.note([]*models.SandboxSnapshot{{Name: "c"}, {Name: "d"}}, true)
	f.note([]*models.SandboxSnapshot{{Name: "b"}}, true)
	f.note([]*models.SandboxSnapshot{{Name: "e"}}, true)
	if !f.set || f.name != "b" {
		t.Fatalf("frontier = %q, want b (the smallest last name)", f.name)
	}
}

// Nodes become peers when they are live members with an internal address;
// this node is never a peer; any other node is missing.
func TestSnapshotPeers(t *testing.T) {
	c := &stubListCluster{
		Noop: cluster.NewNoop("self", "", ""),
		members: []cluster.Member{
			{NodeID: "self", Alive: true, InternalURL: "https://self"},
			{NodeID: "live", Alive: true, InternalURL: "https://live"},
			{NodeID: "dead", Alive: false, InternalURL: "https://dead"},
			{NodeID: "no-url", Alive: true},
		},
	}
	peers, missing := SnapshotPeers(c, []string{"self", "live", "dead", "no-url", "gone", " "})
	var ids []string
	for _, p := range peers {
		ids = append(ids, p.NodeID)
	}
	if !slices.Equal(ids, []string{"live"}) || !slices.Equal(missing, []string{"dead", "no-url", "gone"}) {
		t.Fatalf("peers %v missing %v", ids, missing)
	}
	if p, m := SnapshotPeers(nil, []string{"live"}); p != nil || m != nil {
		t.Fatalf("nil cluster = %v %v", p, m)
	}
}

// A peer body that is not a snapshot page is a failed peer, not an empty one.
func TestMergeSnapshotPageBadPeerBody(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "[1,2,3]")
	}))
	defer srv.Close()
	m := cluster.Member{NodeID: "n1", Alive: true, InternalURL: srv.URL}
	page := MergeSnapshotPage(context.Background(), []cluster.Member{m}, nil, SnapshotPageOptions{
		Path: "/v1/snapshots", Limit: 5, SelfNodeID: "self",
		Transport: Transport{InternalClient: http.DefaultClient, PeerClient: func(string) *http.Client { return srv.Client() }},
	})
	if !page.Coverage.Partial || !strings.Contains(strings.Join(page.Coverage.Missing, ","), "n1") {
		t.Fatalf("coverage %+v", page.Coverage)
	}
}
