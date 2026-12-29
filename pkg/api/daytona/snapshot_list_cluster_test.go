package daytona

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
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/api/clusterlist"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// snapIndexCluster is a cluster whose snapshot-home index and members the
// test sets, with peer nodes answering v1's /v1/snapshots over TLS.
type snapIndexCluster struct {
	*cluster.Noop
	index   []cluster.SnapshotIndexEntry // name order
	ready   bool
	err     error // every index read fails with it, when set
	members map[string]cluster.Member
	clients map[string]*http.Client

	mu    sync.Mutex
	asked []string // "owner|all|after|limit" per index read
}

func (c *snapIndexCluster) SnapshotIndexPage(_ context.Context, owner string, all bool, after string, limit int) ([]cluster.SnapshotIndexEntry, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.asked = append(c.asked, fmt.Sprintf("%s|%v|%s|%d", owner, all, after, limit))
	var out []cluster.SnapshotIndexEntry
	for _, e := range c.index {
		if (all || e.Owner == owner) && e.Name > after && len(out) < limit {
			out = append(out, e)
		}
	}
	return out, c.ready, c.err
}

func (c *snapIndexCluster) LookupMember(id string) (cluster.Member, bool) {
	m, ok := c.members[id]
	return m, ok
}

// PeerInternalHTTPClient is there because a list never dials a peer
// without one; ClientForPeer's client is the one used.
func (c *snapIndexCluster) PeerInternalHTTPClient() *http.Client { return http.DefaultClient }

func (c *snapIndexCluster) ClientForPeer(id string) *http.Client {
	if cl, ok := c.clients[id]; ok {
		return cl
	}
	return http.DefaultClient
}

// snapListPeer answers /v1/snapshots as a node holding names, paged like
// the store (name > starting_after, limit, has_more).
type snapListPeer struct {
	srv   *httptest.Server
	names []string
	mu    sync.Mutex
	reqs  []*http.Request
}

func newSnapListPeer(t *testing.T, names ...string) *snapListPeer {
	t.Helper()
	p := &snapListPeer{names: names}
	p.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.reqs = append(p.reqs, r.Clone(context.Background()))
		p.mu.Unlock()
		after := r.URL.Query().Get("starting_after")
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		var rows []*models.SandboxSnapshot
		for _, n := range p.names {
			if n > after {
				rows = append(rows, &models.SandboxSnapshot{Name: n, Image: "peer/" + n, ImageID: "sha256:" + n, OwnerRef: "team-a"})
			}
		}
		more := len(rows) > limit
		if more {
			rows = rows[:limit]
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"snapshots": rows, "has_more": more})
	}))
	t.Cleanup(p.srv.Close)
	return p
}

// snapIndex indexes team-a's names on their nodes, in name order.
func snapIndex(nodeOf map[string]string) []cluster.SnapshotIndexEntry {
	out := make([]cluster.SnapshotIndexEntry, 0, len(nodeOf))
	for name, node := range nodeOf {
		out = append(out, cluster.SnapshotIndexEntry{Owner: "team-a", Name: name, Node: node})
	}
	slices.SortFunc(out, func(a, b cluster.SnapshotIndexEntry) int {
		switch {
		case a.Name < b.Name:
			return -1
		case a.Name > b.Name:
			return 1
		}
		return 0
	})
	return out
}

// directSnapshotList is the list handler with no route around it: the
// test's caller has no scopes for the route's permission check, and the
// check is not what these tests are about.
func directSnapshotList(svc *service.Service) http.Handler {
	return http.HandlerFunc(newHandlers(Deps{Service: svc, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}).listSnapshots)
}

// daytonaSnapRequest is a Daytona snapshot list by team-a's key, or by the
// fleet token.
func daytonaSnapRequest(fleet bool) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/daytona/snapshots?sort=name&order=asc&limit=50", nil)
	r.Header.Set("Authorization", "Bearer tenant-token")
	access := controlplane.Access{Identity: controlplane.Identity{ExternalID: "user-a", OwnerRef: "team-a"}}
	if fleet {
		access = controlplane.Access{Fleet: true}
	}
	return r.WithContext(controlplane.ContextWithAccess(r.Context(), access))
}

// #1856 item 6: Daytona's snapshot list read only this node's store, so a
// snapshot made through another node was missing. It now walks v1's cluster
// page from the first name to the last.
func TestDaytonaListSnapshotsWalksTheCluster(t *testing.T) {
	type want struct {
		status  int
		names   []string
		partial string
	}
	for _, tc := range []struct {
		name     string
		fleet    bool
		page     int // snapshotClusterPage; 0 keeps the default
		maxSteps int // maxSnapshotListPages; 0 keeps the default
		ready    bool
		index    map[string]string // name → node, besides the peer's
		want     want
		asked    []string // the index reads, when checked
	}{
		{name: "the tenant's snapshots on every node", ready: true,
			want:  want{http.StatusOK, []string{"a", "b", "c", "d", "e"}, "false"},
			asked: []string{"team-a|false||501"}},
		{name: "the walk takes several steps", ready: true, page: 2,
			want:  want{http.StatusOK, []string{"a", "b", "c", "d", "e"}, "false"},
			asked: []string{"team-a|false||3", "team-a|false|b|3", "team-a|false|d|3"}},
		// This node holds a and d: a step of one row reads both, keeps a,
		// and says this node has more, so d still comes in its turn.
		{name: "this node holds more than one step", ready: true, page: 1,
			want: want{http.StatusOK, []string{"a", "b", "c", "d", "e"}, "false"}},
		{name: "the fleet token reads every owner's entries", fleet: true, ready: true,
			want:  want{http.StatusOK, []string{"a", "b", "c", "d", "e"}, "false"},
			asked: []string{"|true||501"}},
		{name: "a node that is gone makes the list partial", ready: true, index: map[string]string{"x": "gone"},
			want: want{http.StatusOK, []string{"a", "b", "c", "d", "e"}, "true"}},
		{name: "past the step bound the list is partial", ready: true, page: 2, maxSteps: 1,
			want: want{http.StatusOK, []string{"a", "b"}, "true"}},
		{name: "an index still catching up answers 503", ready: false,
			want: want{http.StatusServiceUnavailable, nil, "true"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.page > 0 {
				defer func(old int) { snapshotClusterPage = old }(snapshotClusterPage)
				snapshotClusterPage = tc.page
			}
			if tc.maxSteps > 0 {
				defer func(old int) { maxSnapshotListPages = old }(maxSnapshotListPages)
				maxSnapshotListPages = tc.maxSteps
			}
			svc, st, _, _ := newSnapshotHandlerTestEnv(t)
			now := time.Now().UTC()
			for _, name := range []string{"a", "d"} {
				if err := st.CreateSnapshot(context.Background(), &models.SandboxSnapshot{Name: name, Image: "self/" + name,
					ImageID: "sha256:" + name, CreatedAt: now, OwnerRef: "team-a"}); err != nil {
					t.Fatalf("seed %s: %v", name, err)
				}
			}
			peer := newSnapListPeer(t, "b", "c", "e")
			nodes := map[string]string{"a": "self", "b": "n1", "c": "n1", "d": "self", "e": "n1"}
			for name, node := range tc.index {
				nodes[name] = node
			}
			c := &snapIndexCluster{
				Noop:    cluster.NewNoop("self", "", ""),
				index:   snapIndex(nodes),
				ready:   tc.ready,
				members: map[string]cluster.Member{"n1": {NodeID: "n1", Alive: true, InternalURL: peer.srv.URL}},
				clients: map[string]*http.Client{"n1": peer.srv.Client()},
			}
			svc.AttachCluster(c)

			rr := httptest.NewRecorder()
			directSnapshotList(svc).ServeHTTP(rr, daytonaSnapRequest(tc.fleet))
			if rr.Code != tc.want.status || rr.Header().Get(clusterlist.HeaderPartial) != tc.want.partial {
				t.Fatalf("status %d partial %q, want %d %q; body=%s", rr.Code, rr.Header().Get(clusterlist.HeaderPartial),
					tc.want.status, tc.want.partial, rr.Body.String())
			}
			if rr.Code != http.StatusOK {
				if rr.Header().Get("Retry-After") != "1" {
					t.Fatalf("Retry-After = %q", rr.Header().Get("Retry-After"))
				}
				return
			}
			var resp paginatedSnapshotsResponse
			if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
				t.Fatalf("decode: %v", err)
			}
			var names []string
			for _, it := range resp.Items {
				names = append(names, it.Name)
			}
			if !slices.Equal(names, tc.want.names) || int(resp.Total) != len(tc.want.names) {
				t.Fatalf("items %v total %v, want %v", names, resp.Total, tc.want.names)
			}
			if tc.asked != nil && !slices.Equal(c.asked, tc.asked) {
				t.Fatalf("index reads %v, want %v", c.asked, tc.asked)
			}
			// Each peer hop is v1's page, as a forwarded hop, with the
			// caller's own key, so the peer scopes it to the same caller.
			peer.mu.Lock()
			defer peer.mu.Unlock()
			for _, req := range peer.reqs {
				if req.URL.Path != clusterlist.SnapshotListPath || req.Header.Get("Authorization") != "Bearer tenant-token" ||
					req.Header.Get(cluster.HeaderForwarded) != "1" {
					t.Fatalf("peer hop %s headers %v", req.URL, req.Header)
				}
			}
		})
	}
}

// A peer hop, and a single node, list the local store alone, with no
// coverage headers.
func TestDaytonaListSnapshotsLocalPaths(t *testing.T) {
	for _, tc := range []struct {
		name    string
		attach  bool
		forward bool
	}{
		{name: "a single node"},
		{name: "a peer hop", attach: true, forward: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, st, _, _ := newSnapshotHandlerTestEnv(t)
			if err := st.CreateSnapshot(context.Background(), &models.SandboxSnapshot{Name: "a", Image: "self/a", ImageID: "sha256:a",
				CreatedAt: time.Now().UTC(), OwnerRef: "team-a"}); err != nil {
				t.Fatal(err)
			}
			c := &snapIndexCluster{Noop: cluster.NewNoop("self", "", ""), ready: true}
			if tc.attach {
				svc.AttachCluster(c)
			}
			r := daytonaSnapRequest(false)
			if tc.forward {
				r.Header.Set(cluster.HeaderForwarded, "1")
			}
			rr := httptest.NewRecorder()
			directSnapshotList(svc).ServeHTTP(rr, r)
			if rr.Code != http.StatusOK || rr.Header().Get(clusterlist.HeaderPartial) != "" || len(c.asked) != 0 {
				t.Fatalf("status %d partial header %q index reads %v; body=%s", rr.Code, rr.Header().Get(clusterlist.HeaderPartial), c.asked, rr.Body.String())
			}
		})
	}
}

// A store that fails mid-walk fails the list, as the local list does
// (WriteStoreAwareError's answer for a closed store).
func TestDaytonaListSnapshotsClusterStoreError(t *testing.T) {
	svc, st, _, _ := newSnapshotHandlerTestEnv(t)
	svc.AttachCluster(&snapIndexCluster{Noop: cluster.NewNoop("self", "", ""), ready: true})
	_ = st.Close()
	rr := httptest.NewRecorder()
	directSnapshotList(svc).ServeHTTP(rr, daytonaSnapRequest(false))
	if rr.Code == http.StatusOK || !strings.Contains(rr.Body.String(), "database is closed") {
		t.Fatalf("status %d after the store closed; body=%s", rr.Code, rr.Body.String())
	}
}

// What the walk could not read is logged for the operator, since the
// caller is told only that the list is partial or not ready.
func TestDaytonaListSnapshotsLogsWhatItCouldNotRead(t *testing.T) {
	for _, tc := range []struct {
		name     string
		indexErr error
		peerDown bool              // the peer answers 500
		index    map[string]string // name → node, besides the defaults
		status   int
		partial  string
		names    []string
		logged   []string
	}{
		{name: "an owner that fails", peerDown: true,
			status: http.StatusOK, partial: "true", names: []string{"a", "d"},
			logged: []string{"cluster list: peer query failed", "peer=n1"}},
		{name: "an owner that is gone", index: map[string]string{"x": "gone"},
			status: http.StatusOK, partial: "true", names: []string{"a", "b", "c", "d", "e"},
			logged: []string{"owners this page needs could not be asked", "peer=gone"}},
		{name: "an index read that fails", indexErr: errors.New("index replica unreachable"),
			status: http.StatusServiceUnavailable, partial: "true",
			logged: []string{"snapshot list: cluster index read failed", "index replica unreachable"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The missing-owner line is spaced out across calls: start
			// from a clear limiter so an earlier test's line cannot hold
			// this one back.
			clusterlist.ResetLogLimits()
			svc, st, _, _ := newSnapshotHandlerTestEnv(t)
			now := time.Now().UTC()
			for _, name := range []string{"a", "d"} {
				if err := st.CreateSnapshot(context.Background(), &models.SandboxSnapshot{Name: name, Image: "self/" + name,
					ImageID: "sha256:" + name, CreatedAt: now, OwnerRef: "team-a"}); err != nil {
					t.Fatalf("seed %s: %v", name, err)
				}
			}
			peer := newSnapListPeer(t, "b", "c", "e")
			client := peer.srv.Client()
			url := peer.srv.URL
			if tc.peerDown {
				down := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					http.Error(w, "boom", http.StatusInternalServerError)
				}))
				t.Cleanup(down.Close)
				client, url = down.Client(), down.URL
			}
			nodes := map[string]string{"a": "self", "b": "n1", "c": "n1", "d": "self", "e": "n1"}
			for name, node := range tc.index {
				nodes[name] = node
			}
			svc.AttachCluster(&snapIndexCluster{
				Noop:    cluster.NewNoop("self", "", ""),
				index:   snapIndex(nodes),
				ready:   true,
				err:     tc.indexErr,
				members: map[string]cluster.Member{"n1": {NodeID: "n1", Alive: true, InternalURL: url}},
				clients: map[string]*http.Client{"n1": client},
			})
			// The merge logs from the request's goroutine, after the peer
			// reads end, so the builder needs no lock.
			var logs strings.Builder
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			rr := httptest.NewRecorder()
			http.HandlerFunc(newHandlers(Deps{Service: svc, Logger: logger}).listSnapshots).ServeHTTP(rr, daytonaSnapRequest(false))
			if rr.Code != tc.status || rr.Header().Get(clusterlist.HeaderPartial) != tc.partial {
				t.Fatalf("status %d partial %q, want %d %q; body=%s", rr.Code, rr.Header().Get(clusterlist.HeaderPartial),
					tc.status, tc.partial, rr.Body.String())
			}
			if tc.status == http.StatusOK {
				var resp paginatedSnapshotsResponse
				if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
					t.Fatalf("decode: %v", err)
				}
				var names []string
				for _, it := range resp.Items {
					names = append(names, it.Name)
				}
				if !slices.Equal(names, tc.names) {
					t.Fatalf("items %v, want %v", names, tc.names)
				}
			}
			out := logs.String()
			for _, want := range tc.logged {
				if !strings.Contains(out, want) {
					t.Fatalf("log lacks %q:\n%s", want, out)
				}
			}
		})
	}
}
