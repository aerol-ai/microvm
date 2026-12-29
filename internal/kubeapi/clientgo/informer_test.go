package clientgo

// A real client-go informer against the agent-sandbox API (issue #2081).
// kubectl and every controller list and watch through client-go's
// reflector, so this is the client the generation in a resourceVersion
// has to work for. The cell is restored while the informer's watch is
// down; when it comes back it resumes from the version it holds, from the
// history the restore dropped. The server must answer 410, client-go must
// list again, and the informer must end with the restored set.
//
// A bare number (no generation) is what builds before #2229 wrote. A
// gateway that restarted after the restore holds no memory of it; the
// feed's view tells it the restored id's history is cut (#2232), so it
// refuses the bare number all the same.
//
// client-go reads its feature gates from the environment once per process,
// so the test runs itself twice, once in each way client-go syncs:
//
//	KUBE_FEATURE_WatchListClient=false  list, then watch from the list's version
//	KUBE_FEATURE_WatchListClient=true   one watch with sendInitialEvents (client-go's default since 1.35)

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/kubeapi"
	"github.com/aerol-ai/microvm/internal/kubeview"
	"github.com/aerol-ai/microvm/pkg/models"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
)

// childEnv names the sync mode in the child run; the parent run sets it.
const childEnv = "AEROLVM_CLIENTGO_CHILD"

// Cell generation ids: an id is 32 hex characters.
const (
	genA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	genB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func TestInformerRelistsAfterARestore(t *testing.T) {
	if mode := os.Getenv(childEnv); mode != "" {
		for _, tc := range []struct {
			name, gen string
			restart   bool
		}{
			{name: "from a generation id", gen: genA},
			// Bare numbers: a cell with no id yet, as a build before #2081
			// also wrote every version.
			{name: "from bare numbers", gen: ""},
			// The same, but the gateway restarts after the restore, before
			// the client comes back (#2232).
			{name: "from bare numbers, then a gateway restart", gen: "", restart: true},
		} {
			t.Run(tc.name, func(t *testing.T) { restoreScenario(t, tc.gen, tc.restart, mode == "watchlist") })
		}
		return
	}
	for _, m := range []struct{ mode, gate string }{{mode: "list", gate: "false"}, {mode: "watchlist", gate: "true"}} {
		t.Run(m.mode, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestInformerRelistsAfterARestore$", "-test.v", "-test.count=1", "-test.timeout=5m")
			cmd.Env = append(os.Environ(), childEnv+"="+m.mode, "KUBE_FEATURE_WatchListClient="+m.gate)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("client-go with WatchListClient=%s: %v\n%s", m.gate, err, out)
			}
			for _, sub := range []string{"from_bare_numbers ", "from_bare_numbers,_then_a_gateway_restart "} {
				if !strings.Contains(string(out), "--- PASS: TestInformerRelistsAfterARestore/"+sub) {
					t.Fatalf("the child did not pass %s:\n%s", sub, out)
				}
			}
		})
	}
}

// restoreScenario: an informer syncs on the history of generation gen;
// its watch drops and resumes inside that history (it must get a delete
// it missed); then its watch drops, the cell is restored to an earlier
// point in generation genB whose history passes the version the informer
// holds, and the watch resumes from that version. It must be refused, the
// informer must list again, and it must end with the restored set and
// follow the new history live. With restart, the gateway restarts after
// the restore: a new hub, whose first view is the restored id's, marked as
// a cut history as the node's database has it.
func restoreScenario(t *testing.T, gen string, restart, wantWatchList bool) {
	allow := kubeapi.AuthorizerFunc(func(context.Context, kubeapi.User, kubeapi.Attributes) (bool, string, error) { return true, "", nil })
	serve := func(hub *kubeview.Hub) http.Handler {
		return &kubeapi.Server{Hub: hub, Auth: anyone{}, Authz: allow, Backend: backend{}, BookmarkEvery: time.Hour}
	}
	hub := kubeview.New(kubeview.Options{TooNewWait: 200 * time.Millisecond})
	g := &gate{next: serve(hub), open: map[int]context.CancelFunc{}}
	ts := httptest.NewServer(g)
	defer ts.Close()

	apply := func(gen string, next uint64, changes ...cluster.PlacementChange) {
		hub.Apply(cluster.PlacementFeedEvent{Changes: changes, Next: next, Generation: gen})
	}
	hub.Apply(cluster.PlacementFeedEvent{View: true, Next: 10, Generation: gen,
		Full: []cluster.Placement{row("sb-1", 1), row("sb-2", 2), row("sb-3", 3), row("sb-4", 4), row("sb-5", 5)}})
	for i := uint64(11); i <= 60; i++ {
		apply(gen, i, upsert(row("sb-1", i), i))
	}

	client, err := dynamic.NewForConfig(&rest.Config{Host: ts.URL})
	if err != nil {
		t.Fatal(err)
	}
	gvr := schema.GroupVersionResource{Group: kubeapi.Group, Version: kubeapi.Version, Resource: kubeapi.SandboxesResource}
	inf := dynamicinformer.NewFilteredDynamicSharedInformerFactory(client, 0, "a", nil).ForResource(gvr).Informer()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go inf.RunWithContext(ctx)
	synced, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	if !cache.WaitForCacheSync(synced.Done(), inf.HasSynced) {
		t.Fatalf("the informer never synced; requests: %v", g.requests())
	}
	expect(t, inf, g, "sb-1", "sb-2", "sb-3", "sb-4", "sb-5")
	if first := g.requests()[0]; strings.HasPrefix(first, "watchlist ") != wantWatchList {
		t.Fatalf("client-go's first request was %q; want a watch-list: %v", first, wantWatchList)
	}
	old := kubeview.RV{Gen: gen, Index: 60}.String()

	// 1. Inside one history. client-go lists again instead of resuming a
	//    watch that ended within a second with no event; let it run past.
	time.Sleep(1200 * time.Millisecond)
	g.dropAndHold(t)
	apply(gen, 61, del(row("sb-5", 5), 61))
	apply(gen, 62, upsert(row("sb-6", 62), 62))
	g.release()
	expect(t, inf, g, "sb-1", "sb-2", "sb-3", "sb-4", "sb-6")
	if !slices.Contains(g.requests(), "watch rv="+old) {
		t.Fatalf("client-go did not resume from %s: %v", old, g.requests())
	}

	// 2. The restore (issue #2081). The watch is down when the gateway
	//    hears of it, so no 410 ends it; the restored history (genB, from
	//    30) passes 62 before the watch comes back from gen's 62.
	time.Sleep(1200 * time.Millisecond)
	g.dropAndHold(t)
	if restart {
		hub = kubeview.New(kubeview.Options{TooNewWait: 200 * time.Millisecond})
		hub.Apply(cluster.PlacementFeedEvent{View: true, Next: 30, Generation: genB, HistoryCut: true,
			Full: []cluster.Placement{row("sb-1", 25), row("sb-7", 30)}})
		g.swap(serve(hub))
	} else {
		hub.Apply(cluster.PlacementFeedEvent{View: true, InFlux: true})
		hub.Apply(cluster.PlacementFeedEvent{View: true, Next: 30, Reset: true, Generation: genB,
			Full: []cluster.Placement{row("sb-1", 25), row("sb-7", 30)}})
	}
	apply(genB, 40, upsert(row("sb-8", 40), 40))
	apply(genB, 70, upsert(row("sb-7", 70), 70))
	g.release()
	expect(t, inf, g, "sb-1", "sb-7", "sb-8")
	held := kubeview.RV{Gen: gen, Index: 62}.String()
	if !slices.Contains(g.requests(), "watch rv="+held) {
		t.Fatalf("client-go did not resume from %s: %v", held, g.requests())
	}

	// 3. The watch after the new list follows the new history.
	apply(genB, 71, del(row("sb-8", 40), 71))
	expect(t, inf, g, "sb-1", "sb-7")
	t.Logf("client-go's requests: %v", g.requests())
}

func row(id string, version uint64) cluster.Placement {
	return cluster.Placement{SandboxID: id, IncarnationID: "inc-" + id, OwnerRef: "team:a", OwnerNodeID: "w1", Version: version}
}

func upsert(p cluster.Placement, index uint64) cluster.PlacementChange {
	return cluster.PlacementChange{SandboxID: p.SandboxID, Index: index, Placement: &p}
}

func del(p cluster.Placement, index uint64) cluster.PlacementChange {
	return cluster.PlacementChange{SandboxID: p.SandboxID, Index: index, Deleted: true, Placement: &p}
}

// expect waits until the informer holds exactly these sandboxes of
// namespace a.
func expect(t *testing.T, inf cache.SharedIndexInformer, g *gate, want ...string) {
	t.Helper()
	keys := make([]string, len(want))
	for i, w := range want {
		keys[i] = "a/" + w
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		got := inf.GetStore().ListKeys()
		slices.Sort(got)
		if slices.Equal(got, keys) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the informer holds %v, want %v; requests: %v", got, keys, g.requests())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

type anyone struct{}

func (anyone) Authenticate(*http.Request) (kubeapi.User, error) {
	return kubeapi.User{Name: "test"}, nil
}

// backend serves reads only: the informer never writes.
type backend struct{}

func (backend) Create(context.Context, string, models.CreateSandboxRequest, string) (string, error) {
	return "", errors.New("read only")
}
func (backend) Delete(context.Context, string, string) error { return errors.New("read only") }
func (backend) SetRunning(context.Context, string, string, bool) error {
	return errors.New("read only")
}
func (backend) Specs(context.Context, []kubeapi.SpecRef) map[string]kubeapi.SpecSummary {
	return nil
}

// gate stands between client-go and the server. dropAndHold ends every
// open watch, as a network drop does, and holds the watches that follow
// until release, so the test moves the hub on before the client resumes
// from the version it holds. It records every request.
type gate struct {
	next    http.Handler
	mu      sync.Mutex
	held    chan struct{} // closed by release; nil while not holding
	waiting int
	open    map[int]context.CancelFunc
	n       int
	seen    []string
}

func (g *gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	kind := "list"
	if q.Get("watch") == "true" || q.Get("watch") == "1" {
		kind = "watch"
		if q.Get("sendInitialEvents") == "true" {
			kind = "watchlist"
		}
	}
	g.mu.Lock()
	g.seen = append(g.seen, kind+" rv="+q.Get("resourceVersion"))
	if kind == "list" {
		next := g.next
		g.mu.Unlock()
		next.ServeHTTP(w, r)
		return
	}
	for g.held != nil {
		ch := g.held
		g.waiting++
		g.mu.Unlock()
		select {
		case <-ch:
		case <-r.Context().Done():
			g.mu.Lock()
			g.waiting--
			g.mu.Unlock()
			return
		}
		g.mu.Lock()
		g.waiting--
	}
	ctx, cancel := context.WithCancel(r.Context())
	id := g.n
	g.n++
	g.open[id] = cancel
	next := g.next
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		delete(g.open, id)
		g.mu.Unlock()
		cancel()
	}()
	next.ServeHTTP(w, r.WithContext(ctx))
}

// swap puts another server behind the gate: a gateway that restarted.
func (g *gate) swap(next http.Handler) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.next = next
}

// dropAndHold ends the open watches and waits until client-go's next
// watch is held.
func (g *gate) dropAndHold(t *testing.T) {
	t.Helper()
	g.mu.Lock()
	g.held = make(chan struct{})
	for _, c := range g.open {
		c()
	}
	g.mu.Unlock()
	deadline := time.Now().Add(10 * time.Second)
	for {
		g.mu.Lock()
		n := g.waiting
		g.mu.Unlock()
		if n > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("client-go never came back for a watch; requests: %v", g.requests())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (g *gate) release() {
	g.mu.Lock()
	defer g.mu.Unlock()
	close(g.held)
	g.held = nil
}

func (g *gate) requests() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.seen)
}
