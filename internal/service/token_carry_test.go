package service

import (
	"context"
	"errors"
	"expvar"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/internal/store"
)

// TestTokenResetWindow (plans/cell-generation-id.md, section 9): a gateway
// walks within seconds; a worker takes the leader's spread, never under the
// 30 s floor.
func TestTokenResetWindow(t *testing.T) {
	for _, tc := range []struct {
		name   string
		role   string
		spread time.Duration
		want   time.Duration
	}{
		{"gateway", config.NodeRoleIngress, 4 * time.Minute, gatewayTokenResetWindow},
		{"worker, no spread (an older leader)", config.NodeRoleWorker, 0, cluster.TokenWalkSpreadFloor},
		{"worker, under the floor", config.NodeRoleWorker, 10 * time.Second, cluster.TokenWalkSpreadFloor},
		{"worker, the leader's spread", config.NodeRoleWorker, 3 * time.Minute, 3 * time.Minute},
		{"gateway and worker: the worker's", "ingress,worker", 3 * time.Minute, 3 * time.Minute},
		{"mixed: the worker's", config.NodeRoleMixed, 3 * time.Minute, 3 * time.Minute},
	} {
		cfg := config.Config{EnableCluster: true, NodeRole: tc.role}
		if got := tokenResetWindow(cfg, tc.spread); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestTokenCarryStore: the mirror's carry reads and writes state.db.
func TestTokenCarryStore(t *testing.T) {
	ctx := context.Background()
	st := openSealTestStore(t)
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	c := tokenCarryStore{db: st, now: func() time.Time { return now }}
	if _, ok, err := c.CarryBase(ctx, "gen-b"); ok || err != nil {
		t.Fatalf("a new database holds a base: %v %v", ok, err)
	}
	if _, err := st.ConfirmCellGenerationWithCarryBase(ctx, "gen-b", "none", now, &store.CellGenerationCarryBase{Cursor: 9, Cut: "5", TokenIDs: []string{"tok_1"}}); err != nil {
		t.Fatal(err)
	}
	b, ok, err := c.CarryBase(ctx, "gen-b")
	if err != nil || !ok || b.GenerationID != "gen-b" || b.Cursor != 9 || b.Cut != "5" || !slices.Equal(b.TokenIDs, []string{"tok_1"}) {
		t.Fatalf("base = %+v, %v, %v", b, ok, err)
	}
	if _, err := c.CommitCarry(ctx, "gen-a", []string{"tok_2"}, nil); !errors.Is(err, identity.ErrCarryBaseGone) {
		t.Fatalf("a commit for another generation = %v, want identity.ErrCarryBaseGone", err)
	}
	if skipped, err := c.CommitCarry(ctx, "gen-b", []string{"tok_2", "tok_3"}, nil); err != nil || skipped != 0 {
		t.Fatalf("commit = %d, %v", skipped, err)
	}
	if err := c.ReleaseCarry(ctx, []string{"tok_2"}, false); err != nil {
		t.Fatal(err)
	}
	if ids, err := c.Carried(ctx); err != nil || !slices.Equal(ids, []string{"tok_3"}) {
		t.Fatalf("carried = %v, %v", ids, err)
	}
	if _, ok, _ := c.CarryBase(ctx, "gen-b"); !ok {
		t.Fatal("the commit dropped the base before the walk landed")
	}
	if err := c.DropCarryBase(ctx, "gen-b"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := c.CarryBase(ctx, "gen-b"); ok {
		t.Fatal("the drop kept the base")
	}
}

// fakeTokenResetWorker is a worker's cluster client with the cell
// generation hooks of cluster.Agent: it sends confirm events and keeps the
// copy source the service hands it.
type fakeTokenResetWorker struct {
	fakeTokenWorker
	events       chan cluster.CellGenerationEvent
	unsubscribed atomic.Int32
	mu           sync.Mutex
	copySrc      func() (cluster.CellGenerationTokenCopy, bool)
}

func (f *fakeTokenResetWorker) SubscribeCellGeneration() (<-chan cluster.CellGenerationEvent, func()) {
	return f.events, func() { f.unsubscribed.Add(1) }
}

func (f *fakeTokenResetWorker) SetCellGenerationTokenCopy(src func() (cluster.CellGenerationTokenCopy, bool)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.copySrc = src
}

func (f *fakeTokenResetWorker) CellGeneration() string { return "gen-b" }

func (f *fakeTokenResetWorker) source() func() (cluster.CellGenerationTokenCopy, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.copySrc
}

func tokenResetsMap() *expvar.Map {
	return expvar.Get("aerolvm_cluster_generation_resets_total").(*expvar.Map)
}

func waitTokenCarry(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestStartAPITokensFollowsTheCellGeneration (section 2.4): on a worker the
// mirror keeps its carry in state.db, hands the cluster client its copy for
// the base, and resets on a reset or an overflow event but not on an adopt;
// the follower ends with the daemon.
func TestStartAPITokensFollowsTheCellGeneration(t *testing.T) {
	fc := newFakeTokenCluster()
	worker := newTokenService(t, true)
	worker.cfg.EnableCluster = true
	worker.cfg.NodeRole = config.NodeRoleWorker
	worker.cfg.IdentitySyncInterval = time.Hour
	hooks := &fakeTokenResetWorker{fakeTokenWorker: fakeTokenWorker{fc}, events: make(chan cluster.CellGenerationEvent, 4)}
	worker.cluster = hooks
	ctx, cancel := context.WithCancel(context.Background())
	if err := worker.StartAPITokens(ctx); err != nil {
		t.Fatal(err)
	}
	m := worker.apiTokenMirror
	src := hooks.source()
	if m == nil || src == nil {
		t.Fatal("the worker did not hand the cluster client its copy")
	}
	waitTokenCarry(t, "the first sync", func() bool { _, ok := m.CellGenerationCopy(); return ok })
	// The copy names the generation its walk started under, which the
	// store compares with a stored base's (review P2-C on #2117).
	if cp, ok := src(); !ok || cp.Cursor != 1 || cp.Generation != "gen-b" {
		t.Fatalf("copy = %+v, %v", cp, ok)
	}

	resets := expvarMapValue(tokenResetsMap(), "tokens")
	hooks.events <- cluster.CellGenerationEvent{ID: "a"}
	hooks.events <- cluster.CellGenerationEvent{ID: "b", Previous: "a", Reset: true, Cut: "5", Spread: time.Minute}
	waitTokenCarry(t, "the reset", m.Resetting)
	if got := expvarMapValue(tokenResetsMap(), "tokens") - resets; got != 1 {
		t.Fatalf("token resets +%d, want 1 (the adopt resets nothing)", got)
	}
	hooks.events <- cluster.CellGenerationEvent{ID: "c", Overflow: true}
	waitTokenCarry(t, "the overflow's reset", func() bool {
		return expvarMapValue(tokenResetsMap(), "tokens")-resets == 2
	})
	cancel()
	waitTokenCarry(t, "the follower to end", func() bool { return hooks.unsubscribed.Load() == 1 })
}

// TestFollowCellGenerationForTokensEdges: a cluster client without the
// hooks (a Noop, or an older client) gets none, and a closed event channel
// ends the follower.
func TestFollowCellGenerationForTokensEdges(t *testing.T) {
	svc := newTokenService(t, true)
	svc.cluster = cluster.NewNoop("n", "http://n", "")
	m := identity.NewTokenMirror(fakeTokenWorker{newFakeTokenCluster()}, identity.MirrorConfig{})
	svc.followCellGenerationForTokens(context.Background(), m)

	hooks := &fakeTokenResetWorker{fakeTokenWorker: fakeTokenWorker{newFakeTokenCluster()}, events: make(chan cluster.CellGenerationEvent)}
	svc.cluster = hooks
	svc.followCellGenerationForTokens(context.Background(), m)
	close(hooks.events)
	waitTokenCarry(t, "the follower to end on a closed channel", func() bool { return hooks.unsubscribed.Load() == 1 })
	if m.Resetting() {
		t.Fatal("a closed channel reset the mirror")
	}
}

// TestTokenCellGeneration: the mirror reads the agent's confirmed id; a
// cluster client without one gives the mirror none.
func TestTokenCellGeneration(t *testing.T) {
	if tokenCellGeneration(struct{}{}) != nil {
		t.Fatal("a client without an id gave the mirror one")
	}
	// A Noop (single node) names none, and no uncarry names "".
	if g := tokenCellGeneration(cluster.NewNoop("n", "http://n", "")); g != nil && g() != "" {
		t.Fatalf("a Noop names %q", g())
	}
	hooks := &fakeTokenResetWorker{}
	if g := tokenCellGeneration(hooks); g == nil || g() != "gen-b" {
		t.Fatal("the agent's id is not read")
	}
}
