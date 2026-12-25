package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// Regression tests for the cluster's half of the token carry and the token
// walk's spread (plans/cell-generation-id.md, sections 2.4 and 10; CLAUDE.md
// hard rule 6).

// TestTokenWalkSpread (section 10 item 3): 30 s at the floor, growing with
// the bytes every walker reads, and stopping at 5 minutes.
func TestTokenWalkSpread(t *testing.T) {
	for _, tc := range []struct {
		name    string
		walkers int
		bytes   int64
		want    time.Duration
	}{
		{"no walkers", 0, 1 << 20, TokenWalkSpreadFloor},
		{"no tokens", 2000, 0, TokenWalkSpreadFloor},
		// 1,000 tokens of about 410 bytes: 820 MB over 200 MB/s is 4.1 s.
		{"1,000 tokens, 2,000 nodes: the floor", 2000, 410_000, TokenWalkSpreadFloor},
		// 50,000 tokens: 41 GB over 200 MB/s is 205 s, about 3.4 minutes.
		{"50,000 tokens, 2,000 nodes: grows", 2000, 20_500_000, 205 * time.Second},
		{"past the cap", 2000, 200_000_000, TokenWalkSpreadCap},
	} {
		if got := tokenWalkSpread(tc.walkers, tc.bytes); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	// Servers and dead members do not walk; workers, gateways, the legacy
	// mixed role and an older build that gossips no role do (the longer
	// spread is the safe side).
	members := []Member{
		{NodeID: "s1", Alive: true, Role: config.NodeRoleServer},
		{NodeID: "w1", Alive: true, Role: config.NodeRoleWorker},
		{NodeID: "w2", Alive: false, Role: config.NodeRoleWorker},
		{NodeID: "g1", Alive: true, Role: config.NodeRoleIngress},
		{NodeID: "m1", Alive: true, Role: config.NodeRoleMixed},
		{NodeID: "old", Alive: true},
	}
	if got := tokenWalkers(members); got != 4 {
		t.Fatalf("walkers = %d, want 4", got)
	}
	// A cluster with no gossip view counts no walkers: the floor.
	c := &Cluster{fsm: newPlacementFSM()}
	if got := c.cellGenerationTokenWalkSpread(); got != TokenWalkSpreadFloor {
		t.Fatalf("no members: %v", got)
	}
}

// TestCellGenerationSpreadHeader: the leader writes whole seconds, rounded
// up; a node reads only a positive whole number and never past the cap.
func TestCellGenerationSpreadHeader(t *testing.T) {
	w := httptest.NewRecorder()
	if got := setCellGenerationSpread(w, 30500*time.Millisecond); got != 31 || w.Header().Get(HeaderCellGenerationSpread) != "31" {
		t.Fatalf("written %d, header %q", got, w.Header().Get(HeaderCellGenerationSpread))
	}
	for _, tc := range []struct {
		value string
		want  time.Duration
	}{
		{"", 0},
		{"45", 45 * time.Second},
		{" 45 ", 45 * time.Second},
		{"0", 0},
		{"-3", 0},
		{"1.5", 0},
		{"x", 0},
		{"100000", TokenWalkSpreadCap},
	} {
		h := http.Header{}
		if tc.value != "" {
			h.Set(HeaderCellGenerationSpread, tc.value)
		}
		if got := parseCellGenerationSpread(h); got != tc.want {
			t.Errorf("parse %q = %v, want %v", tc.value, got, tc.want)
		}
	}
}

// spreadGenGate is a gate whose leader judges a spread, as *Cluster does.
type spreadGenGate struct {
	*fakeGenGate
	spread time.Duration
}

func (g spreadGenGate) cellGenerationTokenWalkSpread() time.Duration { return g.spread }

// TestCellGenerationProbeSpread: a reset answer carries the leader's
// spread, and the node's verdict reads it; a match or an adopt carries
// none, and neither does a leader without the spread (an older build).
func TestCellGenerationProbeSpread(t *testing.T) {
	a, b := genID('a'), genID('b')
	restored := []CellGeneration{genBoot(a), genRestore(b, a, 9)}
	ask := func(gate cellGenerationGate, seen string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, InternalCellGenerationPath, nil)
		r.Header.Set(HeaderCellGenerationSeen, seen)
		w := httptest.NewRecorder()
		admitCellGeneration(gate, w, r, true)
		return w
	}
	w := ask(spreadGenGate{&fakeGenGate{hist: restored, ready: true}, 90 * time.Second}, a)
	var ans cellGenerationProbeAnswer
	if err := json.NewDecoder(w.Body).Decode(&ans); err != nil || ans.Verdict != "reset" || ans.SpreadSeconds != 90 || w.Header().Get(HeaderCellGenerationSpread) != "90" {
		t.Fatalf("reset answer %+v, %v, header %q", ans, err, w.Header().Get(HeaderCellGenerationSpread))
	}
	v, err := parseProbeAnswer(w.Header())
	if err != nil || v.kind != verdictReset || v.spread != 90*time.Second {
		t.Fatalf("verdict %+v, %v", v, err)
	}
	if w := ask(spreadGenGate{&fakeGenGate{hist: restored, ready: true}, time.Minute}, b); w.Header().Get(HeaderCellGenerationSpread) != "" {
		t.Fatal("a match carried a spread")
	}
	if w := ask(&fakeGenGate{hist: restored, ready: true}, a); w.Header().Get(HeaderCellGenerationSpread) != "" {
		t.Fatal("a gate with no spread sent one")
	} else if v, _ := parseProbeAnswer(w.Header()); v.spread != 0 {
		t.Fatalf("no header read as %v", v.spread)
	}
}

// TestCarryCut (section 2.4, P2-2 and P3-1): the answer's cut when it is an
// index; otherwise the smaller root cut, where "none" bounds nothing; and
// unknown when no index is left.
func TestCarryCut(t *testing.T) {
	for _, tc := range []struct{ cut, prevRoot, root, want string }{
		{"40", "none", "unknown", "40"},
		{"unknown", "none", "30", "30"},
		{"unknown", "20", "30", "20"},
		{"unknown", "30", "20", "20"},
		{"unknown", "none", "none", CarryCutUnknown},
		{"unknown", "unknown", "30", CarryCutUnknown},
		{"unknown", "30", "", CarryCutUnknown},
		{"", "none", "12", "12"},
	} {
		if got := carryCut(tc.cut, tc.prevRoot, tc.root); got != tc.want {
			t.Errorf("carryCut(%q, %q, %q) = %q, want %q", tc.cut, tc.prevRoot, tc.root, got, tc.want)
		}
	}
}

// fakeCarryStore is fakeGenStore that also keeps carry bases, as the
// node's database does (store migration 23).
type fakeCarryStore struct {
	fakeGenStore
	bases   []CellGenerationCarryBase
	baseErr error
}

func (s *fakeCarryStore) ConfirmCellGenerationWithCarryBase(ctx context.Context, id, rootCut string, now time.Time, base CellGenerationCarryBase) (CellGenerationRecord, error) {
	if s.baseErr != nil {
		return CellGenerationRecord{}, s.baseErr
	}
	s.bases = append(s.bases, base)
	return s.ConfirmCellGeneration(ctx, id, rootCut, now)
}

// TestNodeCellGenerationCarryBase (section 2.4, P3-4): a reset stores the
// token copy and the carry cut in the confirm itself; a node with no copy,
// or no mirror, stores the cut alone, which moves a stored base to the new
// id (review P2-A on #2117); an adopt and a store without bases store
// none; a failed base write confirms nothing; the event carries the spread.
func TestNodeCellGenerationCarryBase(t *testing.T) {
	ctx := context.Background()
	a, b, c := genID('a'), genID('b'), genID('c')
	st := &fakeCarryStore{}
	g, err := loadNodeCellGeneration(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	events, unsubscribe := g.subscribe()
	defer unsubscribe()
	have := true
	src := func() (CellGenerationTokenCopy, bool) {
		return CellGenerationTokenCopy{Cursor: 90, TokenIDs: []string{"tok_1", "tok_2"}, Generation: a}, have
	}
	g.tokenCopy.Store(&src)

	// An adopt stores no base.
	if err := g.confirm(ctx, a, "none", false, ""); err != nil || len(st.bases) != 0 || st.confirms != 1 {
		t.Fatalf("adopt: %v, bases %v", err, st.bases)
	}
	<-events
	// A reset stores the copy with the carry cut, and passes the spread on.
	if err := g.confirmWith(ctx, b, "40", true, "unknown", 2*time.Minute); err != nil {
		t.Fatal(err)
	}
	want := CellGenerationCarryBase{CellGenerationTokenCopy: CellGenerationTokenCopy{Cursor: 90, TokenIDs: []string{"tok_1", "tok_2"}}, Cut: "40"}
	if len(st.bases) != 1 || st.bases[0].Cut != want.Cut || st.bases[0].Cursor != 90 || !slices.Equal(st.bases[0].TokenIDs, want.TokenIDs) ||
		st.bases[0].Generation != a {
		t.Fatalf("base %+v, want %+v", st.bases, want)
	}
	if ev := <-events; !ev.Reset || ev.Spread != 2*time.Minute || ev.ID != b {
		t.Fatalf("event %+v", ev)
	}
	// A failed base write confirms nothing and tells no one.
	st.baseErr = errors.New("disk full")
	if err := g.confirmWith(ctx, c, "none", true, "50", 0); err == nil || g.current().ID != b {
		t.Fatalf("a failed base write: %v, id %q", err, g.current().ID)
	}
	select {
	case ev := <-events:
		t.Fatalf("an event after a failed confirm: %+v", ev)
	default:
	}
	st.baseErr = nil
	// No copy: the cut alone.
	have = false
	if err := g.confirmWith(ctx, c, "none", true, "50", 0); err != nil || len(st.bases) != 2 || g.current().ID != c ||
		!st.bases[1].CutOnly || st.bases[1].Cut != "50" || st.bases[1].TokenIDs != nil {
		t.Fatalf("no copy: %v, bases %+v", err, st.bases)
	}
	<-events
	// No mirror at all: the cut alone.
	g.tokenCopy.Store(nil)
	if err := g.confirmWith(ctx, genID('d'), "none", true, "60", 0); err != nil || len(st.bases) != 3 || !st.bases[2].CutOnly {
		t.Fatalf("a node without a mirror: %v, bases %+v", err, st.bases)
	}
	<-events

	// A store that keeps no bases: a plain confirm, even with a copy.
	plain := &fakeGenStore{}
	g2, _ := loadNodeCellGeneration(ctx, plain)
	g2.tokenCopy.Store(&src)
	have = true
	if err := g2.confirmWith(ctx, b, "none", true, "40", 0); err != nil || plain.confirms != 1 {
		t.Fatalf("a store without bases: %v, confirms %d", err, plain.confirms)
	}
	// No store at all: memory only.
	g3, _ := loadNodeCellGeneration(ctx, nil)
	g3.tokenCopy.Store(&src)
	if err := g3.confirmWith(ctx, b, "none", true, "40", 0); err != nil || g3.current().ID != b {
		t.Fatalf("no store: %v", err)
	}
}

// TestAgentSetCellGenerationTokenCopy: the service hands the agent its
// mirror's copy, and can take it back; a nil agent or one without the rule
// ignores it.
func TestAgentSetCellGenerationTokenCopy(t *testing.T) {
	var none *Agent
	none.SetCellGenerationTokenCopy(func() (CellGenerationTokenCopy, bool) { return CellGenerationTokenCopy{}, true })
	(&Agent{}).SetCellGenerationTokenCopy(nil)
	a := &Agent{cellGen: &nodeCellGeneration{}}
	a.SetCellGenerationTokenCopy(func() (CellGenerationTokenCopy, bool) { return CellGenerationTokenCopy{Cursor: 7}, true })
	if src := a.cellGen.tokenCopy.Load(); src == nil {
		t.Fatal("the source was not kept")
	} else if cp, ok := (*src)(); !ok || cp.Cursor != 7 {
		t.Fatalf("source = %+v, %v", cp, ok)
	}
	a.SetCellGenerationTokenCopy(nil)
	if a.cellGen.tokenCopy.Load() != nil {
		t.Fatal("a nil source did not clear it")
	}
}

// TestAPITokenStateEncodedBytes: the bytes the spread reads follow puts,
// deletes and a restore, and equal a full count.
func TestAPITokenStateEncodedBytes(t *testing.T) {
	l := newTokenLog(t)
	s := l.fsm.apiTokens()
	count := func() int64 {
		var n int64
		for _, rec := range s.byID {
			n += int64(apiTokenEncodedSize(rec))
		}
		return n
	}
	var recs []identity.TokenRecord
	for i := 0; i < 3; i++ {
		rec := newTokenRecord(t, "b"+itoa(i), "payments", controlplane.RoleRunner)
		l.put(rec)
		recs = append(recs, rec)
	}
	l.put(recs[0]) // a retried create changes nothing
	if got := s.encodedBytes(); got == 0 || got != count() {
		t.Fatalf("after puts: %d, count %d", got, count())
	}
	l.del(recs[1].ID)
	l.del(recs[1].ID) // an idempotent revoke changes nothing
	if got := s.encodedBytes(); got != count() {
		t.Fatalf("after a delete: %d, count %d", got, count())
	}
	s.restore([]identity.TokenRecord{recs[2], recs[2]}, 9)
	if got := s.encodedBytes(); got != int64(apiTokenEncodedSize(&recs[2])) {
		t.Fatalf("after a restore: %d", got)
	}
}

// TestCellGenerationTokenMetrics: the token mirror's reset is counted with
// the other followers', and its resetting series is there from the start.
func TestCellGenerationTokenMetrics(t *testing.T) {
	before := expvarMapInt(cellGenerationResets, "tokens")
	NoteCellGenerationTokenReset()
	if expvarMapInt(cellGenerationResets, "tokens")-before != 1 {
		t.Fatal("the token reset was not counted")
	}
	SetCellGenerationTokensResetting(true)
	if cellGenerationResetting.Get("tokens").String() != "1" {
		t.Fatal("resetting{key=tokens} is not 1")
	}
	SetCellGenerationTokensResetting(false)
	if cellGenerationResetting.Get("tokens").String() != "0" {
		t.Fatal("resetting{key=tokens} is not back to 0")
	}
}
