package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
)

// fakeGenStore is the node's database half (state.db cell_generation),
// with the store's Recent rule: the previous id first, at most four, never
// the new id.
type fakeGenStore struct {
	mu         sync.Mutex
	rec        CellGenerationRecord
	ok         bool
	readErr    error
	confirmErr error
	confirms   int
}

func (s *fakeGenStore) CellGeneration(context.Context) (CellGenerationRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rec, s.ok, s.readErr
}

func (s *fakeGenStore) ConfirmCellGeneration(_ context.Context, id, rootCut string, _ time.Time) (CellGenerationRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.confirmErr != nil {
		return CellGenerationRecord{}, s.confirmErr
	}
	next := CellGenerationRecord{ID: id, RootCut: rootCut}
	for _, r := range append([]string{s.rec.ID}, s.rec.Recent...) {
		if r != "" && r != id && len(next.Recent) < 4 {
			next.Recent = append(next.Recent, r)
		}
	}
	s.rec, s.ok = next, true
	s.confirms++
	return next, nil
}

// TestNodeCellGenerationCheckAnswer pins the node rule (design note 2.3):
// which answers a node takes, which stamped 503s are a mismatch that arms
// the hold, and which refusals keep their own meaning.
func TestNodeCellGenerationCheckAnswer(t *testing.T) {
	a, b, w := genID('a'), genID('b'), genID('f')
	held := CellGenerationRecord{ID: a, Recent: []string{w}}
	// moved is a node that sent a (or none) and confirmed b while the call
	// was in flight, through another call's probe.
	moved := CellGenerationRecord{ID: b, Recent: []string{a, w}}
	cases := []struct {
		name   string
		rec    CellGenerationRecord
		sent   string // "" sends none; "-" sends rec.ID
		status int
		got    string
		want   string // "", "nottaken" (next server), "refused" (stop), "mismatch"
		armed  bool
		stale  bool
	}{
		{"match", held, "-", 200, a, "", false, false},
		{"none held, unstamped 2xx", CellGenerationRecord{}, "-", 200, "", "", false, false},
		{"none held, unstamped 503", CellGenerationRecord{}, "-", 503, "", "", false, false},
		{"held, unstamped 2xx: an obsolete server", held, "-", 200, "", "nottaken", false, false},
		{"held, unstamped 503: the next server", held, "-", 503, "", "", false, false},
		// Review P3-2 on #2079: a refusal with no header from an obsolete or
		// split-off server is no answer about this cell.
		{"held, unstamped 304: not taken", held, "-", 304, "", "nottaken", false, false},
		{"held, unstamped 404: not taken", held, "-", 404, "", "nottaken", false, false},
		{"held, unstamped 409: not taken", held, "-", 409, "", "nottaken", false, false},
		{"held, unstamped 410: not taken", held, "-", 410, "", "nottaken", false, false},
		{"none held, unstamped 404 keeps its meaning", CellGenerationRecord{}, "-", 404, "", "", false, false},
		{"an old id's 2xx", held, "-", 200, w, "nottaken", false, true},
		{"an old id's 503: the next server", held, "-", 503, w, "", false, true},
		{"another id's 503", held, "-", 503, b, "mismatch", true, false},
		{"none held, a stamped 503", CellGenerationRecord{}, "-", 503, a, "mismatch", true, false},
		{"another id's 2xx", held, "-", 200, b, "refused", true, false},
		{"none held, a stamped 2xx", CellGenerationRecord{}, "-", 200, a, "refused", true, false},
		{"another id's 404 keeps its meaning", held, "-", 404, b, "", false, false},
		// In flight across another call's confirm: judged by what was sent.
		{"sent none, 503 stamped the id adopted meanwhile: still a mismatch", CellGenerationRecord{ID: a}, "", 503, a, "mismatch", true, false},
		{"sent none, unstamped 2xx (a write that straddled the first id): taken", CellGenerationRecord{ID: a}, "", 200, "", "", false, false},
		{"sent the old id, its 2xx: taken, never run again", moved, a, 200, a, "", false, false},
		{"sent the old id, a 503 stamped the new one: a mismatch", moved, a, 503, b, "mismatch", true, false},
		{"sent the old id, a 2xx stamped the new one: taken", moved, a, 200, b, "", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := &nodeCellGeneration{rec: tc.rec}
			sent := tc.sent
			if sent == "-" {
				sent = tc.rec.ID
			}
			stale, err := g.checkAnswer(tc.status, sent, tc.got)
			if stale != tc.stale {
				t.Fatalf("stale = %v for %q", stale, tc.got)
			}
			var mm *cellGenerationMismatchError
			switch tc.want {
			case "":
				if err != nil {
					t.Fatalf("err = %v, want the answer taken", err)
				}
			case "nottaken":
				if !errors.Is(err, errCellGenerationAnswerNotTaken) || !errors.Is(err, ErrNotLeader) {
					t.Fatalf("err = %v, want not taken and asked of the next server", err)
				}
			case "refused":
				if !errors.Is(err, errCellGenerationAnswerRefused) || errors.Is(err, ErrNotLeader) {
					t.Fatalf("err = %v, want refused and not retried elsewhere", err)
				}
			case "mismatch":
				if !errors.As(err, &mm) || mm.got != tc.got || !errors.Is(err, ErrNotLeader) {
					t.Fatalf("err = %v, want a mismatch naming %s that reads as a 503", err, tc.got)
				}
			}
			if g.unconfirmed.Load() != tc.armed {
				t.Fatalf("hold armed = %v, want %v", g.unconfirmed.Load(), tc.armed)
			}
		})
	}
}

// TestNodeCellGenerationResolve walks one node through an adopt, a reset,
// and the failures: the probe is single-flight, a caller that waited
// behind a reset does not retry, and the hold stays armed until a probe
// confirms.
func TestNodeCellGenerationResolve(t *testing.T) {
	ctx := context.Background()
	a, b, c := genID('a'), genID('b'), genID('c')
	st := &fakeGenStore{}
	g, err := loadNodeCellGeneration(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	events, cancel := g.subscribe()
	defer cancel()
	var asks atomic.Int32
	answer := func(v probeVerdict, err error) func(context.Context, string) (probeVerdict, error) {
		return func(context.Context, string) (probeVerdict, error) {
			asks.Add(1)
			return v, err
		}
	}
	nextEvent := func() CellGenerationEvent {
		t.Helper()
		select {
		case ev := <-events:
			return ev
		default:
			t.Fatal("no event")
		}
		return CellGenerationEvent{}
	}

	// A node with none, at the first id: adopt, written to the database.
	g.arm()
	adopt0 := expvarMapValue(cellGenerationNodeConfirms, "adopt")
	kind, err := g.resolve(ctx, a, answer(probeVerdict{id: a, kind: verdictAdopt, rootCut: "none"}, nil))
	if err != nil || kind != verdictAdopt || g.current().ID != a || g.unconfirmed.Load() || st.confirms != 1 {
		t.Fatalf("adopt: kind %d err %v id %q armed %v confirms %d", kind, err, g.current().ID, g.unconfirmed.Load(), st.confirms)
	}
	if expvarMapValue(cellGenerationNodeConfirms, "adopt") != adopt0+1 {
		t.Fatal("adopt not counted")
	}
	if ev := nextEvent(); ev.ID != a || ev.Previous != "" || ev.Reset {
		t.Fatalf("adopt event %+v", ev)
	}
	// A caller that waited behind that probe asks nothing and retries.
	asks.Store(0)
	if kind, err := g.resolve(ctx, a, answer(probeVerdict{}, errors.New("must not ask"))); err != nil || kind != verdictAdopt || asks.Load() != 0 {
		t.Fatalf("waiter: kind %d err %v asks %d", kind, err, asks.Load())
	}

	// A restore: reset to b with the cut, the old id kept as recent.
	g.arm()
	kind, err = g.resolve(ctx, b, answer(probeVerdict{id: b, kind: verdictReset, cut: "9", rootCut: "9"}, nil))
	if err != nil || kind != verdictReset || g.current().ID != b || !slices.Equal(g.current().Recent, []string{a}) || g.unconfirmed.Load() {
		t.Fatalf("reset: kind %d err %v rec %+v armed %v", kind, err, g.current(), g.unconfirmed.Load())
	}
	if ev := nextEvent(); ev.ID != b || ev.Previous != a || !ev.Reset || ev.Cut != "9" {
		t.Fatalf("reset event %+v", ev)
	}
	// A caller that waited behind the reset must not retry either.
	if kind, err := g.resolve(ctx, b, answer(probeVerdict{}, errors.New("must not ask"))); err != nil || kind != verdictReset {
		t.Fatalf("waiter behind a reset: kind %d err %v", kind, err)
	}

	// A failed probe leaves the hold armed.
	g.arm()
	failed0 := expvarMapValue(cellGenerationNodeRefused, "probe_failed")
	if _, err := g.resolve(ctx, c, answer(probeVerdict{}, errors.New("leader down"))); err == nil || !g.unconfirmed.Load() {
		t.Fatalf("probe failure: err %v armed %v", err, g.unconfirmed.Load())
	}
	if expvarMapValue(cellGenerationNodeRefused, "probe_failed") != failed0+1 {
		t.Fatal("probe failure not counted")
	}
	// A match for this node's own id: nothing changes, the hold ends.
	if kind, err := g.resolve(ctx, c, answer(probeVerdict{id: b, kind: verdictMatch}, nil)); err != nil || kind != verdictMatch || g.unconfirmed.Load() {
		t.Fatalf("match: kind %d err %v armed %v", kind, err, g.unconfirmed.Load())
	}
	// Answers this build never gives are not taken.
	g.arm()
	bad := []probeVerdict{
		{id: c, kind: verdictMatch},
		{id: c, kind: verdictAdopt, rootCut: "none"},
	}
	for _, v := range bad {
		if _, err := g.resolve(ctx, c, answer(v, nil)); err == nil || g.current().ID != b || !g.unconfirmed.Load() {
			t.Fatalf("answer %+v taken: err %v id %q", v, err, g.current().ID)
		}
	}
	// The database refusing the write leaves the id and the hold.
	st.confirmErr = errors.New("disk full")
	if _, err := g.resolve(ctx, c, answer(probeVerdict{id: c, kind: verdictReset, cut: "unknown", rootCut: "9"}, nil)); err == nil || g.current().ID != b || !g.unconfirmed.Load() {
		t.Fatalf("store failure: err %v id %q", err, g.current().ID)
	}
	st.confirmErr = nil
	if _, err := g.resolve(ctx, c, answer(probeVerdict{id: c, kind: verdictAdopt, rootCut: "none"}, nil)); err == nil {
		t.Fatal("adopt taken by a node holding an id")
	}
}

// TestNodeCellGenerationLastKindAfterReset (review P3-3 on #2079): a later
// probe that only matches does not turn the reset into a match, so a call
// sent under the old id that lands after it still gets the reset and is
// not sent again before the node reloads.
func TestNodeCellGenerationLastKindAfterReset(t *testing.T) {
	ctx := context.Background()
	a, b := genID('a'), genID('b')
	g := &nodeCellGeneration{rec: CellGenerationRecord{ID: a}}
	answer := func(v probeVerdict) func(context.Context, string) (probeVerdict, error) {
		return func(context.Context, string) (probeVerdict, error) { return v, nil }
	}
	if k, err := g.resolve(ctx, b, answer(probeVerdict{id: b, kind: verdictReset, cut: "9", rootCut: "9"})); err != nil || k != verdictReset {
		t.Fatalf("reset probe = %v, %v", k, err)
	}
	// A stale answer's background probe (kickStale) finds the cell on b.
	if k, err := g.resolve(ctx, "", answer(probeVerdict{id: b, kind: verdictMatch, rootCut: "9"})); err != nil || k != verdictMatch {
		t.Fatalf("match probe = %v, %v", k, err)
	}
	// A call sent under a before the reset lands now: a 503 stamped b.
	k, err := g.resolve(ctx, b, func(context.Context, string) (probeVerdict, error) {
		t.Fatal("the probe ran again for an id already confirmed")
		return probeVerdict{}, nil
	})
	if err != nil || k != verdictReset {
		t.Fatalf("a call sent before the reset reads %v, %v; want the reset", k, err)
	}
}

// TestParseProbeAnswer: the headers are the contract; a malformed answer
// confirms nothing.
func TestParseProbeAnswer(t *testing.T) {
	a := genID('a')
	h := func(kv ...string) http.Header {
		out := http.Header{}
		for i := 0; i+1 < len(kv); i += 2 {
			out.Set(kv[i], kv[i+1])
		}
		return out
	}
	cases := []struct {
		name string
		h    http.Header
		ok   bool
		kind generationVerdictKind
		cut  string
	}{
		{"match", h(HeaderCellGeneration, a, HeaderCellGenerationRootCut, "9"), true, verdictMatch, ""},
		{"adopt", h(HeaderCellGeneration, a, HeaderCellGenerationRootCut, "none", HeaderCellGenerationAdopt, "1"), true, verdictAdopt, ""},
		{"reset", h(HeaderCellGeneration, a, HeaderCellGenerationRootCut, "unknown", HeaderCellGenerationCut, "12"), true, verdictReset, "12"},
		{"reset, unknown cut", h(HeaderCellGeneration, a, HeaderCellGenerationRootCut, "9", HeaderCellGenerationCut, "unknown"), true, verdictReset, "unknown"},
		{"no id", h(HeaderCellGenerationRootCut, "9"), false, 0, ""},
		{"a bad id", h(HeaderCellGeneration, "A", HeaderCellGenerationRootCut, "9"), false, 0, ""},
		{"no root cut", h(HeaderCellGeneration, a), false, 0, ""},
		{"a bad root cut", h(HeaderCellGeneration, a, HeaderCellGenerationRootCut, "-1"), false, 0, ""},
		{"a cut of none", h(HeaderCellGeneration, a, HeaderCellGenerationRootCut, "9", HeaderCellGenerationCut, "none"), false, 0, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, err := parseProbeAnswer(tc.h)
			if (err == nil) != tc.ok {
				t.Fatalf("err = %v, want ok %v", err, tc.ok)
			}
			if tc.ok && (v.kind != tc.kind || v.cut != tc.cut || v.id != a) {
				t.Fatalf("verdict %+v", v)
			}
		})
	}
}

// TestLoadNodeCellGeneration: an unreadable database stops the start; a
// node must not call itself "none" over a database that holds an id.
func TestLoadNodeCellGeneration(t *testing.T) {
	ctx := context.Background()
	a := genID('a')
	g, err := loadNodeCellGeneration(ctx, nil)
	if err != nil || g.seen() != CellGenerationSeenNone {
		t.Fatalf("no store: %v %q", err, g.seen())
	}
	if _, err := loadNodeCellGeneration(ctx, &fakeGenStore{readErr: errors.New("locked")}); err == nil {
		t.Fatal("a read error started the node")
	}
	g, err = loadNodeCellGeneration(ctx, &fakeGenStore{rec: CellGenerationRecord{ID: a}, ok: true})
	if err != nil || g.seen() != a {
		t.Fatalf("stored id: %v %q", err, g.seen())
	}
	// With no database the node keeps the recent ids in memory, bounded,
	// newest first, never the current id.
	g, _ = loadNodeCellGeneration(ctx, nil)
	for _, c := range []byte("abcdefa") {
		if err := g.confirm(ctx, genID(c), "none", false, ""); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{genID('f'), genID('e'), genID('d'), genID('c')}
	if got := g.current(); got.ID != a || !slices.Equal(got.Recent, want) {
		t.Fatalf("in-memory record %+v", got)
	}
}

// TestNodeCellGenerationSubscribe: a slow subscriber is never blocked on;
// it is told it missed events, and treats that as a reset.
func TestNodeCellGenerationSubscribe(t *testing.T) {
	ctx := context.Background()
	g, _ := loadNodeCellGeneration(ctx, nil)
	ch, cancel := g.subscribe()
	for i := range 17 {
		if err := g.confirm(ctx, genID(byte('a'+i)), "none", false, ""); err != nil {
			t.Fatal(err)
		}
	}
	for range 16 {
		if ev := <-ch; ev.Overflow {
			t.Fatal("overflow before the buffer filled")
		}
	}
	if err := g.confirm(ctx, genID('z'), "none", true, "unknown"); err != nil {
		t.Fatal(err)
	}
	if ev := <-ch; !ev.Overflow || ev.ID != genID('z') || !ev.Reset {
		t.Fatalf("after a drop: %+v", ev)
	}
	// The same id again is no change and no event.
	if err := g.confirm(ctx, genID('z'), "none", false, ""); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-ch:
		t.Fatalf("event for no change: %+v", ev)
	default:
	}
	cancel()
	cancel()
	g.subMu.Lock()
	n := len(g.subs)
	g.subMu.Unlock()
	if n != 0 {
		t.Fatalf("%d subscribers after cancel", n)
	}
}

// TestCellGenerationWentBack: a cell that answers with an id this node
// held before is split brain or an unmarked restore (P2-2, P3-11). The
// node keeps its id, counts old_id (the WentBack alert) and holds; a
// server's self-confirm does the same; and stale answers, which alone
// can show it when every server went back, start a probe at most once
// per spacing, without arming the hold for a follower that only lags.
func TestCellGenerationWentBack(t *testing.T) {
	ctx := context.Background()
	a, b := genID('a'), genID('b')
	wentBack := func() int64 { return expvarMapValue(cellGenerationNodeRefused, "old_id") }

	g, _ := loadNodeCellGeneration(ctx, &fakeGenStore{rec: CellGenerationRecord{ID: b, Recent: []string{a}}, ok: true})
	n0 := wentBack()
	for _, v := range []probeVerdict{
		{id: a, kind: verdictReset, cut: "unknown", rootCut: "none"},
		{id: a, kind: verdictAdopt, rootCut: "none"},
	} {
		if _, err := g.resolve(ctx, a, func(context.Context, string) (probeVerdict, error) { return v, nil }); !errors.Is(err, errCellGenerationWentBack) {
			t.Fatalf("answer %+v: err %v", v, err)
		}
	}
	if g.current().ID != b || !g.unconfirmed.Load() || wentBack() != n0+2 {
		t.Fatalf("id %q armed %v old_id %d", g.current().ID, g.unconfirmed.Load(), wentBack()-n0)
	}

	// A server whose FSM is on an id its database held before.
	st := &fakeGenStore{rec: CellGenerationRecord{ID: b, Recent: []string{a}}, ok: true}
	c := &Cluster{fsm: newPlacementFSM()}
	c.cellNode, _ = loadNodeCellGeneration(ctx, st)
	applyDenyLogAt(t, c.fsm, 5, genChangeCmd(genBoot(a)))
	if err := c.selfConfirmCellGeneration(ctx); !errors.Is(err, errCellGenerationWentBack) || c.CellGeneration() != b || !c.CellGenerationUnconfirmed() || st.confirms != 0 {
		t.Fatalf("server went back: err %v id %q", err, c.CellGeneration())
	}

	// Stale answers: one probe per spacing, the hold not armed by them.
	old := cellGenerationStaleProbeEvery
	cellGenerationStaleProbeEvery = time.Hour
	t.Cleanup(func() { cellGenerationStaleProbeEvery = old })
	g2, _ := loadNodeCellGeneration(ctx, &fakeGenStore{rec: CellGenerationRecord{ID: b, Recent: []string{a}}, ok: true})
	var asks atomic.Int32
	done := make(chan struct{}, 4)
	lagging := func(context.Context, string) (probeVerdict, error) {
		asks.Add(1)
		defer func() { done <- struct{}{} }()
		return probeVerdict{id: b, kind: verdictMatch, rootCut: "none"}, nil
	}
	if stale, err := g2.checkAnswer(503, b, a); !stale || err != nil || g2.unconfirmed.Load() {
		t.Fatalf("stale 503: %v %v armed %v", stale, err, g2.unconfirmed.Load())
	}
	g2.kickStale(lagging)
	<-done
	// Wait for the first probe to end, so only the spacing can stop the
	// second.
	for wait := time.Now().Add(5 * time.Second); g2.kicking.Load() && time.Now().Before(wait); {
		time.Sleep(time.Millisecond)
	}
	g2.kickStale(lagging)
	time.Sleep(20 * time.Millisecond)
	if asks.Load() != 1 || g2.unconfirmed.Load() || g2.current().ID != b {
		t.Fatalf("asks %d armed %v", asks.Load(), g2.unconfirmed.Load())
	}
	// The cell itself went back: the spaced probe finds it.
	g2.staleProbeAt.Store(0)
	n1 := wentBack()
	g2.kickStale(func(context.Context, string) (probeVerdict, error) {
		defer func() { done <- struct{}{} }()
		return probeVerdict{id: a, kind: verdictReset, cut: "unknown", rootCut: "none"}, nil
	})
	<-done
	deadline := time.Now().Add(5 * time.Second)
	for wentBack() != n1+1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if wentBack() != n1+1 || !g2.unconfirmed.Load() || g2.current().ID != b {
		t.Fatalf("went back not found: old_id %d armed %v id %q", wentBack()-n1, g2.unconfirmed.Load(), g2.current().ID)
	}
}

// TestNodeCellGenerationKick: the background probe runs only while the
// hold is armed, and one at a time.
func TestNodeCellGenerationKick(t *testing.T) {
	a := genID('a')
	g, _ := loadNodeCellGeneration(context.Background(), nil)
	var asks atomic.Int32
	release := make(chan struct{})
	ask := func(context.Context, string) (probeVerdict, error) {
		asks.Add(1)
		<-release
		return probeVerdict{id: a, kind: verdictAdopt, rootCut: "none"}, nil
	}
	g.kick(a, ask)
	time.Sleep(20 * time.Millisecond)
	if asks.Load() != 0 {
		t.Fatal("kicked with no hold armed")
	}
	g.arm()
	g.kick(a, ask)
	deadline := time.Now().Add(5 * time.Second)
	for asks.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	g.kick(a, ask)
	g.kick(a, ask)
	close(release)
	for (g.unconfirmed.Load() || g.kicking.Load()) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if asks.Load() != 1 || g.current().ID != a || g.unconfirmed.Load() {
		t.Fatalf("asks %d id %q armed %v", asks.Load(), g.current().ID, g.unconfirmed.Load())
	}
}

// genServerHarness is a server tier of one: the real admit rules over a
// fake gate, the probe, and a handler that counts the calls that ran.
func genServerHarness(gate *fakeGenGate, runs *atomic.Int32) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probe := r.URL.Path == InternalCellGenerationPath
		if _, ok := admitCellGeneration(gate, w, r, probe); !ok {
			return
		}
		runs.Add(1)
		w.WriteHeader(http.StatusOK)
	})
}

// TestAgentCellGenerationRule is P2-1 end to end over the agent's real
// control-plane path: a create sent with "none" at the first-id upgrade is
// refused before any handler runs, the agent adopts the id and sends it
// again once, and it runs exactly once; a node whose id a restore left
// behind runs nothing and gets ErrCellGenerationUnconfirmed; a new node
// confirms its id at start.
func TestAgentCellGenerationRule(t *testing.T) {
	a, b := genID('a'), genID('b')
	first := []CellGeneration{{ID: a, Reason: CellGenerationBootstrap, Index: 5}}
	restored := []CellGeneration{first[0], {ID: b, From: a, CutIndex: 9, Reason: CellGenerationRestore, Index: 12}}
	reserve := func(agent *Agent) error {
		return agent.ReserveOnTarget(context.Background(), "sb-gen", PlacementTarget{NodeID: "node2", APIURL: "http://node2"}, nil,
			PlacementSecrets{IncarnationID: "inc"}, time.Minute)
	}

	t.Run("first id: refused, adopted, run once", func(t *testing.T) {
		var runs atomic.Int32
		agent := newAgentControlPlaneHarness(t, genServerHarness(&fakeGenGate{hist: first, ready: true}, &runs))
		agent.cellGen, _ = loadNodeCellGeneration(context.Background(), nil)
		refused0 := expvarMapValue(cellGenerationMismatch, "leader_503")
		adopt0 := expvarMapValue(cellGenerationNodeConfirms, "adopt")
		if err := reserve(agent); err != nil {
			t.Fatalf("reserve: %v", err)
		}
		if runs.Load() != 1 {
			t.Fatalf("the place op ran %d times, want once", runs.Load())
		}
		if expvarMapValue(cellGenerationMismatch, "leader_503") != refused0+1 || expvarMapValue(cellGenerationNodeConfirms, "adopt") != adopt0+1 {
			t.Fatal("the first try was not refused, or the id not adopted")
		}
		if agent.CellGeneration() != a || agent.CellGenerationUnconfirmed() {
			t.Fatalf("id %q unconfirmed %v", agent.CellGeneration(), agent.CellGenerationUnconfirmed())
		}
	})

	t.Run("the cell moves on between the adopt and the retry: refused, run nothing", func(t *testing.T) {
		// The probe answers adopt a; the data route is already on b. The
		// retry under a gets another stamped 503, and the call stops there:
		// one retry, never a loop.
		var runs atomic.Int32
		probeGate := &fakeGenGate{hist: first, ready: true}
		dataGate := &fakeGenGate{hist: restored, ready: true}
		agent := newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == InternalCellGenerationPath {
				admitCellGeneration(probeGate, w, r, true)
				return
			}
			if _, ok := admitCellGeneration(dataGate, w, r, false); ok {
				runs.Add(1)
				w.WriteHeader(http.StatusOK)
			}
		}))
		agent.cellGen, _ = loadNodeCellGeneration(context.Background(), nil)
		if err := reserve(agent); !errors.Is(err, ErrCellGenerationUnconfirmed) {
			t.Fatalf("reserve = %v, want ErrCellGenerationUnconfirmed", err)
		}
		if runs.Load() != 0 || agent.CellGeneration() != a {
			t.Fatalf("runs %d id %q, want 0 runs on the adopted id", runs.Load(), agent.CellGeneration())
		}
	})

	t.Run("a node a restore left behind runs nothing", func(t *testing.T) {
		var runs atomic.Int32
		agent := newAgentControlPlaneHarness(t, genServerHarness(&fakeGenGate{hist: restored, ready: true}, &runs))
		agent.cellGen, _ = loadNodeCellGeneration(context.Background(), &fakeGenStore{rec: CellGenerationRecord{ID: a}, ok: true})
		events, cancel := agent.SubscribeCellGeneration()
		defer cancel()
		if err := reserve(agent); !errors.Is(err, ErrCellGenerationUnconfirmed) || !errors.Is(err, ErrNotLeader) {
			t.Fatalf("reserve = %v, want ErrCellGenerationUnconfirmed", err)
		}
		if runs.Load() != 0 {
			t.Fatalf("the place op ran %d times under an old id", runs.Load())
		}
		ev := <-events
		if agent.CellGeneration() != b || !ev.Reset || ev.Cut != "9" || ev.Previous != a {
			t.Fatalf("id %q event %+v", agent.CellGeneration(), ev)
		}
		// The caller's later try carries b and runs.
		if err := reserve(agent); err != nil || runs.Load() != 1 {
			t.Fatalf("retry after the reset: %v, runs %d", err, runs.Load())
		}
	})

	t.Run("a probe that fails leaves the hold", func(t *testing.T) {
		var runs atomic.Int32
		gate := &fakeGenGate{hist: first, ready: true}
		agent := newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == InternalCellGenerationPath {
				http.Error(w, "down", http.StatusServiceUnavailable)
				return
			}
			genServerHarness(gate, &runs).ServeHTTP(w, r)
		}))
		agent.cellGen, _ = loadNodeCellGeneration(context.Background(), nil)
		if err := reserve(agent); !errors.Is(err, ErrCellGenerationUnconfirmed) || runs.Load() != 0 || !agent.CellGenerationUnconfirmed() {
			t.Fatalf("reserve = %v, runs %d, unconfirmed %v", err, runs.Load(), agent.CellGenerationUnconfirmed())
		}
	})

	t.Run("a new node confirms at start", func(t *testing.T) {
		var runs atomic.Int32
		agent := newAgentControlPlaneHarness(t, genServerHarness(&fakeGenGate{hist: first, ready: true}, &runs))
		agent.cellGen, _ = loadNodeCellGeneration(context.Background(), nil)
		agent.startCellGenerationProbe()
		deadline := time.Now().Add(5 * time.Second)
		for agent.CellGeneration() != a && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if agent.CellGeneration() != a || runs.Load() != 0 {
			t.Fatalf("id %q runs %d", agent.CellGeneration(), runs.Load())
		}
		// A node that holds an id asks nothing at start.
		agent.cellGenStop = nil
		agent.startCellGenerationProbe()
		if agent.cellGenStop != nil {
			t.Fatal("a node holding an id started the probe")
		}
	})

	t.Run("a new node asks again until a server answers", func(t *testing.T) {
		old := cellGenerationStartBackoff
		cellGenerationStartBackoff = [2]time.Duration{time.Millisecond, 4 * time.Millisecond}
		t.Cleanup(func() { cellGenerationStartBackoff = old })
		var runs, probes atomic.Int32
		inner := genServerHarness(&fakeGenGate{hist: first, ready: true}, &runs)
		agent := newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// The cell has no id for the first three asks.
			if r.URL.Path == InternalCellGenerationPath && probes.Add(1) <= 3 {
				http.Error(w, "no id yet", http.StatusServiceUnavailable)
				return
			}
			inner.ServeHTTP(w, r)
		}))
		agent.cellGen, _ = loadNodeCellGeneration(context.Background(), nil)
		agent.startCellGenerationProbe()
		defer agent.cellGenStop()
		deadline := time.Now().Add(5 * time.Second)
		for agent.CellGeneration() != a && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if agent.CellGeneration() != a || probes.Load() != 4 {
			t.Fatalf("id %q after %d asks", agent.CellGeneration(), probes.Load())
		}
	})

	t.Run("the start probe backs off: each round waits longer", func(t *testing.T) {
		// Review R2-1 on #2079: the loop must pass a growing round to the
		// wait. At 2 ms doubling, 400 ms holds about 8 asks; a loop stuck
		// at round 0 would ask every 2 ms, about 100 times. At 2,000 nodes
		// that is the difference between about 67 probes a second at the
		// cap and thousands.
		old := cellGenerationStartBackoff
		cellGenerationStartBackoff = [2]time.Duration{2 * time.Millisecond, time.Hour}
		t.Cleanup(func() { cellGenerationStartBackoff = old })
		var probes atomic.Int32
		agent := newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			probes.Add(1)
			http.Error(w, "no id yet", http.StatusServiceUnavailable)
		}))
		agent.cellGen, _ = loadNodeCellGeneration(context.Background(), nil)
		agent.startCellGenerationProbe()
		time.Sleep(400 * time.Millisecond)
		agent.cellGenStop()
		if n := probes.Load(); n < 2 || n > 15 {
			t.Fatalf("%d asks in 400 ms, want 2 to 15: the wait does not grow with the round", n)
		}
	})

	t.Run("its stop ends the start probe", func(t *testing.T) {
		var probes atomic.Int32
		agent := newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			probes.Add(1)
			http.Error(w, "no id yet", http.StatusServiceUnavailable)
		}))
		agent.cellGen, _ = loadNodeCellGeneration(context.Background(), nil)
		agent.startCellGenerationProbe()
		deadline := time.Now().Add(5 * time.Second)
		for probes.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		agent.cellGenStop()
		time.Sleep(50 * time.Millisecond)
		n := probes.Load()
		time.Sleep(600 * time.Millisecond)
		if probes.Load() != n {
			t.Fatalf("the start probe kept asking after its stop: %d then %d", n, probes.Load())
		}
	})

	t.Run("an obsolete server's answer is not taken", func(t *testing.T) {
		var runs atomic.Int32
		agent := newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			runs.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		agent.cellGen, _ = loadNodeCellGeneration(context.Background(), &fakeGenStore{rec: CellGenerationRecord{ID: a}, ok: true})
		// Not taken, and a 503 to the member loop: the next server is asked.
		if err := reserve(agent); !errors.Is(err, errCellGenerationAnswerNotTaken) || !errors.Is(err, ErrNotLeader) || runs.Load() != 1 {
			t.Fatalf("reserve = %v, runs %d", err, runs.Load())
		}
		if agent.CellGenerationUnconfirmed() {
			t.Fatal("an unstamped answer armed the hold")
		}
	})

	t.Run("a 2xx with an id never held stops the call", func(t *testing.T) {
		agent := newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == InternalCellGenerationPath {
				http.Error(w, "down", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set(HeaderCellGeneration, b)
			w.WriteHeader(http.StatusOK)
		}))
		agent.cellGen, _ = loadNodeCellGeneration(context.Background(), &fakeGenStore{rec: CellGenerationRecord{ID: a}, ok: true})
		// A 502 to callers ("it may have run"), never a 503 an SDK sends again.
		if err := reserve(agent); !errors.Is(err, errCellGenerationAnswerRefused) || errors.Is(err, ErrNotLeader) || !errors.Is(err, ErrPeerReplyLost) {
			t.Fatalf("reserve = %v", err)
		}
		if !agent.CellGenerationUnconfirmed() {
			t.Fatal("an answer under an unknown id did not arm the hold")
		}
	})

	// Another call's probe confirms an id while this call is in flight. The
	// answer is judged by the id this call sent, not the one held now.
	t.Run("in flight: a 503 under the id adopted meanwhile is still a mismatch", func(t *testing.T) {
		var runs atomic.Int32
		var agent *Agent
		inner := genServerHarness(&fakeGenGate{hist: first, ready: true}, &runs)
		agent = newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != InternalCellGenerationPath && r.Header.Get(HeaderCellGenerationSeen) == CellGenerationSeenNone {
				_ = agent.cellGen.confirm(r.Context(), a, "none", false, "")
			}
			inner.ServeHTTP(w, r)
		}))
		agent.cellGen, _ = loadNodeCellGeneration(context.Background(), nil)
		// The refusal ran nothing; the call goes again with a and runs once.
		if err := reserve(agent); err != nil || runs.Load() != 1 {
			t.Fatalf("reserve = %v, runs %d", err, runs.Load())
		}
	})

	t.Run("in flight: a 2xx under the id sent is taken, never run again", func(t *testing.T) {
		var runs atomic.Int32
		var agent *Agent
		agent = newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == InternalCellGenerationPath {
				http.Error(w, "down", http.StatusServiceUnavailable)
				return
			}
			// It runs under a; the node resets to b before the answer lands.
			runs.Add(1)
			_ = agent.cellGen.confirm(r.Context(), b, "none", true, "9")
			w.Header().Set(HeaderCellGeneration, r.Header.Get(HeaderCellGenerationSeen))
			w.WriteHeader(http.StatusOK)
		}))
		agent.cellGen, _ = loadNodeCellGeneration(context.Background(), &fakeGenStore{rec: CellGenerationRecord{ID: a}, ok: true})
		if err := reserve(agent); err != nil || runs.Load() != 1 {
			t.Fatalf("reserve = %v, runs %d", err, runs.Load())
		}
	})

	t.Run("a call outside the member loop starts the probe", func(t *testing.T) {
		// The capacity push and the signing keys call doHTTPRequest
		// directly: an idle node must still confirm, in the background.
		var probes atomic.Int32
		inner := genServerHarness(&fakeGenGate{hist: restored, ready: true}, &atomic.Int32{})
		agent := newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == InternalCellGenerationPath {
				probes.Add(1)
			}
			inner.ServeHTTP(w, r)
		}))
		agent.cellGen, _ = loadNodeCellGeneration(context.Background(), &fakeGenStore{rec: CellGenerationRecord{ID: a}, ok: true})
		m := agent.controlPlaneMembers()[0]
		err := agent.doHTTPRequest(context.Background(), agent.ClientForPeer(m.NodeID), m.InternalURL+InternalCapacityPushPath, http.MethodPost, []byte("{}"), nil)
		var mm *cellGenerationMismatchError
		if !errors.As(err, &mm) {
			t.Fatalf("push = %v, want a mismatch", err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for agent.CellGeneration() != b && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if agent.CellGeneration() != b || probes.Load() != 1 || agent.CellGenerationUnconfirmed() {
			t.Fatalf("id %q after %d probes, unconfirmed %v", agent.CellGeneration(), probes.Load(), agent.CellGenerationUnconfirmed())
		}
	})
}

// TestCellGenerationProbeRoundEndsAtTheLeader (P3-5): once the leader has
// answered, a probe round asks no other server, as the probe is a leader
// call; a follower's refusal or a not-ready server's does not end it.
func TestCellGenerationProbeRoundEndsAtTheLeader(t *testing.T) {
	ids := []string{"srv-a", "srv-b", "srv-c"}
	dirs := writeTestClusterTLSDirs(t, append([]string{"worker-self"}, ids...)...)
	var mu sync.Mutex
	gates := map[string]fakeGenGate{}
	hits := map[string]int{}
	index := newGossipMemberIndex()
	var client *http.Client
	for _, id := range ids {
		srv, c := newNodeBoundForwardServerWithDirs(t, dirs, "worker-self", id, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			g := gates[id]
			hits[id]++
			mu.Unlock()
			admitCellGeneration(&g, w, r, true)
		}))
		client = c
		index.upsert(Member{NodeID: id, APIURL: srv.URL, InternalURL: srv.URL, Alive: true, Role: config.NodeRoleServer})
	}
	agent := &Agent{nodeID: "worker-self", internalClient: client, gossip: &gossipNode{memberIndex: index}}
	follower := fakeGenGate{ready: true, leaderErr: ErrNotLeader}
	set := func(a, b, c fakeGenGate) {
		mu.Lock()
		defer mu.Unlock()
		gates["srv-a"], gates["srv-b"], gates["srv-c"] = a, b, c
		hits = map[string]int{}
	}
	ask := func(hint string) (map[string]int, error) {
		agent.leaderHint.Store(hint)
		_, err := agent.askCellGenerationProbe(context.Background(), CellGenerationSeenNone)
		mu.Lock()
		defer mu.Unlock()
		return maps.Clone(hits), err
	}

	cases := []struct {
		name      string
		a, b, c   fakeGenGate
		hint      string
		leaderHit string
	}{
		{"the leader has no id yet", follower, follower, fakeGenGate{ready: true}, "srv-c", "srv-c"},
		{"the leader has not passed its barrier", follower, follower, fakeGenGate{ready: true, leaderErr: errors.New("barrier")}, "srv-c", "srv-c"},
		{"a stale hint: a follower first", follower, follower, fakeGenGate{ready: true}, "srv-a", "srv-c"},
		{"a server not ready first", fakeGenGate{ready: false}, follower, fakeGenGate{ready: true}, "srv-a", "srv-c"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			set(tc.a, tc.b, tc.c)
			got, err := ask(tc.hint)
			if !errors.Is(err, errCellGenerationLeaderRefused) {
				t.Fatalf("err = %v, want the leader's refusal", err)
			}
			var se statusError
			if !errors.As(err, &se) || se.status != http.StatusServiceUnavailable {
				t.Fatalf("err = %v, want the 503 kept", err)
			}
			if got[tc.leaderHit] != 1 {
				t.Fatalf("hits %v: the leader %s was not asked once", got, tc.leaderHit)
			}
			if tc.hint == tc.leaderHit && len(got) != 1 {
				t.Fatalf("hits %v: the round went on past the leader", got)
			}
			if h, _ := agent.leaderHint.Load().(string); h != tc.leaderHit {
				t.Fatalf("leader hint %q, want %q", h, tc.leaderHit)
			}
		})
	}

	// Only followers and servers not ready: every server is asked.
	set(fakeGenGate{ready: false}, follower, follower)
	got, err := ask("srv-a")
	if err == nil || errors.Is(err, errCellGenerationLeaderRefused) || len(got) != 3 {
		t.Fatalf("no leader answer: err %v hits %v, want every server asked", err, got)
	}
}

// TestAgentMemberLoopStopsAtTheFirstMismatch (review P3-7 on #2079, plant
// jj): a stamped 503 with another id is the cell's, so the member loop
// asks no other server; the node goes to the probe. At 2,000 nodes a
// reset would otherwise send each call to every server.
func TestAgentMemberLoopStopsAtTheFirstMismatch(t *testing.T) {
	a, b := genID('a'), genID('b')
	restored := []CellGeneration{{ID: a, Reason: CellGenerationBootstrap, Index: 5}, {ID: b, From: a, CutIndex: 9, Reason: CellGenerationRestore, Index: 12}}
	ids := []string{"srv-a", "srv-b", "srv-c"}
	dirs := writeTestClusterTLSDirs(t, append([]string{"worker-self"}, ids...)...)
	var calls, probes atomic.Int32
	index := newGossipMemberIndex()
	var client *http.Client
	for _, id := range ids {
		gate := &fakeGenGate{hist: restored, ready: true, leaderErr: ErrNotLeader}
		if id == "srv-c" {
			gate = &fakeGenGate{hist: restored, ready: true}
		}
		srv, c := newNodeBoundForwardServerWithDirs(t, dirs, "worker-self", id, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			probe := r.URL.Path == InternalCellGenerationPath
			if probe {
				probes.Add(1)
			} else {
				calls.Add(1)
			}
			if _, ok := admitCellGeneration(gate, w, r, probe); ok {
				w.WriteHeader(http.StatusOK)
			}
		}))
		client = c
		index.upsert(Member{NodeID: id, APIURL: srv.URL, InternalURL: srv.URL, Alive: true, Role: config.NodeRoleServer})
	}
	agent := &Agent{nodeID: "worker-self", internalClient: client, gossip: &gossipNode{memberIndex: index}, logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	agent.cellGen, _ = loadNodeCellGeneration(context.Background(), &fakeGenStore{rec: CellGenerationRecord{ID: a}, ok: true})
	err := agent.ReserveOnTarget(context.Background(), "sb-loop", PlacementTarget{NodeID: "node2", APIURL: "http://node2"}, nil, PlacementSecrets{IncarnationID: "inc"}, time.Minute)
	if !errors.Is(err, ErrCellGenerationUnconfirmed) {
		t.Fatalf("reserve = %v, want ErrCellGenerationUnconfirmed after the reset", err)
	}
	if calls.Load() != 1 || probes.Load() == 0 {
		t.Fatalf("%d servers got the call and %d probes ran; want 1 call, then the probe", calls.Load(), probes.Load())
	}
	if agent.CellGeneration() != b {
		t.Fatalf("id %q after the probe, want %s", agent.CellGeneration(), b)
	}
}

// TestAgentStaleAnswerStartsTheProbe (review P3-7 on #2079, plant aa): an
// answer stamped with an id this node held before starts one background
// probe from the agent's own request path, so a whole cell gone back is
// found even when no caller asks.
func TestAgentStaleAnswerStartsTheProbe(t *testing.T) {
	a, b := genID('a'), genID('b')
	restored := []CellGeneration{{ID: a, Reason: CellGenerationBootstrap, Index: 5}, {ID: b, From: a, CutIndex: 9, Reason: CellGenerationRestore, Index: 12}}
	lagging := &fakeGenGate{hist: restored[:1], ready: true, leaderErr: ErrNotLeader}
	leader := &fakeGenGate{hist: restored, ready: true}
	var probes atomic.Int32
	agent := newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == InternalCellGenerationPath {
			probes.Add(1)
			admitCellGeneration(leader, w, r, true)
			return
		}
		// A follower still on a: a 503 stamped with the old id.
		admitCellGeneration(lagging, w, r, false)
	}))
	agent.cellGen, _ = loadNodeCellGeneration(context.Background(), &fakeGenStore{rec: CellGenerationRecord{ID: b, Recent: []string{a}}, ok: true})
	_ = agent.ReserveOnTarget(context.Background(), "sb-stale", PlacementTarget{NodeID: "node2", APIURL: "http://node2"}, nil, PlacementSecrets{IncarnationID: "inc"}, time.Minute)
	deadline := time.Now().Add(5 * time.Second)
	for probes.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if probes.Load() == 0 {
		t.Fatal("a stale answer started no probe")
	}
}

// TestCellGenerationStartWait (P3-5): the start probe's wait doubles from
// the first value to the cap, and is spread over 80 to 120 % of it.
func TestCellGenerationStartWait(t *testing.T) {
	low := func(int64) int64 { return 0 }
	mid := func(n int64) int64 { return n / 2 }
	high := func(n int64) int64 { return n - 1 }
	want := []time.Duration{250 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second,
		4 * time.Second, 8 * time.Second, 16 * time.Second, 30 * time.Second, 30 * time.Second}
	for round, w := range want {
		if got := cellGenerationStartWait(cellGenerationStartBackoff, round, mid); got != w {
			t.Fatalf("round %d: %v, want %v", round, got, w)
		}
		if got := cellGenerationStartWait(cellGenerationStartBackoff, round, low); got != w*4/5 {
			t.Fatalf("round %d low: %v, want %v", round, got, w*4/5)
		}
		if got := cellGenerationStartWait(cellGenerationStartBackoff, round, high); got != w*6/5 {
			t.Fatalf("round %d high: %v, want %v", round, got, w*6/5)
		}
	}
	if got := cellGenerationStartWait(cellGenerationStartBackoff, 1000, mid); got != 30*time.Second {
		t.Fatalf("round 1000: %v, want the cap", got)
	}
	// The real jitter stays in the band.
	for range 200 {
		if got := cellGenerationStartWait(cellGenerationStartBackoff, 7, rand.Int64N); got < 24*time.Second || got > 36*time.Second {
			t.Fatalf("jittered wait %v outside 24-36 s", got)
		}
	}
}

// TestNoopCellGeneration: a node with no cluster holds nothing.
func TestNoopCellGeneration(t *testing.T) {
	n := &Noop{}
	ch, cancel := n.SubscribeCellGeneration()
	defer cancel()
	if n.CellGenerationUnconfirmed() || n.CellGeneration() != "" || ch == nil {
		t.Fatal("Noop holds a generation")
	}
	var nilAgent *Agent
	if nilAgent.CellGenerationUnconfirmed() || nilAgent.CellGeneration() != "" {
		t.Fatal("nil agent holds a generation")
	}
	var nilCluster *Cluster
	if nilCluster.CellGenerationUnconfirmed() || nilCluster.CellGeneration() != "" {
		t.Fatal("nil cluster holds a generation")
	}
}

// TestClusterSelfConfirmCellGeneration: a server writes its FSM's id to
// its database once caught up and with no marker pending, and its hold is
// armed until then: a fresh database adopts the first id; a database a
// restore of this node left on an old id is reset with the cut.
func TestClusterSelfConfirmCellGeneration(t *testing.T) {
	ctx := context.Background()
	a, b := genID('a'), genID('b')
	st := &fakeGenStore{}
	c := &Cluster{fsm: newPlacementFSM()}
	c.cellNode, _ = loadNodeCellGeneration(ctx, st)
	events, cancel := c.SubscribeCellGeneration()
	defer cancel()

	// No id in the cell: nothing to confirm, no hold.
	if err := c.selfConfirmCellGeneration(ctx); err != nil || c.CellGenerationUnconfirmed() || st.confirms != 0 {
		t.Fatalf("no id: err %v unconfirmed %v confirms %d", err, c.CellGenerationUnconfirmed(), st.confirms)
	}
	applyDenyLogAt(t, c.fsm, 5, genChangeCmd(genBoot(a)))
	if !c.CellGenerationUnconfirmed() {
		t.Fatal("hold not armed before the self-confirm")
	}
	// Still catching up, or a marker pending: wait.
	c.catchingUp.Store(true)
	if err := c.selfConfirmCellGeneration(ctx); err != nil || st.confirms != 0 {
		t.Fatalf("confirmed while catching up: %v", err)
	}
	c.catchingUp.Store(false)
	c.cellGen.marker.Store(&cellGenerationMarker{Nonce: "n", Reason: CellGenerationRestore})
	if err := c.selfConfirmCellGeneration(ctx); err != nil || st.confirms != 0 || !c.CellGenerationUnconfirmed() {
		t.Fatalf("confirmed with a marker pending: %v", err)
	}
	c.cellGen.marker.Store(nil)

	if err := c.selfConfirmCellGeneration(ctx); err != nil || c.CellGeneration() != a || c.CellGenerationUnconfirmed() {
		t.Fatalf("adopt: err %v id %q", err, c.CellGeneration())
	}
	if ev := <-events; ev.ID != a || ev.Reset || st.rec.RootCut != "none" {
		t.Fatalf("adopt event %+v root %q", ev, st.rec.RootCut)
	}
	// Nothing changed: nothing written.
	if err := c.selfConfirmCellGeneration(ctx); err != nil || st.confirms != 1 {
		t.Fatalf("rewrote the same id: %v, %d", err, st.confirms)
	}

	// The cell is restored to b, cut at 40.
	applyDenyLogAt(t, c.fsm, 50, genChangeCmd(genRestore(b, a, 40)))
	if !c.CellGenerationUnconfirmed() {
		t.Fatal("hold not armed after the cell's id moved")
	}
	if err := c.selfConfirmCellGeneration(ctx); err != nil || c.CellGeneration() != b {
		t.Fatalf("reset: err %v id %q", err, c.CellGeneration())
	}
	if ev := <-events; ev.ID != b || !ev.Reset || ev.Cut != "40" || ev.Previous != a {
		t.Fatalf("reset event %+v", ev)
	}
	st.confirmErr = errors.New("disk full")
	applyDenyLogAt(t, c.fsm, 60, genChangeCmd(genRestore(genID('c'), b, 55)))
	if err := c.selfConfirmCellGeneration(ctx); err == nil || !c.CellGenerationUnconfirmed() {
		t.Fatal("a failed write confirmed the id")
	}
}

// TestClusterSelfConfirmLoop: the loop confirms on an FSM change without
// waiting for its ticker, and stops at its stop.
func TestClusterSelfConfirmLoop(t *testing.T) {
	old := cellGenerationSelfConfirmTick
	cellGenerationSelfConfirmTick = time.Hour
	t.Cleanup(func() { cellGenerationSelfConfirmTick = old })
	a := genID('a')
	c := &Cluster{fsm: newPlacementFSM(), logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	c.cellNode, _ = loadNodeCellGeneration(context.Background(), nil)
	c.startCellGenerationSelfConfirm()
	defer c.cellGenSelfStop()
	applyDenyLogAt(t, c.fsm, 5, genChangeCmd(genBoot(a)))
	deadline := time.Now().Add(5 * time.Second)
	for c.CellGeneration() != a && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if c.CellGeneration() != a {
		t.Fatal("the loop did not confirm on the FSM change")
	}
}

// TestClusterPublishesItsHold (review P3-8 on #2079): a server's hold sets
// aerolvm_cluster_generation_unconfirmed too, from its self-confirm loop,
// so SandboxdCellGenerationUnconfirmed can fire on a server.
func TestClusterPublishesItsHold(t *testing.T) {
	t.Cleanup(func() { cellGenerationUnconfirmedGauge.Set(0) })
	ctx := context.Background()
	a := genID('a')
	c := &Cluster{fsm: newPlacementFSM()}
	c.cellNode, _ = loadNodeCellGeneration(ctx, &fakeGenStore{})
	steps := []struct {
		name string
		do   func()
		want int64
	}{
		{"no id in the cell", func() {}, 0},
		{"the cell took an id", func() { applyDenyLogAt(t, c.fsm, 5, genChangeCmd(genBoot(a))) }, 1},
		{"confirmed", func() {
			if err := c.selfConfirmCellGeneration(ctx); err != nil {
				t.Fatal(err)
			}
		}, 0},
		{"a marker pending", func() {
			c.cellGen.marker.Store(&cellGenerationMarker{Nonce: "n", Reason: CellGenerationRestore})
		}, 1},
		{"the marker gone", func() { c.cellGen.marker.Store(nil) }, 0},
	}
	for _, st := range steps {
		st.do()
		c.publishCellGenerationHold()
		if got := cellGenerationUnconfirmedGauge.Value(); got != st.want {
			t.Fatalf("%s: gauge %d, want %d", st.name, got, st.want)
		}
	}

	// The loop publishes it: a self-confirm that keeps failing holds the
	// gauge at 1.
	old := cellGenerationSelfConfirmTick
	cellGenerationSelfConfirmTick = time.Hour
	t.Cleanup(func() { cellGenerationSelfConfirmTick = old })
	cellGenerationUnconfirmedGauge.Set(0)
	failing := &Cluster{fsm: newPlacementFSM(), logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	failing.cellNode, _ = loadNodeCellGeneration(ctx, &fakeGenStore{confirmErr: errors.New("disk full")})
	failing.startCellGenerationSelfConfirm()
	defer failing.cellGenSelfStop()
	applyDenyLogAt(t, failing.fsm, 5, genChangeCmd(genBoot(a)))
	deadline := time.Now().Add(5 * time.Second)
	for cellGenerationUnconfirmedGauge.Value() != 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if cellGenerationUnconfirmedGauge.Value() != 1 {
		t.Fatal("the self-confirm loop did not publish the server's hold")
	}
}

// placementWrites counts the FSM's recorded writes to id after since: a
// place op applied and then rolled back is two.
func placementWrites(f *placementFSM, since uint64, id string) int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	l := f.changes
	if l == nil {
		return 0
	}
	n := 0
	for i := l.firstAfter(since); i < l.n; i++ {
		if l.at(i).id == id {
			n++
		}
	}
	return n
}

// TestFirstIDUpgradeCreateCommitsOnce is P2-1 over real Raft, the real
// internal listener and a real worker (main's required test): a worker
// that holds no id when the cell takes its first id sends a create; the
// leader refuses it with a stamped 503 before the apply handler, the
// worker adopts and sends it again, and the FSM records exactly one write
// for the sandbox: no place op applied and rolled back.
func TestFirstIDUpgradeCreateCommitsOnce(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test")
	}
	leader, cleanupLeader := newTestClusterWithTLS(t, "ldr-gen", true, nil)
	defer cleanupLeader()
	waitForLeader(t, leader, 10*time.Second)
	first := waitCellGeneration(t, leader, 10*time.Second)

	// A worker with capacity, so the leader admits a reservation on it.
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	admitter := capacity.New(capacity.HostInfo{CPUCores: 8, MemoryTotalMB: 16384, DiskTotalGB: 200, DiskFreeGB: 200},
		capacity.Limits{CPUReservationRatio: 1, MemoryReservationRatio: 1, DiskReservationRatio: 1}, nil)
	testClusterMu.Lock()
	agent, err := NewAgent(config.Config{
		EnableCluster:                 true,
		NodeID:                        "wkr-gen",
		NodeRole:                      config.NodeRoleWorker,
		GossipBindAddr:                "127.0.0.1:0",
		GossipAdvertiseAddr:           "127.0.0.1:0",
		BootstrapPeers:                []string{leader.gossip.ml.LocalNode().Address()},
		SelfAPIAdvertiseURL:           fmt.Sprintf("http://127.0.0.1:%d", pickFreeTCPPort(t)),
		ClusterRaftCommitTimeout:      2 * time.Second,
		ClusterCapacityGossipInterval: 200 * time.Millisecond,
		ClusterTLSDir:                 writeTestClusterTLSDir(t, "wkr-gen"),
		ClusterInternalListenAddr:     "127.0.0.1:0",
	}, logger, admitter)
	testClusterMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	guardClusterConfig(t, &agent.cfg)
	// The leader pulls a worker's capacity from its /v1/capacity.
	agent.AttachInternalHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/capacity" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(admitter.Snapshot())
	}))
	defer func() {
		testClusterMu.Lock()
		defer testClusterMu.Unlock()
		_ = agent.Close()
	}()
	// A new worker confirms the id at start (P3-4), and the leader sees
	// its capacity.
	deadline := time.Now().Add(20 * time.Second)
	fresh := func() bool {
		for _, m := range leader.Members() {
			if m.NodeID == "wkr-gen" && m.Alive && !m.CapacityStale && hasCapacitySnapshot(m.Capacity) {
				return true
			}
		}
		return false
	}
	for (agent.CellGeneration() != first.ID || !fresh()) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if agent.CellGeneration() != first.ID || !fresh() {
		t.Fatalf("worker id %q (want %q), capacity seen %v", agent.CellGeneration(), first.ID, fresh())
	}
	// The first-id upgrade: this worker still holds none when it sends.
	// Holding the probe's lock keeps the worker unconfirmed (its own loops
	// would otherwise adopt first) and parks the create after its refusal,
	// so the test sees the cell between the refusal and the retry.
	agent.cellGen.probeMu.Lock()
	agent.cellGen.mu.Lock()
	agent.cellGen.rec = CellGenerationRecord{}
	agent.cellGen.mu.Unlock()

	refused0 := expvarMapValue(cellGenerationMismatch, "leader_503")
	v0 := leader.PlacementVersion()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- agent.ReserveOnTarget(ctx, "sb-gen", PlacementTarget{NodeID: "wkr-gen", APIURL: agent.apiURL}, nil,
			PlacementSecrets{IncarnationID: "inc-gen"}, time.Minute)
	}()
	for expvarMapValue(cellGenerationMismatch, "leader_503") == refused0 && ctx.Err() == nil {
		time.Sleep(5 * time.Millisecond)
	}
	// Every call this worker sends now is refused; give the create's
	// own first try time to land too.
	time.Sleep(300 * time.Millisecond)
	select {
	case err := <-done:
		agent.cellGen.probeMu.Unlock()
		t.Fatalf("the create returned before the worker confirmed the id: %v", err)
	default:
	}
	if !agent.CellGenerationUnconfirmed() {
		t.Fatal("the refusal did not arm the worker's hold")
	}
	if n := placementWrites(leader.fsm, v0, "sb-gen"); n != 0 {
		agent.cellGen.probeMu.Unlock()
		t.Fatalf("the refused create wrote %d times", n)
	}
	agent.cellGen.probeMu.Unlock()
	if err := <-done; err != nil {
		t.Fatalf("reserve: %v", err)
	}
	if agent.CellGeneration() != first.ID {
		t.Fatalf("worker did not adopt: id %q", agent.CellGeneration())
	}
	if n := placementWrites(leader.fsm, v0, "sb-gen"); n != 1 {
		t.Fatalf("the FSM recorded %d writes for the sandbox, want 1", n)
	}
	if _, ok := leader.fsm.get("sb-gen"); !ok {
		t.Fatal("no placement after the retry")
	}
}

// TestCellGenerationNodeEdges covers the node side's small paths: the
// mismatch error's text, the options, a failed adopt write, the probe's
// refusals before a request goes out and its PAT, and a start wait with
// no room to spread.
func TestCellGenerationNodeEdges(t *testing.T) {
	ctx := context.Background()
	a := genID('a')
	if got := (&cellGenerationMismatchError{got: a}).Error(); got != "cluster: cell generation mismatch (server holds "+a+")" {
		t.Fatalf("mismatch text %q", got)
	}
	st := &fakeGenStore{}
	if o := buildOptions([]Option{nil, WithCellGenerationStore(st)}); o.genStore != st {
		t.Fatal("WithCellGenerationStore was not kept, or a nil option broke the build")
	}

	// An adopt the node cannot write leaves it on none and holding.
	failing := &fakeGenStore{confirmErr: errors.New("disk full")}
	g, _ := loadNodeCellGeneration(ctx, failing)
	g.arm()
	t.Cleanup(g.disarm)
	adopt := func(context.Context, string) (probeVerdict, error) {
		return probeVerdict{id: a, kind: verdictAdopt, rootCut: "none"}, nil
	}
	if _, err := g.resolve(ctx, "", adopt); err == nil || g.current().ID != "" || !g.unconfirmed.Load() {
		t.Fatalf("failed adopt write: err %v id %q held %v", err, g.current().ID, g.unconfirmed.Load())
	}

	// The probe refuses before a request goes out.
	m := Member{NodeID: "server-1", InternalURL: "https://server-1"}
	if _, err := (&Agent{}).probeMember(ctx, m, "none"); !errors.Is(err, ErrPeerInternalURLRequired) {
		t.Fatalf("no internal client: %v", err)
	}
	bad := Member{NodeID: "server-1", InternalURL: "https://server-1/\x7f"}
	if _, err := (&Agent{internalClient: &http.Client{}}).probeMember(ctx, bad, "none"); err == nil {
		t.Fatal("a bad URL built a request")
	}
	// The probe carries the node's PAT, as every control-plane call does.
	var auth atomic.Value
	agent := newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth.Store(r.Header.Get("Authorization"))
		admitCellGeneration(&fakeGenGate{hist: []CellGeneration{{ID: a, Reason: CellGenerationBootstrap, Index: 5}}, ready: true}, w, r, true)
	}))
	agent.patToken = "pat-1"
	member := agent.controlPlaneMembers()[0]
	if v, err := agent.probeMember(ctx, member, "none"); err != nil || v.kind != verdictAdopt {
		t.Fatalf("probe with a PAT: %+v %v", v, err)
	}
	if got, _ := auth.Load().(string); got != "Bearer pat-1" {
		t.Fatalf("probe Authorization %q, want the PAT", got)
	}

	// A backoff too small to spread waits exactly its base.
	if got := cellGenerationStartWait([2]time.Duration{time.Nanosecond, time.Nanosecond}, 0, func(int64) int64 { t.Fatal("jitter asked for no spread"); return 0 }); got != time.Nanosecond {
		t.Fatalf("wait %v, want 1ns", got)
	}
}
