package cluster

import (
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/raft"
)

// genID is a fixed, valid generation id for tests: the letter repeated to
// 32 hex characters.
func genID(c byte) string { return strings.Repeat(string(c), 32) }

func genBoot(id string) CellGeneration {
	return CellGeneration{ID: id, Reason: CellGenerationBootstrap}
}

func genRestore(id, from string, cut uint64) CellGeneration {
	return CellGeneration{ID: id, From: from, CutIndex: cut, Reason: CellGenerationRestore}
}

func genChangeCmd(g CellGeneration) command {
	return command{Op: opSetCellGeneration, CellGeneration: &CellGenerationChange{
		ID: g.ID, From: g.From, CutIndex: g.CutIndex, Nonce: g.Nonce, Reason: g.Reason,
	}}
}

// TestCellGenerationApply pins the op: a compare-and-set on From, the op's
// own index recorded, a first id that cuts nothing, payloads no proposer
// writes refused, an id never reused, and history capped.
func TestCellGenerationApply(t *testing.T) {
	a, b, c := genID('a'), genID('b'), genID('c')
	f := newPlacementFSM()
	if _, ok := f.cellGenerationCurrent(); ok {
		t.Fatal("a new FSM has an id")
	}

	invalid := []struct {
		name string
		ch   *CellGenerationChange
	}{
		{"no payload", nil},
		{"short id", &CellGenerationChange{ID: "abc", Reason: CellGenerationBootstrap}},
		{"upper-case id", &CellGenerationChange{ID: strings.Repeat("A", 32), Reason: CellGenerationBootstrap}},
		{"no reason", &CellGenerationChange{ID: a}},
		{"unknown reason", &CellGenerationChange{ID: a, Reason: "later"}},
		{"from itself", &CellGenerationChange{ID: a, From: a, Reason: CellGenerationRestore}},
		{"bad from", &CellGenerationChange{ID: a, From: "x", Reason: CellGenerationRestore}},
		{"first id with a from", &CellGenerationChange{ID: a, From: b, Reason: CellGenerationBootstrap}},
		{"first id with a cut", &CellGenerationChange{ID: a, CutIndex: 9, Reason: CellGenerationBootstrap}},
	}
	for i, tc := range invalid {
		got := applyDenyLogAt(t, f, uint64(1+i), command{Op: opSetCellGeneration, CellGeneration: tc.ch})
		if !errors.Is(asError(got), ErrCellGenerationInvalid) {
			t.Fatalf("%s: apply = %v", tc.name, got)
		}
	}
	if _, ok := f.cellGenerationCurrent(); ok {
		t.Fatal("a refused change wrote an id")
	}

	got := applyDenyLogAt(t, f, 20, genChangeCmd(genBoot(a)))
	want := cellGenerationApplyResult{Changed: true, Current: CellGeneration{ID: a, Reason: CellGenerationBootstrap, Index: 20}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("first id = %#v", got)
	}
	// The first-id loop retried after its op committed, or a second server
	// racing it: From no longer matches, nothing changes.
	if got := applyDenyLogAt(t, f, 21, genChangeCmd(genBoot(b))); !reflect.DeepEqual(got, cellGenerationApplyResult{Current: want.Current}) {
		t.Fatalf("a second first id = %#v", got)
	}
	// A restore names the id in effect at its cut.
	if got := applyDenyLogAt(t, f, 30, genChangeCmd(genRestore(b, c, 10))); got.(cellGenerationApplyResult).Changed {
		t.Fatal("a change from an id that is not current landed")
	}
	got = applyDenyLogAt(t, f, 31, genChangeCmd(genRestore(b, a, 10)))
	if r := got.(cellGenerationApplyResult); !r.Changed || r.Current.Index != 31 || r.Current.From != a || r.Current.CutIndex != 10 {
		t.Fatalf("restore = %#v", got)
	}
	// An id the history had is never taken again.
	if got := applyDenyLogAt(t, f, 32, genChangeCmd(genRestore(a, b, 12))); got.(cellGenerationApplyResult).Changed {
		t.Fatal("an id the history already had was taken again")
	}

	// History keeps the last maxCellGenerationHistory records.
	from := b
	for i := 0; i < maxCellGenerationHistory+3; i++ {
		id := strings.Repeat("0", 30) + string("0123456789abcdef"[i/16]) + string("0123456789abcdef"[i%16])
		if r := applyDenyLogAt(t, f, uint64(40+i), genChangeCmd(genRestore(id, from, uint64(100+i)))).(cellGenerationApplyResult); !r.Changed {
			t.Fatalf("change %d refused", i)
		}
		from = id
	}
	hist := f.cellGenerationHistory()
	if len(hist) != maxCellGenerationHistory || hist[len(hist)-1].ID != from {
		t.Fatalf("history = %d records, last %q", len(hist), hist[len(hist)-1].ID)
	}
}

// TestCellGenerationReplayAndSnapshot: two servers applying the same log
// agree, a snapshot carries the history, a snapshot from a cell with no id
// restores to none, and an install replaces the id with the rows it came
// with.
func TestCellGenerationReplayAndSnapshot(t *testing.T) {
	a, b := genID('a'), genID('b')
	logs := []command{genChangeCmd(genBoot(a)), genChangeCmd(genBoot(b)), genChangeCmd(genRestore(b, a, 7))}
	one, two := newPlacementFSM(), newPlacementFSM()
	for i, cmd := range logs {
		applyDenyLogAt(t, one, uint64(5+i), cmd)
		applyDenyLogAt(t, two, uint64(5+i), cmd)
	}
	if !reflect.DeepEqual(one.cellGenerationHistory(), two.cellGenerationHistory()) {
		t.Fatalf("replicas disagree: %v vs %v", one.cellGenerationHistory(), two.cellGenerationHistory())
	}
	wantHist := []CellGeneration{
		{ID: a, Reason: CellGenerationBootstrap, Index: 5},
		{ID: b, From: a, CutIndex: 7, Reason: CellGenerationRestore, Index: 7},
	}
	if got := one.cellGenerationHistory(); !reflect.DeepEqual(got, wantHist) {
		t.Fatalf("history = %#v", got)
	}

	restored := newPlacementFSM()
	if err := restored.Restore(io.NopCloser(persistFSM(t, one))); err != nil {
		t.Fatal(err)
	}
	if got := restored.cellGenerationHistory(); !reflect.DeepEqual(got, wantHist) {
		t.Fatalf("restored history = %#v", got)
	}
	// A snapshot from a cell that never had an id clears the id: the id
	// moves with the rows.
	if err := restored.Restore(io.NopCloser(persistFSM(t, newPlacementFSM()))); err != nil {
		t.Fatal(err)
	}
	if _, ok := restored.cellGenerationCurrent(); ok {
		t.Fatal("an install of a snapshot with no id kept the old id")
	}
	snap, err := newPlacementFSM().Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Release()
	if s := snap.(*fsmSnapshot); s.cellGen != nil {
		t.Fatalf("a cell with no id snapshots %v", s.cellGen)
	}
}

// TestCellGenerationVerdict walks the id tree: the cut is the smallest cut
// below the lowest common ancestor on both sides, a first id cuts nothing,
// a missing record gives unknown, and the root cut is the smallest on the
// current id's walk to the root.
func TestCellGenerationVerdict(t *testing.T) {
	a, b, c, d, r := genID('a'), genID('b'), genID('c'), genID('d'), genID('e')
	cut := func(i uint64) generationCut { return generationCut{Index: i, Known: true} }
	none := generationCut{Known: true, None: true}
	unknown := generationCut{}
	cases := []struct {
		name     string
		history  []CellGeneration
		seen     string
		seenNone bool
		kind     generationVerdictKind
		cut      generationCut
		rootCut  generationCut
	}{
		{"match", []CellGeneration{genBoot(a)}, a, false, verdictMatch, unknown, none},
		{"match after a restore keeps the root cut", []CellGeneration{genBoot(a), genRestore(b, a, 100)}, b, false, verdictMatch, unknown, cut(100)},
		{"none against a first id", []CellGeneration{genBoot(a)}, "", true, verdictAdopt, unknown, none},
		{"none after a restore", []CellGeneration{genBoot(a), genRestore(b, a, 100)}, "", true, verdictReset, cut(100), cut(100)},
		{"the first id's holder after a restore", []CellGeneration{genBoot(a), genRestore(b, a, 100)}, a, false, verdictReset, cut(100), cut(100)},
		{"siblings from one backup", []CellGeneration{genBoot(a), genRestore(b, a, 100), genRestore(c, a, 50)}, b, false, verdictReset, cut(50), cut(50)},
		{"sibling taken later", []CellGeneration{genBoot(a), genRestore(b, a, 50), genRestore(c, a, 100)}, b, false, verdictReset, cut(50), cut(100)},
		{"a chain, from its start", []CellGeneration{genBoot(a), genRestore(b, a, 100), genRestore(c, b, 200)}, a, false, verdictReset, cut(100), cut(100)},
		{"a chain, from its middle", []CellGeneration{genBoot(a), genRestore(b, a, 100), genRestore(c, b, 200)}, b, false, verdictReset, cut(200), cut(100)},
		{"a cousin", []CellGeneration{genBoot(a), genRestore(b, a, 100), genRestore(c, b, 300), genRestore(d, a, 80)}, c, false, verdictReset, cut(80), cut(80)},
		{"a seen id that left history", []CellGeneration{genRestore(b, a, 100)}, a, false, verdictReset, unknown, unknown},
		{"restored before the first id", []CellGeneration{genRestore(r, "", 40)}, a, false, verdictReset, unknown, cut(40)},
		{"none, restored before the first id", []CellGeneration{genRestore(r, "", 40)}, "", true, verdictReset, cut(40), cut(40)},
		{"a first id, then a restore from before it", []CellGeneration{genBoot(a), genRestore(r, "", 40)}, a, false, verdictReset, cut(40), cut(40)},
		{"two first ids", []CellGeneration{genBoot(a), genBoot(b)}, a, false, verdictReset, unknown, none},
		{"a broken chain, none", []CellGeneration{genRestore(c, b, 100)}, "", true, verdictReset, unknown, unknown},
		{"a loop", []CellGeneration{genRestore(a, b, 10), genRestore(b, a, 20)}, c, false, verdictReset, unknown, unknown},
		{"a loop, seen inside it", []CellGeneration{genRestore(a, b, 10), genRestore(b, a, 20), genRestore(c, d, 5)}, a, false, verdictReset, unknown, unknown},
		{"the seen id reaches its root, the current id does not", []CellGeneration{genBoot(a), genRestore(c, b, 100)}, a, false, verdictReset, unknown, unknown},
		{"the seen id's parent left history", []CellGeneration{genRestore(b, d, 30), genBoot(a)}, b, false, verdictReset, unknown, none},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := cellGenerationVerdict(tc.history, tc.seen, tc.seenNone)
			if v.Kind != tc.kind || v.Cut != tc.cut || v.RootCut != tc.rootCut {
				t.Fatalf("verdict = kind %d cut %+v root %+v, want kind %d cut %+v root %+v",
					v.Kind, v.Cut, v.RootCut, tc.kind, tc.cut, tc.rootCut)
			}
			if v.Current.ID != tc.history[len(tc.history)-1].ID {
				t.Fatalf("current = %q", v.Current.ID)
			}
		})
	}
}

// TestCellGenerationRootCutNeverAboveTreeCut is the property the node's
// fallback rests on (design note 2.4, P3-1): when the seen id has left
// history, the smaller of the node's stored root cut and the current root
// cut is never above the true tree cut, so the carry-over can only carry
// less.
func TestCellGenerationRootCutNeverAboveTreeCut(t *testing.T) {
	a, b, c, d := genID('a'), genID('b'), genID('c'), genID('d')
	trees := [][]CellGeneration{
		{genBoot(a), genRestore(b, a, 100), genRestore(c, a, 50)},
		{genBoot(a), genRestore(b, a, 50), genRestore(c, a, 100)},
		{genBoot(a), genRestore(b, a, 100), genRestore(c, b, 200)},
		{genBoot(a), genRestore(b, a, 100), genRestore(c, b, 300), genRestore(d, a, 80)},
		{genBoot(a), genRestore(b, a, 300), genRestore(c, b, 100), genRestore(d, a, 200)},
	}
	for ti, tree := range trees {
		for i := range tree {
			seen := tree[i]
			// The node's stored root cut: the root cut of its id when it
			// confirmed it, from the history as it stood then.
			stored := cellGenerationVerdict(tree[:i+1], seen.ID, false).RootCut
			if i == 0 {
				stored = cellGenerationVerdict(tree[:1], "", true).RootCut
			}
			v := cellGenerationVerdict(tree, seen.ID, false)
			if v.Kind == verdictMatch {
				continue
			}
			fallback := v.RootCut
			if !stored.None && (fallback.None || stored.Index < fallback.Index) {
				fallback = stored
			}
			if !v.Cut.Known || fallback.None || fallback.Index > v.Cut.Index {
				t.Fatalf("tree %d, seen %d: root-cut fallback %+v above tree cut %+v", ti, i, fallback, v.Cut)
			}
		}
	}
}

// TestCellGenerationOpIsNotForwardable: no peer can write the generation
// through the raw apply route, a server included.
func TestCellGenerationOpIsNotForwardable(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newTestCluster(t, "ldr-gen-fwd", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	payload, err := encodeCommand(genChangeCmd(genBoot(genID('a'))))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.ApplyEncoded(context.Background(), payload); !errors.Is(err, errCellGenerationOpNotForwardable) {
		t.Fatalf("forwarded op = %v", err)
	}
	if !c.cellGenerationReplicated() {
		t.Fatal("a one-server cluster of this build does not apply the op")
	}
	// The generation loop writes the first id after the first election.
	first := waitCellGeneration(t, c, 10*time.Second)
	if first.Reason != CellGenerationBootstrap || first.From != "" || first.CutIndex != 0 {
		t.Fatalf("first id = %+v", first)
	}
	if v := cellGenerationProposals.Get(string(CellGenerationBootstrap)); v == nil || v.String() == "0" {
		t.Fatal("the loop's first id was not counted")
	}
	res, err := c.proposeCellGeneration(context.Background(), CellGenerationChange{
		ID: genID('b'), From: first.ID, CutIndex: first.Index, Reason: CellGenerationRestore,
	})
	if err != nil || !res.Changed {
		t.Fatalf("leader proposal = %+v, %v", res, err)
	}
	if cur, ok := c.fsm.cellGenerationCurrent(); !ok || cur.ID != genID('b') {
		t.Fatalf("current = %+v", cur)
	}
}

// waitCellGeneration waits for c's FSM to hold an id.
func waitCellGeneration(t *testing.T, c *Cluster, max time.Duration) CellGeneration {
	t.Helper()
	deadline := time.Now().Add(max)
	for time.Now().Before(deadline) {
		if cur, ok := c.fsm.cellGenerationCurrent(); ok {
			return cur
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("no cell generation id")
	return CellGeneration{}
}

// TestProposeCellGenerationOffTheLeader: a server that is not the leader,
// or has no Raft, proposes nothing.
func TestProposeCellGenerationOffTheLeader(t *testing.T) {
	c := &Cluster{}
	if c.cellGenerationReplicated() || (*Cluster)(nil).cellGenerationReplicated() {
		t.Fatal("a cluster with no raft says every server applies the op")
	}
	if _, err := c.proposeCellGeneration(context.Background(), CellGenerationChange{ID: genID('a'), Reason: CellGenerationBootstrap}); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("propose off the leader = %v", err)
	}
	_ = raft.Leader
}
