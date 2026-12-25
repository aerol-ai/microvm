package cluster

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// placeFrozenTestRow places id on owner at index, with the recreate policy
// when recreate is set.
func placeFrozenTestRow(t *testing.T, f *placementFSM, index uint64, id, owner string, recreate bool) {
	t.Helper()
	cmd := command{Op: opPlace, SandboxID: id, OwnerNodeID: owner, IncarnationID: "inc-" + id}
	if recreate {
		cmd.Spec = recreateSpec()
	}
	if got := applyDenyLogAt(t, f, index, cmd); got != nil {
		t.Fatalf("place %s: %v", id, got)
	}
}

func frozenReassignCmd(id, to string, check bool) command {
	return command{Op: opReassign, SandboxID: id, OwnerNodeID: to, ExpectedIncarnationID: "inc-" + id, CheckRestoredFrozen: check}
}

// TestRestoredFrozenPredicate (plans/cell-generation-id.md, section 11.6):
// no row is frozen before a restore; after one, every row at or below the
// cut is, and any later write ends it.
func TestRestoredFrozenPredicate(t *testing.T) {
	a, b := genID('a'), genID('b')
	f := newPlacementFSM()
	placeFrozenTestRow(t, f, 1, "sb-1", "w1", false)
	frozen := func(id string) bool {
		t.Helper()
		p, ok := f.get(id)
		if !ok {
			t.Fatalf("no row %s", id)
		}
		return f.restoredFrozen(p)
	}
	if frozen("sb-1") {
		t.Fatal("frozen with no cell id")
	}
	applyDenyLogAt(t, f, 2, genChangeCmd(genBoot(a)))
	placeFrozenTestRow(t, f, 3, "sb-2", "w1", false)
	if frozen("sb-1") || frozen("sb-2") {
		t.Fatal("frozen under a first id, which cuts nothing")
	}
	applyDenyLogAt(t, f, 4, genChangeCmd(genRestore(b, a, 3)))
	placeFrozenTestRow(t, f, 5, "sb-3", "w1", false)
	if !frozen("sb-1") || !frozen("sb-2") {
		t.Fatal("a row at or below the cut is not frozen")
	}
	if frozen("sb-3") {
		t.Fatal("a row written after the restore is frozen")
	}
	if got, _ := applyDenyLogAt(t, f, 6, restoredConfirmCmd("w1", b, RestoredPlacementRow{SandboxID: "sb-1", IncarnationID: "inc-sb-1", Version: 1})).(RestoredConfirmResult); got.Confirmed != 1 {
		t.Fatalf("confirm = %+v", got)
	}
	if frozen("sb-1") {
		t.Fatal("the owner's confirm did not end the freeze")
	}
	var nilFSM *placementFSM
	if nilFSM.restoredFrozen(Placement{}) {
		t.Fatal("a nil FSM froze a row")
	}
}

// frozenReassignLog is the entries TestReassignOfAFrozenRow applies, so a
// second FSM can replay them.
func frozenReassignLog() []command {
	a, b := genID('a'), genID('b')
	return []command{
		{Op: opPlace, SandboxID: "sb-1", OwnerNodeID: "w1", IncarnationID: "inc-sb-1"},
		genChangeCmd(genBoot(a)),
		genChangeCmd(genRestore(b, a, 1)),
		frozenReassignCmd("sb-1", "w2", true),  // refused: frozen
		frozenReassignCmd("sb-1", "w2", false), // an entry from before the gate moves it
		frozenReassignCmd("sb-1", "w3", true),  // no longer frozen: moves
	}
}

// TestReassignOfAFrozenRow: with CheckRestoredFrozen, Apply refuses to move
// a frozen row and changes nothing; an entry without it (from before the
// gate) applies as it always did; a moved row is no longer frozen. A replay
// of the same entries on another FSM ends the same.
func TestReassignOfAFrozenRow(t *testing.T) {
	run := func() (*placementFSM, []any) {
		f := newPlacementFSM()
		var out []any
		for i, cmd := range frozenReassignLog() {
			out = append(out, applyDenyLogAt(t, f, uint64(i+1), cmd))
		}
		return f, out
	}
	f, got := run()
	if err := asError(got[3]); !errors.Is(err, ErrRestoredRowFrozen) {
		t.Fatalf("the checked reassign of a frozen row = %v", got[3])
	}
	if got[4] != nil || got[5] != nil {
		t.Fatalf("the unchecked and the later reassign = %v, %v", got[4], got[5])
	}
	p, _ := f.get("sb-1")
	if p.OwnerNodeID != "w3" || p.Version != 6 {
		t.Fatalf("row after the log: owner %s version %d", p.OwnerNodeID, p.Version)
	}
	replay, again := run()
	q, _ := replay.get("sb-1")
	if q.OwnerNodeID != p.OwnerNodeID || q.Version != p.Version || asError(again[3]) == nil {
		t.Fatalf("a replay ended elsewhere: %+v vs %+v", q, p)
	}

	// The refusal changes nothing, not even the version.
	f2 := newPlacementFSM()
	for i, cmd := range frozenReassignLog()[:3] {
		applyDenyLogAt(t, f2, uint64(i+1), cmd)
	}
	applyDenyLogAt(t, f2, 4, frozenReassignCmd("sb-1", "w2", true))
	if r, _ := f2.get("sb-1"); r.OwnerNodeID != "w1" || r.Version != 1 {
		t.Fatalf("a refused reassign wrote the row: %+v", r)
	}
}

// TestOrphanOwnerKeepsAFrozenRecreateRow: with the check, a node's frozen
// recreate-policy row stays on it, as the orphan write would end its freeze
// and orphan recovery would move it; a frozen row without the policy and a
// row from after the restore are orphaned. Without the check every row is
// orphaned, as before. The count of rows to orphan agrees.
func TestOrphanOwnerKeepsAFrozenRecreateRow(t *testing.T) {
	a, b := genID('a'), genID('b')
	build := func() *placementFSM {
		f := newPlacementFSM()
		placeFrozenTestRow(t, f, 1, "sb-ha", "w1", true)
		placeFrozenTestRow(t, f, 2, "sb-plain", "w1", false)
		applyDenyLogAt(t, f, 3, genChangeCmd(genBoot(a)))
		applyDenyLogAt(t, f, 4, genChangeCmd(genRestore(b, a, 2)))
		placeFrozenTestRow(t, f, 5, "sb-new", "w1", true)
		return f
	}
	f := build()
	if n := f.orphanableCount("w1", true); n != 2 {
		t.Fatalf("orphanable with the check = %d, want 2", n)
	}
	if n := f.orphanableCount("w1", false); n != 3 {
		t.Fatalf("orphanable without the check = %d, want 3", n)
	}
	if got := applyDenyLogAt(t, f, 6, command{Op: opOrphanOwner, NodeID: "w1", CheckRestoredFrozen: true}); got != nil {
		t.Fatalf("orphan: %v", got)
	}
	if p, _ := f.get("sb-ha"); p.OwnerNodeID != "w1" || p.IsOrphaned() || p.Version != 1 {
		t.Fatalf("the frozen recreate row: %+v", p)
	}
	for _, id := range []string{"sb-plain", "sb-new"} {
		if p, _ := f.get(id); !p.IsOrphaned() {
			t.Fatalf("%s not orphaned: %+v", id, p)
		}
	}

	old := build()
	applyDenyLogAt(t, old, 6, command{Op: opOrphanOwner, NodeID: "w1"})
	for _, id := range []string{"sb-ha", "sb-plain", "sb-new"} {
		if p, _ := old.get(id); !p.IsOrphaned() {
			t.Fatalf("an unchecked orphan left %s: %+v", id, p)
		}
	}
}

// TestMarkRestoredFrozenCheck: the leader puts the check on every reassign
// and orphan once the active version applies it, and on nothing else.
func TestMarkRestoredFrozenCheck(t *testing.T) {
	c := &Cluster{fsm: newPlacementFSM()}
	if _, ok := c.markRestoredFrozenCheck(command{Op: opReassign}); ok {
		t.Fatal("marked with no active version and no Raft to read")
	}
	c.fsm.activeFV.Store(restoredFrozenFSMOpsVersion - 1)
	if _, ok := c.markRestoredFrozenCheck(command{Op: opReassign}); ok {
		t.Fatal("marked below the gate")
	}
	if c.orphanKeepsFrozen() {
		t.Fatal("the orphan count leaves rows out below the gate")
	}
	c.fsm.activeFV.Store(restoredFrozenFSMOpsVersion)
	for _, op := range []opCode{opReassign, opOrphanOwner} {
		got, ok := c.markRestoredFrozenCheck(command{Op: op})
		if !ok || !got.CheckRestoredFrozen {
			t.Fatalf("op %d not marked at the gate", op)
		}
		if _, again := c.markRestoredFrozenCheck(got); again {
			t.Fatalf("op %d marked twice", op)
		}
	}
	if _, ok := c.markRestoredFrozenCheck(command{Op: opPlace}); ok {
		t.Fatal("a place was marked")
	}
	if !c.orphanKeepsFrozen() {
		t.Fatal("the orphan count keeps frozen rows in at the gate")
	}

	// stampProposal carries the mark into the payload it hands on.
	payload, err := encodeCommand(command{Op: opReassign, SandboxID: "sb-1"})
	if err != nil {
		t.Fatal(err)
	}
	out, cmd, err := c.stampProposal(payload, command{Op: opReassign, SandboxID: "sb-1"}, "leader", true)
	if err != nil || !cmd.CheckRestoredFrozen {
		t.Fatalf("stampProposal: %v %+v", err, cmd)
	}
	decoded, err := decodeCommand(out)
	if err != nil || !decoded.CheckRestoredFrozen {
		t.Fatalf("the payload lost the mark: %v %+v", err, decoded)
	}

	// The leader decides the field alone: a sender's flag on any other op
	// is cleared, and so is one below the gate, where the older servers
	// would not read it and the newer ones would.
	if got, changed := c.markRestoredFrozenCheck(command{Op: opPlace, CheckRestoredFrozen: true}); !changed || got.CheckRestoredFrozen {
		t.Fatalf("a place kept the sender's flag: %+v", got)
	}
	c.fsm.activeFV.Store(restoredFrozenFSMOpsVersion - 1)
	for _, op := range []opCode{opReassign, opOrphanOwner} {
		if got, changed := c.markRestoredFrozenCheck(command{Op: op, CheckRestoredFrozen: true}); !changed || got.CheckRestoredFrozen {
			t.Fatalf("op %d kept the sender's flag below the gate: %+v", op, got)
		}
	}
	sent := command{Op: opReassign, SandboxID: "sb-1", ExpectedIncarnationID: "inc-sb-1", CheckRestoredFrozen: true}
	payload, err = encodeCommand(sent)
	if err != nil {
		t.Fatal(err)
	}
	out, cmd, err = c.stampProposal(payload, sent, "wkr-x", false)
	if err != nil || cmd.CheckRestoredFrozen {
		t.Fatalf("a worker's flag below the gate passed stampProposal: %v %+v", err, cmd)
	}
	if decoded, err = decodeCommand(out); err != nil || decoded.CheckRestoredFrozen {
		t.Fatalf("the payload kept the worker's flag: %v %+v", err, decoded)
	}
}

// TestOwnsFailoverWork: the dead-owner loop and the brake act on a dead
// node while it owns a row the eviction would change. A frozen
// recreate-policy row the orphan keeps is not one; every other row is.
func TestOwnsFailoverWork(t *testing.T) {
	a, b := genID('a'), genID('b')
	f := newPlacementFSM()
	var idx uint64
	apply := func(cmd command) {
		t.Helper()
		idx++
		if got := applyDenyLogAt(t, f, idx, cmd); got != nil {
			if err, ok := got.(error); ok {
				t.Fatalf("apply %d: %v", cmd.Op, err)
			}
		}
	}
	place := func(id, owner string, recreate bool) {
		cmd := command{Op: opPlace, SandboxID: id, OwnerNodeID: owner, IncarnationID: "inc-" + id}
		if recreate {
			cmd.Spec = recreateSpec()
		}
		apply(cmd)
	}
	apply(genChangeCmd(genBoot(a)))
	place("sb-ha", "n-frozen", true)
	place("sb-plain", "n-plain", false)
	place("sb-mixed-old", "n-mixed", true)
	place("sb-del", "n-del", true)
	apply(command{Op: opBeginDelete, SandboxID: "sb-del", ExpectedIncarnationID: "inc-sb-del", ExpectedOwnerNodeID: "n-del", ExpectedOwnerNodeIDSet: true})
	if !f.ownsFailoverWork("n-frozen", true) {
		t.Fatal("a cell never restored: every owned row is work")
	}
	apply(genChangeCmd(genRestore(b, a, idx)))
	place("sb-mixed-new", "n-mixed", true)

	for _, tc := range []struct {
		node string
		keep bool
		want bool
	}{
		{"n-frozen", true, false}, // only a kept frozen row
		{"n-frozen", false, true}, // below the gate the orphan takes it
		{"n-plain", true, true},   // a frozen row without the policy is orphaned
		{"n-mixed", true, true},   // a row from after the restore moves
		{"n-del", true, true},     // a deleting row waits on its fence, as before
		{"n-none", true, false},   // owns nothing
	} {
		if got := f.ownsFailoverWork(tc.node, tc.keep); got != tc.want {
			t.Errorf("ownsFailoverWork(%s, keep %v) = %v, want %v", tc.node, tc.keep, got, tc.want)
		}
	}
	if p, _ := f.get("sb-del"); !p.IsDeleting() || !f.restoredFrozen(p) {
		t.Fatalf("sb-del must be a frozen deleting row for its case: %+v", p)
	}
}

// TestRestoredFrozenWhileTheMarkerIsPending: a restored server leads with
// a marker until its restore's id commits, and its FSM has no cut until
// then. The proposer side calls every row frozen in that window; Apply
// still reads only the FSM.
func TestRestoredFrozenWhileTheMarkerIsPending(t *testing.T) {
	c := &Cluster{fsm: newPlacementFSM(), nodeID: "srv-1"}
	p := Placement{SandboxID: "sb-1", OwnerNodeID: "wkr-1", Version: 3}
	if frozen, _ := c.restoredFrozenRow(p); frozen {
		t.Fatal("a row frozen with no restore")
	}
	c.cellGen.marker.Store(&cellGenerationMarker{})
	defer c.cellGen.marker.Store(nil)
	if frozen, reason := c.restoredFrozenRow(p); !frozen || reason != frozenReasonFrozen {
		t.Fatalf("restoredFrozenRow with a pending marker = %v %q", frozen, reason)
	}
	if !c.restoredFrozenNow(p) || c.fsm.restoredFrozen(p) {
		t.Fatal("the marker must reach the proposer side only")
	}
	// A user move asks the same question.
	applyDenyLogAt(t, c.fsm, 1, command{Op: opPlace, SandboxID: "sb-1", OwnerNodeID: "wkr-1", IncarnationID: "inc-sb-1"})
	if err := c.ReassignPlacement(context.Background(), "sb-1", PlacementTarget{NodeID: "wkr-2"}); !errors.Is(err, ErrRestoredRowFrozen) {
		t.Fatalf("a user move with a pending marker = %v, want ErrRestoredRowFrozen", err)
	}
}

// TestFrozenSkipLogSpacesLines: one line per path per minute, with the
// skips since the last one.
func TestFrozenSkipLogSpacesLines(t *testing.T) {
	var l frozenSkipLog
	now := time.Unix(1000, 0)
	if n, ok := l.note("failover", now); !ok || n != 1 {
		t.Fatalf("first = %d %v", n, ok)
	}
	if _, ok := l.note("failover", now.Add(time.Second)); ok {
		t.Fatal("a second line within the minute")
	}
	if n, ok := l.note("decommission", now.Add(time.Second)); !ok || n != 1 {
		t.Fatalf("another path = %d %v", n, ok)
	}
	if n, ok := l.note("failover", now.Add(frozenSkipLogEvery)); !ok || n != 2 {
		t.Fatalf("after the minute = %d %v, want 2", n, ok)
	}
}

// frozenMoveCallers is every function that builds an opReassign or an
// opOrphanOwner, with how it leaves a frozen row in place (section 11.6,
// the sweep). The other ops that write a placement row are made by someone
// acting on that row in the new history (its owner, a user, an admin), or
// end a create or a delete already in flight, so a write by them ending
// the freeze is the design: opPlace, opUpsertSpec, opClaimOrphan,
// opUpdateSecretRecipients, opConfirmRestoredPlacements and the
// exposed-port and domain ops by the owner or a user; opDelete and
// opBeginDelete by a user or for a deleted node's delete in flight;
// opReserve, opReserveBatch and opCancelReserve for a create in flight,
// whose sandbox, if it was made, the node's restore hold keeps.
var frozenMoveCallers = map[string]string{
	"Cluster.evictOwnerPlacements":      "restoredFrozenRow before it proposes; a raced ErrRestoredRowFrozen is skipped",
	"Cluster.orphanOwner":               "Apply keeps a frozen recreate-policy row (orphanKeepsFrozenLocked)",
	"Cluster.tryReassignStuckPlacement": "refuses a frozen row before it picks a target",
	"Cluster.handBackRefusedPlacement":  "proposes only after tryReassignStuckPlacement answered no target, never for a frozen row",
	"Cluster.retryOrphan":               "skips a frozen orphan",
	"Cluster.moveOne":                   "EvacuateNode leaves frozen rows out of the picks",
	"Cluster.moveSnapshotOne":           "EvacuateNode leaves frozen rows out of the picks; a raced refusal resumes the source",
	"Cluster.ReassignPlacement":         "refuses a frozen row (409)",
	"Agent.ReassignPlacement":           "a worker reads no FSM: the leader's stampProposal marks it and Apply refuses",
}

// TestEveryFrozenMoveCallerIsListed is the every-caller check: a new
// function that builds an opReassign or an opOrphanOwner fails here until
// it is listed in frozenMoveCallers with its answer to a frozen row.
func TestEveryFrozenMoveCallerIsListed(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	found := map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				cl, ok := n.(*ast.CompositeLit)
				if !ok {
					return true
				}
				if id, ok := cl.Type.(*ast.Ident); !ok || id.Name != "command" {
					return true
				}
				for _, e := range cl.Elts {
					kv, ok := e.(*ast.KeyValueExpr)
					if !ok {
						continue
					}
					if k, ok := kv.Key.(*ast.Ident); !ok || k.Name != "Op" {
						continue
					}
					if v, ok := kv.Value.(*ast.Ident); ok && (v.Name == "opReassign" || v.Name == "opOrphanOwner") {
						found[frozenCallerName(fn)] = true
					}
				}
				return true
			})
		}
	}
	var missing, stale []string
	for name := range found {
		if _, ok := frozenMoveCallers[name]; !ok {
			missing = append(missing, name)
		}
	}
	for name := range frozenMoveCallers {
		if !found[name] {
			stale = append(stale, name)
		}
	}
	sort.Strings(missing)
	sort.Strings(stale)
	if len(missing) > 0 {
		t.Errorf("these build an opReassign or opOrphanOwner but are not in frozenMoveCallers; say how each leaves a row frozen by a restore: %v", missing)
	}
	for _, name := range stale {
		t.Errorf("frozenMoveCallers lists %s, which no longer builds one", name)
	}
}

func frozenCallerName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	typ := fn.Recv.List[0].Type
	if star, ok := typ.(*ast.StarExpr); ok {
		typ = star.X
	}
	if id, ok := typ.(*ast.Ident); ok {
		return id.Name + "." + fn.Name.Name
	}
	return fn.Name.Name
}

// TestRefuseRestoredFrozen: a move that works before its reassign is
// refused up front for a frozen row, and only for one (C2 review, P3-2).
func TestRefuseRestoredFrozen(t *testing.T) {
	c := unplacedCell(t)
	for id, frozen := range map[string]bool{"sb-dead": true, " sb-orphan ": true, "sb-new": false, "sb-none": false} {
		err := c.RefuseRestoredFrozen(id)
		if got := errors.Is(err, ErrRestoredRowFrozen); got != frozen {
			t.Fatalf("%q: %v, want frozen %v", id, err, frozen)
		}
	}
	var none *Cluster
	if err := none.RefuseRestoredFrozen("sb-dead"); err != nil {
		t.Fatal(err)
	}
}
