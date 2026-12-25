package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"io"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/hashicorp/raft"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/models"
)

func holdReport(node, gen string, rows ...RestoreHoldRow) *RestoreHoldReport {
	return &RestoreHoldReport{NodeID: node, Generation: gen, Total: len(rows), Rows: rows}
}

func holdReportCmd(r *RestoreHoldReport) command {
	return command{Op: opReportRestoreHolds, RestoreHoldReport: r}
}

func heldRow(id, reason string) RestoreHoldRow {
	return RestoreHoldRow{SandboxID: id, IncarnationID: "inc-" + id, Reason: reason, HeldUnix: 100}
}

func TestRestoreHoldReportValidate(t *testing.T) {
	b := genID('b')
	long := strings.Repeat("x", MaxRestoreHoldField+1)
	many := make([]RestoreHoldRow, MaxRestoreHoldReportRows+1)
	for i := range many {
		many[i] = heldRow(fmt.Sprintf("sb-%d", i), "unplaced")
	}
	for name, tc := range map[string]struct {
		r  *RestoreHoldReport
		ok bool
	}{
		"nil":                       {nil, false},
		"no node":                   {holdReport(" ", b), false},
		"a node id with a space":    {holdReport("wkr-1 ", b), false},
		"a sandbox id with a space": {holdReport("wkr-1", b, heldRow(" sb-1", "unplaced")), false},
		"a bad id":                  {holdReport("wkr-1", "short"), false},
		"past the cap":              {&RestoreHoldReport{NodeID: "wkr-1", Generation: b, Total: len(many), Rows: many}, false},
		"fewer than its rows":       {&RestoreHoldReport{NodeID: "wkr-1", Generation: b, Total: 0, Rows: []RestoreHoldRow{heldRow("sb-1", "unplaced")}}, false},
		"a count and no rows":       {&RestoreHoldReport{NodeID: "wkr-1", Generation: b, Total: 3}, false},
		"no sandbox id":             {holdReport("wkr-1", b, heldRow(" ", "unplaced")), false},
		"no reason":                 {holdReport("wkr-1", b, heldRow("sb-1", "")), false},
		"a long field":              {holdReport("wkr-1", b, RestoreHoldRow{SandboxID: "sb-1", Reason: "unplaced", OwnerRef: long}), false},
		"twice":                     {holdReport("wkr-1", b, heldRow("sb-1", "unplaced"), heldRow("sb-1", "pending")), false},
		"empty":                     {holdReport("wkr-1", b), true},
		"one row":                   {holdReport("wkr-1", b, heldRow("sb-1", "unplaced")), true},
		"past the cap, counted":     {&RestoreHoldReport{NodeID: "wkr-1", Generation: b, Total: 5000, Rows: many[:MaxRestoreHoldReportRows]}, true},
	} {
		err := tc.r.validate()
		if (err == nil) != tc.ok {
			t.Fatalf("%s: %v", name, err)
		}
		if err != nil && !errors.Is(err, ErrRestoreHoldReportInvalid) {
			t.Fatalf("%s: %v is not ErrRestoreHoldReportInvalid", name, err)
		}
	}
}

// TestRestoreHoldReportFitsTheApplyBody: a list at the cap, with every
// field at its bound, encodes under the apply listener's 1 MiB body.
func TestRestoreHoldReportFitsTheApplyBody(t *testing.T) {
	field := func(i int, c string) string {
		s := fmt.Sprintf("%s%06d", c, i)
		return s + strings.Repeat(c, MaxRestoreHoldField-len(s))
	}
	r := RestoreHoldReport{NodeID: strings.Repeat("n", MaxRestoreHoldField), Generation: genID('b'), Total: 1 << 30,
		ReportedUnixNano: time.Now().UnixNano()}
	for i := range MaxRestoreHoldReportRows {
		r.Rows = append(r.Rows, RestoreHoldRow{SandboxID: field(i, "s"), IncarnationID: field(i, "i"), OwnerRef: field(i, "o"),
			Reason: field(i, "r"), GenerationFrom: field(i, "g"), CreatedUnix: time.Now().Unix(), HeldUnix: time.Now().Unix(), Running: true})
	}
	if err := r.validate(); err != nil {
		t.Fatal(err)
	}
	payload, err := encodeCommand(holdReportCmd(&r))
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) >= 1<<20 {
		t.Fatalf("a list at the cap encodes to %d bytes, over the 1 MiB apply body", len(payload))
	}
}

// TestReportRestoreHoldsApply (plans/cell-generation-id.md, section 11.4):
// a node's list replaces its last one, only under the cell's current id;
// an empty list clears it. A report drops every list under an older id and
// every list of a denied node. A snapshot carries the lists, and a replay
// of the same log ends the same.
func TestReportRestoreHoldsApply(t *testing.T) {
	a, b, c := genID('a'), genID('b'), genID('c')
	var log []command
	f := newPlacementFSM()
	apply := func(cmd command) any {
		t.Helper()
		log = append(log, cmd)
		return applyDenyLogAt(t, f, uint64(len(log)), cmd)
	}
	changed := func(got any) bool {
		t.Helper()
		r, ok := got.(RestoreHoldReportResult)
		if !ok {
			t.Fatalf("answer %#v", got)
		}
		return r.Changed
	}
	if changed(apply(holdReportCmd(holdReport("wkr-1", a, heldRow("sb-1", "unplaced"))))) {
		t.Fatal("a list with no cell id changed something")
	}
	apply(genChangeCmd(genBoot(a)))
	apply(genChangeCmd(genRestore(b, a, 2)))
	if changed(apply(holdReportCmd(holdReport("wkr-1", a, heldRow("sb-1", "unplaced"))))) {
		t.Fatal("a list under the old id changed something")
	}
	if _, ok := f.restoreHoldReport("wkr-1"); ok {
		t.Fatal("a list under the old id was kept")
	}
	if !changed(apply(holdReportCmd(holdReport("wkr-1", b, heldRow("sb-1", "unplaced"), heldRow("sb-2", "pending"))))) ||
		!changed(apply(holdReportCmd(holdReport("wkr-2", b, heldRow("sb-3", "placed_elsewhere"))))) {
		t.Fatal("a list under the current id changed nothing")
	}
	if got, ok := f.restoreHoldReport("wkr-1"); !ok || len(got.Rows) != 2 || got.Total != 2 {
		t.Fatalf("wkr-1's list = %+v %v", got, ok)
	}
	if !changed(apply(holdReportCmd(holdReport("wkr-1", b, heldRow("sb-2", "unplaced"))))) {
		t.Fatal("a new list changed nothing")
	}
	if got, _ := f.restoreHoldReport("wkr-1"); len(got.Rows) != 1 || got.Rows[0].SandboxID != "sb-2" || got.Rows[0].Reason != "unplaced" {
		t.Fatalf("the new list did not replace the old one: %+v", got)
	}
	if !changed(apply(holdReportCmd(holdReport("wkr-1", b)))) {
		t.Fatal("an empty list did not clear the node's")
	}
	if _, ok := f.restoreHoldReport("wkr-1"); ok {
		t.Fatal("an empty list left the node's")
	}
	if changed(apply(holdReportCmd(holdReport("wkr-1", b)))) {
		t.Fatal("an empty list for a node with none changed something")
	}
	if err, ok := apply(holdReportCmd(&RestoreHoldReport{NodeID: "wkr-1", Generation: b, Total: 2})).(error); !ok || !errors.Is(err, ErrRestoreHoldReportInvalid) {
		t.Fatalf("a bad list = %v", err)
	}

	// A denied node's list goes with the next report, by anyone.
	apply(denyCmd("wkr-2", 1))
	apply(holdReportCmd(holdReport("wkr-3", b, heldRow("sb-4", "unplaced"))))
	if _, ok := f.restoreHoldReports["wkr-2"]; ok {
		t.Fatal("a denied node's list was kept")
	}

	// The snapshot carries the lists, and a replay ends the same.
	restored := gwKeysRestore(t, gwKeysSnapshot(t, f))
	if got, ok := restored.restoreHoldReport("wkr-3"); !ok || len(got.Rows) != 1 {
		t.Fatalf("restored list = %+v %v", got, ok)
	}
	replay := newPlacementFSM()
	for i, cmd := range log {
		applyDenyLogAt(t, replay, uint64(i+1), cmd)
	}
	if !reflect.DeepEqual(replay.restoreHoldReportsSnapshotLocked(), f.restoreHoldReportsSnapshotLocked()) {
		t.Fatalf("replay = %+v, want %+v", replay.restoreHoldReportsSnapshotLocked(), f.restoreHoldReportsSnapshotLocked())
	}
	if empty := gwKeysRestore(t, gwKeysSnapshot(t, newPlacementFSM())); len(empty.restoreHoldReports) != 0 {
		t.Fatal("an empty FSM restored lists")
	}

	// A newer restore: the old lists no longer show, and the next report
	// drops them.
	apply(genChangeCmd(genRestore(c, b, uint64(len(log)))))
	if _, ok := f.restoreHoldReport("wkr-3"); ok {
		t.Fatal("a list under the previous id shows under the new one")
	}
	apply(holdReportCmd(holdReport("wkr-4", c, heldRow("sb-5", "pending"))))
	if _, ok := f.restoreHoldReports["wkr-3"]; ok || len(f.restoreHoldReports) != 1 {
		t.Fatalf("lists after a newer restore = %+v", f.restoreHoldReports)
	}
}

func TestPeerMayProposeRestoreHoldReport(t *testing.T) {
	var st fakeProposalState
	own := holdReportCmd(holdReport("wkr-1", genID('b'), heldRow("sb-1", "unplaced")))
	if !peerMayPropose(JoinRoleWorker, "wkr-1", own, st) {
		t.Fatal("a worker may not send its own list")
	}
	if peerMayPropose(JoinRoleWorker, "wkr-2", own, st) {
		t.Fatal("a worker sent another node's list")
	}
	if peerMayPropose(JoinRoleWorker, "wkr-1", command{Op: opReportRestoreHolds}, st) {
		t.Fatal("a report with no list passed")
	}
	if !peerMayPropose(JoinRoleServer, "srv-1", own, st) {
		t.Fatal("a server may not send a list")
	}
}

// unplacedCell is a cell restored at the cut, with rows of every kind:
//
//	sb-held     wkr-1, before the cut; wkr-1 lists it (other_incarnation)
//	sb-nothere  wkr-1, before the cut; wkr-1 does not list it   → not_held
//	sb-dead     wkr-dead (gone), before the cut                   → owner_gone
//	sb-denied   wkr-denied, before the cut                        → owner_gone
//	sb-orphan   orphaned from wkr-x, before the cut               → owner_gone
//	sb-resv     a reservation; sb-del a delete in flight          (not listed)
//	sb-new      wkr-2, after the cut                              (not frozen)
//
// wkr-1 also lists sb-local, which the cell has no row for, and one hold
// past its cap. wkr-denied's list is not shown.
func unplacedCell(t *testing.T) *Cluster {
	t.Helper()
	return unplacedCellAt(t, time.Time{})
}

// unplacedCellAt is unplacedCell with every entry applied at at, as the
// leader's AppendedAt (the zero time: the local clock, applyNow). Two cells
// built at one time end the same, which a replay test compares.
func unplacedCellAt(t *testing.T, at time.Time) *Cluster {
	t.Helper()
	a, b := genID('a'), genID('b')
	f := newPlacementFSM()
	i := uint64(0)
	apply := func(cmd command) {
		t.Helper()
		i++
		if err, ok := applyLogAppendedAt(t, f, i, cmd, at).(error); ok {
			t.Fatalf("entry %d (%v): %v", i, cmd.Op, err)
		}
	}
	apply(genChangeCmd(genBoot(a)))
	owners := map[string]string{"sb-held": "wkr-1", "sb-nothere": "wkr-1", "sb-dead": "wkr-dead", "sb-denied": "wkr-denied", "sb-orphan": "wkr-x", "sb-del": "wkr-1"}
	// In a fixed order, so two cells built here are the same log.
	for _, id := range slices.Sorted(maps.Keys(owners)) {
		owner := owners[id]
		cmd := command{Op: opPlace, SandboxID: id, OwnerNodeID: owner, IncarnationID: "inc-" + id, OwnerRef: "acct-1"}
		if id == "sb-orphan" {
			// A failover sandbox: its orphan waits in the failover backlog.
			cmd.Spec = &models.CreateSandboxRequest{Image: "alpine", Failover: &models.Failover{Policy: models.FailoverPolicyRecreate}}
		}
		apply(cmd)
	}
	apply(command{Op: opOrphanOwner, NodeID: "wkr-x"})
	apply(command{Op: opBeginDelete, SandboxID: "sb-del", ExpectedIncarnationID: "inc-sb-del", ExpectedOwnerNodeID: "wkr-1", ExpectedOwnerNodeIDSet: true})
	apply(command{Op: opReserve, SandboxID: "sb-resv", OwnerNodeID: "wkr-1", IncarnationID: "inc-sb-resv"})
	apply(genChangeCmd(genRestore(b, a, i)))
	apply(command{Op: opPlace, SandboxID: "sb-new", OwnerNodeID: "wkr-2", IncarnationID: "inc-sb-new"})
	apply(holdReportCmd(&RestoreHoldReport{NodeID: "wkr-denied", Generation: b, Total: 1, Rows: []RestoreHoldRow{heldRow("sb-x", "unplaced")}}))
	held := heldRow("sb-held", "other_incarnation")
	held.OwnerRef, held.Running, held.GenerationFrom = "acct-1", true, a
	apply(holdReportCmd(&RestoreHoldReport{NodeID: "wkr-1", Generation: b, Total: 3, Rows: []RestoreHoldRow{held, heldRow("sb-local", "unplaced")}}))
	apply(denyCmd("wkr-denied", 1))

	index := newGossipMemberIndex()
	for _, m := range []Member{
		{NodeID: "srv-1", Alive: true, Role: config.NodeRoleServer},
		{NodeID: "wkr-1", Alive: true, Role: config.NodeRoleWorker},
		{NodeID: "wkr-2", Alive: true, Role: config.NodeRoleWorker},
		{NodeID: "wkr-dead", Alive: false, Role: config.NodeRoleWorker},
	} {
		index.upsert(m)
	}
	return &Cluster{nodeID: "srv-1", fsm: f, gossip: &gossipNode{memberIndex: index}}
}

func unplacedIDs(rows []UnplacedRow) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.SandboxID + "@" + r.NodeID + ":" + r.Reason + "/" + r.Source
	}
	return out
}

// TestUnplacedRows: the admin's list joins each node's holds with every
// frozen row its owner does not list, by reason; filters by node and
// reason; pages with a cursor.
func TestUnplacedRows(t *testing.T) {
	c := unplacedCell(t)
	ctx := context.Background()
	got, err := c.UnplacedRows(ctx, UnplacedFilter{})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"sb-dead@wkr-dead:owner_gone/cell",
		"sb-denied@wkr-denied:owner_gone/cell",
		"sb-held@wkr-1:other_incarnation/node",
		"sb-local@wkr-1:unplaced/node",
		"sb-nothere@wkr-1:not_held/cell",
		"sb-orphan@wkr-x:owner_gone/cell",
	}
	if !reflect.DeepEqual(unplacedIDs(got.Rows), want) {
		t.Fatalf("rows = %v\nwant %v", unplacedIDs(got.Rows), want)
	}
	if got.Generation != genID('b') || !got.Restored || got.Next != "" || !reflect.DeepEqual(got.Unlisted, map[string]int{"wkr-1": 1}) {
		t.Fatalf("list = %+v", got)
	}
	byID := map[string]UnplacedRow{}
	for _, r := range got.Rows {
		byID[r.SandboxID] = r
	}
	if r := byID["sb-held"]; r.PlacedOn != "wkr-1" || r.PlacementVersion == 0 || r.PlacementIncarnationID != "inc-sb-held" ||
		!r.Running || r.OwnerRef != "acct-1" || r.GenerationFrom != genID('a') || r.HeldUnix != 100 {
		t.Fatalf("a node's row = %+v", r)
	}
	if r := byID["sb-local"]; r.PlacedOn != "" || r.PlacementVersion != 0 || r.PlacementIncarnationID != "" {
		t.Fatalf("a row the cell has no row for = %+v", r)
	}
	if r := byID["sb-orphan"]; r.PlacedOn != "" || r.PlacementVersion == 0 || r.GenerationFrom != genID('a') || r.OwnerRef != "acct-1" {
		t.Fatalf("an orphan = %+v", r)
	}

	if rows, _ := c.UnplacedRows(ctx, UnplacedFilter{NodeID: "wkr-1"}); len(rows.Rows) != 3 || rows.Unlisted["wkr-1"] != 1 {
		t.Fatalf("wkr-1's rows = %v %v", unplacedIDs(rows.Rows), rows.Unlisted)
	}
	if rows, _ := c.UnplacedRows(ctx, UnplacedFilter{NodeID: "wkr-dead"}); len(rows.Rows) != 1 || rows.Unlisted != nil {
		t.Fatalf("wkr-dead's rows = %v %v", unplacedIDs(rows.Rows), rows.Unlisted)
	}
	if rows, _ := c.UnplacedRows(ctx, UnplacedFilter{Reason: UnplacedReasonOwnerGone}); len(rows.Rows) != 3 {
		t.Fatalf("owner_gone rows = %v", unplacedIDs(rows.Rows))
	}

	// Pages of two walk the same rows.
	var walked []UnplacedRow
	after := ""
	for page := 0; ; page++ {
		got, err := c.UnplacedRows(ctx, UnplacedFilter{After: after, Limit: 2})
		if err != nil || page > 3 {
			t.Fatalf("page %d: %v", page, err)
		}
		walked = append(walked, got.Rows...)
		if got.Next == "" {
			break
		}
		after = got.Next
	}
	if !reflect.DeepEqual(unplacedIDs(walked), want) {
		t.Fatalf("paged = %v", unplacedIDs(walked))
	}
	if _, err := c.UnplacedRows(ctx, UnplacedFilter{After: "!!"}); !errors.Is(err, ErrUnplacedCursor) {
		t.Fatalf("a bad cursor = %v", err)
	}
	if rows, _ := c.UnplacedRows(ctx, UnplacedFilter{Limit: MaxUnplacedPage + 1}); len(rows.Rows) != len(want) {
		t.Fatalf("a limit past the max = %d rows", len(rows.Rows))
	}

	// The gauge counts the same frozen rows, whether or not listed.
	if got := c.restoredFrozenCounts(); got[frozenReasonOwnerGone] != 3 || got[frozenReasonFrozen] != 2 {
		t.Fatalf("counts = %v", got)
	}
	c.publishRestoredFrozenRows()
	if v := restoredFrozenRowsGauge.Get(frozenReasonOwnerGone).(*expvar.Int).Value(); v != 3 {
		t.Fatalf("gauge owner_gone = %d", v)
	}
	if v := restoredFrozenRowsGauge.Get(frozenReasonFrozen).(*expvar.Int).Value(); v != 2 {
		t.Fatalf("gauge frozen = %d", v)
	}
	// The frozen orphan is in the failover backlog, and counted as frozen
	// there (C2 review, P3-4).
	if c.fsm.orphanedRecoveryLen() != 1 || failoverRecoveryFrozen.Value() != 1 {
		t.Fatalf("backlog %d, frozen in it %d", c.fsm.orphanedRecoveryLen(), failoverRecoveryFrozen.Value())
	}
	// The age starts at the first count and keeps going while rows stay.
	c.restoredFrozenSeen.since = time.Now().Add(-2 * time.Hour)
	c.publishRestoredFrozenRows()
	if v := restoredFrozenOldest.Value(); v < 7199 || v > 7300 {
		t.Fatalf("age = %d, want about 2h", v)
	}

	// One sandbox on two nodes is two rows: wkr-1's copy of sb-dead does
	// not hide the cell's frozen row on wkr-dead (#2189 review, C1).
	applyDenyLogAt(t, c.fsm, 1000, holdReportCmd(holdReport("wkr-1", genID('b'), heldRow("sb-dead", "unplaced"))))
	both, err := c.UnplacedRows(ctx, UnplacedFilter{})
	if ids := unplacedIDs(both.Rows); err != nil || !slices.Contains(ids, "sb-dead@wkr-1:unplaced/node") || !slices.Contains(ids, "sb-dead@wkr-dead:owner_gone/cell") {
		t.Fatalf("one sandbox on two nodes: %v %v", ids, err)
	}
}

// frozenCellOf is a cell restored after n rows, owned half by wkr-0 and
// half by wkr-1: every row is frozen.
func frozenCellOf(t *testing.T, n int) *placementFSM {
	t.Helper()
	a, b := genID('a'), genID('b')
	f := newPlacementFSM()
	i := uint64(1)
	applyDenyLogAt(t, f, i, genChangeCmd(genBoot(a)))
	for k := 0; k < n; k++ {
		i++
		applyDenyLogAt(t, f, i, command{Op: opPlace, SandboxID: fmt.Sprintf("sb-%05d", k), OwnerNodeID: fmt.Sprintf("wkr-%d", k%2), IncarnationID: "inc"})
	}
	applyDenyLogAt(t, f, i+1, genChangeCmd(genRestore(b, a, i)))
	return f
}

// TestUnplacedViewCopiesNarrowRows: the gauge counts the frozen rows under
// the FSM's read lock and copies none of them, and a page copies only the
// fields the list shows, of the asked node's rows only (#2189 review,
// P3-2). Both run while Apply waits for the lock.
func TestUnplacedViewCopiesNarrowRows(t *testing.T) {
	small, large := frozenCellOf(t, 100), frozenCellOf(t, 2000)
	count := func(f *placementFSM) float64 {
		return testing.AllocsPerRun(10, func() { _ = f.restoredFrozenCount() })
	}
	if s, l := count(small), count(large); l > s {
		t.Fatalf("the count allocates %v times at 2000 rows and %v at 100: it copies rows", l, s)
	}
	if n := large.restoredFrozenCount(); n.byOwner["wkr-0"] != 1000 || n.byOwner["wkr-1"] != 1000 || n.generation != genID('b') {
		t.Fatalf("count = %+v", n)
	}
	if v := large.unplacedView("wkr-0"); len(v.frozen) != 1000 || v.frozen[0].OwnerNodeID != "wkr-0" {
		t.Fatalf("a page for wkr-0 copied %d rows", len(v.frozen))
	}
	if v := large.unplacedView(""); len(v.frozen) != 2000 {
		t.Fatalf("a page for every node copied %d rows", len(v.frozen))
	}
	narrow, whole := unsafe.Sizeof(unplacedCellRow{}), unsafe.Sizeof(Placement{})
	t.Logf("a row the view copies: %d bytes; a Placement: %d bytes", narrow, whole)
	if narrow*3 > whole {
		t.Fatalf("the view's row is %d bytes of a Placement's %d", narrow, whole)
	}
}

// TestRestoredFrozenAge: the age starts at the first count, starts again
// under a new id, and is 0 with no frozen rows.
func TestRestoredFrozenAge(t *testing.T) {
	var s restoredFrozenSeen
	t0 := time.Unix(1_000_000, 0)
	if got := s.age("gen-b", true, t0); got != 0 {
		t.Fatalf("first count = %v", got)
	}
	if got := s.age("gen-b", true, t0.Add(time.Hour)); got != time.Hour {
		t.Fatalf("an hour on = %v", got)
	}
	if got := s.age("gen-c", true, t0.Add(2*time.Hour)); got != 0 {
		t.Fatalf("a new id = %v", got)
	}
	if got := s.age("gen-c", false, t0.Add(3*time.Hour)); got != 0 {
		t.Fatalf("none left = %v", got)
	}
	if got := s.age("gen-c", true, t0.Add(4*time.Hour)); got != 0 {
		t.Fatalf("frozen again = %v", got)
	}
	// With no cell, nothing to publish and no panic.
	var c *Cluster
	c.publishRestoredFrozenRows()
}

// TestUnplacedRowsWithoutARestore: under a first id nothing is frozen, and
// with no cell or no id the list is empty.
func TestUnplacedRowsWithoutARestore(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]*Cluster{"nil": nil, "no FSM": {}, "no id": {fsm: newPlacementFSM()}} {
		got, err := c.UnplacedRows(ctx, UnplacedFilter{})
		if err != nil || len(got.Rows) != 0 || got.Rows == nil || got.Restored {
			t.Fatalf("%s: %+v %v", name, got, err)
		}
		if counts := c.restoredFrozenCounts(); counts[frozenReasonOwnerGone] != 0 || counts[frozenReasonFrozen] != 0 {
			t.Fatalf("%s: counts %v", name, counts)
		}
	}
	f := newPlacementFSM()
	applyDenyLogAt(t, f, 1, genChangeCmd(genBoot(genID('a'))))
	placeHeldRow(t, f, 2, "sb-1", "wkr-1", "inc-1")
	applyDenyLogAt(t, f, 3, holdReportCmd(holdReport("wkr-1", genID('a'), heldRow("sb-9", "unplaced"))))
	c := &Cluster{nodeID: "srv-1", fsm: f}
	got, err := c.UnplacedRows(ctx, UnplacedFilter{})
	if err != nil || got.Restored || !reflect.DeepEqual(unplacedIDs(got.Rows), []string{"sb-9@wkr-1:unplaced/node"}) {
		t.Fatalf("a first id: %+v %v", got, err)
	}
}

// TestRestoreHoldReportThroughRaft: a server that hosts sandboxes sends
// its list through Raft; the leader refuses it while a Raft server runs an
// older build, and RestoreHoldReportSupported says so first. Every server
// counts its frozen rows from start.
func TestRestoreHoldReportThroughRaft(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	bare := &Cluster{fsm: newPlacementFSM()}
	if bare.RestoreHoldReportSupported() || (*Cluster)(nil).RestoreHoldReportSupported() {
		t.Fatal("a cluster with no Raft supports the report")
	}
	if err := bare.ReportRestoreHolds(context.Background(), RestoreHoldReport{}); err == nil {
		t.Fatal("a cluster with no Raft sent a report")
	}

	c, cleanup := newTestCluster(t, "rh-rep-a", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	if c.restoredFrozenGaugeStop == nil {
		t.Fatal("the frozen-row count did not start")
	}
	ctx := context.Background()
	if _, ok := c.fsm.cellGenerationCurrent(); !ok {
		applyRaftCommand(t, c, genChangeCmd(genBoot(genID('a'))))
	}
	cur, _ := c.fsm.cellGenerationCurrent()
	if !c.RestoreHoldReportSupported() {
		t.Fatal("a one-server cell of this build does not support the report")
	}
	if err := c.ReportRestoreHolds(ctx, *holdReport("ignored", cur.ID, heldRow("sb-1", "unplaced"))); err != nil {
		t.Fatal(err)
	}
	if got, ok := c.fsm.restoreHoldReport(c.nodeID); !ok || len(got.Rows) != 1 {
		t.Fatalf("the server's list = %+v %v", got, ok)
	}

	if err := c.raft.raft.AddNonvoter("rh-rep-b", "127.0.0.1:1", 0, 0).Error(); err != nil {
		t.Fatal(err)
	}
	stopGossipRefresh(t, c)
	c.gossip.currentMemberIndex().upsert(Member{NodeID: "rh-rep-b", Alive: false, FSMOpsVersion: restoreHoldReportFSMOpsVersion - 1})
	if c.RestoreHoldReportSupported() {
		t.Fatal("a cell with a server on the previous build supports the report")
	}
	if err := c.ReportRestoreHolds(ctx, *holdReport("", cur.ID)); !errors.Is(err, ErrClusterVersion) ||
		!strings.Contains(err.Error(), "the restore hold report") {
		t.Fatalf("a server on the previous build: %v", err)
	}
	if c.raft.raft.State() != raft.Leader {
		t.Fatal("lost leadership")
	}
	if err := c.admitRestoreHoldReport(command{Op: opPlace}); err != nil {
		t.Fatalf("another op: %v", err)
	}
	payload, err := encodeCommand(restoreHoldReportCommand("wkr-9", *holdReport("", cur.ID)))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.ApplyEncoded(ContextWithApplyPeer(ctx, c.nodeID, nil), payload); !errors.Is(err, ErrClusterVersion) {
		t.Fatalf("a forwarded payload: %v", err)
	}
}

func TestAgentReportRestoreHolds(t *testing.T) {
	var applied []command
	agent := newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case PublicInternalApplyPath, InternalAPIPath:
			body, _ := io.ReadAll(r.Body)
			cmd, err := decodeCommand(body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			applied = append(applied, cmd)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}), Member{NodeID: "worker-self", Alive: true, Role: config.NodeRoleWorker})

	if err := agent.ReportRestoreHolds(context.Background(), *holdReport("someone-else", genID('b'), heldRow("sb-1", "unplaced"))); err != nil {
		t.Fatal(err)
	}
	if len(applied) != 1 || applied[0].Op != opReportRestoreHolds || applied[0].RestoreHoldReport.NodeID != "worker-self" ||
		len(applied[0].RestoreHoldReport.Rows) != 1 {
		raw, _ := json.Marshal(applied)
		t.Fatalf("applied %s", raw)
	}
	if err := agent.ReportRestoreHolds(context.Background(), RestoreHoldReport{Generation: "short"}); !errors.Is(err, ErrRestoreHoldReportInvalid) || len(applied) != 1 {
		t.Fatalf("a bad list: %v, applied %d", err, len(applied))
	}
	if agent.RestoreHoldReportSupported() {
		t.Fatal("a server of an unknown build counted as supporting the report")
	}
	for _, m := range agent.gossip.members() {
		if m.NodeID == "server-1" {
			m.FSMOpsVersion = restoreHoldReportFSMOpsVersion
			agent.gossip.currentMemberIndex().upsert(m)
		}
	}
	if !agent.RestoreHoldReportSupported() {
		t.Fatal("a control plane of this build does not support the report")
	}
	var nilAgent *Agent
	if nilAgent.RestoreHoldReportSupported() || nilAgent.ReportRestoreHolds(context.Background(), RestoreHoldReport{}) == nil {
		t.Fatal("a nil agent")
	}
}
