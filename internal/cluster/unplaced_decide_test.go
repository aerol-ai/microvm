package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/models"
)

// endFreezeCmd is opAdminEndFreeze for p as the list showed it.
func endFreezeCmd(gen string, p Placement, del bool) command {
	return command{Op: opAdminEndFreeze, AdminEndFreeze: &AdminEndFreeze{SandboxID: p.SandboxID, Generation: gen,
		Version: p.Version, IncarnationID: p.IncarnationID, Delete: del, AuditExpiresUnix: 4_000_000_000}}
}

// TestAdminEndFreezeApply (C3b): the admin's end of a freeze is a
// compare-and-set on the list's view, honored only at the op's active
// version, and a no-op when replayed or retried. Every step is a log
// entry, and a second FSM that replays the same log ends the same.
func TestAdminEndFreezeApply(t *testing.T) {
	type step struct {
		name string
		cmd  func(f *placementFSM) command
		want string // the outcome, or "error"
	}
	b := genID('b')
	at := func(f *placementFSM, id string) Placement {
		p := f.placements[id]
		p.SandboxID = id
		return p
	}
	keep := func(id string) func(f *placementFSM) command {
		return func(f *placementFSM) command { return endFreezeCmd(b, at(f, id), false) }
	}
	listed := map[*placementFSM]Placement{}
	steps := []step{
		{"below the gate: no active version", keep("sb-dead"), adminEndFreezeBelowGate},
		{"the active version below the gate", func(*placementFSM) command { return activeCmd(adminEndFreezeFSMOpsVersion-1, 0, "", 1) }, ""},
		{"still below the gate", keep("sb-dead"), adminEndFreezeBelowGate},
		{"the active version at the gate", func(*placementFSM) command {
			return activeCmd(adminEndFreezeFSMOpsVersion, adminEndFreezeFSMOpsVersion-1, "", 2)
		}, ""},
		{"no body", func(*placementFSM) command { return command{Op: opAdminEndFreeze, AdminEndFreeze: &AdminEndFreeze{}} }, "error"},
		{"another cell id", func(f *placementFSM) command { return endFreezeCmd(genID('a'), at(f, "sb-dead"), false) }, UnplacedGenerationChanged},
		{"no row", func(f *placementFSM) command {
			return endFreezeCmd(b, Placement{SandboxID: "sb-none", Version: 3, IncarnationID: "inc-x"}, false)
		}, UnplacedRowChanged},
		{"a delete in flight", keep("sb-del"), UnplacedDeleting},
		{"a reservation", func(f *placementFSM) command {
			p := at(f, "sb-resv")
			p.IncarnationID = "inc-sb-resv"
			return endFreezeCmd(b, p, false)
		}, UnplacedNotFrozen},
		{"a row written after the restore", keep("sb-new"), UnplacedNotFrozen},
		{"another version", func(f *placementFSM) command {
			p := at(f, "sb-dead")
			p.Version--
			return endFreezeCmd(b, p, false)
		}, UnplacedRowChanged},
		{"another incarnation", func(f *placementFSM) command {
			p := at(f, "sb-dead")
			p.IncarnationID = "inc-other"
			return endFreezeCmd(b, p, false)
		}, UnplacedRowChanged},
		{"keep: released", func(f *placementFSM) command {
			listed[f] = at(f, "sb-dead")
			return endFreezeCmd(b, listed[f], false)
		}, UnplacedReleased},
		// What the list showed: the row before the release.
		{"keep: a retry finds it released", func(f *placementFSM) command { return endFreezeCmd(b, listed[f], false) }, UnplacedNotFrozen},
		{"delete: deleted", func(f *placementFSM) command { return endFreezeCmd(b, at(f, "sb-denied"), true) }, UnplacedDeleted},
		{"delete: a retry finds no row", func(f *placementFSM) command {
			return endFreezeCmd(b, Placement{SandboxID: "sb-denied", Version: 3, IncarnationID: "inc-sb-denied"}, true)
		}, UnplacedRowChanged},
		{"delete an orphan", func(f *placementFSM) command { return endFreezeCmd(b, at(f, "sb-orphan"), true) }, UnplacedDeleted},
	}
	// Both cells and both runs apply at one time, as every server applies
	// an entry at the leader's AppendedAt: placements carry the apply
	// time, and the replay below compares them.
	appended := time.Now()
	run := func(f *placementFSM) []string {
		var got []string
		for i, s := range steps {
			cmd := s.cmd(f)
			res := applyLogAppendedAt(t, f, uint64(1000+i), cmd, appended)
			out := ""
			switch r := res.(type) {
			case AdminEndFreezeResult:
				out = r.Outcome
			case error:
				out = "error"
			}
			got = append(got, s.name+": "+out)
		}
		return got
	}

	c := unplacedCellAt(t, appended)
	f := c.fsm
	deadVersion := f.placements["sb-dead"].Version
	got := run(f)
	for i, s := range steps {
		if want := s.name + ": " + s.want; got[i] != want {
			t.Errorf("step %d = %q, want %q", i, got[i], want)
		}
	}
	if p := f.placements["sb-dead"]; p.Version == deadVersion || f.restoredFrozenLocked(p) || p.OwnerNodeID != "wkr-dead" {
		t.Fatalf("a released row = %+v (was version %d)", p, deadVersion)
	}
	for _, id := range []string{"sb-denied", "sb-orphan"} {
		if _, ok := f.placements[id]; ok {
			t.Fatalf("%s was not deleted", id)
		}
		if !f.deletedLifecycleRetainedLocked(id, "inc-"+id) {
			t.Fatalf("%s's lifetime has no deleted record: a node that comes back with it cannot tell", id)
		}
	}
	if _, ok := f.orphanedRecoveryKeys["sb-orphan"]; ok {
		t.Fatal("a deleted orphan is still in the failover backlog")
	}
	// The other frozen rows are left as they were.
	if p := f.placements["sb-nothere"]; !f.restoredFrozenLocked(p) {
		t.Fatalf("a row no step named is not frozen: %+v", p)
	}

	// Replay: the same log on a second copy ends the same.
	c2 := unplacedCellAt(t, appended)
	if got2 := run(c2.fsm); !reflect.DeepEqual(got2, got) {
		t.Fatalf("a replay answered %v, want %v", got2, got)
	}
	for id, p := range f.placements {
		if p2 := c2.fsm.placements[id]; !reflect.DeepEqual(p2, p) {
			t.Fatalf("a replay left %s as %+v, want %+v", id, p2, p)
		}
	}

	for outcome, unchanged := range map[string]bool{UnplacedReleased: false, UnplacedDeleted: false, UnplacedNotFrozen: true,
		UnplacedRowChanged: true, UnplacedGenerationChanged: true, UnplacedDeleting: true, adminEndFreezeBelowGate: true} {
		if got := (AdminEndFreezeResult{Outcome: outcome}).unchangedForActionLog(); got != unchanged {
			t.Errorf("%s: unchanged = %v", outcome, got)
		}
	}
}

func TestUnplacedDecisionValidate(t *testing.T) {
	gen := genID('b')
	row := UnplacedRowRef{SandboxID: "sb-1", NodeID: "wkr-1", Source: UnplacedSourceNode}
	cell := UnplacedRowRef{SandboxID: "sb-2", NodeID: "wkr-2", Source: UnplacedSourceCell, PlacementVersion: 3, PlacementIncarnationID: "inc-2"}
	many := make([]UnplacedRowRef, MaxUnplacedDecideRows+1)
	for i := range many {
		many[i] = UnplacedRowRef{SandboxID: "sb-" + strings.Repeat("x", i+1), NodeID: "n", Source: UnplacedSourceNode}
	}
	long := strings.Repeat("a", MaxRestoreHoldField+1)
	for _, tc := range []struct {
		name string
		d    UnplacedDecision
		ok   bool
	}{
		{"keep", UnplacedDecision{Action: UnplacedKeep, Generation: gen, Rows: []UnplacedRowRef{row, cell}}, true},
		{"delete", UnplacedDecision{Action: UnplacedDelete, Generation: gen, Rows: []UnplacedRowRef{row}}, true},
		{"no action", UnplacedDecision{Generation: gen, Rows: []UnplacedRowRef{row}}, false},
		{"no id", UnplacedDecision{Action: UnplacedKeep, Rows: []UnplacedRowRef{row}}, false},
		{"no rows", UnplacedDecision{Action: UnplacedKeep, Generation: gen}, false},
		{"too many", UnplacedDecision{Action: UnplacedKeep, Generation: gen, Rows: many}, false},
		{"no node", UnplacedDecision{Action: UnplacedKeep, Generation: gen, Rows: []UnplacedRowRef{{SandboxID: "sb", Source: UnplacedSourceNode}}}, false},
		{"long field", UnplacedDecision{Action: UnplacedKeep, Generation: gen, Rows: []UnplacedRowRef{{SandboxID: "sb", NodeID: "n", Source: UnplacedSourceNode, IncarnationID: long}}}, false},
		{"no source", UnplacedDecision{Action: UnplacedKeep, Generation: gen, Rows: []UnplacedRowRef{{SandboxID: "sb", NodeID: "n"}}}, false},
		{"a cell row with no version", UnplacedDecision{Action: UnplacedKeep, Generation: gen, Rows: []UnplacedRowRef{{SandboxID: "sb", NodeID: "n", Source: UnplacedSourceCell}}}, false},
		{"twice", UnplacedDecision{Action: UnplacedKeep, Generation: gen, Rows: []UnplacedRowRef{row, row}}, false},
	} {
		if err := tc.d.validate(); (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrUnplacedDecisionInvalid)) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	for _, a := range []RestoreHoldAction{{}, {Action: "stop", SandboxID: "sb", Generation: gen}, {Action: RestoreHoldActionView, Generation: gen},
		{Action: RestoreHoldActionView, SandboxID: "sb"}} {
		if err := a.Validate(); !errors.Is(err, ErrUnplacedDecisionInvalid) {
			t.Errorf("holder action %+v: %v", a, err)
		}
	}
	if err := (RestoreHoldAction{Action: RestoreHoldActionDelete, SandboxID: "sb", Generation: gen}).Validate(); err != nil {
		t.Fatal(err)
	}
	if got := (UnplacedRow{SandboxID: "sb", NodeID: "n", Source: UnplacedSourceCell, Reason: "owner_gone", IncarnationID: "i",
		PlacementVersion: 7, PlacementIncarnationID: "i", OwnerRef: "acct"}).Ref(); got != (UnplacedRowRef{SandboxID: "sb", NodeID: "n",
		Source: UnplacedSourceCell, Reason: "owner_gone", IncarnationID: "i", PlacementVersion: 7, PlacementIncarnationID: "i"}) {
		t.Fatalf("Ref = %+v", got)
	}
}

// TestAdminEndFreezeProposals: no peer, server or worker, may send the op.
func TestAdminEndFreezeProposals(t *testing.T) {
	var st fakeProposalState
	cmd := endFreezeCmd(genID('b'), Placement{SandboxID: "sb-1", Version: 3, IncarnationID: "inc-1"}, false)
	if agentProposableOps[opAdminEndFreeze] || peerMayPropose(JoinRoleWorker, "wkr-1", cmd, st) || peerMayPropose(JoinRoleIngress, "gw-1", cmd, st) {
		t.Fatal("a worker or a gateway may propose the admin's end of a freeze")
	}
}

// fakeRestoreHolds is the holder side for a row the leader holds itself.
type fakeRestoreHolds struct {
	mu     sync.Mutex
	calls  []string
	answer func(a RestoreHoldAction) (RestoreHoldActionResult, error)
}

func (f *fakeRestoreHolds) RestoreHoldAction(_ context.Context, a RestoreHoldAction) (RestoreHoldActionResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, a.Action+":"+a.SandboxID)
	fn := f.answer
	f.mu.Unlock()
	return fn(a)
}

func (f *fakeRestoreHolds) took() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.calls
	f.calls = nil
	return out
}

// raiseActiveVersion writes the cell's active version up to fv, as a
// finalized rollout does.
func raiseActiveVersion(t *testing.T, c *Cluster, fv int) {
	t.Helper()
	for range 50 {
		cur := c.fsm.activeFVValue()
		if cur >= fv {
			return
		}
		applyRaftCommand(t, c, activeCmd(fv, cur, "", 1))
	}
	t.Fatalf("the active version stayed at %d", c.fsm.activeFVValue())
}

// TestDecideUnplaced (C3b, section 11.5): the leader's keep and delete on
// a one-server cell after a restore, with the server as the holder of its
// own copies. Each row is its own compare-and-set; a retry of a keep or a
// delete answers success; every delete and every change writes an
// action-log event with the sandbox, the node and the outcome.
func TestDecideUnplaced(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	// A delete keeps its lifetime's deleted record for an hour, as a
	// node's config sets it.
	cfg := testClusterConfig(t, "ud-a", true, nil, fmt.Sprintf("http://127.0.0.1:%d", pickFreeTCPPort(t)), t.TempDir())
	cfg.AuditDeletedGrace = time.Hour
	c, cleanup := newTestClusterFromConfig(t, cfg)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	self := c.nodeID
	ctx := ContextWithActionLogCall(context.Background(), &ActionLogCall{ID: "call-1", Route: "POST /v1/cluster/unplaced/keep", AssertedBy: "ana@bank"})
	by := BrakeActor{Kind: "token", ID: "tok-1", Name: "Ana"}

	for _, id := range []string{"sb-keep", "sb-del", "sb-gone2"} {
		applyRaftCommand(t, c, command{Op: opPlace, SandboxID: id, OwnerNodeID: "wkr-gone", OwnerAPIURL: "http://wkr-gone", IncarnationID: "inc-" + id, OwnerRef: "acct-1"})
	}
	applyRaftCommand(t, c, command{Op: opPlace, SandboxID: "sb-there", OwnerNodeID: "wkr-2", OwnerAPIURL: "http://wkr-2", IncarnationID: "inc-sb-there", OwnerRef: "acct-1"})
	gen := freezeCellRows(t, c)
	raiseActiveVersion(t, c, adminEndFreezeFSMOpsVersion)
	c.link = &orchestratorLink{}
	defer func() { c.link = nil }() // runs before cleanup: Close would end a link server this test has none of

	held := func(id, inc, reason string) RestoreHoldRow {
		return RestoreHoldRow{SandboxID: id, IncarnationID: inc, OwnerRef: "acct-1", Reason: reason, HeldUnix: 1}
	}
	rows := []RestoreHoldRow{held("sb-copy", "inc-copy", "unplaced"), held("sb-copy2", "inc-copy2", "unplaced"),
		held("sb-dup", "inc-d1", "unplaced"), held("sb-err", "inc-err", "unplaced"), held("sb-noinc", "", "unplaced"),
		held("sb-pend", "inc-p", "pending"), held("sb-there", "inc-mine", "placed_elsewhere")}
	if err := c.ReportRestoreHolds(ctx, RestoreHoldReport{Generation: gen, Total: len(rows), Rows: rows}); err != nil {
		t.Fatal(err)
	}
	applyRaftCommand(t, c, restoreHoldReportCommand("wkr-9", RestoreHoldReport{NodeID: "wkr-9", Generation: gen, Total: 1,
		Rows: []RestoreHoldRow{held("sb-dup", "inc-d2", "unplaced")}}))

	list, err := c.UnplacedRows(ctx, UnplacedFilter{})
	if err != nil {
		t.Fatal(err)
	}
	refs := map[string]UnplacedRowRef{}
	for _, r := range list.Rows {
		refs[r.SandboxID+"@"+r.NodeID] = r.Ref()
	}
	ref := func(key string) UnplacedRowRef {
		t.Helper()
		r, ok := refs[key]
		if !ok {
			t.Fatalf("the list has no %s: %v", key, unplacedIDs(list.Rows))
		}
		return r
	}

	view := &CutoffPlacementView{OwnerRef: "acct-1", Spec: &models.CreateSandboxRequest{Image: "alpine"}}
	holds := &fakeRestoreHolds{answer: func(a RestoreHoldAction) (RestoreHoldActionResult, error) {
		switch {
		case a.SandboxID == "sb-err":
			return RestoreHoldActionResult{}, errors.New("disk on fire")
		case a.Action == RestoreHoldActionView:
			return RestoreHoldActionResult{Outcome: RestoreHoldHeld, View: view}, nil
		case a.Action == RestoreHoldActionKept:
			return RestoreHoldActionResult{Outcome: RestoreHoldClosed}, nil
		default:
			return RestoreHoldActionResult{Outcome: RestoreHoldDestroyed}, nil
		}
	}}
	c.AttachRestoreHoldHandler(holds)

	decide := func(action string, rs ...UnplacedRowRef) []string {
		t.Helper()
		res, err := c.DecideUnplaced(ctx, by, UnplacedDecision{Action: action, Generation: gen, Rows: rs})
		if err != nil {
			t.Fatalf("%s %v: %v", action, rs, err)
		}
		out := make([]string, len(res.Rows))
		for i, r := range res.Rows {
			if r.SandboxID != rs[i].SandboxID || r.NodeID != rs[i].NodeID {
				t.Fatalf("row %d answers for %s@%s", i, r.SandboxID, r.NodeID)
			}
			out[i] = r.Outcome
		}
		return out
	}
	expect := func(got []string, want ...string) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("outcomes = %v, want %v", got, want)
		}
	}
	events := func() []ActionLogEvent {
		c.fsm.mu.RLock()
		defer c.fsm.mu.RUnlock()
		var out []ActionLogEvent
		for _, e := range c.fsm.actionLog.Events {
			if strings.HasPrefix(e.Action, "cluster.unplaced.") {
				out = append(out, e)
			}
		}
		return out
	}
	lastEvent := func(action, target, node, status string) {
		t.Helper()
		evs := events()
		if len(evs) == 0 {
			t.Fatal("no unplaced event")
		}
		e := evs[len(evs)-1]
		if e.Action != action || e.Target != target || !reflect.DeepEqual(e.Nodes, []string{node}) || e.Status != status ||
			e.Actor != "Ana (tok-1)" || e.ActorKind != "token" || e.CallID != "call-1" || e.AssertedBy != "ana@bank" {
			t.Fatalf("event = %+v, want %s %s on %s: %s", e, action, target, node, status)
		}
	}

	// A frozen row of the cell: keep releases it; a retry finds it
	// released and writes no second event.
	keepRef := ref("sb-keep@wkr-gone")
	expect(decide(UnplacedKeep, keepRef), UnplacedReleased)
	lastEvent(ActionLogUnplacedKeep, "sb-keep", "wkr-gone", UnplacedReleased)
	n := len(events())
	expect(decide(UnplacedKeep, keepRef), UnplacedNotFrozen)
	if p, _ := c.fsm.get("sb-keep"); c.restoredFrozenNow(p) || len(events()) != n {
		t.Fatalf("after keep: frozen %v, %d events (was %d)", c.restoredFrozenNow(p), len(events()), n)
	}
	// Delete deletes it; a retry finds no row.
	delRef := ref("sb-del@wkr-gone")
	expect(decide(UnplacedDelete, delRef), UnplacedDeleted)
	lastEvent(ActionLogUnplacedDelete, "sb-del", "wkr-gone", UnplacedDeleted)
	expect(decide(UnplacedDelete, delRef), UnplacedRowChanged)
	if _, ok := c.fsm.get("sb-del"); ok {
		t.Fatal("a deleted frozen row is still placed")
	}

	// A copy this server holds and the cell has no row for: the view, the
	// cut-off keep, then the hold ends. A retry skips to that last step.
	copyRef := ref("sb-copy@" + self)
	expect(decide(UnplacedKeep, copyRef), UnplacedKept)
	if got := holds.took(); !reflect.DeepEqual(got, []string{"view:sb-copy", "kept:sb-copy"}) {
		t.Fatalf("holder calls = %v", got)
	}
	if p, ok := c.fsm.get("sb-copy"); !ok || p.OwnerNodeID != self || p.IncarnationID != "inc-copy" || p.OwnerAPIURL != c.apiURL {
		t.Fatalf("the kept row = %+v, %v", p, ok)
	}
	lastEvent(ActionLogUnplacedKeep, "sb-copy", self, CutoffKeepKept)
	expect(decide(UnplacedKeep, copyRef), UnplacedKept)
	if got := holds.took(); !reflect.DeepEqual(got, []string{"kept:sb-copy"}) {
		t.Fatalf("a retried keep's holder calls = %v", got)
	}
	// The cell places another copy elsewhere: a stale list is refused, a
	// current one re-points the row to this server's copy.
	thereRef := ref("sb-there@" + self)
	stale := thereRef
	stale.PlacementVersion--
	expect(decide(UnplacedKeep, stale), UnplacedRowChanged)
	expect(decide(UnplacedKeep, thereRef), UnplacedKept)
	if p, _ := c.fsm.get("sb-there"); p.OwnerNodeID != self || p.IncarnationID != "inc-mine" {
		t.Fatalf("a re-pointed row = %+v", p)
	}
	holds.took()

	// Refused before the holder is asked: pending, no incarnation, and a
	// sandbox two nodes hold.
	expect(decide(UnplacedKeep, ref("sb-pend@"+self), ref("sb-noinc@"+self), ref("sb-dup@"+self)),
		UnplacedPending, UnplacedNoIncarnation, UnplacedTwoCopies)
	expect(decide(UnplacedDelete, ref("sb-pend@"+self)), UnplacedPending)
	if got := holds.took(); len(got) != 0 {
		t.Fatalf("refused rows reached the holder: %v", got)
	}

	// The holder's answers.
	errRef := ref("sb-err@" + self)
	expect(decide(UnplacedKeep, errRef), UnplacedHolderUnreachable)
	expect(decide(UnplacedDelete, errRef), UnplacedHolderUnreachable)
	lastEvent(ActionLogUnplacedDelete, "sb-err", self, UnplacedHolderUnreachable)
	copy2 := ref("sb-copy2@" + self)
	for _, tc := range []struct {
		action string
		answer RestoreHoldActionResult
		kept   *RestoreHoldActionResult
		err    error
		want   string
	}{
		{UnplacedKeep, RestoreHoldActionResult{Outcome: RestoreHoldNotHeld}, nil, nil, UnplacedRowChanged},
		{UnplacedKeep, RestoreHoldActionResult{Outcome: RestoreHoldPendingAnswer}, nil, nil, UnplacedPending},
		{UnplacedKeep, RestoreHoldActionResult{Outcome: RestoreHoldHeld}, nil, nil, UnplacedError},
		{UnplacedKeep, RestoreHoldActionResult{Outcome: RestoreHoldHeld, View: &CutoffPlacementView{OwnerRef: "acct-1",
			Spec: &models.CreateSandboxRequest{Image: "alpine", Env: map[string]string{"K": "v"}}}}, nil, nil, UnplacedError},
		{UnplacedDelete, RestoreHoldActionResult{Outcome: RestoreHoldPendingAnswer}, nil, nil, UnplacedPending},
		{UnplacedDelete, RestoreHoldActionResult{Outcome: RestoreHoldPlacedHere}, nil, nil, UnplacedRowChanged},
		{UnplacedDelete, RestoreHoldActionResult{Outcome: RestoreHoldDestroyed}, nil, nil, UnplacedDestroyed},
		{UnplacedDelete, RestoreHoldActionResult{Outcome: RestoreHoldGone}, nil, nil, UnplacedAlreadyGone},
		{UnplacedDelete, RestoreHoldActionResult{Outcome: RestoreHoldNoIncarnation}, nil, nil, UnplacedNoIncarnation},
		{UnplacedKeep, RestoreHoldActionResult{Outcome: RestoreHoldHeld, View: view}, &RestoreHoldActionResult{Outcome: RestoreHoldNotPlaced}, nil, UnplacedKeptHoldOpen},
		{UnplacedKeep, RestoreHoldActionResult{}, nil, errors.New("gone away"), UnplacedKeptHoldOpen},
	} {
		holds.mu.Lock()
		holds.answer = func(a RestoreHoldAction) (RestoreHoldActionResult, error) {
			if a.Action == RestoreHoldActionKept {
				if tc.kept != nil {
					return *tc.kept, nil
				}
				return RestoreHoldActionResult{}, tc.err
			}
			return tc.answer, nil
		}
		holds.mu.Unlock()
		if got := decide(tc.action, copy2); !reflect.DeepEqual(got, []string{tc.want}) {
			t.Fatalf("%s with the holder answering %+v / %+v / %v = %v, want %s", tc.action, tc.answer, tc.kept, tc.err, got, tc.want)
		}
		if tc.action == UnplacedDelete {
			lastEvent(ActionLogUnplacedDelete, "sb-copy2", self, tc.want)
		}
	}

	// Holders that cannot be asked.
	stopGossipRefresh(t, c)
	idx := c.gossip.currentMemberIndex()
	idx.upsert(Member{NodeID: "wkr-dead", Alive: false, Role: config.NodeRoleWorker, FSMOpsVersion: fsmOpsVersion})
	idx.upsert(Member{NodeID: "wkr-old", Alive: true, Role: config.NodeRoleWorker, FSMOpsVersion: adminEndFreezeFSMOpsVersion - 1})
	idx.upsert(Member{NodeID: "wkr-nourl", Alive: true, Role: config.NodeRoleWorker, FSMOpsVersion: fsmOpsVersion})
	for _, node := range []string{"wkr-dead", "wkr-old", "wkr-nourl", "wkr-unknown"} {
		r := UnplacedRowRef{SandboxID: "sb-far", NodeID: node, Source: UnplacedSourceNode, Reason: "unplaced", IncarnationID: "inc-far"}
		expect(decide(UnplacedKeep, r), UnplacedHolderUnreachable)
		expect(decide(UnplacedDelete, r), UnplacedHolderUnreachable)
		lastEvent(ActionLogUnplacedDelete, "sb-far", node, UnplacedHolderUnreachable)
	}
	// A holder below the gate is not called even with an address: it has no
	// such route, and the row names the version it runs (#2205 review,
	// P3-3).
	var oldCalls atomic.Int32
	oldSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		oldCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer oldSrv.Close()
	idx.upsert(Member{NodeID: "wkr-old", Alive: true, Role: config.NodeRoleWorker, FSMOpsVersion: adminEndFreezeFSMOpsVersion - 1, APIURL: oldSrv.URL})
	oldRow := UnplacedRowRef{SandboxID: "sb-far", NodeID: "wkr-old", Source: UnplacedSourceNode, Reason: "unplaced", IncarnationID: "inc-far"}
	for _, action := range []string{UnplacedKeep, UnplacedDelete} {
		res, err := c.DecideUnplaced(ctx, by, UnplacedDecision{Action: action, Generation: gen, Rows: []UnplacedRowRef{oldRow}})
		if err != nil || len(res.Rows) != 1 || res.Rows[0].Outcome != UnplacedHolderUnreachable ||
			!strings.Contains(res.Rows[0].Error, fmt.Sprintf("version %d", adminEndFreezeFSMOpsVersion-1)) {
			t.Fatalf("%s on a holder below the gate = %+v, %v", action, res, err)
		}
	}
	if n := oldCalls.Load(); n != 0 {
		t.Fatalf("a holder below the gate was called %d times", n)
	}
	// A holder on another node: the leader calls its internal route, with
	// its own node id, and takes the owner URLs from the member record.
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var a RestoreHoldAction
		_ = json.NewDecoder(r.Body).Decode(&a)
		mu.Lock()
		paths = append(paths, r.URL.Path+" "+r.Header.Get(PeerNodeIDHeader)+" "+a.Action+":"+a.SandboxID+" "+a.Actor+"/"+a.ActorKind+"/"+a.CallID)
		mu.Unlock()
		res := RestoreHoldActionResult{Outcome: RestoreHoldDestroyed}
		switch a.Action {
		case RestoreHoldActionView:
			res = RestoreHoldActionResult{Outcome: RestoreHoldHeld, View: &CutoffPlacementView{OwnerRef: "acct-1", OwnerAPIURL: "http://lies",
				Spec: &models.CreateSandboxRequest{Image: "alpine"}}}
		case RestoreHoldActionKept:
			res = RestoreHoldActionResult{Outcome: RestoreHoldClosed}
		}
		_ = json.NewEncoder(w).Encode(res)
	}))
	defer srv.Close()
	idx.upsert(Member{NodeID: "wkr-far", Alive: true, Role: config.NodeRoleWorker, FSMOpsVersion: fsmOpsVersion,
		APIURL: "http://wkr-far:8080", DataPlaneHost: "wkr-far.dp", InternalURL: srv.URL})
	far := UnplacedRowRef{SandboxID: "sb-far", NodeID: "wkr-far", Source: UnplacedSourceNode, Reason: "unplaced", IncarnationID: "inc-far"}
	expect(decide(UnplacedKeep, far), UnplacedKept)
	if p, _ := c.fsm.get("sb-far"); p.OwnerNodeID != "wkr-far" || p.OwnerAPIURL != "http://wkr-far:8080" || p.OwnerDataPlaneHost != "wkr-far.dp" {
		t.Fatalf("a remote kept row = %+v", p)
	}
	far.SandboxID = "sb-far2"
	expect(decide(UnplacedDelete, far), UnplacedDestroyed)
	lastEvent(ActionLogUnplacedDelete, "sb-far2", "wkr-far", UnplacedDestroyed)
	// Each call names the admin and the call, for the holder's own log.
	route, who := PublicNodesPath+"wkr-far"+RestoreHoldActionSuffix+" "+self+" ", " Ana (tok-1)/token/call-1"
	if want := []string{route + "view:sb-far" + who, route + "kept:sb-far" + who, route + "delete:sb-far2" + who}; !reflect.DeepEqual(paths, want) {
		t.Fatalf("holder calls = %v, want %v", paths, want)
	}

	// A kept row whose holder went away: the cell keeps it, the hold stays.
	c.AttachRestoreHoldHandler(nil)
	expect(decide(UnplacedKeep, copyRef), UnplacedKeptHoldOpen)
	expect(decide(UnplacedKeep, ref("sb-copy@"+self), UnplacedRowRef{SandboxID: "sb-copy", NodeID: "wkr-dead", Source: UnplacedSourceNode,
		Reason: "unplaced", IncarnationID: "inc-copy"}), UnplacedKeptHoldOpen, UnplacedTwoCopies)
	idx.upsert(Member{NodeID: "wkr-dead2", Alive: false})
	applyRaftCommand(t, c, command{Op: opReassign, SandboxID: "sb-copy", OwnerNodeID: "wkr-dead2", ExpectedIncarnationID: "inc-copy"})
	if p, _ := c.fsm.get("sb-copy"); p.OwnerNodeID == "wkr-dead2" {
		expect(decide(UnplacedKeep, UnplacedRowRef{SandboxID: "sb-copy", NodeID: "wkr-dead2", Source: UnplacedSourceNode, Reason: "unplaced",
			IncarnationID: "inc-copy"}), UnplacedKeptHoldOpen)
	}

	// A copy whose lifetime the cell deleted (sb-del, above): the keep
	// would bring a deleted sandbox back, so the cut-off keep refuses it.
	holds.mu.Lock()
	holds.answer = func(a RestoreHoldAction) (RestoreHoldActionResult, error) {
		if a.Generation != gen {
			return RestoreHoldActionResult{Outcome: RestoreHoldNotHeld}, nil
		}
		return RestoreHoldActionResult{Outcome: RestoreHoldHeld, View: view}, nil
	}
	holds.mu.Unlock()
	c.AttachRestoreHoldHandler(holds)
	expect(decide(UnplacedKeep, UnplacedRowRef{SandboxID: "sb-del", NodeID: self, Source: UnplacedSourceNode, Reason: "unplaced",
		IncarnationID: "inc-sb-del"}), UnplacedLifetimeDeleted)
	// A list under the previous cell id: the cell's rows answer
	// generation_changed, the holder's not_held.
	old, err := c.DecideUnplaced(ctx, by, UnplacedDecision{Action: UnplacedKeep, Generation: genID('a'),
		Rows: []UnplacedRowRef{ref("sb-gone2@wkr-gone"), errRef}})
	if err != nil || len(old.Rows) != 2 || old.Rows[0].Outcome != UnplacedGenerationChanged || old.Rows[1].Outcome != UnplacedRowChanged {
		t.Fatalf("a list under the old id = %+v, %v", old, err)
	}
	if !c.fsm.restoredFrozenLocked(c.fsm.placements["sb-gone2"]) {
		t.Fatal("a stale list changed a row")
	}
	// A server with no membership cannot reach another node.
	if _, row, ok := (&Cluster{nodeID: "x"}).restoreHolder("wkr-far"); ok || row.Outcome != UnplacedHolderUnreachable {
		t.Fatalf("no membership = %+v %v", row, ok)
	}

	// A call that ends mid-way: the row in hand finishes (its event is
	// still tried), and every later row answers error without acting.
	gone, cancel := context.WithCancel(ctx)
	holds.mu.Lock()
	holds.answer = func(RestoreHoldAction) (RestoreHoldActionResult, error) {
		cancel()
		return RestoreHoldActionResult{Outcome: RestoreHoldGone}, nil
	}
	holds.mu.Unlock()
	res, err := c.DecideUnplaced(gone, by, UnplacedDecision{Action: UnplacedDelete, Generation: gen, Rows: []UnplacedRowRef{errRef, keepRef}})
	if err != nil || len(res.Rows) != 2 || res.Rows[0].Outcome != UnplacedAlreadyGone || res.Rows[1].Outcome != UnplacedError {
		t.Fatalf("a call that ended = %+v, %v", res, err)
	}
	holds.took()

	// The leader's mirror of the active version says yes but the log's
	// record says no (a raw entry through an older leader): the apply
	// changes nothing and the row answers error.
	c.fsm.mu.Lock()
	saved := c.fsm.activeVersion
	low := *saved
	low.FV = adminEndFreezeFSMOpsVersion - 1
	c.fsm.activeVersion = &low
	c.fsm.mu.Unlock()
	expect(decide(UnplacedKeep, ref("sb-gone2@wkr-gone")), UnplacedError)
	c.fsm.mu.Lock()
	c.fsm.activeVersion = saved
	c.fsm.mu.Unlock()
	if p, _ := c.fsm.get("sb-gone2"); !c.restoredFrozenNow(p) {
		t.Fatal("an apply below the gate ended a freeze")
	}

	// A second call on a sandbox another call is deciding: nothing done.
	c.unplacedBusy.Store("sb-gone2", struct{}{})
	expect(decide(UnplacedDelete, ref("sb-gone2@wkr-gone")), UnplacedBusy)
	c.unplacedBusy.Delete("sb-gone2")
	if _, ok := c.fsm.get("sb-gone2"); !ok {
		t.Fatal("a busy row was deleted")
	}

	// The whole call.
	c.cellGen.marker.Store(&cellGenerationMarker{Nonce: genID('n'), CutIndex: 1, Reason: CellGenerationRecoverQuorum})
	_, err = c.DecideUnplaced(ctx, by, UnplacedDecision{Action: UnplacedKeep, Generation: gen, Rows: []UnplacedRowRef{keepRef}})
	c.cellGen.marker.Store(nil)
	if !errors.Is(err, ErrCutoffGenerationPending) {
		t.Fatalf("a marker pending = %v", err)
	}
	c.leaderReadTerm.Store(0)
	c.barrierHook = func(time.Duration) error { return errors.New("quorum lost") }
	_, err = c.DecideUnplaced(ctx, by, UnplacedDecision{Action: UnplacedKeep, Generation: gen, Rows: []UnplacedRowRef{keepRef}})
	c.barrierHook = nil
	if !errors.Is(err, ErrLeaderReadNotReady) {
		t.Fatalf("no barrier = %v", err)
	}
	if _, err := c.DecideUnplaced(ctx, BrakeActor{}, UnplacedDecision{Action: UnplacedKeep, Generation: gen, Rows: []UnplacedRowRef{keepRef}}); !errors.Is(err, ErrCreateControlActorRequired) {
		t.Fatalf("no person = %v", err)
	}
	if _, err := c.DecideUnplaced(ctx, by, UnplacedDecision{Action: "stop", Generation: gen, Rows: []UnplacedRowRef{keepRef}}); !errors.Is(err, ErrUnplacedDecisionInvalid) {
		t.Fatalf("a bad call = %v", err)
	}
	prev := c.fsm.activeFV.Swap(int64(adminEndFreezeFSMOpsVersion - 1))
	_, err = c.DecideUnplaced(ctx, by, UnplacedDecision{Action: UnplacedKeep, Generation: gen, Rows: []UnplacedRowRef{keepRef}})
	c.fsm.activeFV.Store(prev)
	if !errors.Is(err, ErrClusterVersion) {
		t.Fatalf("below the version = %v", err)
	}
	if _, err := (&Cluster{fsm: newPlacementFSM()}).DecideUnplaced(ctx, by, UnplacedDecision{Action: UnplacedKeep, Generation: gen,
		Rows: []UnplacedRowRef{keepRef}}); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("not the leader = %v", err)
	}

	// No peer may forward the op, and a refused forward proposes nothing.
	payload, err := encodeCommand(endFreezeCmd(gen, Placement{SandboxID: "sb-gone2", Version: 3, IncarnationID: "inc-sb-gone2"}, true))
	if err != nil {
		t.Fatal(err)
	}
	before := c.raft.raft.LastIndex()
	if err := c.ApplyEncoded(ContextWithApplyPeer(ctx, self, nil), payload); !errors.Is(err, errAdminEndFreezeNotForwardable) {
		t.Fatalf("a forwarded end of a freeze = %v", err)
	}
	if after := c.raft.raft.LastIndex(); after != before {
		t.Fatalf("a refused forward was proposed: %d -> %d", before, after)
	}
	if _, ok := c.fsm.get("sb-gone2"); !ok {
		t.Fatal("a forward deleted the row")
	}
}

// TestRestoreHoldActionAnswerFields pins every field of the holder's
// answer: the cell gets the hold's record and the view a keep needs, and
// a field added later fails here until someone decides it may go to the
// cell. The view's spec is the copy the cell keeps for every placed
// sandbox (the service's RedactClusterSecrets).
func TestRestoreHoldActionAnswerFields(t *testing.T) {
	tags := func(v any) []string {
		var out []string
		ty := reflect.TypeOf(v)
		for i := range ty.NumField() {
			out = append(out, strings.Split(ty.Field(i).Tag.Get("json"), ",")[0])
		}
		return out
	}
	for _, tc := range []struct {
		v    any
		want []string
	}{
		{RestoreHoldActionResult{}, []string{"outcome", "hold", "view"}},
		{RestoreHoldSummary{}, []string{"state", "generation", "incarnation_id", "reason", "close_reason", "held_unix", "closed_unix"}},
		{CutoffPlacementView{}, []string{"owner_api_url", "owner_data_plane_host", "owner_ref", "spec"}},
		{RestoreHoldAction{}, []string{"action", "sandbox_id", "incarnation_id", "generation", "call_id", "actor", "actor_kind"}},
	} {
		if got := tags(tc.v); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%T fields = %v, want %v", tc.v, got, tc.want)
		}
	}
	long := strings.Repeat("a", maxBrakeByLen+1)
	for _, a := range []RestoreHoldAction{
		{Action: RestoreHoldActionView, SandboxID: "sb", Generation: genID('b'), Actor: long},
		{Action: RestoreHoldActionView, SandboxID: "sb", Generation: genID('b'), CallID: long + long},
		{Action: RestoreHoldActionView, SandboxID: strings.Repeat("s", MaxRestoreHoldField+1), Generation: genID('b')},
	} {
		if err := a.Validate(); !errors.Is(err, ErrUnplacedDecisionInvalid) {
			t.Errorf("a long field passed: %v", err)
		}
	}
}
