package cluster

import (
	"bytes"
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/raft"
)

// brakeTestLog is an ActionLog that keeps one event per Seq, as the 4g
// outbox must, and counts every call.
type brakeTestLog struct {
	mu     sync.Mutex
	calls  int
	events map[uint64]ActionLogEvent
}

func (l *brakeTestLog) Record(ev ActionLogEvent) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls++
	if l.events == nil {
		l.events = map[uint64]ActionLogEvent{}
	}
	l.events[ev.Seq] = ev
}

func (l *brakeTestLog) snapshot() (int, map[uint64]ActionLogEvent) {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make(map[uint64]ActionLogEvent, len(l.events))
	for k, v := range l.events {
		out[k] = v
	}
	return l.calls, out
}

var brakeT0 = time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)

func setBrakeCmd(held bool, reason string, at time.Time) command {
	return command{Op: opSetBrake, Brake: &BrakeChange{Held: held, Reason: reason, At: at, Dead: 3, Workers: 4}}
}

func releaseBrakeCmd(by, reason string, at time.Time, nodes ...string) command {
	if len(nodes) == 0 {
		nodes = []string{"w-1"}
	}
	return command{Op: opReleaseBrake, BrakeRelease: &BrakeRelease{By: by, Reason: reason, At: at, Until: at.Add(5 * time.Minute), Nodes: nodes}}
}

// brakeLogs is one brake history: hold, a refused release with no reason,
// a release, its retry inside the window (no second event), free, hold
// again, and a release after the first one ended.
func brakeLogs(t *testing.T) []*raft.Log {
	t.Helper()
	cmds := []command{
		setBrakeCmd(true, BrakeReasonShare, brakeT0),
		releaseBrakeCmd("alice", "", brakeT0.Add(time.Minute)),
		releaseBrakeCmd("alice", "the cell's AZ is gone", brakeT0.Add(time.Minute)),
		releaseBrakeCmd("bob", "retry", brakeT0.Add(2*time.Minute)),
		setBrakeCmd(false, "", brakeT0.Add(3*time.Minute)),
		setBrakeCmd(true, BrakeReasonUnheard, brakeT0.Add(10*time.Minute)),
		releaseBrakeCmd("carol", "planned AZ drain", brakeT0.Add(11*time.Minute)),
	}
	logs := make([]*raft.Log, 0, len(cmds))
	for i, cmd := range cmds {
		data, err := encodeCommand(cmd)
		if err != nil {
			t.Fatal(err)
		}
		logs = append(logs, &raft.Log{Index: uint64(10 + i), Data: data})
	}
	return logs
}

// TestBrakeFSMOps pins the two ops' apply: a hold and a free change state
// only when they change it; a release needs a reason and a held brake, is
// stamped with its Raft index, and is a no-op while one is in force; each
// release that lands writes one action-log event.
func TestBrakeFSMOps(t *testing.T) {
	f := newPlacementFSM()
	log := &brakeTestLog{}
	f.setActionLog(log)

	if got := applyDenyLogAt(t, f, 1, releaseBrakeCmd("alice", "why", brakeT0)); !errors.Is(asError(got), ErrBrakeNotHeld) {
		t.Fatalf("release of a free brake = %v", got)
	}
	if got := applyDenyLogAt(t, f, 2, command{Op: opSetBrake}); asError(got) == nil {
		t.Fatal("a brake change with no state was taken")
	}
	if got := applyDenyLogAt(t, f, 3, setBrakeCmd(false, "", brakeT0)); got != nil {
		t.Fatalf("free while free: %v", got)
	}
	if rec := f.brakeRecord(); !reflect.DeepEqual(rec, BrakeRecord{}) {
		t.Fatalf("a free on a free brake wrote %+v", rec)
	}

	var applied []any
	for _, l := range brakeLogs(t) {
		applied = append(applied, f.Apply(l))
	}
	if !errors.Is(asError(applied[1]), ErrBrakeReasonRequired) {
		t.Fatalf("release with no reason = %v", applied[1])
	}
	changed := brakeReleaseApplyResult{Changed: true}
	want := []any{nil, applied[1], changed, brakeReleaseApplyResult{}, nil, nil, changed}
	if !reflect.DeepEqual(applied, want) {
		t.Fatalf("entries = %v, want %v", applied, want)
	}
	rec := f.brakeRecord()
	if !rec.Held || rec.Reason != BrakeReasonUnheard || !rec.Since.Equal(brakeT0.Add(10*time.Minute)) {
		t.Fatalf("record = %+v", rec)
	}
	if !rec.ClearedAt.IsZero() || rec.Release == nil || rec.Release.By != "carol" || rec.Release.Seq != 16 ||
		!rec.ReleasedUntil.Equal(brakeT0.Add(16*time.Minute)) {
		t.Fatalf("release = %+v until %v", rec.Release, rec.ReleasedUntil)
	}
	// The free between the two holds ended alice's release; carol's frees
	// only the node it names, until its end.
	if !reflect.DeepEqual(rec.ReleasedNodes, map[string]time.Time{"w-1": brakeT0.Add(16 * time.Minute)}) {
		t.Fatalf("released nodes = %v", rec.ReleasedNodes)
	}
	calls, events := log.snapshot()
	if calls != 2 || len(events) != 2 {
		t.Fatalf("action log: %d calls, events %+v", calls, events)
	}
	if ev := events[12]; ev.Actor != "alice" || ev.Action != ActionLogBrakeRelease || ev.Reason != "the cell's AZ is gone" ||
		ev.Target != "cluster" || !ev.At.Equal(brakeT0.Add(time.Minute)) || !reflect.DeepEqual(ev.Nodes, []string{"w-1"}) {
		t.Fatalf("first event = %+v", ev)
	}

	// A copy is a copy.
	rec.Release.By = "mallory"
	rec.Release.Nodes[0] = "w-x"
	rec.ReleasedNodes["w-x"] = brakeT0
	if got := f.brakeRecord(); got.Release.By != "carol" || got.Release.Nodes[0] != "w-1" || len(got.ReleasedNodes) != 1 {
		t.Fatal("brakeRecord hands out the FSM's own release")
	}
}

// TestBrakeFSMReleaseByNode pins a release's node rule: it frees only the
// nodes it names; a node a release in force frees is not freed again, so
// a second admin a moment later changes nothing; a release naming a new
// node is a new release; one written with a clock far ahead neither
// covers a later release nor survives it; and a release naming no node is
// refused.
func TestBrakeFSMReleaseByNode(t *testing.T) {
	f := newPlacementFSM()
	log := &brakeTestLog{}
	f.setActionLog(log)
	apply := func(i uint64, cmd command) any { return applyDenyLogAt(t, f, i, cmd) }
	apply(1, setBrakeCmd(true, BrakeReasonUnheard, brakeT0))

	if got := apply(2, releaseBrakeCmd("alice", "AZ a lost", brakeT0, "w-1", "w-2")); got != (brakeReleaseApplyResult{Changed: true}) {
		t.Fatalf("first release = %v", got)
	}
	if got := apply(3, releaseBrakeCmd("bob", "AZ a lost", brakeT0.Add(time.Second), "w-2", "w-1")); got != (brakeReleaseApplyResult{}) {
		t.Fatalf("a second admin a second later = %v, want no change", got)
	}
	if got := apply(4, releaseBrakeCmd("carol", "AZ b lost too", brakeT0.Add(time.Minute), "w-1", "w-3")); got != (brakeReleaseApplyResult{Changed: true}) {
		t.Fatalf("a release naming a new node = %v", got)
	}
	rec := f.brakeRecord()
	want := map[string]time.Time{"w-1": brakeT0.Add(6 * time.Minute), "w-2": brakeT0.Add(5 * time.Minute), "w-3": brakeT0.Add(6 * time.Minute)}
	if !reflect.DeepEqual(rec.ReleasedNodes, want) {
		t.Fatalf("released = %v, want %v", rec.ReleasedNodes, want)
	}
	span := 5 * time.Minute
	for _, tc := range []struct {
		node string
		at   time.Time
		want bool
	}{
		{"w-1", brakeT0.Add(2 * time.Minute), true},
		{"w-2", brakeT0.Add(5 * time.Minute), false},   // its release ended
		{"w-4", brakeT0.Add(2 * time.Minute), false},   // never released: a new cut
		{"w-3", brakeT0.Add(-10 * time.Minute), false}, // seen from a clock far behind the leader's
	} {
		if got := rec.releasedAt(tc.node, tc.at, span); got != tc.want {
			t.Errorf("releasedAt(%s, %v) = %v, want %v", tc.node, tc.at.Sub(brakeT0), got, tc.want)
		}
	}

	// A leader whose clock ran a day ahead: its release frees nothing on a
	// right clock, does not cover the next release, and is dropped by it.
	ahead := brakeT0.Add(24 * time.Hour)
	if got := apply(5, releaseBrakeCmd("dave", "bad clock", ahead, "w-5")); got != (brakeReleaseApplyResult{Changed: true}) {
		t.Fatalf("release from a clock ahead = %v", got)
	}
	if f.brakeRecord().releasedAt("w-5", brakeT0.Add(2*time.Minute), span) {
		t.Fatal("a release a day ahead frees a node")
	}
	if got := apply(6, releaseBrakeCmd("erin", "right clock", brakeT0.Add(3*time.Minute), "w-5")); got != (brakeReleaseApplyResult{Changed: true}) {
		t.Fatalf("a release after one from a clock ahead = %v", got)
	}
	if until := f.brakeRecord().ReleasedNodes["w-5"]; !until.Equal(brakeT0.Add(8 * time.Minute)) {
		t.Fatalf("w-5 released until %v", until.Sub(brakeT0))
	}
	// The release from the clock ahead dropped the others, as ended by its
	// clock: their nodes are held again, the safe side.
	if f.brakeRecord().releasedAt("w-1", brakeT0.Add(4*time.Minute), span) {
		t.Fatal("w-1 is still released after a release from a clock ahead")
	}
	if got := apply(7, releaseBrakeCmd("frank", "again", brakeT0.Add(4*time.Minute), "w-5")); got != (brakeReleaseApplyResult{}) {
		t.Fatalf("a covered release = %v", got)
	}
	// Two admins at once: the ops may apply in either order, so the one
	// applied second can end a moment before the one in force. It is the
	// same release, not a new one.
	if got := apply(8, releaseBrakeCmd("zed", "at once with erin", brakeT0.Add(3*time.Minute-time.Millisecond), "w-5")); got != (brakeReleaseApplyResult{}) {
		t.Fatalf("a concurrent release applied second = %v", got)
	}
	empty := releaseBrakeCmd("gina", "no nodes", brakeT0.Add(4*time.Minute))
	empty.BrakeRelease.Nodes = nil
	if got := apply(9, empty); !errors.Is(asError(got), ErrBrakeNotHeld) {
		t.Fatalf("a release naming no node = %v", got)
	}
	if calls, _ := log.snapshot(); calls != 4 {
		t.Fatalf("action log calls = %d, want one per changed release (4)", calls)
	}
}

// TestBrakeFSMReplayAndSnapshot: a server that replays the log, and one
// restored from a snapshot, hold the same brake; the replay writes each
// release's event again under the same Seq, so a log keyed on Seq holds
// one event each. A snapshot from a cluster that never used the brake
// carries none, as before it.
func TestBrakeFSMReplayAndSnapshot(t *testing.T) {
	logs := brakeLogs(t)
	a := newPlacementFSM()
	aLog := &brakeTestLog{}
	a.setActionLog(aLog)
	for _, l := range logs {
		a.Apply(l)
	}

	// A server that replays the whole log.
	replayed := newPlacementFSM()
	rLog := &brakeTestLog{}
	replayed.setActionLog(rLog)
	for _, l := range logs {
		replayed.Apply(l)
	}
	if !reflect.DeepEqual(replayed.brakeRecord(), a.brakeRecord()) {
		t.Fatalf("replay = %+v, want %+v", replayed.brakeRecord(), a.brakeRecord())
	}
	_, aEvents := aLog.snapshot()
	calls, rEvents := rLog.snapshot()
	if calls != 2 || !reflect.DeepEqual(rEvents, aEvents) {
		t.Fatalf("replay events: %d calls %+v, want %+v", calls, rEvents, aEvents)
	}

	// A server restored from a snapshot taken after the first release
	// replays the rest: the same brake, and only the later event.
	mid := newPlacementFSM()
	for _, l := range logs[:3] {
		mid.Apply(l)
	}
	resumed := newPlacementFSM()
	mLog := &brakeTestLog{}
	resumed.setActionLog(mLog)
	if err := resumed.Restore(io.NopCloser(persistFSM(t, mid))); err != nil {
		t.Fatal(err)
	}
	for _, l := range logs[3:] {
		resumed.Apply(l)
	}
	if !reflect.DeepEqual(resumed.brakeRecord(), a.brakeRecord()) {
		t.Fatalf("resumed = %+v, want %+v", resumed.brakeRecord(), a.brakeRecord())
	}
	if calls, events := mLog.snapshot(); calls != 1 || !reflect.DeepEqual(events[16], aEvents[16]) {
		t.Fatalf("resumed events: %d calls %+v", calls, events)
	}

	restored := newPlacementFSM()
	if err := restored.Restore(io.NopCloser(persistFSM(t, a))); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(restored.brakeRecord(), a.brakeRecord()) {
		t.Fatalf("restored = %+v, want %+v", restored.brakeRecord(), a.brakeRecord())
	}

	// A cluster that never used the brake writes no brake in its snapshot,
	// and a restore of it clears one the server held.
	fresh := newPlacementFSM()
	snap, err := fresh.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if p := snap.(*fsmSnapshot).brakePayload(); p != nil {
		t.Fatalf("an unused brake is in the snapshot: %+v", p)
	}
	snap.Release()
	if err := restored.Restore(io.NopCloser(persistFSM(t, fresh))); err != nil {
		t.Fatal(err)
	}
	if rec := restored.brakeRecord(); !reflect.DeepEqual(rec, BrakeRecord{}) {
		t.Fatalf("restore of a snapshot without the brake left %+v", rec)
	}
}

func persistFSM(t *testing.T, f *placementFSM) *bytes.Buffer {
	t.Helper()
	snap, err := f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Release()
	sink := &fakeSnapshotSink{Buffer: &bytes.Buffer{}}
	if err := snap.Persist(sink); err != nil {
		t.Fatal(err)
	}
	return sink.Buffer
}

// TestBrakeOpsAreNotForwardable: no peer can hold or free the brake through
// the raw apply route, a server included; only the leader's brake code and
// the admin release write them.
func TestBrakeOpsAreNotForwardable(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newTestCluster(t, "ldr-brake-fwd", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	for _, cmd := range []command{setBrakeCmd(true, BrakeReasonShare, brakeT0), releaseBrakeCmd("srv-2", "x", brakeT0)} {
		payload, err := encodeCommand(cmd)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.ApplyEncoded(context.Background(), payload); !errors.Is(err, errBrakeOpNotForwardable) {
			t.Fatalf("forwarded op %d = %v", cmd.Op, err)
		}
	}
	if c.fsm.brakeRecord().Held {
		t.Fatal("a forwarded op held the brake")
	}
}

// TestReleaseBrakeRefusedOffTheLeader: a release needs a short reason and
// the leader; a server with no Raft is neither, and never says every
// server applies the brake ops.
func TestReleaseBrakeRefusedOffTheLeader(t *testing.T) {
	c := &Cluster{}
	if c.brakeReplicated() || (*Cluster)(nil).brakeReplicated() {
		t.Fatal("a cluster with no raft says every server applies the brake ops")
	}
	ctx := context.Background()
	if _, err := c.ReleaseBrake(ctx, brakeAdmin("alice"), strings.Repeat("r", maxBrakeReasonLen+1)); !errors.Is(err, ErrBrakeReasonRequired) {
		t.Fatalf("an overlong reason = %v", err)
	}
	if _, err := c.ReleaseBrake(ctx, brakeAdmin("  "), "why"); !errors.Is(err, ErrBrakeActorRequired) {
		t.Fatalf("a release naming no one = %v", err)
	}
	if _, err := c.ReleaseBrake(ctx, brakeAdmin(strings.Repeat("a", maxBrakeByLen+1)), "why"); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("release off the leader = %v", err)
	}
}

// TestMassDeathBrakeDecide is the leader's in-memory rule: it holds when
// more than the share died in the window, or a death is unheard; it frees
// only after its view stays clear for brakeClearAfter; a held FSM record
// (the last leader's) holds a leader that has not judged yet.
func TestMassDeathBrakeDecide(t *testing.T) {
	newBrake := func(on bool) *massDeathBrake {
		return &massDeathBrake{shareOn: on, share: 0.5, window: 5 * time.Minute, started: brakeT0.Add(-time.Hour),
			seen: map[string]time.Time{}, flat: map[string]time.Time{}, moved: map[string]time.Time{}, holding: map[string]brakeHold{}, vetoes: map[string]time.Time{}}
	}
	for _, tc := range []struct {
		name   string
		on     bool
		view   BrakeView
		held   bool
		reason string
	}{
		{"nothing dead", true, BrakeView{Workers: 4}, false, ""},
		{"exactly half", true, BrakeView{Workers: 4, Dead: 2, RecentDead: 2}, false, ""},
		{"more than half", true, BrakeView{Workers: 4, Dead: 3, RecentDead: 3}, true, BrakeReasonShare},
		{"more than half, long ago", true, BrakeView{Workers: 4, Dead: 3}, false, ""},
		{"share rule off", false, BrakeView{Workers: 4, Dead: 3, RecentDead: 3}, false, ""},
		{"one unheard", false, BrakeView{Workers: 4, Dead: 1, RecentDead: 1, Unheard: 1}, true, BrakeReasonUnheard},
		{"no workers", true, BrakeView{}, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBrake(tc.on)
			held, reason, changed := b.decide(tc.view, BrakeRecord{}, brakeT0)
			if held != tc.held || reason != tc.reason || changed != tc.held {
				t.Fatalf("decide = %v %q %v, want %v %q", held, reason, changed, tc.held, tc.reason)
			}
		})
	}

	t.Run("frees only after its view stays clear", func(t *testing.T) {
		b := newBrake(true)
		over := BrakeView{Workers: 4, Dead: 3, RecentDead: 3}
		under := BrakeView{Workers: 4, Dead: 1, RecentDead: 1}
		b.decide(over, BrakeRecord{}, brakeT0)
		steps := []struct {
			view  BrakeView
			after time.Duration
			held  bool
		}{
			{under, time.Second, true},
			{under, 20 * time.Second, true},
			{over, 25 * time.Second, true}, // over again: the wait starts over
			{under, 26 * time.Second, true},
			{under, 26*time.Second + brakeClearAfter - time.Millisecond, true},
			{under, 26*time.Second + brakeClearAfter, false},
		}
		for i, s := range steps {
			if held, _, _ := b.decide(s.view, BrakeRecord{}, brakeT0.Add(s.after)); held != s.held {
				t.Fatalf("step %d: held %v, want %v", i, held, s.held)
			}
		}
	})

	t.Run("a new leader keeps the last leader's hold", func(t *testing.T) {
		b := newBrake(false)
		rec := BrakeRecord{Held: true, Reason: BrakeReasonShare, Since: brakeT0}
		held, reason, _ := b.decide(BrakeView{Workers: 4}, rec, brakeT0.Add(time.Hour))
		if !held || reason != BrakeReasonShare {
			t.Fatalf("adopted = %v %q", held, reason)
		}
		if held, _, _ := b.decide(BrakeView{Workers: 4}, rec, brakeT0.Add(time.Hour+brakeClearAfter)); held {
			t.Fatal("still held after its own view stayed clear")
		}
		b.decide(BrakeView{Workers: 4, Dead: 3, RecentDead: 3, Unheard: 1}, BrakeRecord{}, brakeT0)
		b.setHolding(map[string]string{"w-1": BrakeReasonUnheard}, brakeT0)
		b.noteVetoes(map[string]bool{"w-3": true}, brakeT0)
		b.noteMoved("w-2", brakeT0, brakeT0)
		b.seen["w-9"] = brakeT0
		b.lostLead()
		if b.isHeld() || len(b.holding) != 0 || len(b.moved) != 0 || len(b.vetoes) != 0 || b.last != (BrakeView{}) {
			t.Fatalf("lostLead kept state: %+v", b)
		}
		if len(b.seen) != 1 {
			t.Fatal("lostLead dropped the record every server keeps")
		}
	})

	// A server that has kept its record of the workers for less than a
	// window does not free the FSM's hold: it never saw the dead that left
	// the member list before it started. Its own holds it frees as usual.
	t.Run("a young server keeps the FSM's hold for a window", func(t *testing.T) {
		b := newBrake(true)
		b.started = brakeT0
		rec := BrakeRecord{Held: true, Reason: BrakeReasonShare, Since: brakeT0}
		for _, after := range []time.Duration{time.Second, brakeClearAfter, 5*time.Minute - time.Second} {
			if held, _, _ := b.decide(BrakeView{Workers: 4}, rec, brakeT0.Add(after)); !held {
				t.Fatalf("freed the FSM's hold %v after it started", after)
			}
		}
		b.decide(BrakeView{Workers: 4}, rec, brakeT0.Add(5*time.Minute))
		if held, _, _ := b.decide(BrakeView{Workers: 4}, rec, brakeT0.Add(5*time.Minute+brakeClearAfter)); held {
			t.Fatal("still held a window and brakeClearAfter after it started")
		}
		fresh := newBrake(true)
		fresh.started = time.Time{}
		if held, _, _ := fresh.decide(BrakeView{Workers: 4}, rec, brakeT0); !held {
			t.Fatal("a server with no record freed the FSM's hold")
		}
	})

	t.Run("moved nodes leave the count after the window", func(t *testing.T) {
		b := newBrake(true)
		b.noteMoved("w-1", brakeT0, brakeT0)
		b.noteMoved("w-2", brakeT0.Add(4*time.Minute), brakeT0.Add(4*time.Minute))
		got := b.movedWithin(brakeT0.Add(5*time.Minute + time.Second))
		if _, ok := got["w-1"]; ok || len(got) != 1 {
			t.Fatalf("movedWithin = %v", got)
		}
	})

	t.Run("nil brake", func(t *testing.T) {
		var b *massDeathBrake
		b.noteMoved("w-1", brakeT0, brakeT0)
		b.lostLead()
		if b.isHeld() || b.wasFlat("w-1") || b.heldNodeIDs() != nil || b.releaseSpan() != 5*time.Minute {
			t.Fatal("a nil brake holds")
		}
	})
}
