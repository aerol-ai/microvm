package cluster

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// fakeConverter is formatFleet's source with the convert half, as a
// worker of this build has it. Each convert gets the next of answers (the
// last repeats; none: converted). On converted, the sandbox's own format
// becomes the node's, as a fresh boot makes it.
type fakeConverter struct {
	*fakeSnapshotMoves
	node string

	cmu       sync.Mutex
	answers   []string
	lifetimes []string
	// tokens are the move tokens each release named, in order.
	tokens []string
}

func (f *fakeConverter) ConvertForMove(_ context.Context, id, lifetime string) string {
	f.note("convert " + id)
	f.cmu.Lock()
	f.lifetimes = append(f.lifetimes, lifetime)
	answer := MoveConverted
	if len(f.answers) > 0 {
		answer = f.answers[0]
		if len(f.answers) > 1 {
			f.answers = f.answers[1:]
		}
	}
	f.cmu.Unlock()
	if answer == MoveConverted {
		f.mu.Lock()
		f.ownFormats[id] = f.node
		f.mu.Unlock()
	}
	return answer
}

func (f *fakeConverter) ReleaseForSnapshotMove(ctx context.Context, id, target, lifetime, token, targetFormat string) string {
	f.cmu.Lock()
	f.tokens = append(f.tokens, token)
	f.cmu.Unlock()
	return f.fakeSnapshotMoves.ReleaseForSnapshotMove(ctx, id, target, lifetime, token, targetFormat)
}

func (f *fakeConverter) script(answers ...string) {
	f.cmu.Lock()
	defer f.cmu.Unlock()
	f.answers, f.lifetimes, f.tokens = answers, nil, nil
	f.mu.Lock()
	f.calls = nil
	f.mu.Unlock()
}

func (f *fakeConverter) callList() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.calls, "; ")
}

// convertWorker is one worker of convertFleet: its snapshot format, and
// what else keeps it from taking the sandbox.
type convertWorker struct {
	id, format string
	// arch and version, when set, differ from the source's.
	arch, version string
	// full: no room. stale: no fresh heartbeat yet. dead: gossip has it
	// down. drained: the cluster drains it too.
	full, stale, dead, drained bool
	// role, when set, is its role in place of worker.
	role string
}

// convertFleet is formatFleet with a source that converts: the leader is
// the source, its Firecracker writes node, and sb-vm's own snapshot is in
// own.
func convertFleet(t *testing.T, name, node, own string) (*Cluster, *fakeConverter, func(...convertWorker) map[string]*fakeSnapshotMoves, func()) {
	t.Helper()
	c, source, setWorkers, cleanup := formatFleet(t, name, node)
	source.mu.Lock()
	source.ownFormats = map[string]string{"sb-vm": own}
	source.mu.Unlock()
	conv := &fakeConverter{fakeSnapshotMoves: source, node: node}
	c.AttachMoveHandler(conv)
	set := func(ws ...convertWorker) map[string]*fakeSnapshotMoves {
		fws := make([]fleetWorker, 0, len(ws))
		for _, w := range ws {
			fws = append(fws, fleetWorker{id: w.id, format: w.format, roomy: true})
		}
		fakes := setWorkers(fws...)
		members := c.gossip.members()
		for i, m := range members {
			for _, w := range ws {
				if m.NodeID != w.id {
					continue
				}
				if w.arch != "" {
					m.Arch = w.arch
				}
				if w.version != "" {
					m.Version = w.version
				}
				if w.full {
					m.Capacity.CanAdmit, m.Capacity.Reasons = false, []string{"full"}
				}
				if w.stale {
					m.Capacity = capacity.Snapshot{}
				}
				if w.dead {
					m.Alive = false
				}
				if w.role != "" {
					m.Role = w.role
				}
			}
			members[i] = m
		}
		seedGossipView(t, c, members)
		for _, w := range ws {
			if w.drained {
				applyDrain(t, c, w.id)
			}
		}
		// A worker with no heartbeat yet has no lease: the fleet read then
		// marks it stale, as for a peer that never answered.
		for _, w := range ws {
			if w.stale && c.capacityLeases != nil {
				c.capacityLeases.mu.Lock()
				delete(c.capacityLeases.leases, w.id)
				c.capacityLeases.mu.Unlock()
			}
		}
		return fakes
	}
	return c, conv, set, cleanup
}

// fastConvertPolls makes the leader ask a converting source every every,
// and give it budget before the deadline, for this test.
func fastConvertPolls(t *testing.T, every, budget time.Duration) {
	t.Helper()
	oldEvery, oldBudget := convertPollEvery, convertWaitBudget
	convertPollEvery, convertWaitBudget = every, budget
	t.Cleanup(func() { convertPollEvery, convertWaitBudget = oldEvery, oldBudget })
}

// forgetDecommission drops what this leader remembers of nodeID's drain,
// as a new leader starts with nothing.
func forgetDecommission(c *Cluster, nodeID string) { c.keepDecommission(nodeID, nil) }

// A sandbox whose own snapshot format no worker loads, on a node whose
// format a worker does load: the source answers needs_conversion, the
// leader has it converted (convert, asked again while it answers
// converting), then releases it again under the same handoff and moves it
// in the same pass. The convert names the placement's lifetime, and the
// leader's memory of it is gone once it moved.
func TestEvacuateNodeConvertsAFormatOnlyBlockerThenMovesIt(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	fastConvertPolls(t, 5*time.Millisecond, time.Minute)
	c, conv, setWorkers, cleanup := convertFleet(t, "ldr-conv-moves", "v12.0.0", "v9.0.0")
	defer cleanup()
	conv.script(MoveConverting, MoveConverting, MoveConverted)
	fakes := setWorkers(convertWorker{id: "wkr-b", format: "v12.0.0"})
	p, _ := c.fsm.get("sb-vm")
	res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
	if err != nil || strings.Join(res.Moved, ",") != "sb-vm" {
		t.Fatalf("pass = %+v %v", res, err)
	}
	if owner, _ := c.OwnerOf("sb-vm"); owner.NodeID != "wkr-b" {
		t.Fatalf("owner = %s, want wkr-b", owner.NodeID)
	}
	want := "release sb-vm for wkr-b; convert sb-vm; convert sb-vm; convert sb-vm; release sb-vm for wkr-b"
	if got := conv.callList(); got != want {
		t.Fatalf("source calls %q, want %q", got, want)
	}
	if len(conv.tokens) != 2 || conv.tokens[0] != conv.tokens[1] {
		t.Fatalf("the releases named tokens %q, want one handoff for both", conv.tokens)
	}
	for _, l := range conv.lifetimes {
		if l != p.IncarnationID {
			t.Fatalf("a convert named lifetime %q, want %q", l, p.IncarnationID)
		}
	}
	if got := strings.Join(fakes["wkr-b"].calls, "; "); got != "import sb-vm from "+c.nodeID+"; start sb-vm from alpine" {
		t.Fatalf("wkr-b got %s", got)
	}
	if _, ok := c.conversionMarkFor(c.nodeID, p, time.Now()); ok {
		t.Fatal("the leader still remembers a conversion of a sandbox that moved")
	}
}

// convertCase is one fleet of TestEvacuateNodeConvertsOnlyAFormatOnlyBlocker.
type convertCase struct {
	name    string
	workers []convertWorker
	release bool   // whether the source got a release
	why     string // part of the pass's why
}

// The leader converts only when the format is the one thing in the way,
// and a conversion helps. No convert is sent when no live worker loads
// the node's own format, when the only workers that do are of another CPU
// type or build (no target either way, so no release), when the source
// reports no format of its own, or when a worker that loads the sandbox's
// own format may take it later with its programs (room or heartbeat
// aside). The pass says why it did not move.
func TestEvacuateNodeConvertsOnlyAFormatOnlyBlocker(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	fastConvertPolls(t, 5*time.Millisecond, time.Minute)
	for _, fleet := range []struct {
		node  string
		cases []convertCase
	}{
		{"v12.0.0", []convertCase{
			{"no live worker loads the node's format", []convertWorker{{id: "wkr-b", format: "v8.0.0"}}, false, "no other worker can restore its memory"},
			{"the only worker that does is of another CPU type", []convertWorker{{id: "wkr-b", format: "v12.0.0", arch: "riscv64"}}, false, "no other worker can restore its memory"},
			{"the only worker that does runs another build", []convertWorker{{id: "wkr-b", format: "v12.0.0", version: "v0-other"}}, false, "no other worker can restore its memory"},
			{"a worker that loads its own format has no room", []convertWorker{{id: "wkr-b", format: "v12.0.0"}, {id: "wkr-c", format: "v9.0.0", full: true}}, true,
				"worker wkr-c loads its format and may take it later"},
			{"a worker with no heartbeat yet may load it", []convertWorker{{id: "wkr-b", format: "v12.0.0"}, {id: "wkr-c", stale: true}}, true,
				"worker wkr-c loads its format and may take it later"},
		}},
		{"", []convertCase{
			{"the source reports no format of its own", []convertWorker{{id: "wkr-b", format: "v12.0.0"}}, true, "reports no snapshot format of its own"},
		}},
	} {
		c, conv, setWorkers, cleanup := convertFleet(t, "ldr-conv-only"+strings.ReplaceAll(fleet.node, ".", ""), fleet.node, "v9.0.0")
		for _, tc := range fleet.cases {
			forgetDecommission(c, c.nodeID)
			conv.script(MoveConverted)
			fakes := setWorkers(tc.workers...)
			res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
			if err != nil {
				cleanup()
				t.Fatalf("%s: %v", tc.name, err)
			}
			calls := conv.callList()
			if strings.Contains(calls, "convert") {
				t.Errorf("%s: a convert was sent: %s", tc.name, calls)
			}
			if got := strings.Contains(calls, "release"); got != tc.release {
				t.Errorf("%s: released %v, want %v (%s)", tc.name, got, tc.release, calls)
			}
			if why := res.Failed["sb-vm"]; len(res.Moved) != 0 || !strings.Contains(why, tc.why) {
				t.Errorf("%s: pass = %+v, want a why with %q", tc.name, res, tc.why)
			}
			for id, f := range fakes {
				if len(f.calls) != 0 {
					t.Errorf("%s: %s got %v", tc.name, id, f.calls)
				}
			}
			if owner, _ := c.OwnerOf("sb-vm"); owner.NodeID != c.nodeID {
				t.Errorf("%s: owner = %s", tc.name, owner.NodeID)
			}
		}
		cleanup()
	}
}

// What the leader learned of a sandbox that needs converting spares the
// next passes the handoff (a Raft write) and the release (which holds the
// sandbox's lock on its source while it reads the snapshot's format), for
// as long as it holds. A new leader knows nothing: its first pass releases
// once again, and learns it again.
func TestConversionMemorySparesTheHandoffAndTheRelease(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	fastConvertPolls(t, 5*time.Millisecond, time.Minute)
	c, conv, setWorkers, cleanup := convertFleet(t, "ldr-conv-memo", "v12.0.0", "v9.0.0")
	defer cleanup()
	setWorkers(convertWorker{id: "wkr-b", format: "v12.0.0"}, convertWorker{id: "wkr-c", format: "v9.0.0", full: true})
	pass := func() string {
		t.Helper()
		res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
		if err != nil || len(res.Moved) != 0 {
			t.Fatalf("pass = %+v %v", res, err)
		}
		return res.Failed["sb-vm"]
	}
	conv.script()
	first := pass()
	token := c.fsm.moveHandoffToken("sb-vm")
	if got := conv.callList(); got != "release sb-vm for wkr-b" {
		t.Fatalf("first pass: source calls %q", got)
	}
	for i := range 3 {
		conv.script()
		if why := pass(); why != first {
			t.Fatalf("pass %d: why %q, want %q", i+2, why, first)
		}
		if got := conv.callList(); got != "" {
			t.Fatalf("pass %d: source calls %q, want none", i+2, got)
		}
		if got := c.fsm.moveHandoffToken("sb-vm"); got != token {
			t.Fatalf("pass %d: a new handoff %q (was %q)", i+2, got, token)
		}
	}
	forgetDecommission(c, c.nodeID)
	conv.script()
	pass()
	if got := conv.callList(); got != "release sb-vm for wkr-b" {
		t.Fatalf("a new leader's pass: source calls %q", got)
	}
	// Once a worker of the sandbox's own format has room, the next pass
	// moves it there with its programs, unconverted.
	setWorkers(convertWorker{id: "wkr-b", format: "v12.0.0"}, convertWorker{id: "wkr-c", format: "v9.0.0"})
	conv.script()
	res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
	if err != nil || strings.Join(res.Moved, ",") != "sb-vm" {
		t.Fatalf("pass = %+v %v", res, err)
	}
	if owner, _ := c.OwnerOf("sb-vm"); owner.NodeID != "wkr-c" {
		t.Fatalf("owner = %s, want wkr-c", owner.NodeID)
	}
	if got := conv.callList(); got != "release sb-vm for wkr-b; release sb-vm for wkr-c" {
		t.Fatalf("source calls %q", got)
	}
}

// A new leader that finds the source part way through a conversion (its
// release answers converting) does not judge the conversion again, though
// the same facts would have stopped a new one: it waits for the
// conversion to end, releases again under the same handoff, and moves the
// sandbox. A half-done sandbox left on a node that goes away is worse
// than either outcome of finishing it.
func TestNewLeaderFinishesAConversionUnderWay(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	fastConvertPolls(t, 5*time.Millisecond, time.Minute)
	for i, tc := range []struct {
		name string
		// heartbeat is the snapshot format the source's heartbeat reports.
		heartbeat string
		workers   []convertWorker
	}{
		{"a full worker of its own format", "v12.0.0",
			[]convertWorker{{id: "wkr-b", format: "v12.0.0"}, {id: "wkr-c", format: "v9.0.0", full: true}}},
		// A source restarted mid-conversion whose probe has not reported
		// yet: a new conversion there is refused.
		{"a source whose heartbeat has no format", "",
			[]convertWorker{{id: "wkr-b", format: "v12.0.0"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, conv, setWorkers, cleanup := convertFleet(t, "ldr-conv-uw-"+strconv.Itoa(i), tc.heartbeat, "v9.0.0")
			defer cleanup()
			// Its Firecracker writes v12.0.0, whatever its heartbeat says.
			conv.node = "v12.0.0"
			setWorkers(tc.workers...)
			conv.script(MoveConverting, MoveConverted)
			conv.mu.Lock()
			conv.releaseAnswers = []string{MoveConverting}
			conv.mu.Unlock()
			res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
			if err != nil || strings.Join(res.Moved, ",") != "sb-vm" {
				t.Fatalf("pass = %+v %v", res, err)
			}
			want := "release sb-vm for wkr-b; convert sb-vm; convert sb-vm; release sb-vm for wkr-b"
			if got := conv.callList(); got != want {
				t.Fatalf("source calls %q, want %q", got, want)
			}
			if len(conv.tokens) != 2 || conv.tokens[0] != conv.tokens[1] {
				t.Fatalf("the releases named tokens %q, want one handoff for both", conv.tokens)
			}
		})
	}
}

// A conversion that runs past a pass's wait is not moved by that pass,
// and not counted as a failed try: nothing was released. The next pass
// skips the release and asks the source to finish. The deadline's pass
// waits for the whole of its time, so its last try includes the
// conversion, and the sandbox moves instead of stopping.
func TestDeadlinePassWaitsForTheConversion(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	fastConvertPolls(t, 5*time.Millisecond, 30*time.Millisecond)
	c, conv, setWorkers, cleanup := convertFleet(t, "ldr-conv-deadline", "v12.0.0", "v9.0.0")
	defer cleanup()
	setWorkers(convertWorker{id: "wkr-b", format: "v12.0.0"})
	answers := make([]string, 0, 41)
	for range 40 {
		answers = append(answers, MoveConverting)
	}
	conv.script(append(answers, MoveConverted)...)
	// The counter is shared by the package's tests: read its value, not the var.
	notMoved := func() string {
		if v := decommissionMoves.Get("not_moved"); v != nil {
			return v.String()
		}
		return "0"
	}
	notMovedBefore := notMoved()
	// Each pass gets a short time of its own: a wait that never ends fails
	// here, not at the package's timeout.
	pass := func(req EvacuateRequest) (EvacuateResult, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		return c.EvacuateNode(ctx, c.nodeID, req)
	}
	res, err := pass(EvacuateRequest{})
	if err != nil || len(res.Moved) != 0 || !strings.Contains(res.Failed["sb-vm"], "is being booted again on "+c.nodeID) {
		t.Fatalf("pass = %+v %v", res, err)
	}
	if got := notMoved(); got == notMovedBefore {
		t.Fatalf("the pass did not count it as not moved: %s", got)
	}
	if n := conv.countCalls("release"); n != 1 {
		t.Fatalf("releases = %d, want 1", n)
	}
	// The leader knows the conversion is under way: it only finishes it,
	// and never judges it again.
	p, _ := c.fsm.get("sb-vm")
	if mark, ok := c.conversionMarkFor(c.nodeID, p, time.Now()); !ok || !mark.underWay {
		t.Fatalf("the leader's mark after the pass = %+v %v, want under way", mark, ok)
	}
	converts := conv.countCalls("convert")
	conv.mu.Lock()
	conv.calls = nil
	conv.mu.Unlock()
	res, err = pass(EvacuateRequest{StopRemaining: true})
	if err != nil || strings.Join(res.Moved, ",") != "sb-vm" || res.Stopped != 0 {
		t.Fatalf("deadline pass = %+v %v", res, err)
	}
	if got := conv.countCalls("convert"); converts+got != 41 || !strings.HasSuffix(conv.callList(), "convert sb-vm; release sb-vm for wkr-b") {
		t.Fatalf("converts %d then %d; calls %s", converts, got, conv.callList())
	}
	if len(conv.stopped) != 0 {
		t.Fatalf("stopped %v", conv.stopped)
	}
}

// A conversion still running when the deadline's pass runs out of time
// fails the sandbox's last try: it is stopped with the rest, and its why
// says it was still being booted again. Not left as waiting for a next
// pass, as before the deadline: there is none.
func TestADeadlinePassStopsASandboxStillConverting(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	fastConvertPolls(t, 5*time.Millisecond, time.Minute)
	c, conv, setWorkers, cleanup := convertFleet(t, "ldr-conv-deadline-stop", "v12.0.0", "v9.0.0")
	defer cleanup()
	setWorkers(convertWorker{id: "wkr-b", format: "v12.0.0"})
	conv.script(MoveConverting)
	// The moves get the pass's time less its wrap-up, which the stop
	// needs.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	res, err := c.EvacuateNode(ctx, c.nodeID, EvacuateRequest{StopRemaining: true})
	if err != nil {
		t.Fatal(err)
	}
	why := res.Failed["sb-vm"]
	if len(res.Moved) != 0 || res.Stopped != 1 || !strings.Contains(why, "its move past the deadline failed") || !strings.Contains(why, "was still being booted again on "+c.nodeID) {
		t.Fatalf("deadline pass = %+v", res)
	}
	if len(conv.stopped) != 1 || conv.stopped[0] != "sb-vm" {
		t.Fatalf("stopped %v", conv.stopped)
	}
}

// The deadline's pass is the sandbox's last chance: not moved by it, it
// is stopped and goes with the machine. So a worker that loads its own
// format but cannot take it now (no room, or no report yet), which blocks
// a conversion on any earlier pass, does not block it there.
func TestTheDeadlinePassConvertsPastAWorkerThatMayTakeItLater(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	fastConvertPolls(t, 5*time.Millisecond, time.Minute)
	for i, w := range []convertWorker{
		{id: "wkr-c", format: "v9.0.0", full: true},
		{id: "wkr-c", stale: true},
	} {
		c, conv, setWorkers, cleanup := convertFleet(t, "ldr-conv-last-"+strconv.Itoa(i), "v12.0.0", "v9.0.0")
		conv.script(MoveConverted)
		setWorkers(convertWorker{id: "wkr-b", format: "v12.0.0"}, w)
		res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{StopRemaining: true})
		calls := conv.callList()
		cleanup()
		if err != nil || strings.Join(res.Moved, ",") != "sb-vm" || res.Stopped != 0 || !strings.Contains(calls, "convert sb-vm") {
			t.Fatalf("worker %+v: deadline pass = %+v %v; source calls %q", w, res, err, calls)
		}
	}
}

// A worker whose heartbeat is late is judged by its last snapshot: one
// whose format cannot load the sandbox's own does not hold back the
// conversion (at fleet size some heartbeat is always late), and one whose
// format loads it still does.
func TestALateHeartbeatIsJudgedByItsLastFormat(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	fastConvertPolls(t, 5*time.Millisecond, time.Minute)
	for i, tc := range []struct {
		format   string
		converts bool
	}{
		{"v12.0.0", true},
		{"v9.0.0", false},
	} {
		c, conv, setWorkers, cleanup := convertFleet(t, "ldr-conv-late-"+strconv.Itoa(i), "v12.0.0", "v9.0.0")
		conv.script(MoveConverted)
		setWorkers(convertWorker{id: "wkr-b", format: "v12.0.0"}, convertWorker{id: "wkr-d", format: tc.format})
		// wkr-d's lease is gone: its gossip snapshot is all the leader has.
		c.capacityLeases.mu.Lock()
		delete(c.capacityLeases.leases, "wkr-d")
		c.capacityLeases.mu.Unlock()
		if m := c.membersWithCapacityFor([]string{"wkr-d"}); len(m) != 1 || !m[0].CapacityStale {
			cleanup()
			t.Fatalf("wkr-d is not stale: %+v", m)
		}
		res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
		calls := conv.callList()
		cleanup()
		if err != nil || strings.Contains(calls, "convert") != tc.converts || (len(res.Moved) == 1) != tc.converts {
			t.Fatalf("a late %s worker: pass = %+v %v; source calls %q", tc.format, res, err, calls)
		}
		if !tc.converts && !strings.Contains(res.Failed["sb-vm"], "worker wkr-d loads its format") {
			t.Fatalf("a late %s worker: why %q", tc.format, res.Failed["sb-vm"])
		}
	}
}

// A source that cannot convert (a worker of an older build answers the
// action as unknown, or this build's without the converter) leaves the
// sandbox where it is, not moved, saying why.
func TestConvertActionOnAWorkerWithoutIt(t *testing.T) {
	for _, h := range []MoveHandler{&fakeMoves{}, &fakeSnapshotMoves{}} {
		if _, err := RunMoveAction(context.Background(), h, MoveAction{Action: "convert", IDs: []string{"sb"}}); err == nil {
			t.Fatalf("%T: convert passed", h)
		}
	}
	conv := &fakeConverter{fakeSnapshotMoves: &fakeSnapshotMoves{ownFormats: map[string]string{}}, node: "v12.0.0"}
	out, err := RunMoveAction(context.Background(), conv, MoveAction{Action: "convert", IDs: []string{" sb "}, Incarnations: map[string]string{"sb": " inc-1 "}})
	if err != nil || out.Results["sb"] != MoveConverted || conv.lifetimes[0] != "inc-1" {
		t.Fatalf("convert = %+v %v, lifetimes %q", out, err, conv.lifetimes)
	}
}

// convertBeforeMove reads each answer of its source: converted ends the
// wait, converting and a wait answer ask again until the pass's wait ends,
// and anything else (an error, gone) ends the move as not moved, saying
// what the source said. A conversion under way is only finished, never
// judged again.
func TestConvertBeforeMoveReadsTheSourcesAnswers(t *testing.T) {
	fastConvertPolls(t, time.Millisecond, 20*time.Millisecond)
	kvm := Placement{SandboxID: "sb", IncarnationID: "inc-1", Spec: &models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker}}
	for _, tc := range []struct {
		name    string
		h       MoveHandler
		answers []string
		lastTry bool
		want    string // "" for converted; else a part of the error
	}{
		{"converted at once", nil, []string{MoveConverted}, false, ""},
		{"converting, then converted", nil, []string{MoveConverting, MoveConverting, MoveConverted}, false, ""},
		{"converting past the wait", nil, []string{MoveConverting}, false, "is being booted again on src"},
		{"no room past the wait", nil, []string{MoveConvertWaitPrefix + "no room on this node to boot it"}, false, "waits to be booted again on src in a snapshot format other workers load: no room"},
		{"another one runs, then converted", nil, []string{MoveConvertWaitPrefix + "another", MoveConverted}, false, ""},
		{"gone", nil, []string{"gone"}, false, "src did not convert it: gone"},
		{"an error answer", nil, []string{"error: this node's Firecracker snapshot format is unknown"}, false, "did not convert it: error: this node's"},
		{"a worker without the action", &fakeSnapshotMoves{}, nil, false, "src cannot convert it"},
	} {
		c := &Cluster{nodeID: "ldr", logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
		conv := &fakeConverter{fakeSnapshotMoves: &fakeSnapshotMoves{ownFormats: map[string]string{}}, node: "v12.0.0", answers: tc.answers}
		h := tc.h
		if h == nil {
			h = conv
		}
		c.moves.peers = map[string]MoveHandler{"src": h}
		pk := movePick{e: evacuee{p: kvm, kind: evacuateSnapshot}}
		err := c.convertBeforeMove(context.Background(), pk, Member{NodeID: "src"}, conversionMark{underWay: true}, tc.lastTry)
		if tc.want == "" {
			if err != nil {
				t.Errorf("%s: %v", tc.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
	// The deadline's pass waits as long as its context: a conversion
	// that is still running when it ends fails the try with the pass's
	// cause.
	c := &Cluster{nodeID: "ldr", logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	c.moves.peers = map[string]MoveHandler{"src": &fakeConverter{fakeSnapshotMoves: &fakeSnapshotMoves{}, answers: []string{MoveConverting}}}
	ctx, cancel := context.WithTimeoutCause(context.Background(), 80*time.Millisecond, ErrEvacuatePassTimeout)
	defer cancel()
	start := time.Now()
	err := c.convertBeforeMove(ctx, movePick{e: evacuee{p: kvm, kind: evacuateSnapshot}}, Member{NodeID: "src"}, conversionMark{underWay: true}, true)
	if !errors.Is(err, ErrEvacuatePassTimeout) || time.Since(start) < 70*time.Millisecond {
		t.Fatalf("deadline wait = %v after %s, want the pass's cause after its whole time", err, time.Since(start))
	}
	// It says what it waited for.
	var converting *moveConvertingError
	if !errors.As(err, &converting) || !strings.Contains(err.Error(), "was still being booted again on src") {
		t.Fatalf("deadline wait = %v, want the conversion it waited for", err)
	}
	// One that waited to start says why it waited.
	c.moves.peers = map[string]MoveHandler{"src": &fakeConverter{fakeSnapshotMoves: &fakeSnapshotMoves{}, answers: []string{MoveConvertWaitPrefix + "no room on this node to boot it"}}}
	ctx, cancel = context.WithTimeoutCause(context.Background(), 30*time.Millisecond, ErrEvacuatePassTimeout)
	defer cancel()
	err = c.convertBeforeMove(ctx, movePick{e: evacuee{p: kvm, kind: evacuateSnapshot}}, Member{NodeID: "src"}, conversionMark{underWay: true}, true)
	if !errors.Is(err, ErrEvacuatePassTimeout) || !strings.Contains(err.Error(), "waits to be booted again on src in a snapshot format other workers load: no room") {
		t.Fatalf("deadline wait = %v, want why it waited", err)
	}
}

// conversionRefusal, before it reads the fleet: only a KVM sandbox's
// memory, a source that reports its own format, and a target that takes
// the sandbox, its format aside (CPU type, build, env key), are converted.
func TestConversionRefusal(t *testing.T) {
	node := func(id, format string) Member {
		return Member{NodeID: id, Alive: true, Role: config.NodeRoleWorker, Arch: "amd64", Version: "v1",
			Capacity: capacity.Snapshot{FirecrackerSnapshotFormat: format, ConfidentialEnvKey: capacity.ConfidentialEnvKeyFingerprint(envKeyA)}}
	}
	kvm := Placement{SandboxID: "sb", Spec: &models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker}}
	sealed := Placement{SandboxID: "sb", Spec: &models.CreateSandboxRequest{Image: envImage, Runtime: models.RuntimeFirecracker,
		Confidential: &models.ConfidentialRequest{Profile: "sealed", SealedEnv: envKeyBox(t, envKeyA)}}}
	nitro := Placement{SandboxID: "sb", Confidential: true, Spec: &models.CreateSandboxRequest{Runtime: models.RuntimeFirecrackerNitro}}
	arm := node("b", "v12.0.0")
	arm.Arch = "arm64"
	build := node("b", "v12.0.0")
	build.Version = "v2"
	otherKey := node("b", "v12.0.0")
	otherKey.Capacity.ConfidentialEnvKey = "other"
	c := &Cluster{}
	for _, tc := range []struct {
		name   string
		p      Placement
		source Member
		target Member
		want   string // "" to convert
	}{
		{"a format-only blocker", kvm, node("src", "v12.0.0"), node("b", "v12.0.0"), ""},
		{"a sealed-env sandbox, the target opens it", sealed, node("src", "v12.0.0"), node("b", "v12.0.0"), ""},
		{"not a KVM sandbox", nitro, node("src", "v12.0.0"), node("b", "v12.0.0"), "only a KVM sandbox's memory"},
		{"the source reports no format", kvm, node("src", ""), node("b", "v12.0.0"), "src reports no snapshot format of its own"},
		{"the target does not load the node's format", kvm, node("src", "v12.0.0"), node("b", "v9.0.0"), "a conversion would not let it move: target b's Firecracker writes snapshot format v9.0.0"},
		{"another CPU type", kvm, node("src", "v12.0.0"), arm, "a conversion would not let it move: target b is arm64"},
		{"another build", kvm, node("src", "v12.0.0"), build, "a conversion would not let it move: target b runs v2"},
		{"another env key", sealed, node("src", "v12.0.0"), otherKey, "a conversion would not let it move: target b opens env sealed to another env key"},
	} {
		got := c.conversionRefusal(tc.p, tc.source, tc.target, MoveSnapshotFormatUnknown)
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// Only a worker that may take the sandbox with its programs stops a
// conversion: a worker that is down, drained, or cannot own sandboxes does
// not, even when its Firecracker loads the sandbox's own format. A live
// worker that loads it does.
func TestOwnFormatLoaderSkipsWorkersThatCannotTakeIt(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, _, setWorkers, cleanup := convertFleet(t, "ldr-conv-loader", "v12.0.0", "v9.0.0")
	defer cleanup()
	p, ok := c.fsm.get("sb-vm")
	if !ok {
		t.Fatal("no placement")
	}
	ws := []convertWorker{
		{id: "wkr-b", format: "v12.0.0"},
		{id: "wkr-d", format: "v9.0.0", dead: true},
		{id: "wkr-e", format: "v9.0.0", drained: true},
		{id: "wkr-f", format: "v9.0.0", role: config.NodeRoleServer},
	}
	refusal := func() string {
		source, _ := c.gossip.lookupMember(c.nodeID)
		source.Capacity = c.heartbeatCapacity(source)
		tm, _ := c.gossip.lookupMember("wkr-b")
		return c.conversionRefusal(p, source, tm, "v9.0.0")
	}
	setWorkers(ws...)
	if why := refusal(); why != "" {
		t.Fatalf("only workers that cannot take it load its format: %q", why)
	}
	setWorkers(append(ws, convertWorker{id: "wkr-c", format: "v9.0.0"})...)
	if why := refusal(); !strings.Contains(why, "worker wkr-c loads its format") {
		t.Fatalf("a live worker loads its format: %q", why)
	}
}

// The leader trusts what it learned for one lifetime of the sandbox, for
// conversionMemoTTL: a new lifetime, or one past its time, is forgotten.
// A move error tells which mark it means.
func TestConversionMarks(t *testing.T) {
	c := &Cluster{}
	p := Placement{SandboxID: "sb", IncarnationID: "inc-1"}
	now := time.Now()
	if _, ok := c.conversionMarkFor("src", p, now); ok {
		t.Fatal("a mark before any was made")
	}
	c.markConversion("src", p, conversionMark{format: "v9.0.0"})
	if m, ok := c.conversionMarkFor("src", p, now); !ok || m.format != "v9.0.0" || m.underWay {
		t.Fatalf("mark = %+v %v", m, ok)
	}
	if _, ok := c.conversionMarkFor("src", Placement{SandboxID: "sb", IncarnationID: "inc-2"}, now); ok {
		t.Fatal("a new lifetime kept the old one's mark")
	}
	c.markConversion("src", p, conversionMark{underWay: true})
	if _, ok := c.conversionMarkFor("src", p, now.Add(conversionMemoTTL+time.Second)); ok {
		t.Fatal("a mark past its time held")
	}
	if _, ok := c.conversionMarkFor("src", p, now); ok {
		t.Fatal("a mark past its time was kept")
	}
	c.markConversion("src", p, conversionMark{format: "v9.0.0"})
	c.keepDecommission("src", map[string]bool{"other": true})
	if _, ok := c.conversionMarkFor("src", p, now); ok {
		t.Fatal("a mark of a sandbox no longer on the node held")
	}
	c.markConversion("src", p, conversionMark{format: "v9.0.0"})
	c.forgetConversion("src", p)
	c.forgetConversion("none", p)
	if _, ok := c.conversionMarkFor("src", p, now); ok {
		t.Fatal("a forgotten mark held")
	}
	for _, tc := range []struct {
		err  error
		ok   bool
		want conversionMark
	}{
		{&moveNeedsConversionError{source: "src", format: "v9.0.0"}, true, conversionMark{format: "v9.0.0"}},
		{&moveConvertingError{source: "src"}, true, conversionMark{underWay: true}},
		{errors.New("other"), false, conversionMark{}},
		{nil, false, conversionMark{}},
	} {
		if got, ok := conversionNeeded(tc.err); ok != tc.ok || got != tc.want {
			t.Errorf("%v: %+v %v", tc.err, got, ok)
		}
	}
}
