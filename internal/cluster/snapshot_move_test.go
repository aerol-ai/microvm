package cluster

import (
	"bytes"
	"context"
	"errors"
	"expvar"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// fakeSnapshotMoves is a worker with the snapshot half, recording the
// leader's calls in order.
type fakeSnapshotMoves struct {
	fakeMoves
	mu        sync.Mutex
	calls     []string
	importErr error
	lifetime  string // the incarnation the last release named
	token     string // the move token the last release named
	// duringImport runs inside the import: what happens while a slow one
	// is still going.
	duringImport func()
	// startErrs are the next starts' answers, in order.
	startErrs []error
	// duringStart runs inside each start.
	duringStart func()
	// importRecreate is the recreate inputs the last import carried.
	importRecreate *MoveRecreate
	// dropLifetimes and startLifetimes are the lifetimes each drop and
	// start named, in order.
	dropLifetimes, startLifetimes []string
	// importHold holds a sandbox's import this long, or until its context
	// ends, as an import over the network does; with holdPastCtx it holds
	// the whole time whatever the context says.
	importHold  map[string]time.Duration
	holdPastCtx bool
	// ownFormats is each sandbox's own snapshot format, as the service's
	// release check reads it; a sandbox not in it is not checked.
	ownFormats map[string]string
	// targetFormats is the target format each release named, in order;
	// releaseCtx the context each release ran with.
	targetFormats []string
	releaseCtx    []context.Context
	// releaseAnswers are the next releases' answers, in order, before the
	// format check and releaseTo.
	releaseAnswers []string
}

func (f *fakeSnapshotMoves) note(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, s)
}

func (f *fakeSnapshotMoves) ReleaseForSnapshotMove(ctx context.Context, id, target, lifetime, token, targetFormat string) string {
	f.note("release " + id + " for " + target)
	f.mu.Lock()
	f.lifetime, f.token = lifetime, token
	f.targetFormats = append(f.targetFormats, targetFormat)
	own, hasOwn := f.ownFormats[id]
	f.releaseCtx = append(f.releaseCtx, ctx)
	if len(f.releaseAnswers) > 0 {
		answer := f.releaseAnswers[0]
		f.releaseAnswers = f.releaseAnswers[1:]
		f.mu.Unlock()
		return answer
	}
	f.mu.Unlock()
	// The service's check (moveFormatAnswer): a sandbox whose own format
	// the target cannot load is not stopped.
	if hasOwn && targetFormat != "" && (own == MoveSnapshotFormatUnknown || !firecracker.SnapshotFormat(targetFormat).CanLoad(firecracker.SnapshotFormat(own))) {
		return MoveNeedsConversionPrefix + own
	}
	if f.releaseTo != "" {
		return f.releaseTo
	}
	return "released"
}

// countCalls is how many of f's calls start with prefix.
func (f *fakeSnapshotMoves) countCalls(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func (f *fakeSnapshotMoves) ImportMove(ctx context.Context, id, source string, rc *MoveRecreate) error {
	f.note("import " + id + " from " + source)
	f.mu.Lock()
	f.importRecreate = rc
	hold := f.importHold[id]
	f.mu.Unlock()
	if f.duringImport != nil {
		f.duringImport()
	}
	if hold > 0 {
		t := time.NewTimer(hold)
		defer t.Stop()
		done := ctx.Done()
		if f.holdPastCtx {
			done = nil
		}
		select {
		case <-t.C:
		case <-done:
			return ctx.Err()
		}
	}
	return f.importErr
}

func (f *fakeSnapshotMoves) DropMove(_ context.Context, id, lifetime string) error {
	f.note("drop " + id)
	f.mu.Lock()
	f.dropLifetimes = append(f.dropLifetimes, lifetime)
	f.mu.Unlock()
	return nil
}

func (f *fakeSnapshotMoves) StartMoved(_ context.Context, id, lifetime string, rc *MoveRecreate) error {
	f.mu.Lock()
	f.startLifetimes = append(f.startLifetimes, lifetime)
	f.mu.Unlock()
	if rc == nil {
		f.note("start " + id + " without a spec")
		return nil
	}
	f.note("start " + id + " from " + rc.Spec.Image)
	if f.duringStart != nil {
		f.duringStart()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.startErrs) > 0 {
		err := f.startErrs[0]
		f.startErrs = f.startErrs[1:]
		return err
	}
	return nil
}

// snapshotMovePair is the leader (also the source, a mixed node) with
// sb-vm, a Firecracker sandbox, and wkr-b, a worker with room for it.
func snapshotMovePair(t *testing.T, name string) (*Cluster, *fakeSnapshotMoves, *fakeSnapshotMoves, func()) {
	t.Helper()
	c, cleanup := newTestClusterWithCfg(t, name, true, nil, func(cfg *config.Config) { cfg.NodeRole = config.NodeRoleMixed })
	waitForLeader(t, c, 10*time.Second)
	source, target := &fakeSnapshotMoves{}, &fakeSnapshotMoves{}
	c.AttachMoveHandler(source)
	c.moves.mu.Lock()
	c.moves.peers = map[string]MoveHandler{"wkr-b": target}
	c.moves.mu.Unlock()
	room := capacity.Snapshot{HostCPUCores: 8, HostMemoryTotalMB: 16384, CPUBudget: 8, MemoryBudgetMB: 16384, CanAdmit: true,
		SupportedRuntimes: []string{models.RuntimeFirecracker}}
	self, _ := c.gossip.lookupMember(c.nodeID)
	self.Role = config.NodeRoleMixed
	seedGossipView(t, c, []Member{self, {NodeID: "wkr-b", Alive: true, Role: config.NodeRoleWorker, APIURL: "http://wkr-b", Capacity: room, Arch: self.Arch, Version: self.Version}})
	placeFirecracker(t, c, "sb-vm", c.nodeID, models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 128})
	applyDrain(t, c, c.nodeID)
	return c, source, target, cleanup
}

// The review's N3, end to end on the leader: the source takes the sandbox
// back while the target is still importing (its fence lapsed during a slow
// import). The swap is then refused, the target's copy is dropped, and the
// placement stays on the source: one executor.
func TestSnapshotMoveSourceTakesItBackDuringTheImport(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, _, target, cleanup := snapshotMovePair(t, "ldr-snap-abort")
	defer cleanup()
	var abortErr error
	target.duringImport = func() {
		if c.fsm.moveHandoffToken("sb-vm") == "" {
			abortErr = errors.New("no handoff open during the import")
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		abortErr = c.AbortMoveHandoff(ctx, "sb-vm", "inc-sb-vm")
	}
	res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if abortErr != nil {
		t.Fatalf("the source's abort: %v", abortErr)
	}
	if len(res.Moved) != 0 {
		t.Fatalf("pass = %+v: nothing may move once the source took it back", res)
	}
	if owner, err := c.OwnerOf("sb-vm"); err != nil || owner.NodeID != c.nodeID {
		t.Fatalf("sb-vm owner = %+v %v, want the source", owner, err)
	}
	if got := strings.Join(target.calls, "; "); got != "import sb-vm from "+c.nodeID+"; drop sb-vm" {
		t.Fatalf("target calls: %s", got)
	}
	// The drop names the lifetime moved, so a late one cannot remove
	// another lifetime's sandbox on the target (V2).
	if got := strings.Join(target.dropLifetimes, ","); got != "inc-sb-vm" {
		t.Fatalf("the drop named lifetime %q, want inc-sb-vm", got)
	}
}

// A moved sandbox's start that fails on the target, its agent restarting
// say, is tried again; the move counts as done.
func TestSnapshotMoveRetriesTheStartOnTheTarget(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	old := moveStartRetryDelay
	moveStartRetryDelay = 10 * time.Millisecond
	t.Cleanup(func() { moveStartRetryDelay = old })
	c, _, target, cleanup := snapshotMovePair(t, "ldr-snap-retry")
	defer cleanup()
	target.startErrs = []error{errors.New("agent restarting"), errors.New("agent restarting")}
	res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(res.Moved, ",") != "sb-vm" {
		t.Fatalf("pass = %+v", res)
	}
	if got := strings.Count(strings.Join(target.calls, "; "), "start sb-vm"); got != 3 {
		t.Fatalf("starts on the target = %d, want 3: %v", got, target.calls)
	}
	// Each start names the lifetime moved, so a late one cannot start an
	// old import as a newer lifetime (V1).
	if got := strings.Join(target.startLifetimes, ","); got != "inc-sb-vm,inc-sb-vm,inc-sb-vm" {
		t.Fatalf("the starts named lifetimes %q", got)
	}
	// The import carried the recreate inputs a target stores (N4).
	if rc := target.importRecreate; rc == nil || rc.Spec.Image != "alpine" {
		t.Fatalf("the import's recreate inputs = %+v", rc)
	}
	if c.fsm.moveHandoffToken("sb-vm") != "" {
		t.Fatal("the swap left its handoff open")
	}

	// Every try fails: still moved (the target starts it itself later).
	c2, _, target2, cleanup2 := snapshotMovePair(t, "ldr-snap-retry2")
	defer cleanup2()
	target2.startErrs = []error{errors.New("down"), errors.New("down"), errors.New("down")}
	res, err = c2.EvacuateNode(context.Background(), c2.nodeID, EvacuateRequest{})
	if err != nil || strings.Join(res.Moved, ",") != "sb-vm" {
		t.Fatalf("pass with every start failing = %+v %v", res, err)
	}
	if owner, _ := c2.OwnerOf("sb-vm"); owner.NodeID != "wkr-b" {
		t.Fatalf("owner = %s, want wkr-b", owner.NodeID)
	}

	// The pass ends while the leader waits to try again: no more tries,
	// no wait for the rest of the delay (the target's own check starts it).
	moveStartRetryDelay = time.Minute
	c3, _, target3, cleanup3 := snapshotMovePair(t, "ldr-snap-retry3")
	defer cleanup3()
	ctx, cancelPass := context.WithCancel(context.Background())
	defer cancelPass()
	target3.startErrs = []error{errors.New("down")}
	target3.duringStart = func() { time.AfterFunc(50*time.Millisecond, cancelPass) }
	began := time.Now()
	_, _ = c3.EvacuateNode(ctx, c3.nodeID, EvacuateRequest{})
	if waited := time.Since(began); waited > 30*time.Second {
		t.Fatalf("the leader waited %s after its pass ended", waited)
	}
	if got := strings.Count(strings.Join(target3.calls, "; "), "start sb-vm"); got != 1 {
		t.Fatalf("starts after the pass ended = %d, want 1: %v", got, target3.calls)
	}
}

// A handoff the FSM refuses (the leader's read of the sandbox is stale: it
// has another lifetime now) stops the move before the release: nothing is
// stopped on the source, nothing imported on the target.
func TestSnapshotMoveStopsWhenTheHandoffIsRefused(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, source, target, cleanup := snapshotMovePair(t, "ldr-snap-stale")
	defer cleanup()
	p, ok := c.fsm.get("sb-vm")
	if !ok {
		t.Fatal("no placement")
	}
	p.IncarnationID = "inc-stale"
	self, _ := c.gossip.lookupMember(c.nodeID)
	pk, err := c.pickMove(evacuee{p: p, kind: evacuateSnapshot}, self, nil)
	if err != nil {
		t.Fatalf("pick = %v", err)
	}
	if err := c.moveSnapshotOne(context.Background(), pk, self, true); !errors.Is(err, ErrIncarnationConflict) {
		t.Fatalf("move on a stale read = %v, want ErrIncarnationConflict", err)
	}
	if len(source.calls)+len(target.calls) != 0 {
		t.Fatalf("calls after a refused handoff: source %v, target %v", source.calls, target.calls)
	}
}

// resumingMoves is a source with the resume half (Service.ResumeMove). With
// a cluster, its resume aborts the move's handoff first, as the real
// source's start does before anything runs (proveMoveAborted). It answers
// answer (MoveResuming when empty).
type resumingMoves struct {
	*fakeSnapshotMoves
	c       *Cluster
	answer  string
	resumes []string // the lifetime each resume named
	tokens  []string // the move token each resume named
	// beforeRelease runs as a release arrives, before the source fences
	// the sandbox for it: the start an earlier resume set off, still on
	// its way.
	beforeRelease func()
}

func (r *resumingMoves) ReleaseForSnapshotMove(ctx context.Context, id, target, lifetime, token, targetFormat string) string {
	if r.beforeRelease != nil {
		r.beforeRelease()
	}
	return r.fakeSnapshotMoves.ReleaseForSnapshotMove(ctx, id, target, lifetime, token, targetFormat)
}

// ResumeMove acts as the service's does: only for the release that holds
// the fence (the last one, by its token), and its start aborts the
// handoff first.
func (r *resumingMoves) ResumeMove(ctx context.Context, id, lifetime, token string) string {
	r.note("resume " + id)
	r.mu.Lock()
	r.resumes = append(r.resumes, lifetime)
	r.tokens = append(r.tokens, token)
	answer, current := r.answer, r.token
	r.mu.Unlock()
	if token == "" || token != current {
		return "error: the resume is not for the release that holds its fence"
	}
	if r.c != nil {
		if err := r.c.AbortMoveHandoff(ctx, id, lifetime); err != nil {
			return "error: " + err.Error()
		}
	}
	if answer == "" {
		return MoveResuming
	}
	return answer
}

// resumingPair is snapshotMovePair with a source that has the resume half,
// and a target that refuses every import.
func resumingPair(t *testing.T, name string) (*Cluster, *resumingMoves, *fakeSnapshotMoves, func()) {
	t.Helper()
	c, base, target, cleanup := snapshotMovePair(t, name)
	source := &resumingMoves{fakeSnapshotMoves: base, c: c}
	c.AttachMoveHandler(source)
	target.importErr = errors.New("its disk key is wrapped by another KMS key")
	return c, source, target, cleanup
}

// A snapshot move whose import fails: the leader tells the source at once,
// and the source runs the sandbox again (its resume aborts the handoff, so
// no swap of this move can land). The passes that follow leave it running
// for MoveFenceTTL instead of stopping it again; past the deadline it gets
// its last try anyway.
func TestSnapshotMoveRefusedImportResumesTheSource(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	ctx := context.Background()
	c, source, target, cleanup := resumingPair(t, "ldr-snap-resume")
	defer cleanup()
	before := time.Now()
	res, err := c.EvacuateNode(ctx, c.nodeID, EvacuateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Failed["sb-vm"], "another KMS key; it runs on its source again") || res.RemainingMovable != 1 {
		t.Fatalf("pass = %+v", res)
	}
	if got := strings.Join(source.calls, "; "); got != "release sb-vm for wkr-b; resume sb-vm" {
		t.Fatalf("source calls: %s", got)
	}
	if got := strings.Join(source.resumes, ","); got != "inc-sb-vm" {
		t.Fatalf("the resume named lifetime %q, want inc-sb-vm", got)
	}
	// The resume names the release's own handoff: the source ends only the
	// fence that release set.
	if len(source.tokens) != 1 || source.tokens[0] == "" || source.tokens[0] != source.token {
		t.Fatalf("the resume named token %q, the release %q", source.tokens, source.token)
	}
	if got := strings.Join(target.calls, "; "); got != "import sb-vm from "+c.nodeID+"; drop sb-vm" {
		t.Fatalf("target calls: %s", got)
	}
	if c.fsm.moveHandoffToken("sb-vm") != "" {
		t.Fatal("the handoff is still open after the source took the sandbox back")
	}
	p, _ := c.fsm.get("sb-vm")
	if until := c.heldUntil(c.nodeID, p, time.Now()); until.Before(before.Add(MoveFenceTTL)) || until.After(time.Now().Add(MoveFenceTTL)) {
		t.Fatalf("held until %v, want a fence's time from the failure", until)
	}

	// The next pass, seconds later, leaves it running: no release.
	res, err = c.EvacuateNode(ctx, c.nodeID, EvacuateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(res.Failed["sb-vm"], "not moved: its last move failed and it runs here again") || res.RemainingMovable != 1 {
		t.Fatalf("pass while held = %+v", res)
	}
	if n := source.countCalls("release"); n != 1 {
		t.Fatalf("releases while held = %d, want 1", n)
	}
	// Past the deadline: its last try, then the deadline stop.
	res, err = c.EvacuateNode(ctx, c.nodeID, EvacuateRequest{StopRemaining: true})
	if err != nil {
		t.Fatal(err)
	}
	if n := source.countCalls("release"); n != 2 || !strings.Contains(res.Failed["sb-vm"], "its move past the deadline failed") {
		t.Fatalf("past the deadline: %d releases, pass %+v", n, res)
	}
	// No resume on that pass: its stop follows.
	if n := source.countCalls("resume"); n != 1 || strings.Contains(res.Failed["sb-vm"], "runs on its source again") {
		t.Fatalf("past the deadline: %d resumes, pass %+v", n, res)
	}
}

// Where the source cannot be told, or does not run the sandbox again, the
// move fails as before the resume action: no hold, and the next pass
// releases it again, renewing its fence.
func TestSnapshotMoveWithoutAResumeIsAsBefore(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	for _, tc := range []struct {
		name string
		// edit sets up the case on a pair whose import fails.
		edit        func(t *testing.T, c *Cluster, source *resumingMoves, base *fakeSnapshotMoves)
		wantResumes int
	}{
		{"an older source", func(t *testing.T, c *Cluster, _ *resumingMoves, base *fakeSnapshotMoves) {
			c.AttachMoveHandler(base) // no resume half: "cannot resume", as "unknown move action" from an older build
		}, 0},
		{"a cluster that records no handoff", func(t *testing.T, c *Cluster, _ *resumingMoves, _ *fakeSnapshotMoves) {
			self, _ := c.gossip.lookupMember(c.nodeID)
			worker, _ := c.gossip.lookupMember("wkr-b")
			self.FSMOpsVersion = moveHandoffFSMOpsVersion - 1
			seedGossipView(t, c, []Member{self, worker})
		}, 0},
		{"a source that does not run it again", func(t *testing.T, _ *Cluster, source *resumingMoves, _ *fakeSnapshotMoves) {
			source.answer = "error: it was not stopped for a move (status error)"
		}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, source, _, cleanup := resumingPair(t, "ldr-snap-noresume")
			defer cleanup()
			tc.edit(t, c, source, source.fakeSnapshotMoves)
			for pass := 1; pass <= 2; pass++ {
				res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
				if err != nil {
					t.Fatal(err)
				}
				if f := res.Failed["sb-vm"]; !strings.Contains(f, "another KMS key") || strings.Contains(f, "runs on its source again") || strings.HasPrefix(f, "not moved") {
					t.Fatalf("pass %d = %+v", pass, res)
				}
			}
			if n := source.countCalls("release"); n != 2 {
				t.Fatalf("releases = %d, want one per pass", n)
			}
			if n := source.countCalls("resume"); n != tc.wantResumes {
				t.Fatalf("resumes = %d, want %d", n, tc.wantResumes)
			}
			p, _ := c.fsm.get("sb-vm")
			if !c.heldUntil(c.nodeID, p, time.Now()).IsZero() {
				t.Fatal("held without a source that runs it again")
			}
		})
	}
}

// N3 with a pass that releases again while the last pass's resume is on its
// way: a new leader, which holds nothing, tries the move again. Either way
// one copy runs, never two and never none:
//   - the late resume reaches the source during the new pass's import: it
//     names the last pass's token, so the source leaves the new release's
//     fence alone, and the new pass moves the sandbox;
//   - the start that resume set off runs as the new release arrives: its
//     abort clears the new pass's handoff, so that swap is refused, the
//     target's copy is dropped and the source is told to run it again.
func TestSnapshotMoveLateResumeAndANewPass(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	for _, startFirst := range []bool{false, true} {
		name := "the late resume reaches the source during the import"
		if startFirst {
			name = "the resumed start runs as the new release arrives"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			c, source, target, cleanup := resumingPair(t, "ldr-snap-resume-race")
			defer cleanup()
			if _, err := c.EvacuateNode(ctx, c.nodeID, EvacuateRequest{}); err != nil {
				t.Fatal(err)
			}
			late := source.token
			// A new leader: its memory is empty, so nothing is held.
			c.keepDecommission(c.nodeID, nil)
			target.importErr = nil
			target.calls = nil
			if startFirst {
				source.beforeRelease = func() {
					source.beforeRelease = nil
					if c.fsm.moveHandoffToken("sb-vm") == "" {
						t.Error("no handoff open as the new release arrives")
					}
					if err := c.AbortMoveHandoff(ctx, "sb-vm", "inc-sb-vm"); err != nil {
						t.Errorf("the resumed start's abort: %v", err)
					}
				}
			} else {
				target.duringImport = func() {
					if got := source.ResumeMove(ctx, "sb-vm", "inc-sb-vm", late); !strings.HasPrefix(got, "error: ") {
						t.Errorf("the late resume = %q, want a refusal", got)
					}
				}
			}
			res, err := c.EvacuateNode(ctx, c.nodeID, EvacuateRequest{})
			if err != nil {
				t.Fatal(err)
			}
			owner, err := c.OwnerOf("sb-vm")
			if err != nil {
				t.Fatal(err)
			}
			p, _ := c.fsm.get("sb-vm")
			held := !c.heldUntil(c.nodeID, p, time.Now()).IsZero()
			if !startFirst {
				if strings.Join(res.Moved, ",") != "sb-vm" || owner.NodeID != "wkr-b" || held {
					t.Fatalf("pass = %+v, owner %s, held %v: the late resume stopped the new move", res, owner.NodeID, held)
				}
				if got := strings.Join(target.calls, "; "); got != "import sb-vm from "+c.nodeID+"; start sb-vm from alpine" {
					t.Fatalf("target calls: %s", got)
				}
				return
			}
			if len(res.Moved) != 0 || !strings.Contains(res.Failed["sb-vm"], "runs on its source again") || owner.NodeID != c.nodeID || !held {
				t.Fatalf("pass = %+v, owner %s, held %v: nothing may move once the source took it back", res, owner.NodeID, held)
			}
			if got := strings.Join(target.calls, "; "); got != "import sb-vm from "+c.nodeID+"; drop sb-vm" {
				t.Fatalf("target calls: %s (no start may come)", got)
			}
			// The first pass's resume and the new pass's own.
			if n := source.countCalls("resume"); n != 2 {
				t.Fatalf("resumes = %d, want 2: %v", n, source.calls)
			}
		})
	}
}

// A swap refused for another reason than an aborted handoff (here the
// placement moved by another path during the import) may still have
// committed, or be another move's: the source waits out its fence, and no
// resume is sent.
func TestSnapshotMoveOtherSwapErrorSendsNoResume(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, source, target, cleanup := resumingPair(t, "ldr-snap-otherswap")
	defer cleanup()
	target.importErr = nil
	target.duringImport = func() {
		p, _ := c.fsm.get("sb-vm")
		if err := c.applyCommand(context.Background(), command{
			Op: opReassign, SandboxID: "sb-vm", OwnerNodeID: "wkr-b", OwnerAPIURL: "http://wkr-b",
			ExpectedIncarnationID: strings.TrimSpace(p.IncarnationID), ExpectedOwnerNodeID: c.nodeID, ExpectedOwnerNodeIDSet: true,
			ReassignCause: reassignCauseFailover,
		}); err != nil {
			t.Errorf("the other path's reassign: %v", err)
		}
	}
	res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	f := res.Failed["sb-vm"]
	if f == "" || errors.Is(errors.New(f), ErrMoveHandoffAborted) || strings.Contains(f, "runs on its source again") {
		t.Fatalf("pass = %+v", res)
	}
	if n := source.countCalls("resume"); n != 0 {
		t.Fatalf("resumes after a swap error other than an aborted handoff = %d, want 0: %v", n, source.calls)
	}
	if got := strings.Join(target.calls, "; "); got != "import sb-vm from "+c.nodeID+"; drop sb-vm" {
		t.Fatalf("target calls: %s", got)
	}
}

// The deadline's pass sends no resume: its stop follows, so the source
// would only boot the sandbox to stop it again (for a confidential VM, an
// attestation and a key release more). The pass does not say it runs
// again; it stops with the rest.
func TestSnapshotMoveDeadlinePassSendsNoResume(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, source, _, cleanup := resumingPair(t, "ldr-snap-deadline")
	defer cleanup()
	res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{StopRemaining: true})
	if err != nil {
		t.Fatal(err)
	}
	if n := source.countCalls("resume"); n != 0 {
		t.Fatalf("resumes on the deadline pass = %d, want 0: %v", n, source.calls)
	}
	if f := res.Failed["sb-vm"]; !strings.Contains(f, "its move past the deadline failed") || strings.Contains(f, "runs on its source again") {
		t.Fatalf("pass = %+v", res)
	}
	if got := strings.Join(source.calls, "; "); got != "release sb-vm for wkr-b" || strings.Join(source.stopped, ",") != "sb-vm" || res.Stopped != 1 {
		t.Fatalf("source calls: %s; stopped %v, pass %+v", got, source.stopped, res)
	}
	p, _ := c.fsm.get("sb-vm")
	if !c.heldUntil(c.nodeID, p, time.Now()).IsZero() {
		t.Fatal("held on the deadline pass")
	}
}

func placeFirecracker(t *testing.T, c *Cluster, id, owner string, spec models.CreateSandboxRequest) {
	t.Helper()
	spec.Runtime = models.RuntimeFirecracker
	raw, err := encodeCommand(command{Op: opPlace, SandboxID: id, OwnerNodeID: owner, OwnerAPIURL: "http://" + owner, IncarnationID: "inc-" + id, Spec: &spec})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.raft.raft.Apply(raw, 2*time.Second).Error(); err != nil {
		t.Fatal(err)
	}
}

// A Firecracker sandbox without the recreate policy moves by snapshot:
// release on the source naming the target, import on the target from the
// source, the swap, then a start on the target, in that order.
func TestEvacuateNodeMovesAFirecrackerSandboxBySnapshot(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newTestClusterWithCfg(t, "ldr-snap", true, nil, func(cfg *config.Config) { cfg.NodeRole = config.NodeRoleMixed })
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	source, target := &fakeSnapshotMoves{}, &fakeSnapshotMoves{}
	c.AttachMoveHandler(source)
	c.moves.mu.Lock()
	c.moves.peers = map[string]MoveHandler{"wkr-b": target}
	c.moves.mu.Unlock()
	room := capacity.Snapshot{HostCPUCores: 8, HostMemoryTotalMB: 16384, CPUBudget: 8, MemoryBudgetMB: 16384, CanAdmit: true,
		SupportedRuntimes: []string{models.RuntimeFirecracker}}
	self, _ := c.gossip.lookupMember(c.nodeID)
	self.Role = config.NodeRoleMixed
	seedGossipView(t, c, []Member{self, {NodeID: "wkr-b", Alive: true, Role: config.NodeRoleWorker, APIURL: "http://wkr-b", Capacity: room, Arch: self.Arch, Version: self.Version}})
	placeFirecracker(t, c, "sb-vm", c.nodeID, models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 128})
	// External-storage mounts: not moved by snapshot (notice, then stop).
	placeFirecracker(t, c, "sb-mounted", c.nodeID, models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 128,
		Mounts: []models.MountSpec{{Type: "s3"}}})
	applyDrain(t, c, c.nodeID)

	res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(res.Moved, ",") != "sb-vm" || res.Remaining != 1 || res.RemainingMovable != 0 {
		t.Fatalf("pass = %+v", res)
	}
	if owner, err := c.OwnerOf("sb-vm"); err != nil || owner.NodeID != "wkr-b" {
		t.Fatalf("sb-vm owner = %+v %v", owner, err)
	}
	if got := strings.Join(source.calls, "; "); got != "release sb-vm for wkr-b" {
		t.Fatalf("source calls: %s", got)
	}
	if source.lifetime != "inc-sb-vm" {
		t.Fatalf("the release named lifetime %q, want inc-sb-vm (R10)", source.lifetime)
	}
	if got := strings.Join(target.calls, "; "); got != "import sb-vm from "+c.nodeID+"; start sb-vm from alpine" {
		t.Fatalf("target calls: %s", got)
	}
}

// A gVisor sandbox moves with its memory (C21) the way a Firecracker one
// does, between workers that both report CheckpointMovesLabel. From a
// worker without it, its gVisor sandboxes are not movable: they count as
// the decommission's to stop, as before.
func TestEvacuateNodeMovesAGvisorSandboxWithItsMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newTestClusterWithCfg(t, "ldr-ckpt", true, nil, func(cfg *config.Config) { cfg.NodeRole = config.NodeRoleMixed })
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	source, target := &fakeSnapshotMoves{}, &fakeSnapshotMoves{}
	c.AttachMoveHandler(source)
	c.moves.mu.Lock()
	c.moves.peers = map[string]MoveHandler{"wkr-b": target}
	c.moves.mu.Unlock()
	moves := map[string]string{CheckpointMovesLabel: "true"}
	room := capacity.Snapshot{HostCPUCores: 8, HostMemoryTotalMB: 16384, CPUBudget: 8, MemoryBudgetMB: 16384, CanAdmit: true,
		SupportedRuntimes: []string{models.RuntimeGvisor}}
	self, _ := c.gossip.lookupMember(c.nodeID)
	self.Role = config.NodeRoleMixed
	self.Capacity = room
	worker := Member{NodeID: "wkr-b", Alive: true, Role: config.NodeRoleWorker, APIURL: "http://wkr-b", Capacity: room, Arch: self.Arch, Version: self.Version}
	// The label rides the capacity heartbeats only, as in production:
	// gossip members carry none (p5-gmove-1 never moved its sandbox).
	labelled := func(ms ...Member) []Member {
		out := make([]Member, len(ms))
		for i, m := range ms {
			m.Capacity.Labels = moves
			out[i] = m
		}
		return out
	}
	seedGossipView(t, c, []Member{self, worker})
	seedCapacityHeartbeats(c, labelled(self, worker))
	gvisor := models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 128, Runtime: models.RuntimeGvisor}
	raw, err := encodeCommand(command{Op: opPlace, SandboxID: "sb-g", OwnerNodeID: c.nodeID, OwnerAPIURL: "http://" + c.nodeID, IncarnationID: "inc-sb-g", Spec: &gvisor})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.raft.raft.Apply(raw, 2*time.Second).Error(); err != nil {
		t.Fatal(err)
	}
	applyDrain(t, c, c.nodeID)

	// The source with the switch off: nothing to move.
	seedCapacityHeartbeats(c, []Member{self})
	res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Moved) != 0 || res.Remaining != 1 || res.RemainingMovable != 0 || len(source.calls) != 0 {
		t.Fatalf("pass with the switch off = %+v, calls %v", res, source.calls)
	}

	seedCapacityHeartbeats(c, labelled(self))
	res, err = c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(res.Moved, ",") != "sb-g" || res.Remaining != 0 || res.RemainingMovable != 0 {
		t.Fatalf("pass = %+v", res)
	}
	if owner, err := c.OwnerOf("sb-g"); err != nil || owner.NodeID != "wkr-b" {
		t.Fatalf("sb-g owner = %+v %v", owner, err)
	}
	if got := strings.Join(source.calls, "; "); got != "release sb-g for wkr-b" {
		t.Fatalf("source calls: %s", got)
	}
	if got := strings.Join(target.calls, "; "); got != "import sb-g from "+c.nodeID+"; start sb-g from alpine" {
		t.Fatalf("target calls: %s", got)
	}
}

// A failed import leaves the placement on the source and drops what the
// target has; the source's fence then lapses into a start there.
func TestSnapshotMoveFailedImportStaysOnTheSource(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newTestClusterWithCfg(t, "ldr-snapf", true, nil, func(cfg *config.Config) { cfg.NodeRole = config.NodeRoleMixed })
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	source, target := &fakeSnapshotMoves{}, &fakeSnapshotMoves{importErr: errors.New("disk full")}
	c.AttachMoveHandler(source)
	c.moves.mu.Lock()
	c.moves.peers = map[string]MoveHandler{"wkr-b": target}
	c.moves.mu.Unlock()
	room := capacity.Snapshot{HostCPUCores: 8, HostMemoryTotalMB: 16384, CPUBudget: 8, MemoryBudgetMB: 16384, CanAdmit: true,
		SupportedRuntimes: []string{models.RuntimeFirecracker}}
	self, _ := c.gossip.lookupMember(c.nodeID)
	self.Role = config.NodeRoleMixed
	seedGossipView(t, c, []Member{self, {NodeID: "wkr-b", Alive: true, Role: config.NodeRoleWorker, APIURL: "http://wkr-b", Capacity: room, Arch: self.Arch, Version: self.Version}})
	placeFirecracker(t, c, "sb-vm", c.nodeID, models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 128})
	applyDrain(t, c, c.nodeID)
	res, _ := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
	if !strings.Contains(res.Failed["sb-vm"], "disk full") || res.RemainingMovable != 1 {
		t.Fatalf("pass = %+v", res)
	}
	if owner, _ := c.OwnerOf("sb-vm"); owner.NodeID != c.nodeID {
		t.Fatalf("the placement moved on a failed import: %+v", owner)
	}
	if got := strings.Join(target.calls, "; "); got != "import sb-vm from "+c.nodeID+"; drop sb-vm" {
		t.Fatalf("target calls: %s", got)
	}

	// A target on another build cannot restore the snapshot: refused before
	// anything stops.
	source.calls, target.calls = nil, nil
	seedGossipView(t, c, []Member{self, {NodeID: "wkr-b", Alive: true, Role: config.NodeRoleWorker, APIURL: "http://wkr-b", Capacity: room, Arch: self.Arch, Version: "v0.0.0-other"}})
	res, _ = c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
	if !strings.Contains(res.Failed["sb-vm"], "runs v0.0.0-other") || len(source.calls) != 0 {
		t.Fatalf("pass = %+v, source calls %v", res, source.calls)
	}
}

func TestPlacementWantsSnapshotMove(t *testing.T) {
	fc := func(edit func(*models.CreateSandboxRequest)) Placement {
		spec := &models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker}
		if edit != nil {
			edit(spec)
		}
		return Placement{SandboxID: "sb", Spec: spec}
	}
	gvisor := Placement{SandboxID: "sb", Spec: &models.CreateSandboxRequest{Runtime: models.RuntimeGvisor}}
	mover := Member{NodeID: "a", Capacity: capacity.Snapshot{Labels: map[string]string{CheckpointMovesLabel: "true"}}}
	plain := Member{NodeID: "a"}
	for _, tc := range []struct {
		name   string
		p      Placement
		source Member
		want   bool
	}{
		{"a Firecracker sandbox", fc(nil), plain, true},
		{"with mounts", fc(func(s *models.CreateSandboxRequest) { s.Mounts = []models.MountSpec{{Type: "s3"}} }), plain, false},
		{"with the recreate policy: recreate decides", fc(func(s *models.CreateSandboxRequest) {
			s.Failover = &models.Failover{Policy: models.FailoverPolicyRecreate}
		}), plain, false},
		{"gVisor on a worker that moves them (C21)", gvisor, mover, true},
		{"gVisor on a worker with the switch off", gvisor, plain, false},
		{"runc", Placement{SandboxID: "sb", Spec: &models.CreateSandboxRequest{Runtime: models.RuntimeDocker}}, mover, false},
		{"no spec", Placement{SandboxID: "sb"}, mover, false},
	} {
		if got := placementWantsSnapshotMove(tc.p, tc.source); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	if why := snapshotTargetFits(fc(nil), Member{Arch: "amd64"}, Member{NodeID: "b", Arch: "arm64"}); !strings.Contains(why, "arm64") {
		t.Fatalf("another architecture: %q", why)
	}
	if why := snapshotTargetFits(fc(nil), Member{Arch: "amd64", Version: "v1"}, Member{Arch: "amd64", Version: "v2"}); !strings.Contains(why, "v2") {
		t.Fatalf("another build: %q", why)
	}
	if why := snapshotTargetFits(fc(nil), Member{Arch: "amd64", Version: "v1"}, Member{Arch: "amd64", Version: "v1"}); why != "" {
		t.Fatalf("the same build refused: %q", why)
	}
	// A gVisor checkpoint goes only to a worker that restores them.
	if why := snapshotTargetFits(gvisor, mover, Member{NodeID: "b"}); !strings.Contains(why, "gVisor") {
		t.Fatalf("a target without the switch: %q", why)
	}
	if why := snapshotTargetFits(gvisor, mover, mover); why != "" {
		t.Fatalf("a target that restores them refused: %q", why)
	}
	// M1 PR 13: a split worker moves gVisor sandboxes too, and only to a
	// worker of its own privilege mode (runsc restores a checkpoint only
	// under the bind options it was saved with). Firecracker is not bound.
	split := Member{NodeID: "c", Capacity: capacity.Snapshot{Labels: map[string]string{CheckpointMovesLabel: CheckpointMovesSplit}}}
	if !placementWantsSnapshotMove(gvisor, split) {
		t.Fatal("a split worker's gVisor sandbox does not move with its memory")
	}
	for _, tc := range []struct {
		name           string
		source, target Member
		want           string
	}{
		{"split to split", split, split, ""},
		{"single to split", mover, split, "restores gVisor checkpoints in privilege mode split, the source saves them in single"},
		{"split to single", split, mover, "privilege mode single, the source saves them in split"},
		{"split to a worker with the switch off", split, plain, "does not restore gVisor checkpoints"},
		{"a target whose label value no build sets", mover, Member{NodeID: "d", Capacity: capacity.Snapshot{Labels: map[string]string{CheckpointMovesLabel: "yes"}}},
			"does not restore"},
	} {
		why := snapshotTargetFits(gvisor, tc.source, tc.target)
		if (tc.want == "") != (why == "") || !strings.Contains(why, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, why, tc.want)
		}
	}
	if why := snapshotTargetFits(fc(nil), split, mover); why != "" {
		t.Fatalf("a Firecracker move bound by the privilege mode: %q", why)
	}
}

// A Nitro sandbox moves by its disk only with a server's confidential
// record and an AWS role (a KMS create), and only to a worker that runs
// confidential guests, of the source's build. A worker without a heartbeat
// counts as one like the source. The pass keeps its answer apart from a
// plain sandbox of the same runtime.
func TestConfidentialDiskMoveSelection(t *testing.T) {
	kms := func(edit func(*Placement)) Placement {
		p := Placement{SandboxID: "sb", Confidential: true, ConfidentialImage: "img", Spec: &models.CreateSandboxRequest{Runtime: models.RuntimeFirecrackerNitro,
			Identity: &models.IdentityRequest{RoleTag: "deploy", AWSRoleARN: "arn:aws:iam::111122223333:role/r"}}}
		if edit != nil {
			edit(&p)
		}
		return p
	}
	src := Member{NodeID: "src"}
	for _, tc := range []struct {
		name string
		p    Placement
		want bool
	}{
		{"a KMS sandbox with the record", kms(nil), true},
		{"no record (a create before the version, or before servers signed)", kms(func(p *Placement) { p.Confidential = false }), false},
		{"no AWS role (a confidential node without KMS)", kms(func(p *Placement) { p.Spec.Identity = nil }), false},
		{"an empty role", kms(func(p *Placement) { p.Spec.Identity.AWSRoleARN = " " }), false},
		{"the recreate policy decides first", kms(func(p *Placement) { p.Spec.Failover = &models.Failover{Policy: models.FailoverPolicyRecreate} }), false},
		{"mounts", kms(func(p *Placement) { p.Spec.Mounts = []models.MountSpec{{Type: "s3"}} }), false},
	} {
		if got := placementWantsSnapshotMove(tc.p, src); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}

	confidential := capacity.Snapshot{HostCPUCores: 8, HostMemoryTotalMB: 16384, CPUBudget: 8, MemoryBudgetMB: 16384, CanAdmit: true, ConfidentialGuests: true,
		ConfidentialKMS: testKMSA}
	plain := confidential
	plain.ConfidentialGuests, plain.ConfidentialKMS = false, ""
	worker := func(id string, snap capacity.Snapshot) Member {
		return Member{NodeID: id, Alive: true, Role: config.NodeRoleWorker, Capacity: snap, Arch: "amd64", Version: "v1"}
	}
	source := worker("src", confidential)
	if why := snapshotTargetFits(kms(nil), source, worker("b", plain)); !strings.Contains(why, "runs no confidential guests") {
		t.Fatalf("a plain target: %q", why)
	}
	if why := snapshotTargetFits(kms(nil), source, worker("b", confidential)); why != "" {
		t.Fatalf("a confidential target refused: %q", why)
	}
	other := worker("b", confidential)
	other.Version = "v2"
	if why := snapshotTargetFits(kms(nil), source, other); !strings.Contains(why, "runs v2") {
		t.Fatalf("a confidential target of another build: %q", why)
	}
	stale := Member{NodeID: "b", Alive: true, Role: config.NodeRoleWorker, CapacityStale: true, Arch: "amd64", Version: "v1"}
	for _, tc := range []struct {
		name    string
		members []Member
		want    string
	}{
		{"a confidential worker", []Member{source, worker("b", plain), worker("c", confidential)}, ""},
		{"only plain workers", []Member{source, worker("b", plain)}, "no other worker can restore its disk (target b runs no confidential guests)"},
		{"no heartbeat yet: like the source", []Member{source, stale}, ""},
	} {
		r := &snapshotRestorers{source: source, members: tc.members, loaded: true}
		got := r.refusal(kms(nil))
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
		// A plain sandbox of the same runtime gets its own answer in the
		// same pass (a Nitro one without a record never asks, but a
		// KVM-runtime one on such a fleet would).
		plainP := kms(func(p *Placement) { p.Confidential = false })
		if again := r.refusal(plainP); tc.want != "" && again != "" {
			t.Errorf("%s: the plain sandbox got the confidential answer %q", tc.name, again)
		}
	}
}

// Two KMS fingerprints: one key, and another key of the same issuer.
var (
	testKMSA = capacity.ConfidentialKMSFingerprint("arn:aws:kms:us-east-1:111122223333:key/a", "https://issuer.example.com")
	testKMSB = capacity.ConfidentialKMSFingerprint("arn:aws:kms:us-east-1:111122223333:key/b", "https://issuer.example.com")
)

// A KMS sandbox's disk moves only between nodes of one KMS fingerprint, and
// a node that reports none (an older build, or no KMS key) never matches,
// the source included. Whether the check applies is the sandbox's own: a
// plain sandbox, a gVisor one, or a confidential one with no AWS role
// moves as before, whatever fingerprints the nodes report.
func TestSnapshotTargetFitsKMSFingerprint(t *testing.T) {
	otherIssuer := capacity.ConfidentialKMSFingerprint("arn:aws:kms:us-east-1:111122223333:key/a", "https://other.example.com")
	node := func(id, kms string, guests bool) Member {
		snap := capacity.Snapshot{HostCPUCores: 8, HostMemoryTotalMB: 16384, ConfidentialGuests: guests, ConfidentialKMS: kms,
			Labels: map[string]string{CheckpointMovesLabel: CheckpointMovesSingle}}
		return Member{NodeID: id, Alive: true, Role: config.NodeRoleWorker, Capacity: snap, Arch: "amd64", Version: "v1"}
	}
	kms := Placement{SandboxID: "sb", Confidential: true, Spec: &models.CreateSandboxRequest{Runtime: models.RuntimeFirecrackerNitro,
		Identity: &models.IdentityRequest{RoleTag: "deploy", AWSRoleARN: "arn:aws:iam::111122223333:role/r"}}}
	direct := Placement{SandboxID: "sb", Confidential: true, Spec: &models.CreateSandboxRequest{Runtime: models.RuntimeFirecrackerNitro}}
	plain := Placement{SandboxID: "sb", Spec: &models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker}}
	gvisor := Placement{SandboxID: "sb", Spec: &models.CreateSandboxRequest{Runtime: models.RuntimeGvisor}}
	for _, tc := range []struct {
		name           string
		p              Placement
		source, target Member
		want           string // "" when it fits; else a part of why not
	}{
		{"KMS: the same key and issuer", kms, node("src", testKMSA, true), node("b", testKMSA, true), ""},
		{"KMS: another key", kms, node("src", testKMSA, true), node("b", testKMSB, true), "target b uses another KMS key or issuer than the source"},
		{"KMS: another issuer", kms, node("src", testKMSA, true), node("b", otherIssuer, true), "target b uses another KMS key or issuer than the source"},
		{"KMS: a target that reports none (an older build, or no KMS key)", kms, node("src", testKMSA, true), node("b", "", true), "target b reports no KMS key fingerprint"},
		{"KMS: a source that reports none", kms, node("src", "", true), node("b", testKMSA, true), "the source src reports no KMS key fingerprint"},
		{"KMS: neither reports one", kms, node("src", "", true), node("b", "", true), "the source src reports no KMS key fingerprint"},
		{"KMS: a target with no confidential guests", kms, node("src", testKMSA, true), node("b", testKMSA, false), "target b runs no confidential guests"},
		{"plain: neither reports one", plain, node("src", "", false), node("b", "", false), ""},
		{"plain: from a KMS node to a node with none", plain, node("src", testKMSA, true), node("b", "", false), ""},
		{"plain: from a node with none to a KMS node", plain, node("src", "", false), node("b", testKMSA, true), ""},
		{"plain: two other keys", plain, node("src", testKMSA, true), node("b", testKMSB, true), ""},
		{"gVisor: from a KMS node to a node with none", gvisor, node("src", testKMSA, true), node("b", "", false), ""},
		{"gVisor: two other keys", gvisor, node("src", testKMSA, true), node("b", testKMSB, true), ""},
		{"confidential, no AWS role: neither reports one", direct, node("src", "", true), node("b", "", true), ""},
		{"confidential, no AWS role: one reports none", direct, node("src", testKMSA, true), node("b", "", true), ""},
		{"confidential, no AWS role: two other keys", direct, node("src", testKMSA, true), node("b", testKMSB, true), ""},
	} {
		why := snapshotTargetFits(tc.p, tc.source, tc.target)
		if (tc.want == "") != (why == "") || !strings.Contains(why, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, why, tc.want)
		}
	}
}

// A pass judges a KMS sandbox by the fingerprints too: no other worker of
// the source's key means it stays, a worker with no heartbeat yet counts
// as one with the source's key, and a source with none moves no KMS
// sandbox. In the same pass a confidential sandbox with no AWS role, and a
// plain one, get their own answers.
func TestSnapshotRestorersKMS(t *testing.T) {
	node := func(id, kms string) Member {
		snap := capacity.Snapshot{HostCPUCores: 8, HostMemoryTotalMB: 16384, ConfidentialGuests: true, ConfidentialKMS: kms}
		return Member{NodeID: id, Alive: true, Role: config.NodeRoleWorker, Capacity: snap, Arch: "amd64", Version: "v1"}
	}
	kms := Placement{SandboxID: "sb", Confidential: true, Spec: &models.CreateSandboxRequest{Runtime: models.RuntimeFirecrackerNitro,
		Identity: &models.IdentityRequest{RoleTag: "deploy", AWSRoleARN: "arn:aws:iam::111122223333:role/r"}}}
	direct := Placement{SandboxID: "sb", Confidential: true, Spec: &models.CreateSandboxRequest{Runtime: models.RuntimeFirecrackerNitro}}
	plain := Placement{SandboxID: "sb", Spec: &models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker}}
	stale := Member{NodeID: "s", Alive: true, Role: config.NodeRoleWorker, CapacityStale: true, Arch: "amd64", Version: "v1"}
	for _, tc := range []struct {
		name    string
		source  Member
		members []Member
		want    string
	}{
		{"a worker with the source's key", node("src", testKMSA), []Member{node("b", testKMSB), node("c", testKMSA)}, ""},
		{"only another key", node("src", testKMSA), []Member{node("b", testKMSB)},
			"no other worker can restore its disk (target b uses another KMS key or issuer than the source)"},
		{"only an older build", node("src", testKMSA), []Member{node("b", "")}, "no other worker can restore its disk (target b reports no KMS key fingerprint"},
		{"no heartbeat yet: like the source", node("src", testKMSA), []Member{node("b", testKMSB), stale}, ""},
		{"a source with none", node("src", ""), []Member{node("c", testKMSA), stale}, "the source src reports no KMS key fingerprint"},
	} {
		r := &snapshotRestorers{source: tc.source, members: append([]Member{tc.source}, tc.members...), loaded: true}
		got := r.refusal(kms)
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
		for _, other := range []Placement{direct, plain} {
			if again := r.refusal(other); again != "" {
				t.Errorf("%s: a %s sandbox without a KMS release is refused: %q", tc.name, other.Spec.Runtime, again)
			}
		}
	}
}

// A confidential Nitro sandbox whose disk key KMS wraps moves by its disk
// (D19), in the order a snapshot move takes: release on the source naming
// the target, import on the target, the swap, the start on the target.
// Only to a worker that runs confidential guests; the placement keeps the
// server's confidential record across the swap. A Nitro sandbox with no
// AWS role (direct mode) stays, as before.
func TestEvacuateNodeMovesAConfidentialSandboxByItsDisk(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newTestClusterWithCfg(t, "ldr-disk", true, nil, func(cfg *config.Config) { cfg.NodeRole = config.NodeRoleMixed })
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	source, target := &fakeSnapshotMoves{}, &fakeSnapshotMoves{}
	c.AttachMoveHandler(source)
	c.moves.mu.Lock()
	c.moves.peers = map[string]MoveHandler{"wkr-b": target}
	c.moves.mu.Unlock()
	room := capacity.Snapshot{HostCPUCores: 8, HostMemoryTotalMB: 16384, CPUBudget: 8, MemoryBudgetMB: 16384, CanAdmit: true,
		SupportedRuntimes: []string{models.RuntimeFirecrackerNitro}, ConfidentialKMS: testKMSA}
	self, _ := c.gossip.lookupMember(c.nodeID)
	self.Role = config.NodeRoleMixed
	self.Capacity = room
	self.Capacity.ConfidentialGuests, self.Capacity.ConfidentialProfile = true, "sealed"
	worker := Member{NodeID: "wkr-b", Alive: true, Role: config.NodeRoleWorker, APIURL: "http://wkr-b", Capacity: room, Arch: self.Arch, Version: self.Version}
	seedGossipView(t, c, []Member{self, worker})

	c.fsm.activeFV.Store(confidentialRecordFSMOpsVersion)
	const image = "registry.example/app@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	spec := models.CreateSandboxRequest{Image: image, CPU: 1, MemoryMB: 128, Runtime: models.RuntimeFirecrackerNitro,
		Identity: &models.IdentityRequest{RoleTag: "deploy", AWSRoleARN: "arn:aws:iam::111122223333:role/r"}, Confidential: &models.ConfidentialRequest{}}
	for _, cmd := range []command{
		{Op: opReserve, SandboxID: "sb-conf", OwnerNodeID: c.nodeID, OwnerAPIURL: "http://" + c.nodeID, IncarnationID: "inc-sb-conf", Spec: &spec,
			ExpiresUnix: time.Now().Add(time.Hour).Unix(), Confidential: true, ConfidentialImage: image},
		{Op: opPlace, SandboxID: "sb-conf", OwnerNodeID: c.nodeID, OwnerAPIURL: "http://" + c.nodeID, ExpectedIncarnationID: "inc-sb-conf"},
		{Op: opPlace, SandboxID: "sb-direct", OwnerNodeID: c.nodeID, OwnerAPIURL: "http://" + c.nodeID, IncarnationID: "inc-sb-direct",
			Spec: &models.CreateSandboxRequest{Image: image, CPU: 1, MemoryMB: 128, Runtime: models.RuntimeFirecrackerNitro}},
	} {
		raw, err := encodeCommand(cmd)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.raft.raft.Apply(raw, 2*time.Second).Error(); err != nil {
			t.Fatal(err)
		}
	}
	if p, _ := c.fsm.get("sb-conf"); !p.Confidential {
		t.Fatal("the test's placement has no record")
	}
	applyDrain(t, c, c.nodeID)

	// No worker runs confidential guests: nothing moves, and the pass says
	// why, before anything stops.
	res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Moved) != 0 || !strings.Contains(res.Failed["sb-conf"], "runs no confidential guests") || len(source.calls) != 0 {
		t.Fatalf("pass with no confidential worker = %+v, source calls %v", res, source.calls)
	}

	worker.Capacity.ConfidentialGuests, worker.Capacity.ConfidentialProfile = true, "sealed"
	seedGossipView(t, c, []Member{self, worker})
	res, err = c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(res.Moved, ",") != "sb-conf" || res.Remaining != 1 || res.RemainingMovable != 0 {
		t.Fatalf("pass = %+v", res)
	}
	if owner, err := c.OwnerOf("sb-conf"); err != nil || owner.NodeID != "wkr-b" {
		t.Fatalf("sb-conf owner = %+v %v", owner, err)
	}
	if p, _ := c.fsm.get("sb-conf"); !p.Confidential || p.ConfidentialImage != image || p.IncarnationID != "inc-sb-conf" {
		t.Fatalf("after the swap: record %v %q, lifetime %q", p.Confidential, p.ConfidentialImage, p.IncarnationID)
	}
	if got := strings.Join(source.calls, "; "); got != "release sb-conf for wkr-b" {
		t.Fatalf("source calls: %s", got)
	}
	if got := strings.Join(target.calls, "; "); got != "import sb-conf from "+c.nodeID+"; start sb-conf from "+image {
		t.Fatalf("target calls: %s", got)
	}
}

// kmsMoveFleet is a leader that is also the source, draining, with a KMS
// sandbox (sb-conf) and a plain Firecracker one (sb-plain), and one worker
// that runs confidential guests and Firecracker. setWorker reports the
// worker's KMS fingerprint, as its next heartbeat would; the source's is
// testKMSA.
func kmsMoveFleet(t *testing.T, name string) (c *Cluster, source *fakeSnapshotMoves, setWorker func(kms string), cleanup func()) {
	t.Helper()
	c, cleanup = newTestClusterWithCfg(t, name, true, nil, func(cfg *config.Config) { cfg.NodeRole = config.NodeRoleMixed })
	waitForLeader(t, c, 10*time.Second)
	source = &fakeSnapshotMoves{}
	c.AttachMoveHandler(source)
	c.moves.mu.Lock()
	c.moves.peers = map[string]MoveHandler{"wkr-b": &fakeSnapshotMoves{}}
	c.moves.mu.Unlock()
	room := capacity.Snapshot{HostCPUCores: 8, HostMemoryTotalMB: 16384, CPUBudget: 8, MemoryBudgetMB: 16384, CanAdmit: true,
		SupportedRuntimes: []string{models.RuntimeFirecracker, models.RuntimeFirecrackerNitro}, ConfidentialGuests: true, ConfidentialProfile: "sealed"}
	self, _ := c.gossip.lookupMember(c.nodeID)
	self.Role = config.NodeRoleMixed
	self.Capacity = room
	self.Capacity.ConfidentialKMS = testKMSA
	setWorker = func(kms string) {
		worker := Member{NodeID: "wkr-b", Alive: true, Role: config.NodeRoleWorker, APIURL: "http://wkr-b", Capacity: room, Arch: self.Arch, Version: self.Version}
		worker.Capacity.ConfidentialKMS = kms
		seedGossipView(t, c, []Member{self, worker})
	}

	c.fsm.activeFV.Store(confidentialRecordFSMOpsVersion)
	const image = "registry.example/app@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	spec := models.CreateSandboxRequest{Image: image, CPU: 1, MemoryMB: 128, Runtime: models.RuntimeFirecrackerNitro,
		Identity: &models.IdentityRequest{RoleTag: "deploy", AWSRoleARN: "arn:aws:iam::111122223333:role/r"}, Confidential: &models.ConfidentialRequest{}}
	for _, cmd := range []command{
		{Op: opReserve, SandboxID: "sb-conf", OwnerNodeID: c.nodeID, OwnerAPIURL: "http://" + c.nodeID, IncarnationID: "inc-sb-conf", Spec: &spec,
			ExpiresUnix: time.Now().Add(time.Hour).Unix(), Confidential: true, ConfidentialImage: image},
		{Op: opPlace, SandboxID: "sb-conf", OwnerNodeID: c.nodeID, OwnerAPIURL: "http://" + c.nodeID, ExpectedIncarnationID: "inc-sb-conf"},
		{Op: opPlace, SandboxID: "sb-plain", OwnerNodeID: c.nodeID, OwnerAPIURL: "http://" + c.nodeID, IncarnationID: "inc-sb-plain",
			Spec: &models.CreateSandboxRequest{Image: image, CPU: 1, MemoryMB: 128, Runtime: models.RuntimeFirecracker}},
	} {
		raw, err := encodeCommand(cmd)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.raft.raft.Apply(raw, 2*time.Second).Error(); err != nil {
			t.Fatal(err)
		}
	}
	applyDrain(t, c, c.nodeID)
	return c, source, setWorker, cleanup
}

// withKeyedDockerWorker reports wkr-b's KMS fingerprint (setWorker of
// kmsMoveFleet), beside wkr-c with the source's key but Docker only: the
// restorers count wkr-c for a KMS sandbox, so it is movable, but wkr-c
// cannot take it.
func withKeyedDockerWorker(t *testing.T, c *Cluster, setWorker func(kms string), kms string) {
	t.Helper()
	setWorker(kms)
	self, _ := c.gossip.lookupMember(c.nodeID)
	b, _ := c.gossip.lookupMember("wkr-b")
	wc := b
	wc.NodeID, wc.APIURL = "wkr-c", "http://wkr-c"
	wc.Capacity.SupportedRuntimes = []string{models.RuntimeDocker}
	wc.Capacity.ConfidentialKMS = testKMSA
	seedGossipView(t, c, []Member{self, b, wc})
}

// A KMS sandbox never goes toward a worker whose start would refuse its
// disk key: with only a worker of another key, or one that reports none
// (an older build), the pass releases nothing for it, so it keeps
// running, and says why. It stays counted (Remaining), so the
// decommission does not end, and each pass checks again: once a worker of
// the source's key is there, it moves. A plain sandbox moves to the same
// worker all along.
func TestEvacuateNodeNeverReleasesAKMSSandboxTowardAnotherKey(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, source, setWorker, cleanup := kmsMoveFleet(t, "ldr-kms")
	defer cleanup()
	for i, tc := range []struct{ name, kms, want string }{
		{"another key", testKMSB, "target wkr-b uses another KMS key or issuer than the source"},
		{"an older build", "", "target wkr-b reports no KMS key fingerprint"},
	} {
		setWorker(tc.kms)
		res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
		if err != nil {
			t.Fatal(err)
		}
		why := res.Failed["sb-conf"]
		if !strings.HasPrefix(why, "not moved: no other worker can restore its disk (") || !strings.Contains(why, tc.want) {
			t.Fatalf("%s: why = %q", tc.name, why)
		}
		if res.Remaining != 1 || res.RemainingMovable != 0 || res.Done || res.Stopped != 0 {
			t.Fatalf("%s: pass = %+v", tc.name, res)
		}
		if moved := strings.Join(res.Moved, ","); (i == 0) != (moved == "sb-plain") {
			t.Fatalf("%s: moved %q", tc.name, moved)
		}
		if got := strings.Join(source.calls, "; "); got != "release sb-plain for wkr-b" || len(source.stopped) != 0 {
			t.Fatalf("%s: source calls %q, stopped %v", tc.name, got, source.stopped)
		}
	}

	setWorker(testKMSA)
	res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(res.Moved, ",") != "sb-conf" || !res.Done {
		t.Fatalf("pass with the source's key = %+v", res)
	}
	if got := strings.Join(source.calls, "; "); got != "release sb-plain for wkr-b; release sb-conf for wkr-b" {
		t.Fatalf("source calls: %s", got)
	}
}

// At the deadline a KMS sandbox no worker can take is stopped with the
// rest, as any sandbox that cannot move is, and still never released.
func TestEvacuateNodeStopsAKMSSandboxWithNoTargetAtTheDeadline(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, source, setWorker, cleanup := kmsMoveFleet(t, "ldr-kms-deadline")
	defer cleanup()
	setWorker(testKMSB)
	res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{StopRemaining: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(res.Moved, ",") != "sb-plain" || !strings.Contains(res.Failed["sb-conf"], "uses another KMS key or issuer") ||
		res.Stopped != 1 || res.Remaining != 1 || res.RemainingMovable != 0 {
		t.Fatalf("deadline pass = %+v", res)
	}
	if got := strings.Join(source.calls, "; "); got != "release sb-plain for wkr-b" || strings.Join(source.stopped, ",") != "sb-conf" {
		t.Fatalf("source calls %q, stopped %v", got, source.stopped)
	}
}

// A worker has the source's KMS key (wkr-c), so the restorer says a KMS
// sandbox can move, but wkr-c cannot take it now (it runs no Firecracker
// on Nitro), and the only worker that can, wkr-b, has another key. The
// pass never releases the sandbox toward wkr-b: the target pick and the
// recheck both refuse it, and the second pick, which only says why, never
// becomes a target. The pass says the sandbox is not moved, and why. It
// stays counted as movable, so each pass looks again, and at the deadline
// it stops with the rest. Where wkr-b reports no fingerprint (an older
// build), its key is unknown, not another: the try fails as any other
// does. A plain sandbox moves to wkr-b all along.
func TestEvacuateNodeNeverReleasesAKMSSandboxTowardTheOnlyWorkerWithRoom(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, source, setWorker, cleanup := kmsMoveFleet(t, "ldr-kms-room")
	defer cleanup()
	keyed := &fakeSnapshotMoves{}
	c.moves.mu.Lock()
	c.moves.peers["wkr-c"] = keyed
	other := c.moves.peers["wkr-b"].(*fakeSnapshotMoves)
	c.moves.mu.Unlock()
	setWorkers := func(kms string) { withKeyedDockerWorker(t, c, setWorker, kms) }
	const otherKeys = "only workers with another KMS key or issuer than the source can take it now"
	counter := func(key string) int64 {
		if v, ok := decommissionMoves.Get(key).(*expvar.Int); ok {
			return v.Value()
		}
		return 0
	}
	for _, tc := range []struct {
		name, kms string
		deadline  bool
		want      string
		moved     string
		// noticed: the KMS sandbox's owner is told only at the deadline,
		// with the rest, as for any sandbox that may still move.
		noticed int
		// What the pass adds to the metric for it. A sandbox waiting for
		// a worker with its key is not_moved, never failed, so
		// AerolVMDecommissionMovesFailing does not fire for it.
		failed, notMoved, givenUp int64
	}{
		{"another key", testKMSB, false, "not moved: " + otherKeys, "sb-plain", 0, 0, 1, 0},
		{"another key, the next pass", testKMSB, false, "not moved: " + otherKeys, "", 0, 0, 1, 0},
		// No worker can take it, and none reports another key (wkr-b
		// reports none): no target, said as not moved, counted as failed.
		{"an older build", "", false, "not moved: no worker can take it now", "", 0, 1, 0, 0},
		{"another key, at the deadline", testKMSB, true, "not moved: its move past the deadline failed: " + otherKeys, "", 1, 1, 0, 1},
	} {
		setWorkers(tc.kms)
		before := map[string]int64{"failed": counter("failed"), "not_moved": counter("not_moved"), "given_up": counter("given_up")}
		res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{StopRemaining: tc.deadline})
		if err != nil {
			t.Fatal(err)
		}
		if res.Noticed != tc.noticed {
			t.Fatalf("%s: noticed %d, want %d", tc.name, res.Noticed, tc.noticed)
		}
		for key, want := range map[string]int64{"failed": tc.failed, "not_moved": tc.notMoved, "given_up": tc.givenUp} {
			if got := counter(key) - before[key]; got != want {
				t.Fatalf("%s: %s counted %d, want %d", tc.name, key, got, want)
			}
		}
		if got := strings.Join(source.calls, "; "); got != "release sb-plain for wkr-b" {
			t.Fatalf("%s: source calls %q", tc.name, got)
		}
		for _, w := range []*fakeSnapshotMoves{other, keyed} {
			if got := strings.Join(w.calls, "; "); strings.Contains(got, "sb-conf") {
				t.Fatalf("%s: a worker was asked about sb-conf: %q", tc.name, got)
			}
		}
		if got := res.Failed["sb-conf"]; got != tc.want {
			t.Fatalf("%s: why = %q, want %q", tc.name, got, tc.want)
		}
		if moved := strings.Join(res.Moved, ","); moved != tc.moved {
			t.Fatalf("%s: moved %q", tc.name, moved)
		}
		if tc.deadline {
			if res.Stopped != 1 || res.Remaining != 1 || res.RemainingMovable != 0 || strings.Join(source.stopped, ",") != "sb-conf" {
				t.Fatalf("%s: pass = %+v, stopped %v", tc.name, res, source.stopped)
			}
		} else if res.Remaining != 0 || res.RemainingMovable != 1 || res.Done || res.Stopped != 0 || len(source.stopped) != 0 {
			t.Fatalf("%s: pass = %+v, stopped %v", tc.name, res, source.stopped)
		}
	}
}

// Whether any other worker can restore a snapshot taken on the source:
// only workers that could be a move's target count (alive, may own
// sandboxes, not drained, not deleted), and one whose labels are not known
// yet counts as one that may, never as one that cannot.
func TestSnapshotRestorers(t *testing.T) {
	label := func(mode string) capacity.Snapshot {
		snap := capacity.Snapshot{HostCPUCores: 8, HostMemoryTotalMB: 16384, CPUBudget: 8, MemoryBudgetMB: 16384, CanAdmit: true}
		if mode != "" {
			snap.Labels = map[string]string{CheckpointMovesLabel: mode}
		}
		return snap
	}
	worker := func(id, mode string) Member {
		return Member{NodeID: id, Alive: true, Role: config.NodeRoleWorker, Capacity: label(mode), Arch: "amd64", Version: "v1"}
	}
	single := Member{NodeID: "src", Alive: true, Role: config.NodeRoleWorker, Capacity: label(CheckpointMovesSingle), Arch: "amd64", Version: "v1"}
	gvisor := Placement{SandboxID: "sb", Spec: &models.CreateSandboxRequest{Runtime: models.RuntimeGvisor}}
	firecracker := Placement{SandboxID: "sb", Spec: &models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker}}
	for _, tc := range []struct {
		name    string
		p       Placement
		members []Member
		drained map[string]bool
		denied  map[string]bool
		want    string // "" when one can; else a part of why none can
	}{
		{"a worker of the source's mode", gvisor, []Member{single, worker("b", CheckpointMovesSplit), worker("c", CheckpointMovesSingle)}, nil, nil, ""},
		{"every other worker split (m1d-2 switch3)", gvisor, []Member{single, worker("b", CheckpointMovesSplit), worker("c", CheckpointMovesSplit)}, nil, nil,
			"no other worker can restore its memory (target b restores gVisor checkpoints in privilege mode split, the source saves them in single)"},
		{"no other worker at all", gvisor, []Member{single}, nil, nil, "no other worker can take it"},
		{"the only one of its mode is drained", gvisor, []Member{single, worker("b", CheckpointMovesSingle)}, map[string]bool{"b": true}, nil, "no other worker can take it"},
		{"the only one of its mode was deleted", gvisor, []Member{single, worker("b", CheckpointMovesSingle)}, nil, map[string]bool{"b": true}, "no other worker can take it"},
		{"the only one of its mode is dead", gvisor, []Member{single, func() Member { m := worker("b", CheckpointMovesSingle); m.Alive = false; return m }()}, nil, nil, "no other worker can take it"},
		{"the only one of its mode owns no sandboxes", gvisor, []Member{single, func() Member { m := worker("b", CheckpointMovesSingle); m.Role = config.NodeRoleServer; return m }()}, nil, nil, "no other worker can take it"},
		{"no heartbeat yet: it may", gvisor, []Member{single, {NodeID: "b", Alive: true, Role: config.NodeRoleWorker, CapacityStale: true, Arch: "amd64", Version: "v1"}}, nil, nil, ""},
		{"no heartbeat, but another build", gvisor, []Member{single, {NodeID: "b", Alive: true, Role: config.NodeRoleWorker, CapacityStale: true, Arch: "amd64", Version: "v2"}}, nil, nil, "runs v2"},
		{"Firecracker: a worker of the same build", firecracker, []Member{single, worker("b", "")}, nil, nil, ""},
		{"Firecracker: every other worker on another build", firecracker, []Member{single, func() Member { m := worker("b", ""); m.Version = "v2"; return m }()}, nil, nil, "runs v2, the source v1"},
		{"no spec", Placement{SandboxID: "sb"}, []Member{single}, nil, nil, ""},
	} {
		r := &snapshotRestorers{source: single, drained: tc.drained, members: tc.members, denied: tc.denied, loaded: true}
		got := r.refusal(tc.p)
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
		// Kept per runtime for the pass: the fleet is read once.
		r.members = nil
		if again := r.refusal(tc.p); again != got {
			t.Errorf("%s: asked again %q, first %q", tc.name, again, got)
		}
	}
}

// The snapshot actions reach a handler that has the snapshot half, and are
// refused by one that has not.
func TestRunSnapshotMoveAction(t *testing.T) {
	ctx := context.Background()
	h := &fakeSnapshotMoves{}
	for _, a := range []MoveAction{
		{Action: "release-snapshot", IDs: []string{"sb"}, Target: "b"},
		{Action: "import", IDs: []string{"sb"}, Source: "a"},
		{Action: "drop", IDs: []string{"sb"}},
		{Action: "start-moved", IDs: []string{"sb"}, Recreate: &MoveRecreate{Spec: models.CreateSandboxRequest{Image: "alpine"}}},
	} {
		if _, err := RunMoveAction(ctx, h, a); err != nil {
			t.Fatalf("%s: %v", a.Action, err)
		}
	}
	if got := strings.Join(h.calls, "; "); got != "release sb for b; import sb from a; drop sb; start sb from alpine" {
		t.Fatalf("calls: %s", got)
	}
	// A drop and a start pass on the lifetime the leader named; one from an
	// older leader names none.
	named := map[string]string{"sb": "inc-7"}
	for _, a := range []MoveAction{
		{Action: "drop", IDs: []string{"sb"}, Incarnations: named},
		{Action: "start-moved", IDs: []string{"sb"}, Incarnations: named},
	} {
		if _, err := RunMoveAction(ctx, h, a); err != nil {
			t.Fatalf("%s: %v", a.Action, err)
		}
	}
	if d, s := strings.Join(h.dropLifetimes, ","), strings.Join(h.startLifetimes, ","); d != ",inc-7" || s != ",inc-7" {
		t.Fatalf("lifetimes passed on: drops %q, starts %q", d, s)
	}
	for _, a := range []MoveAction{
		{Action: "release-snapshot", IDs: []string{"sb"}},
		{Action: "import", IDs: []string{"sb"}},
		{Action: "drop", IDs: []string{"a", "b"}},
	} {
		if _, err := RunMoveAction(ctx, h, a); err == nil {
			t.Fatalf("%+v was accepted", a)
		}
	}
	if _, err := RunMoveAction(ctx, &fakeMoves{}, MoveAction{Action: "import", IDs: []string{"sb"}, Source: "a"}); err == nil {
		t.Fatal("a handler without the snapshot half took an import")
	}
	// A resume reaches a handler with the resume half, with the lifetime
	// named; one without it refuses, as an older build does.
	if _, err := RunMoveAction(ctx, h, MoveAction{Action: "resume", IDs: []string{"sb"}}); err == nil || !strings.Contains(err.Error(), "cannot resume") {
		t.Fatalf("a resume on a handler without the resume half = %v", err)
	}
	r := &resumingMoves{fakeSnapshotMoves: &fakeSnapshotMoves{}, answer: MoveRunning}
	if _, err := RunMoveAction(ctx, r, MoveAction{Action: "release-snapshot", IDs: []string{"sb"}, Target: "b", MoveToken: " tok-7 "}); err != nil || r.token != "tok-7" {
		t.Fatalf("release = %v, token passed on %q", err, r.token)
	}
	out, err := RunMoveAction(ctx, r, MoveAction{Action: "resume", IDs: []string{"sb"}, Incarnations: map[string]string{"sb": "inc-7"}, MoveToken: "tok-7"})
	if err != nil || out.Results["sb"] != MoveRunning || strings.Join(r.resumes, ",") != "inc-7" || strings.Join(r.tokens, ",") != "tok-7" {
		t.Fatalf("resume = %+v %v, lifetimes %v, tokens %v", out, err, r.resumes, r.tokens)
	}
	// An id that is not a sandbox id never reaches the handler: it would
	// become a host path there.
	before := len(h.calls)
	for _, bad := range []string{"../sb", "sb/../../etc", "a/b", "sb.1", strings.Repeat("a", 129)} {
		for _, a := range []MoveAction{
			{Action: "release-snapshot", IDs: []string{bad}, Target: "b"},
			{Action: "import", IDs: []string{bad}, Source: "a"},
			{Action: "drop", IDs: []string{bad}},
			{Action: "start-moved", IDs: []string{bad}, Recreate: &MoveRecreate{Spec: models.CreateSandboxRequest{Image: "alpine"}}},
			{Action: "resume", IDs: []string{bad}},
		} {
			if _, err := RunMoveAction(ctx, h, a); err == nil || !strings.Contains(err.Error(), a.Action) {
				t.Fatalf("%s of %q = %v, want an error naming the action", a.Action, bad, err)
			}
		}
	}
	if len(h.calls) != before {
		t.Fatalf("a malformed id reached the handler: %v", h.calls[before:])
	}
	h.importErr = errors.New("no room")
	if out, err := RunMoveAction(ctx, h, MoveAction{Action: "import", IDs: []string{"sb"}, Source: "a"}); err != nil || out.Error != "no room" {
		t.Fatalf("a failed import = %+v %v", out, err)
	}
}

// bundlePeer is a worker's view for FetchMoveBundle: the source is srv,
// reached with client.
type bundlePeer struct {
	*Noop
	srv    *httptest.Server
	client *http.Client
}

func (b *bundlePeer) LookupMember(id string) (Member, bool) {
	return Member{NodeID: id, Alive: true, InternalURL: b.srv.URL}, true
}

func (b *bundlePeer) PeerDialMember(Member) (*http.Client, string, error) {
	return b.client, b.srv.URL, nil
}

func (b *bundlePeer) SelfNodeID() string { return "worker-b" }

// A bundle streams for as long as the move allows, past the internal
// client's per-call timeout (F35); the move's own deadline still ends it.
func TestFetchMoveBundleOutlastsTheClientTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != MoveBundlePath("sb-1") || r.Header.Get(PeerNodeIDHeader) != "worker-b" {
			http.Error(w, "wrong request", http.StatusBadRequest)
			return
		}
		for i := 0; i < 4; i++ {
			_, _ = w.Write(bytes.Repeat([]byte{byte('a' + i)}, 1024))
			w.(http.Flusher).Flush()
			time.Sleep(60 * time.Millisecond)
		}
	}))
	defer srv.Close()
	client := srv.Client()
	client.Timeout = 100 * time.Millisecond
	peer := &bundlePeer{Noop: NewNoop("worker-b", "", ""), srv: srv, client: client}
	var got bytes.Buffer
	if err := FetchMoveBundle(context.Background(), peer, "worker-a", "sb-1", &got); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if got.Len() != 4096 {
		t.Fatalf("got %d bytes, want 4096", got.Len())
	}
	if client.Timeout != 100*time.Millisecond {
		t.Fatal("the shared client was changed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Millisecond)
	defer cancel()
	if err := FetchMoveBundle(ctx, peer, "worker-a", "sb-1", &bytes.Buffer{}); err == nil {
		t.Fatal("the move's deadline did not end the pull")
	}
}

// RecreateInputs is what the owner watcher and a gVisor move's target
// rebuild a sandbox from: its spec, its secrets handle, its ports.
func TestRecreateInputs(t *testing.T) {
	if _, _, _, ok := RecreateInputs(Placement{SandboxID: "sb"}); ok {
		t.Fatal("a placement without a spec gave inputs")
	}
	spec := models.CreateSandboxRequest{Image: "alpine", Runtime: models.RuntimeGvisor}
	p := Placement{SandboxID: "sb", Spec: &spec, IncarnationID: "inc-1", SecretRef: "ref-1", OwnerRef: "acct",
		ExposedPorts: map[int]string{8080: "http"}}
	got, sealed, ports, ok := RecreateInputs(p)
	if !ok || got.Image != "alpine" || sealed.IncarnationID != "inc-1" || sealed.Ref != "ref-1" || sealed.OwnerRef != "acct" ||
		ports[8080].Protocol != "http" {
		t.Fatalf("inputs: %+v %+v %+v %v", got, sealed, ports, ok)
	}
	got.Image = "changed"
	if p.Spec.Image != "alpine" {
		t.Fatal("the inputs share the placement's spec")
	}
}

// moveLifetime names the placement's lifetime for the target, and nothing
// for a placement from before incarnations.
func TestMoveLifetime(t *testing.T) {
	if got := moveLifetime(Placement{SandboxID: "sb", IncarnationID: " inc-1 "}); len(got) != 1 || got["sb"] != "inc-1" {
		t.Fatalf("moveLifetime = %v", got)
	}
	if got := moveLifetime(Placement{SandboxID: "sb"}); got != nil {
		t.Fatalf("moveLifetime with no incarnation = %v, want nil", got)
	}
}

// auditMoves is fakeSnapshotMoves that also says what it handed off and
// took in (MoveAuditReporter).
type auditMoves struct {
	fakeSnapshotMoves
	handed, imported *AuditHandoff
	// noWord: the source has no word on the release asked about.
	noWord      bool
	askedTarget string
}

func (a *auditMoves) HandedOffAudit(_, target, _ string) (*AuditHandoff, bool) {
	a.askedTarget = target
	return a.handed, !a.noWord
}

func (a *auditMoves) ImportedAudit(string, string) (*AuditHandoff, bool) {
	return a.imported, true
}

// The leader compares what the source handed off with what the target
// took in: equal, the move goes on and its summary lands on the placement
// after the swap; different, the import fails, the target's copy is
// dropped and the placement stays. A move that carried nothing records
// nothing.
func TestSnapshotMoveRecordsItsAuditSummary(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	for _, tc := range []struct {
		name             string
		handed, imported bool
		otherRecords     bool
		wantMoved        bool
		wantSummary      bool
	}{
		{name: "they agree", handed: true, imported: true, wantMoved: true, wantSummary: true},
		{name: "nothing carried", wantMoved: true},
		{name: "the target took in other records", handed: true, imported: true, otherRecords: true},
		{name: "the target took in nothing", handed: true},
		{name: "the target took in what the source never handed off", imported: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, cleanup := newTestClusterWithCfg(t, "ldr-maud", true, nil, func(cfg *config.Config) { cfg.NodeRole = config.NodeRoleMixed })
			defer cleanup()
			waitForLeader(t, c, 10*time.Second)
			sum := AuditHandoff{From: c.nodeID, To: "wkr-b", Handoff: handoffHash(5), Records: 4, Complete: true}
			source, target := &auditMoves{}, &auditMoves{}
			if tc.handed {
				h := sum
				source.handed = &h
			}
			if tc.imported {
				h := sum
				if tc.otherRecords {
					h.Records = 3
				}
				target.imported = &h
			}
			c.AttachMoveHandler(source)
			c.moves.mu.Lock()
			c.moves.peers = map[string]MoveHandler{"wkr-b": target}
			c.moves.mu.Unlock()
			room := capacity.Snapshot{HostCPUCores: 8, HostMemoryTotalMB: 16384, CPUBudget: 8, MemoryBudgetMB: 16384, CanAdmit: true,
				SupportedRuntimes: []string{models.RuntimeFirecracker}}
			self, _ := c.gossip.lookupMember(c.nodeID)
			self.Role = config.NodeRoleMixed
			seedGossipView(t, c, []Member{self, {NodeID: "wkr-b", Alive: true, Role: config.NodeRoleWorker, APIURL: "http://wkr-b", Capacity: room, Arch: self.Arch, Version: self.Version}})
			placeFirecracker(t, c, "sb-vm", c.nodeID, models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 128})
			applyDrain(t, c, c.nodeID)
			mismatches := moveAuditMismatchTotal.Value()
			res, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{})
			if err != nil {
				t.Fatal(err)
			}
			owner, _ := c.OwnerOf("sb-vm")
			if moved := owner.NodeID == "wkr-b"; moved != tc.wantMoved {
				t.Fatalf("moved %v, want %v: %+v", moved, tc.wantMoved, res)
			}
			p, _ := c.fsm.get("sb-vm")
			if got := len(p.AuditHandoffs) == 1 && p.AuditHandoffs[0].Handoff == sum.Handoff && p.AuditHandoffs[0].To == "wkr-b"; got != tc.wantSummary {
				t.Fatalf("summary %+v, want one: %v", p.AuditHandoffs, tc.wantSummary)
			}
			if source.askedTarget != "wkr-b" {
				t.Fatalf("the leader asked the source about the release to %q", source.askedTarget)
			}
			if !tc.wantMoved {
				if !strings.Contains(res.Failed["sb-vm"], "does not match the source's audit handoff") || moveAuditMismatchTotal.Value() != mismatches+1 {
					t.Fatalf("pass = %+v", res)
				}
				if target.countCalls("drop sb-vm") != 1 {
					t.Fatalf("target calls: %v", target.calls)
				}
			}
		})
	}
}

// The audit-handoff action answers what a worker handed off, and an import
// answers what it took in; a worker without the reporter refuses the one
// and answers the other without it, as an older build does.
func TestRunSnapshotMoveActionAuditHandoff(t *testing.T) {
	ctx := context.Background()
	sum := AuditHandoff{From: "a", To: "b", Handoff: handoffHash(1), Records: 2}
	if _, err := RunMoveAction(ctx, &fakeSnapshotMoves{}, MoveAction{Action: "audit-handoff", IDs: []string{"sb"}}); err == nil || !strings.Contains(err.Error(), "cannot report") {
		t.Fatalf("audit-handoff without the reporter = %v", err)
	}
	if out, err := RunMoveAction(ctx, &fakeSnapshotMoves{}, MoveAction{Action: "import", IDs: []string{"sb"}, Source: "a"}); err != nil || out.AuditHandoff != nil {
		t.Fatalf("an import without the reporter = %+v, %v", out, err)
	}
	r := &auditMoves{handed: &sum, imported: &sum}
	for _, action := range []string{"audit-handoff", "import"} {
		out, err := RunMoveAction(ctx, r, MoveAction{Action: action, IDs: []string{"sb"}, Source: "a"})
		if err != nil || out.AuditHandoff == nil || *out.AuditHandoff != sum {
			t.Fatalf("%s = %+v, %v", action, out, err)
		}
	}
	none := &auditMoves{}
	for _, action := range []string{"audit-handoff", "import"} {
		if out, err := RunMoveAction(ctx, none, MoveAction{Action: action, IDs: []string{"sb"}, Source: "a"}); err != nil || out.AuditHandoff != nil {
			t.Fatalf("%s with nothing to report = %+v, %v", action, out, err)
		}
	}
	// A source with no word on the release the leader names (no export to
	// that target, or a later one replaced it) says so, as an error.
	noWord := &auditMoves{noWord: true}
	if _, err := RunMoveAction(ctx, noWord, MoveAction{Action: "audit-handoff", IDs: []string{"sb"}, Target: "b"}); err == nil || !strings.Contains(err.Error(), "no word") || noWord.askedTarget != "b" {
		t.Fatalf("no word on the release = %v (asked about %q)", err, noWord.askedTarget)
	}
	none.importErr = errors.New("no room")
	if out, _ := RunMoveAction(ctx, &auditMoves{fakeSnapshotMoves: fakeSnapshotMoves{importErr: errors.New("no room")}, imported: &sum},
		MoveAction{Action: "import", IDs: []string{"sb"}, Source: "a"}); out.AuditHandoff != nil || out.Error != "no room" {
		t.Fatalf("a failed import answered a summary: %+v", out)
	}
}

// A source that cannot say what it handed off (a worker without the
// reporter) leaves nothing source-backed to record: the move goes on, as
// without summaries, and the missing summary is counted.
func TestSnapshotMoveWhoseSourceCannotSayRecordsNothing(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newTestClusterWithCfg(t, "ldr-maud2", true, nil, func(cfg *config.Config) { cfg.NodeRole = config.NodeRoleMixed })
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	imported := AuditHandoff{From: c.nodeID, To: "wkr-b", Handoff: handoffHash(6), Records: 1}
	c.AttachMoveHandler(&fakeSnapshotMoves{})
	c.moves.mu.Lock()
	c.moves.peers = map[string]MoveHandler{"wkr-b": &auditMoves{imported: &imported}}
	c.moves.mu.Unlock()
	room := capacity.Snapshot{HostCPUCores: 8, HostMemoryTotalMB: 16384, CPUBudget: 8, MemoryBudgetMB: 16384, CanAdmit: true,
		SupportedRuntimes: []string{models.RuntimeFirecracker}}
	self, _ := c.gossip.lookupMember(c.nodeID)
	self.Role = config.NodeRoleMixed
	seedGossipView(t, c, []Member{self, {NodeID: "wkr-b", Alive: true, Role: config.NodeRoleWorker, APIURL: "http://wkr-b", Capacity: room, Arch: self.Arch, Version: self.Version}})
	placeFirecracker(t, c, "sb-vm", c.nodeID, models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 128})
	applyDrain(t, c, c.nodeID)
	unrecorded := moveAuditUnrecordedTotal.Value()
	if _, err := c.EvacuateNode(context.Background(), c.nodeID, EvacuateRequest{}); err != nil {
		t.Fatal(err)
	}
	owner, _ := c.OwnerOf("sb-vm")
	p, _ := c.fsm.get("sb-vm")
	if owner.NodeID != "wkr-b" || len(p.AuditHandoffs) != 0 || moveAuditUnrecordedTotal.Value() != unrecorded+1 {
		t.Fatalf("owner %s, handoffs %+v, unrecorded +%d", owner.NodeID, p.AuditHandoffs, moveAuditUnrecordedTotal.Value()-unrecorded)
	}
}
