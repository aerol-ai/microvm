package runloop

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// setCaps changes a running tracker's caps.
func (t *execTracker) setCaps(perDevbox, node int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.perDevboxCap, t.nodeCap = perDevbox, node
}

// hourClock is a watcher clock that moves an hour at every look, so a
// watcher crosses watchErrorLifetime (24h) in about 25 reads, not a day.
func hourClock(t *testing.T) {
	t.Helper()
	var hours atomic.Int64
	base := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	was := watchNow
	watchNow = func() time.Time { return base.Add(time.Duration(hours.Add(1)) * time.Hour) }
	t.Cleanup(func() { watchNow = was })
}

// A plain execution's watcher gives up on a toolbox that fails every read
// for watchErrorLifetime while the devbox runs. It settles the execution as
// lost, with why, so a reader gets a terminal answer, and ends.
func TestWatcherGivesUpOnAToolboxThatNeverAnswers(t *testing.T) {
	hourClock(t)
	env := newTestEnv(t)
	shorten(t, &watchMinBackoff, time.Millisecond)
	shorten(t, &watchMaxBackoff, 2*time.Millisecond)
	devbox := env.mustCreate(t, "")
	ctx := context.Background()
	giveUps := watchGiveUps.Value()

	var running executionView
	expectStatus(t, env.do(t, http.MethodPost, "/"+devbox.ID+"/execute_async", `{"command":"block-forever"}`, &running, "X-Request-Id", "gives-up"), http.StatusOK)
	ref := mustRef(t, running.ExecutionID)
	key := resultKey(devbox.ID, ref.id())
	env.toolbox.failAlways("GET /process/session/"+ref.session, http.StatusInternalServerError)

	waitFor(t, "the watcher to give up", func() bool { return !watcherAlive(env.h.execs, key) })
	outcome, _, ok := env.h.ledgerOutcome(ctx, devbox.ID, ref)
	if !ok || !outcome.Lost || outcome.Reason != watchGiveUpReason(24*time.Hour) {
		t.Fatalf("the given-up row: %+v ok=%v; want lost, with %q", outcome, ok, watchGiveUpReason(24*time.Hour))
	}
	if got := watchGiveUps.Value() - giveUps; got != 1 {
		t.Fatalf("give-ups counted %d, want 1", got)
	}
	if n := env.h.execs.plainWatchers(devbox.ID); n != 0 {
		t.Fatalf("the devbox still holds %d watcher slots", n)
	}
	rr := env.do(t, http.MethodGet, "/"+devbox.ID+"/executions/"+ref.id(), nil, nil)
	expectStatus(t, rr, http.StatusNotFound)
	if !strings.Contains(rr.Body.String(), "did not answer for 24h0m0s") {
		t.Fatalf("a reader of the given-up execution got %s; want the reason", rr.Body.String())
	}
	rr = env.do(t, http.MethodPost, "/"+devbox.ID+"/execute_async", `{"command":"block-forever"}`, nil, "X-Request-Id", "gives-up")
	expectStatus(t, rr, http.StatusConflict)
	if !strings.Contains(rr.Body.String(), "did not answer for 24h0m0s") {
		t.Fatalf("a retry of the given-up command id got %s; want the reason", rr.Body.String())
	}
}

// A read that works, or a stopped devbox, starts the run of errors again:
// the watcher gives up only on a toolbox that failed every read for the
// whole lifetime. Here the reads fail for at most a few clock hours at a
// time, so the watcher is still there.
func TestWatcherKeepsAToolboxThatAnswersSometimes(t *testing.T) {
	hourClock(t)
	env := newTestEnv(t)
	shorten(t, &watchMinBackoff, 5*time.Millisecond)
	shorten(t, &watchMaxBackoff, 5*time.Millisecond)
	devbox := env.mustCreate(t, "")

	var running executionView
	expectStatus(t, env.do(t, http.MethodPost, "/"+devbox.ID+"/execute_async", `{"command":"block-flaky"}`, &running, "X-Request-Id", "flaky"), http.StatusOK)
	ref := mustRef(t, running.ExecutionID)
	key := resultKey(devbox.ID, ref.id())
	read := "GET /process/session/" + ref.session
	for i := 0; i < 10; i++ {
		env.toolbox.failAlways(read, http.StatusBadGateway)
		before := env.toolbox.faultHitCount(read)
		waitFor(t, "a few failed reads", func() bool { return env.toolbox.faultHitCount(read) >= before+3 })
		env.toolbox.clearFaults()
		time.Sleep(10 * time.Millisecond)
	}
	if !watcherAlive(env.h.execs, key) {
		t.Fatal("the watcher gave up though the toolbox answered between its failures")
	}
	env.toolbox.unblock("block-flaky")
	waitFor(t, "the execution to finish", func() bool { return !watcherAlive(env.h.execs, key) })
	if outcome, _, ok := env.h.ledgerOutcome(context.Background(), devbox.ID, ref); !ok || outcome.Lost {
		t.Fatalf("the finished execution: %+v ok=%v; want its exit, not lost", outcome, ok)
	}
}

// The caps on live plain watchers: per devbox, so one tenant cannot take
// the node's share, and per node. Past either a new plain execution gets a
// 503 with Retry-After, and nothing is claimed or submitted. A retry with a
// key that already has a watcher takes no second slot. A slot comes back
// when its watcher ends.
func TestPlainWatcherCaps(t *testing.T) {
	env := newTestEnv(t)
	env.h.execs.setCaps(2, 3)
	a := env.mustCreate(t, "")
	b := env.mustCreate(t, "")
	ctx := context.Background()
	refusals := func(cap string) int64 {
		if v := watchCapRefusals.Get(cap); v != nil {
			return v.(interface{ Value() int64 }).Value()
		}
		return 0
	}
	start := func(devbox, command, id string, want int) *executionView {
		t.Helper()
		var view executionView
		rr := env.do(t, http.MethodPost, "/"+devbox+"/execute_async", `{"command":"`+command+`"}`, &view, "X-Request-Id", id)
		expectStatus(t, rr, want)
		if want == http.StatusServiceUnavailable && rr.Header().Get("Retry-After") != "30" {
			t.Fatalf("a refused execution's Retry-After = %q, want 30", rr.Header().Get("Retry-After"))
		}
		return &view
	}

	first := start(a.ID, "block-a1", "a1", http.StatusOK)
	start(a.ID, "block-a2", "a2", http.StatusOK)
	execs, devboxRefusals := env.toolbox.execCount(), refusals("devbox")
	start(a.ID, "block-a3", "a3", http.StatusServiceUnavailable)
	if env.toolbox.execCount() != execs || refusals("devbox") != devboxRefusals+1 {
		t.Fatal("the devbox cap refused the execution after submitting it, or did not count it")
	}
	a3 := execRef{session: ephemeralPrefix + shortHash(a.ID, "a3")}
	if _, err := env.h.deps.Service.GetExecLedger(ctx, ledgerKey(a.ID, a3)); err == nil {
		t.Fatal("a refused execution left a ledger claim")
	}
	// The same key again: it has a watcher, so it takes no slot, and it
	// answers as the first did.
	if again := start(a.ID, "block-a1", "a1", http.StatusOK); again.ExecutionID != first.ExecutionID {
		t.Fatalf("a retry of a1 got execution %s, want %s", again.ExecutionID, first.ExecutionID)
	}
	if n := env.h.execs.plainWatchers(a.ID); n != 2 {
		t.Fatalf("devbox a holds %d slots after a retry, want 2", n)
	}

	start(b.ID, "block-b1", "b1", http.StatusOK)
	nodeRefusals := refusals("node")
	start(b.ID, "block-b2", "b2", http.StatusServiceUnavailable)
	if refusals("node") != nodeRefusals+1 {
		t.Fatal("the node cap's refusal was not counted")
	}
	if n := env.h.execs.plainWatchers(""); n != 3 || plainWatchersGauge.Value() != 3 {
		t.Fatalf("the node holds %d slots (gauge %d), want 3", n, plainWatchersGauge.Value())
	}

	env.toolbox.unblock("block-a1")
	waitFor(t, "a1's watcher to end", func() bool { return env.h.execs.plainWatchers(a.ID) == 1 })
	start(a.ID, "block-a3", "a3", http.StatusOK)
	for _, c := range []string{"block-a2", "block-a3", "block-b1"} {
		env.toolbox.unblock(c)
	}
	waitFor(t, "every slot back", func() bool { return env.h.execs.plainWatchers("") == 0 })
}

// A restart's recovery past the caps leaves the rows pending and tries
// again: it never drops one. Once slots free, the next pass watches them.
func TestRecoveryWaitsForWatcherSlots(t *testing.T) {
	env := newTestEnv(t)
	shorten(t, &recoveryCapRetry, 10*time.Millisecond)
	devbox := env.mustCreate(t, "")
	ctx := context.Background()
	for _, id := range []string{"r1", "r2", "r3"} {
		ref := execRef{session: plainSession(devbox.ID, id)}
		if _, _, err := env.h.claimLedger(ctx, ledgerKey(devbox.ID, ref)); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(5 * time.Millisecond)

	restarted := newHandlers(env.h.deps)
	restarted.execs.setCaps(1, 10)
	if err := restarted.recoverExecutions(ctx); !errors.Is(err, errRecoveryDeferred) {
		t.Fatalf("recovery past the cap = %v, want errRecoveryDeferred", err)
	}
	if restarted.recovery.done.Load() || restarted.execs.plainWatchers(devbox.ID) != 1 {
		t.Fatalf("after a deferred pass: done=%v, %d watchers; want not done, 1", restarted.recovery.done.Load(), restarted.execs.plainWatchers(devbox.ID))
	}
	rows, err := env.h.deps.Service.ListPendingExecLedger(ctx, "", 10)
	if err != nil || len(rows) != 3 {
		t.Fatalf("pending rows = %d, %v; a deferred pass must keep all 3", len(rows), err)
	}

	restarted.recoverExecutionsInBackground()
	time.Sleep(50 * time.Millisecond)
	if restarted.recovery.done.Load() {
		t.Fatal("the background pass finished while the cap still left rows unwatched")
	}
	restarted.execs.setCaps(10, 10)
	waitFor(t, "the background pass to watch every row", restarted.recovery.done.Load)
	if n := restarted.execs.plainWatchers(devbox.ID); n != 3 {
		t.Fatalf("watchers after recovery = %d, want 3", n)
	}
}

// reserve and watchPlain share the slots: a reservation is taken over by
// its own watcher, given back by unreserve, and counts toward both caps.
func TestWatcherSlotBookkeeping(t *testing.T) {
	tr := newExecTracker()
	tr.setCaps(2, 3)
	if added, refused := tr.reserve("d", "d/1"); !added || refused != "" {
		t.Fatalf("first reserve = %v %q", added, refused)
	}
	if added, refused := tr.reserve("d", "d/1"); added || refused != "" {
		t.Fatalf("a second reserve of the same key = %v %q; want no new slot", added, refused)
	}
	if started, _ := tr.watchPlain("d", "d/1"); !started || tr.plainWatchers("d") != 1 {
		t.Fatalf("the watcher did not take its reserved slot: started=%v slots=%d", started, tr.plainWatchers("d"))
	}
	tr.unreserve("d/1") // a no-op: the watcher holds it
	if tr.plainWatchers("d") != 1 {
		t.Fatal("unreserve gave back a slot a watcher holds")
	}
	if started, _ := tr.watchPlain("d", "d/1"); started {
		t.Fatal("a second watcher started for the same key")
	}
	tr.reserve("d", "d/2")
	if _, refused := tr.reserve("d", "d/3"); refused != "devbox" {
		t.Fatalf("past the devbox cap: refused %q, want devbox", refused)
	}
	tr.reserve("e", "e/1")
	if _, refused := tr.watchPlain("f", "f/1"); refused != "node" {
		t.Fatalf("past the node cap: refused %q, want node", refused)
	}
	if top := tr.topDevboxes(1); len(top) != 1 || top[0] != "d=2" {
		t.Fatalf("top devboxes = %v", top)
	}
	tr.unreserve("d/2")
	tr.unwatch("d/1")
	tr.unreserve("e/1")
	if tr.plainWatchers("") != 0 || tr.plainWatchers("d") != 0 {
		t.Fatalf("slots left: node %d, d %d", tr.plainWatchers(""), tr.plainWatchers("d"))
	}
}
