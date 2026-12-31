package runloop

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// setCaps changes a running tracker's caps.
func (t *execTracker) setCaps(perDevbox, perOwner, node int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.perDevboxCap, t.ownerCap, t.nodeCap = perDevbox, perOwner, node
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
	logs := &lockedBuffer{}
	env.h.deps.Logger = slog.New(slog.NewTextHandler(logs, nil))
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
	// The log names the kind of failure, never the guest's text.
	text := logs.String()
	if !strings.Contains(text, `last_error="status 500"`) || !strings.Contains(text, ` error="status 500"`) {
		t.Fatalf("the watcher's log lines do not name the kind:\n%s", text)
	}
	if strings.Contains(text, "toolbox returned") || strings.Contains(text, "injected") {
		t.Fatalf("the toolbox's error text reached the log:\n%s", text)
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
	env.h.execs.setCaps(2, 100, 3)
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
	restarted.execs.setCaps(1, 100, 10)
	if err := restarted.recoverExecutions(ctx); !errors.Is(err, errRecoveryDeferred) {
		t.Fatalf("recovery past the cap = %v, want errRecoveryDeferred", err)
	}
	if recoveryDeferred.Value() != 2 {
		t.Fatalf("deferred gauge = %d, want 2", recoveryDeferred.Value())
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
	restarted.execs.setCaps(10, 100, 10)
	waitFor(t, "the background pass to watch every row", restarted.recovery.done.Load)
	if recoveryDeferred.Value() != 0 {
		t.Fatalf("deferred gauge after recovery = %d, want 0", recoveryDeferred.Value())
	}
	if n := restarted.execs.plainWatchers(devbox.ID); n != 3 {
		t.Fatalf("watchers after recovery = %d, want 3", n)
	}
}

// reserve and watchPlain share the slots: a reservation is taken over by
// its own watcher, given back by unreserve, and counts toward both caps.
func TestWatcherSlotBookkeeping(t *testing.T) {
	tr := newExecTracker()
	tr.setCaps(2, 100, 3)
	if added, refused := tr.reserve("d", "", "d/1"); !added || refused != "" {
		t.Fatalf("first reserve = %v %q", added, refused)
	}
	if added, refused := tr.reserve("d", "", "d/1"); added || refused != "" {
		t.Fatalf("a second reserve of the same key = %v %q; want no new slot", added, refused)
	}
	if started, _ := tr.watchPlain("d", "", "d/1", false); !started || tr.plainWatchers("d") != 1 {
		t.Fatalf("the watcher did not take its reserved slot: started=%v slots=%d", started, tr.plainWatchers("d"))
	}
	tr.unreserve("d/1") // a no-op: the watcher holds it
	if tr.plainWatchers("d") != 1 {
		t.Fatal("unreserve gave back a slot a watcher holds")
	}
	if started, _ := tr.watchPlain("d", "", "d/1", false); started {
		t.Fatal("a second watcher started for the same key")
	}
	tr.reserve("d", "", "d/2")
	if _, refused := tr.reserve("d", "", "d/3"); refused != "devbox" {
		t.Fatalf("past the devbox cap: refused %q, want devbox", refused)
	}
	tr.reserve("e", "", "e/1")
	if _, refused := tr.watchPlain("f", "", "f/1", true); refused != "node" {
		t.Fatalf("past the node cap: refused %q, want node", refused)
	}
	if top := tr.topDevboxes(1); len(top) != 1 || top[0] != "d=2" {
		t.Fatalf("top devboxes = %v", top)
	}
	// A key with a live watcher takes no reservation.
	if added, refused := tr.reserve("d", "", "d/1"); added || refused != "" {
		t.Fatalf("reserve of a watched key = %v %q", added, refused)
	}
	tr.unreserve("d/2")
	tr.unwatch("d/1")
	tr.unreserve("e/1")
	if tr.plainWatchers("") != 0 || tr.plainWatchers("d") != 0 {
		t.Fatalf("slots left: node %d, d %d", tr.plainWatchers(""), tr.plainWatchers("d"))
	}
}

// setOwner gives devbox id an owner, as a user token's create would.
func setOwner(t *testing.T, env *testEnv, id, owner string) {
	t.Helper()
	execSQL(t, env.store, "UPDATE sandboxes SET owner_ref = '"+owner+"' WHERE id = '"+id+"'")
}

// One owner holds at most its cap of a node's watchers, so long-running
// commands of one tenant (a dev server, sleep infinity) never take the
// whole node: past it that owner gets the 503, and another owner is
// still admitted.
func TestOwnerCapLeavesRoomForOtherOwners(t *testing.T) {
	env := newTestEnv(t)
	env.h.execs.setCaps(10, 2, 100)
	a1, a2, b1 := env.mustCreate(t, ""), env.mustCreate(t, ""), env.mustCreate(t, "")
	setOwner(t, env, a1.ID, "acct-a")
	setOwner(t, env, a2.ID, "acct-a")
	setOwner(t, env, b1.ID, "acct-b")
	ownerRefusals := func() int64 {
		if v := watchCapRefusals.Get("owner"); v != nil {
			return v.(interface{ Value() int64 }).Value()
		}
		return 0
	}
	run := func(devbox, command string, want int) {
		t.Helper()
		expectStatus(t, env.do(t, http.MethodPost, "/"+devbox+"/execute_async", `{"command":"`+command+`"}`, nil, "X-Request-Id", command), want)
	}
	run(a1.ID, "block-a1", http.StatusOK)
	run(a2.ID, "block-a2", http.StatusOK)
	before := ownerRefusals()
	run(a1.ID, "block-a3", http.StatusServiceUnavailable)
	if ownerRefusals() != before+1 || env.h.execs.ownerWatchers("acct-a") != 2 {
		t.Fatalf("owner refusals +%d, acct-a holds %d; want +1 and 2", ownerRefusals()-before, env.h.execs.ownerWatchers("acct-a"))
	}
	run(b1.ID, "block-b1", http.StatusOK)
	for _, c := range []string{"block-a1", "block-a2", "block-b1"} {
		env.toolbox.unblock(c)
	}
	waitFor(t, "every slot back", func() bool { return env.h.execs.plainWatchers("") == 0 })
	for _, owner := range []string{"acct-a", "acct-b"} {
		if n := env.h.execs.ownerWatchers(owner); n != 0 {
			t.Fatalf("%s still holds %d owner slots after its watchers ended", owner, n)
		}
	}
}

// The caps gate new submissions, never the watcher of a command that may
// run already. A request whose reservation went with another same-key
// request (that one gave it back on its way out) submits, and its watcher
// starts even with the caps full: it counts, past the cap.
func TestSubmittedCommandAlwaysGetsItsWatcher(t *testing.T) {
	env := newTestEnv(t)
	env.h.execs.setCaps(1, 100, 1)
	devbox := env.mustCreate(t, "")
	ctx := context.Background()
	if added, _ := env.h.execs.reserve("other", "", "other/x"); !added {
		t.Fatal("setup: could not fill the node cap")
	}
	ref := execRef{session: ephemeralPrefix + shortHash(devbox.ID, "late")}
	if _, acquired, err := env.h.claimLedger(ctx, ledgerKey(devbox.ID, ref)); err != nil || !acquired {
		t.Fatalf("claim = %v %v", acquired, err)
	}
	if _, err := env.h.submitPlain(ctx, devbox.ID, ref, "block-late"); err != nil {
		t.Fatal(err)
	}
	if !env.h.startWatcher(ctx, devbox.ID, ref, true) {
		t.Fatal("the watcher of a submitted command did not start with the caps full")
	}
	if !watcherAlive(env.h.execs, resultKey(devbox.ID, ref.id())) || env.h.execs.plainWatchers("") != 2 {
		t.Fatalf("watcher alive=%v, node slots %d; want alive and 2 (counted past the cap)", watcherAlive(env.h.execs, resultKey(devbox.ID, ref.id())), env.h.execs.plainWatchers(""))
	}
	if env.h.startWatcher(ctx, devbox.ID, ref, true) {
		t.Fatal("a second watcher started for the same execution")
	}
	env.toolbox.unblock("block-late")
	env.h.execs.unreserve("other/x")
	waitFor(t, "every slot back", func() bool { return env.h.execs.plainWatchers("") == 0 })
}

// A retry of a settled execution's key answers as before at the cap: a
// finished one its result, a lost one its 409, never the cap's 503.
func TestSettledRetryAtTheCap(t *testing.T) {
	env := newTestEnv(t)
	env.h.execs.setCaps(1, 100, 10)
	devbox := env.mustCreate(t, "")
	ctx := context.Background()
	var done executionView
	expectStatus(t, env.do(t, http.MethodPost, "/"+devbox.ID+"/execute", `{"command":"exit 3","command_id":"fin"}`, &done), http.StatusOK)
	waitFor(t, "the finished execution's slot back", func() bool { return env.h.execs.plainWatchers(devbox.ID) == 0 })
	lost := execRef{session: ephemeralPrefix + shortHash(devbox.ID, "lost")}
	if _, _, err := env.h.claimLedger(ctx, ledgerKey(devbox.ID, lost)); err != nil {
		t.Fatal(err)
	}
	if err := env.h.completeLedger(ctx, ledgerKey(devbox.ID, lost), `{"exit":0,"stdout_len":0,"stderr_len":0,"lost":true,"reason":"gone"}`); err != nil {
		t.Fatal(err)
	}
	expectStatus(t, env.do(t, http.MethodPost, "/"+devbox.ID+"/execute_async", `{"command":"block-hold"}`, nil, "X-Request-Id", "hold"), http.StatusOK)
	if env.h.execs.plainWatchers(devbox.ID) != 1 {
		t.Fatal("setup: the devbox is not at its cap")
	}
	var again executionView
	expectStatus(t, env.do(t, http.MethodPost, "/"+devbox.ID+"/execute", `{"command":"exit 3","command_id":"fin"}`, &again), http.StatusOK)
	if again.ExitStatus == nil || *again.ExitStatus != 3 {
		t.Fatalf("a finished retry at the cap = %+v, want its exit 3", again)
	}
	rr := env.do(t, http.MethodPost, "/"+devbox.ID+"/execute_async", `{"command":"echo"}`, nil, "X-Request-Id", "lost")
	expectStatus(t, rr, http.StatusConflict)
	if !strings.Contains(rr.Body.String(), "gone") {
		t.Fatalf("a lost retry at the cap = %s, want the 409 with its reason", rr.Body.String())
	}
	expectStatus(t, env.do(t, http.MethodPost, "/"+devbox.ID+"/execute_async", `{"command":"block-new"}`, nil, "X-Request-Id", "new"), http.StatusServiceUnavailable)
	if env.h.execs.plainWatchers(devbox.ID) != 1 {
		t.Fatalf("slots after the retries = %d, want 1", env.h.execs.plainWatchers(devbox.ID))
	}
	env.toolbox.unblock("block-hold")
	waitFor(t, "every slot back", func() bool { return env.h.execs.plainWatchers("") == 0 })
}

// A reservation is given back on every way out that starts no watcher: a
// claim that fails, and a submission the toolbox refuses.
func TestReservationGivenBackOnEveryWayOut(t *testing.T) {
	env := newTestEnv(t)
	devbox := env.mustCreate(t, "")
	// A ledger that cannot be read: nothing is reserved, claimed or run.
	execSQL(t, env.store, `ALTER TABLE request_idempotency RENAME TO request_idempotency_away`)
	if rr := env.do(t, http.MethodPost, "/"+devbox.ID+"/execute", `{"command":"echo r","command_id":"r"}`, nil); rr.Code < http.StatusInternalServerError {
		t.Fatalf("execute with an unreadable ledger = %d", rr.Code)
	}
	execSQL(t, env.store, `ALTER TABLE request_idempotency_away RENAME TO request_idempotency`)
	if n := env.h.execs.plainWatchers(""); n != 0 || env.toolbox.execCount() != 0 {
		t.Fatalf("an unreadable ledger left %d slots and ran %d commands", n, env.toolbox.execCount())
	}
	clear := failLedger(t, env.store, "claim")
	if rr := env.do(t, http.MethodPost, "/"+devbox.ID+"/execute", `{"command":"echo a","command_id":"a"}`, nil); rr.Code < http.StatusInternalServerError {
		t.Fatalf("execute with a failing claim = %d", rr.Code)
	}
	clear()
	if n := env.h.execs.plainWatchers(""); n != 0 {
		t.Fatalf("a failed claim left %d slots", n)
	}
	env.toolbox.failAlways("POST /process/session", http.StatusBadRequest)
	if rr := env.do(t, http.MethodPost, "/"+devbox.ID+"/execute", `{"command":"echo b","command_id":"b"}`, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("execute the toolbox refuses = %d", rr.Code)
	}
	env.toolbox.clearFaults()
	if n := env.h.execs.plainWatchers(""); n != 0 {
		t.Fatalf("a refused submission left %d slots", n)
	}
}

// A stopped devbox starts the run of errors again: 15 failing reads, a
// stop and a start, then 15 more is no give-up, where 30 in a row would be.
func TestStoppedDevboxRestartsTheErrorRun(t *testing.T) {
	hourClock(t)
	env := newTestEnv(t)
	shorten(t, &watchMinBackoff, 5*time.Millisecond)
	shorten(t, &watchMaxBackoff, 5*time.Millisecond)
	shorten(t, &watchIdleBackoff, 5*time.Millisecond)
	devbox := env.mustCreate(t, "")
	var running executionView
	expectStatus(t, env.do(t, http.MethodPost, "/"+devbox.ID+"/execute_async", `{"command":"block-stop"}`, &running, "X-Request-Id", "stop"), http.StatusOK)
	ref := mustRef(t, running.ExecutionID)
	key := resultKey(devbox.ID, ref.id())
	read := "GET /process/session/" + ref.session
	env.toolbox.failAlways(read, http.StatusBadGateway)
	waitFor(t, "15 failed reads", func() bool { return env.toolbox.faultHitCount(read) >= 15 })
	expectStatus(t, env.do(t, http.MethodPost, "/"+devbox.ID+"/suspend", nil, nil), http.StatusOK)
	time.Sleep(30 * time.Millisecond)
	expectStatus(t, env.do(t, http.MethodPost, "/"+devbox.ID+"/resume", nil, nil), http.StatusOK)
	before := env.toolbox.faultHitCount(read)
	waitFor(t, "15 more failed reads", func() bool { return env.toolbox.faultHitCount(read) >= before+15 })
	if !watcherAlive(env.h.execs, key) {
		t.Fatal("the watcher gave up across a stop: a stopped devbox must start the error run again")
	}
	env.toolbox.clearFaults()
	env.toolbox.unblock("block-stop")
	waitFor(t, "the execution to finish", func() bool { return !watcherAlive(env.h.execs, key) })
}

// giveUp's ways: no row (nothing owed), a row settled meanwhile, a row
// that holds an outcome (kept, never turned lost), a store that cannot be
// read and a settle that fails (both leave it to try again).
func TestGiveUpWays(t *testing.T) {
	env := newTestEnv(t)
	devbox := env.mustCreate(t, "")
	ctx := context.Background()
	pace := watchPace{errorLifetime: 24 * time.Hour}
	failed := errors.New("toolbox: 500")
	ref := func(k string) execRef { return execRef{session: plainSession(devbox.ID, k)} }
	claim := func(r execRef) {
		t.Helper()
		if _, _, err := env.h.claimLedger(ctx, ledgerKey(devbox.ID, r)); err != nil {
			t.Fatal(err)
		}
	}

	if !env.h.giveUp(ctx, devbox.ID, ref("none"), pace, failed) {
		t.Fatal("no row: nothing is owed")
	}
	settled := ref("settled")
	claim(settled)
	if err := env.h.completeLedger(ctx, ledgerKey(devbox.ID, settled), `{"exit":4,"stdout_len":0,"stderr_len":0}`); err != nil {
		t.Fatal(err)
	}
	if !env.h.giveUp(ctx, devbox.ID, settled, pace, failed) {
		t.Fatal("a row settled meanwhile: nothing is owed")
	}
	if o, _, ok := env.h.ledgerOutcome(ctx, devbox.ID, settled); !ok || o.Lost || o.Exit != 4 {
		t.Fatalf("the settled row became %+v", o)
	}
	owed := ref("owed")
	claim(owed)
	if err := env.h.deps.Service.SetExecLedgerTarget(ctx, ledgerKey(devbox.ID, owed), `{"exit":7,"stdout_len":0,"stderr_len":0}`); err != nil {
		t.Fatal(err)
	}
	if !env.h.giveUp(ctx, devbox.ID, owed, pace, failed) {
		t.Fatal("a row with an outcome did not settle")
	}
	if o, owing, ok := env.h.ledgerOutcome(ctx, devbox.ID, owed); !ok || owing || o.Lost || o.Exit != 7 {
		t.Fatalf("a row with an outcome = %+v owed=%v; want exit 7 kept, settled", o, owing)
	}

	pending := ref("pending")
	claim(pending)
	execSQL(t, env.store, `ALTER TABLE request_idempotency RENAME TO request_idempotency_away`)
	if env.h.giveUp(ctx, devbox.ID, pending, pace, failed) {
		t.Fatal("a ledger that cannot be read: the give-up must try again")
	}
	execSQL(t, env.store, `ALTER TABLE request_idempotency_away RENAME TO request_idempotency`)
	clear := failLedger(t, env.store, "complete")
	if env.h.giveUp(ctx, devbox.ID, pending, pace, failed) {
		t.Fatal("a settle that fails: the give-up must try again")
	}
	clear()
	if !env.h.giveUp(ctx, devbox.ID, pending, pace, failed) {
		t.Fatal("the give-up did not settle once the store worked")
	}
	if o, _, ok := env.h.ledgerOutcome(ctx, devbox.ID, pending); !ok || !o.Lost || o.Reason != watchGiveUpReason(24*time.Hour) {
		t.Fatalf("the given-up row = %+v", o)
	}
}

// A give-up whose settle fails keeps the watcher, and its slot, until the
// settle lands.
func TestGiveUpRetriesAFailedSettle(t *testing.T) {
	hourClock(t)
	env := newTestEnv(t)
	shorten(t, &watchMinBackoff, time.Millisecond)
	shorten(t, &watchMaxBackoff, 2*time.Millisecond)
	shorten(t, &watchIdleBackoff, 5*time.Millisecond)
	devbox := env.mustCreate(t, "")
	ctx := context.Background()
	var running executionView
	expectStatus(t, env.do(t, http.MethodPost, "/"+devbox.ID+"/execute_async", `{"command":"block-settle"}`, &running, "X-Request-Id", "settle"), http.StatusOK)
	ref := mustRef(t, running.ExecutionID)
	key := resultKey(devbox.ID, ref.id())
	clear := failLedger(t, env.store, "complete")
	read := "GET /process/session/" + ref.session
	env.toolbox.failAlways(read, http.StatusInternalServerError)
	waitFor(t, "the watcher past its lifetime", func() bool { return env.toolbox.faultHitCount(read) >= 40 })
	if !watcherAlive(env.h.execs, key) || env.h.execs.plainWatchers(devbox.ID) != 1 {
		t.Fatal("a give-up whose settle failed ended the watcher, or gave back its slot")
	}
	clear()
	waitFor(t, "the give-up to settle", func() bool { return !watcherAlive(env.h.execs, key) })
	if o, _, ok := env.h.ledgerOutcome(ctx, devbox.ID, ref); !ok || !o.Lost || o.Reason == "" {
		t.Fatalf("the settled give-up = %+v ok=%v", o, ok)
	}
}

// startWatcher starts one watcher per execution, named or plain.
func TestStartWatcherOncePerExecution(t *testing.T) {
	env := newTestEnv(t)
	devbox := env.mustCreate(t, "")
	ctx := context.Background()
	named := execRef{session: shellPrefix + "dev", command: "c1"}
	if !env.h.startWatcher(ctx, devbox.ID, named, true) || env.h.startWatcher(ctx, devbox.ID, named, true) {
		t.Fatal("a named execution's watcher started twice, or not at all")
	}
	if env.h.execs.plainWatchers(devbox.ID) != 0 {
		t.Fatal("a named watcher counted toward the plain caps")
	}
}

// topDevboxes orders by slots held, then by name.
func TestTopDevboxesOrder(t *testing.T) {
	tr := newExecTracker()
	for _, k := range []string{"y/1", "x/1", "z/1", "z/2"} {
		devbox, _, _ := strings.Cut(k, "/")
		tr.reserve(devbox, "", k)
	}
	if top := tr.topDevboxes(3); strings.Join(top, " ") != "z=2 x=1 y=1" {
		t.Fatalf("top devboxes = %v", top)
	}
}
