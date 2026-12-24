package runloop

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A ledger row whose outcome is stored but whose session is already gone is
// settled by the next watcher, not left owing cleanup forever.
func TestWatcherSettlesLedgerWhenSessionIsGone(t *testing.T) {
	env := newTestEnv(t)
	devbox := env.mustCreate(t, "")
	ctx := context.Background()
	ref := execRef{session: plainSession(devbox.ID, "settle")}
	key := ledgerKey(devbox.ID, ref)
	if _, _, err := env.h.claimLedger(ctx, key); err != nil {
		t.Fatal(err)
	}
	if err := env.svc.SetIdempotentRequestTarget(ctx, service.ExecLedgerScope, key, service.ExecOutcome{Exit: 4}.Encode()); err != nil {
		t.Fatal(err)
	}

	// A reader sees the outcome, and since cleanup is owed it starts the
	// watcher that settles the row.
	state, err := env.h.executionState(ctx, devbox.ID, ref)
	if err != nil || !state.completed || state.exit != 4 {
		t.Fatalf("state = %+v, %v", state, err)
	}
	waitFor(t, "the ledger to settle", func() bool {
		_, owed, ok := env.h.ledgerOutcome(ctx, devbox.ID, ref)
		return ok && !owed
	})

	// A row nobody claimed has nothing to settle.
	if !env.h.settleLedger(ctx, devbox.ID, execRef{session: plainSession(devbox.ID, "nothing")}, false, watchPace{grace: time.Minute}) {
		t.Fatal("an unclaimed execution left its watcher something to do")
	}
	if _, _, ok := env.h.ledgerOutcome(ctx, devbox.ID, execRef{session: "rls-00", command: "01"}); ok {
		t.Fatal("a named execution has no ledger outcome")
	}
}

// Readers fall back to the ledger, and a retry joining a claimed execution
// accepts a finished one, whatever order the watcher's steps land in.
func TestReadersFallBackToTheLedger(t *testing.T) {
	env := newTestEnv(t)
	devbox := env.mustCreate(t, "")
	ctx := context.Background()

	// The live read fails, but the ledger already holds the outcome.
	ref := execRef{session: plainSession(devbox.ID, "fallback")}
	exit := int32(0)
	env.toolbox.mu.Lock()
	env.toolbox.sessions[ref.session] = &fakeSession{commands: []*fakeCommand{{id: "00000000000000bb", command: "echo", exitCode: &exit}}}
	env.toolbox.mu.Unlock()
	logsPath := "/process/session/" + ref.session + "/command/00000000000000bb/logs"
	env.toolbox.setBeforeServe(func(r *http.Request) {
		if r.URL.Path == logsPath {
			key := ledgerKey(devbox.ID, ref)
			_, _, _ = env.h.claimLedger(ctx, key)
			_ = env.h.completeLedger(ctx, key, service.ExecOutcome{Exit: 9, StdoutLen: 3}.Encode())
		}
	})
	env.toolbox.setFailNext(logsPath, http.StatusNotFound)
	state, err := env.h.executionState(ctx, devbox.ID, ref)
	if err != nil || state.exit != 9 || !state.stdoutCut() {
		t.Fatalf("ledger fallback = %+v, %v", state, err)
	}
	env.toolbox.setBeforeServe(nil)

	// awaitSubmitted: the session is gone because the execution finished.
	shorten(t, &submitWait, 20*time.Millisecond)
	if err := env.h.awaitSubmitted(ctx, devbox.ID, execRef{session: plainSession(devbox.ID, "fallback")}); err != nil {
		t.Fatalf("finished execution (ledger) = %v", err)
	}
	cached := execRef{session: plainSession(devbox.ID, "cached")}
	env.h.execs.record(&execResult{key: resultKey(devbox.ID, cached.id())})
	if err := env.h.awaitSubmitted(ctx, devbox.ID, cached); err != nil {
		t.Fatalf("finished execution (cache) = %v", err)
	}
	var reqErr requestError
	if err := env.h.awaitSubmitted(ctx, devbox.ID, execRef{session: plainSession(devbox.ID, "never")}); err == nil {
		t.Fatal("a claim with no session and no outcome must conflict")
	} else if !asRequestError(err, &reqErr) || reqErr.status != http.StatusConflict {
		t.Fatalf("never-submitted = %v", err)
	}
}

func asRequestError(err error, target *requestError) bool {
	re, ok := err.(requestError)
	if ok {
		*target = re
	}
	return ok
}

// A devbox that stops while its finished execution still owes cleanup:
// the watcher waits on the sandbox row (never waking it through the
// toolbox) and finishes once the devbox runs again.
func TestCleanupWaitsForAStoppedDevbox(t *testing.T) {
	env := newTestEnv(t)
	// All three: the delete loop's first retry waits watchMinBackoff (100
	// ms by default), longer than the 80 ms the check below watches, so a
	// devbox that never stopped would show at most one delete in it.
	shorten(t, &watchMinBackoff, 10*time.Millisecond)
	shorten(t, &watchMaxBackoff, 10*time.Millisecond)
	shorten(t, &watchIdleBackoff, 10*time.Millisecond)
	devbox := env.mustCreate(t, "")
	sid := plainSession(devbox.ID, "stopped")
	deletes := "DELETE /process/session/" + sid
	env.toolbox.failAlways(deletes, http.StatusServiceUnavailable)
	var done executionView
	expectStatus(t, env.do(t, http.MethodPost, "/"+devbox.ID+"/execute", `{"command":"echo hi","command_id":"stopped"}`, &done), http.StatusOK)
	expectStatus(t, env.do(t, http.MethodPost, "/"+devbox.ID+"/suspend", nil, nil), http.StatusOK)
	// The deletes keep failing and are counted. One may already be in
	// flight during the suspend (the watcher read the row as running just
	// before); after it, none may come. This used to clear the fault after
	// 30 ms and look for the session gone, which failed whenever that
	// in-flight delete reached the toolbox later than 30 ms.
	atSuspend := env.toolbox.faultHitCount(deletes)
	time.Sleep(80 * time.Millisecond) // about 8 watcher rounds: every backoff is 10 ms here
	if extra := env.toolbox.faultHitCount(deletes) - atSuspend; extra > 1 || env.toolbox.sessionCount() != 1 {
		t.Fatalf("cleanup reached the toolbox of a stopped devbox: %d deletes after the suspend", extra)
	}
	env.toolbox.clearFaults()
	expectStatus(t, env.do(t, http.MethodPost, "/"+devbox.ID+"/resume", nil, nil), http.StatusOK)
	waitFor(t, "cleanup after resume", func() bool { return env.toolbox.sessionCount() == 0 })

	// The same wait while the command still runs: a stopped devbox's
	// watcher idles instead of polling the toolbox.
	var running executionView
	expectStatus(t, env.do(t, http.MethodPost, "/"+devbox.ID+"/execute_async", `{"command":"block-idle"}`, &running, "X-Request-Id", "idle"), http.StatusOK)
	expectStatus(t, env.do(t, http.MethodPost, "/"+devbox.ID+"/suspend", nil, nil), http.StatusOK)
	time.Sleep(30 * time.Millisecond)
	expectStatus(t, env.do(t, http.MethodPost, "/"+devbox.ID+"/resume", nil, nil), http.StatusOK)
	env.toolbox.unblock("block-idle")
	waitFor(t, "the resumed execution to finish", func() bool { return env.toolbox.sessionCount() == 0 })

	// A devbox destroyed while its cleanup is failing ends the watcher.
	gone := plainSession(devbox.ID, "gone")
	env.toolbox.failAlways("DELETE /process/session/"+gone, http.StatusServiceUnavailable)
	expectStatus(t, env.do(t, http.MethodPost, "/"+devbox.ID+"/execute", `{"command":"echo bye","command_id":"gone"}`, nil), http.StatusOK)
	if err := env.svc.DestroySandbox(context.Background(), devbox.ID); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the watcher to stop", func() bool { return !watcherAlive(env.h.execs, resultKey(devbox.ID, gone)) })
}

// watcherAlive reports whether a watcher goroutine still holds key.
func watcherAlive(tr *execTracker, key string) bool {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	_, ok := tr.watchers[key]
	return ok
}

// forwardToNode answers locally for this node, transiently for a member
// that is down, and permanently for one that left. Its refusals name no
// node (tenants never see node names); the log gets it.
func TestForwardToNodeCases(t *testing.T) {
	env := newTestEnv(t)
	var logs bytes.Buffer
	env.h.deps.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	c := newNodeCluster("self")
	c.peers["down"] = http.NotFoundHandler()
	env.svc.AttachCluster(&downCluster{nodeCluster: c})
	local := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }

	for _, tc := range []struct {
		node      string
		want      int
		retryable bool
	}{
		{"self", http.StatusTeapot, true},
		{"down", http.StatusServiceUnavailable, true},
		{"departed", http.StatusServiceUnavailable, false},
	} {
		// The log lines are spaced out (one limiter per line): end the gap
		// so each case's line goes out.
		resetSnapshotLogs()
		rr := httptest.NewRecorder()
		env.h.forwardToNode(rr, httptest.NewRequest(http.MethodGet, "/", nil), "snap-x", tc.node, local)
		if rr.Code != tc.want || (rr.Header().Get("x-should-retry") == "false") == tc.retryable {
			t.Errorf("%s: status %d retry header %q", tc.node, rr.Code, rr.Header().Get("x-should-retry"))
		}
		if tc.node == "self" {
			continue
		}
		if strings.Contains(rr.Body.String(), tc.node) {
			t.Errorf("%s: answer %q names the node", tc.node, rr.Body.String())
		}
		if !strings.Contains(logs.String(), "snapshot=snap-x node="+tc.node) {
			t.Errorf("%s: log %q lacks the snapshot and the node", tc.node, logs.String())
		}
	}
}

// downCluster reports its peer as a member that is not alive.
type downCluster struct{ *nodeCluster }

func (c *downCluster) Members() []cluster.Member {
	return []cluster.Member{
		{NodeID: "self", Alive: true},
		{NodeID: "down", Alive: false, InternalURL: "https://down"},
	}
}

func TestSnapshotNodeSegmentNeedsAValidNodeID(t *testing.T) {
	env := newTestEnv(t)
	if env.h.snapshotNodeSegment() != "" {
		t.Fatal("a single node mints unbound ids")
	}
	env.svc.AttachCluster(newNodeCluster("bad id with spaces"))
	if env.h.snapshotNodeSegment() != "" {
		t.Fatal("an unencodable node id must leave ids unbound")
	}
	env.svc.AttachCluster(newNodeCluster("worker-7"))
	encoded, _ := models.EncodeNodeAffinity("worker-7")
	if env.h.snapshotNodeSegment() != encoded+"." {
		t.Fatal("cluster ids carry the node")
	}
}

// A named shell's watcher only serves readers: it starts when one asks and
// stops once they stop asking, even while the command keeps running.
func TestNamedWatcherStopsWhenNobodyAsks(t *testing.T) {
	env := newTestEnv(t)
	shorten(t, &namedWatchIdle, 30*time.Millisecond)
	shorten(t, &watchMaxBackoff, 10*time.Millisecond)
	devbox := env.mustCreate(t, "")
	var running executionView
	expectStatus(t, env.do(t, http.MethodPost, "/"+devbox.ID+"/execute_async", `{"command":"block-named","shell_name":"dev"}`, &running, "X-Request-Id", "named"), http.StatusOK)
	key := resultKey(devbox.ID, running.ExecutionID)
	waitFor(t, "the idle named watcher to stop", func() bool { return !watcherAlive(env.h.execs, key) })

	// A reader brings it back, and it signals that reader on completion.
	go func() {
		time.Sleep(20 * time.Millisecond)
		env.toolbox.unblock("block-named")
	}()
	var done executionView
	expectStatus(t, env.do(t, http.MethodPost, "/"+devbox.ID+"/executions/"+running.ExecutionID+"/wait_for_status", `{"statuses":["completed"]}`, &done), http.StatusOK)
	if done.Status != execStatusCompleted {
		t.Fatalf("named execution = %+v", done)
	}
}

// A caller that repeats a refused snapshot call leaves one log line per gap,
// not one per call.
func TestForwardToNodeLogIsSpacedOut(t *testing.T) {
	env := newTestEnv(t)
	var logs bytes.Buffer
	env.h.deps.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	env.svc.AttachCluster(&downCluster{nodeCluster: newNodeCluster("self")})
	resetSnapshotLogs()
	t.Cleanup(resetSnapshotLogs)
	for range 4 {
		rr := httptest.NewRecorder()
		env.h.forwardToNode(rr, httptest.NewRequest(http.MethodGet, "/", nil), "snap-x", "departed", func(http.ResponseWriter, *http.Request) {})
		if rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", rr.Code)
		}
	}
	if n := strings.Count(logs.String(), "node=departed"); n != 1 {
		t.Fatalf("log lines = %d, want 1: %q", n, logs.String())
	}
}

// resetSnapshotLogs ends the gap of both forwardToNode log lines.
func resetSnapshotLogs() {
	snapshotUnavailableLog.Reset()
	snapshotLeftLog.Reset()
}

// The two snapshot lines have a limiter each: a burst about a node that is
// down does not hide that another snapshot's node left the cluster.
func TestForwardToNodeLinesDoNotHideEachOther(t *testing.T) {
	env := newTestEnv(t)
	var logs bytes.Buffer
	env.h.deps.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	c := newNodeCluster("self")
	c.peers["down"] = http.NotFoundHandler()
	env.svc.AttachCluster(&downCluster{nodeCluster: c})
	resetSnapshotLogs()
	t.Cleanup(resetSnapshotLogs)
	for range 10 {
		env.h.forwardToNode(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), "snap-down", "down", func(http.ResponseWriter, *http.Request) {})
	}
	env.h.forwardToNode(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), "snap-gone", "departed", func(http.ResponseWriter, *http.Request) {})
	if strings.Count(logs.String(), "is unavailable") != 1 || !strings.Contains(logs.String(), "left the cluster\" snapshot=snap-gone node=departed") {
		t.Fatalf("log = %q, want one 'unavailable' line and the 'left' line for snap-gone", logs.String())
	}
}

// Both routes that send a call to a snapshot's node (a snapshot read and a
// create from a snapshot) hand forwardToNode the snapshot id, so the log
// line says which snapshot was asked for.
func TestSnapshotRoutesLogTheSnapshot(t *testing.T) {
	env := newTestEnv(t)
	var logs bytes.Buffer
	env.h.deps.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	env.svc.AttachCluster(&downCluster{nodeCluster: newNodeCluster("self")})
	encoded, ok := models.EncodeNodeAffinity("departed")
	if !ok {
		t.Fatal("departed does not encode")
	}
	id := nativeSnapshotPrefix + encoded + "." + "c25hcA"
	t.Cleanup(resetSnapshotLogs)

	resetSnapshotLogs()
	expectStatus(t, env.do(t, http.MethodGet, "/disk_snapshots/"+id+"/status", nil, nil), http.StatusServiceUnavailable)
	if !strings.Contains(logs.String(), "snapshot="+id+" node=departed") {
		t.Fatalf("snapshot read log = %q, want snapshot=%s", logs.String(), id)
	}
	resetSnapshotLogs()
	logs.Reset()
	expectStatus(t, env.do(t, http.MethodPost, "", map[string]any{"snapshot_id": id}, nil), http.StatusServiceUnavailable)
	if !strings.Contains(logs.String(), "snapshot="+id+" node=departed") {
		t.Fatalf("create log = %q, want snapshot=%s", logs.String(), id)
	}
}
