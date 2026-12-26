package service

import (
	"expvar"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"
)

// holdLifecycleLock takes id's lifecycle lock as another step would (a
// create, a delete) and returns its release. The release is safe to call
// more than once, and the test's end calls it too.
func holdLifecycleLock(t *testing.T, svc *Service, id string) func() {
	t.Helper()
	release := sync.OnceFunc(svc.lifecycleLocks.lock(id))
	t.Cleanup(release)
	return release
}

// returnsWhileLocked runs a Reconcile step while the test holds a lock the
// step needs, and fails the test if the step waits for it: a skip returns
// at once. On a wait it releases the lock first, so the test fails instead
// of hanging.
func returnsWhileLocked(t *testing.T, release func(), step func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- step() }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		release()
		<-done
		t.Fatal("the step waited for a lifecycle lock another step holds; it must skip and return")
		return nil
	}
}

// TestTryReconcileLock: the counter's name; a free lock is taken, and its
// unlock frees it. A busy one is not waited for: the try fails at once,
// counts one skip under its own step and no other, and leaves no entry or
// waiter behind. Another sandbox's lock is never in the way.
func TestTryReconcileLock(t *testing.T) {
	svc, _, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	svc.logger = slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelDebug}))
	steps := []string{lockSkipUnprovenRecheck, lockSkipUnprovenHold, lockSkipUnplacedDestroy}
	counts := func() map[string]int64 {
		out := map[string]int64{}
		for _, s := range steps {
			out[s] = expvarMapValue(reconcileLockSkips, s)
		}
		return out
	}

	// The name the docs and dashboards read.
	if expvar.Get("aerolvm_reconcile_lifecycle_lock_skips_total") != reconcileLockSkips {
		t.Fatal("the skip counter is not published as aerolvm_reconcile_lifecycle_lock_skips_total")
	}

	start := counts()
	unlock, ok := svc.tryReconcileLock("sb-1", lockSkipUnprovenHold)
	if !ok || unlock == nil {
		t.Fatal("a free lock was not taken")
	}
	if got := svc.lifecycleLocks.refs("sb-1"); got != 1 {
		t.Fatalf("%d calls on the lock, want this one", got)
	}
	if now := counts(); now[lockSkipUnprovenHold] != start[lockSkipUnprovenHold] {
		t.Fatal("taking a free lock counted a skip")
	}

	for _, step := range steps {
		before := counts()
		if u, ok := svc.tryReconcileLock("sb-1", step); ok || u != nil {
			t.Fatalf("%s took a lock another step holds", step)
		}
		after := counts()
		for _, s := range steps {
			want := before[s]
			if s == step {
				want++
			}
			if after[s] != want {
				t.Fatalf("a skip in %s: %s counted %d, want %d", step, s, after[s]-before[s], want-before[s])
			}
		}
	}
	// With no logger, the skip is still counted.
	svc.logger = nil
	before := expvarMapValue(reconcileLockSkips, lockSkipUnprovenHold)
	if _, ok := svc.tryReconcileLock("sb-1", lockSkipUnprovenHold); ok {
		t.Fatal("took a lock another step holds, with no logger")
	}
	if got := expvarMapValue(reconcileLockSkips, lockSkipUnprovenHold) - before; got != 1 {
		t.Fatalf("a skip with no logger counted %d, want 1", got)
	}
	if got := svc.lifecycleLocks.refs("sb-1"); got != 1 {
		t.Fatalf("the skipped tries left %d calls on the lock, want the holder's alone", got)
	}
	if u, ok := svc.tryReconcileLock("sb-2", lockSkipUnplacedDestroy); !ok {
		t.Fatal("another sandbox's lock held this one up")
	} else {
		u()
	}

	unlock()
	if got := svc.lifecycleLocks.keys(); got != 0 {
		t.Fatalf("%d lock entries left after the holder left", got)
	}
	before = expvarMapValue(reconcileLockSkips, lockSkipUnplacedDestroy)
	again, ok := svc.tryReconcileLock("sb-1", lockSkipUnplacedDestroy)
	if !ok {
		t.Fatal("the next pass did not get the freed lock")
	}
	again()
	if after := expvarMapValue(reconcileLockSkips, lockSkipUnplacedDestroy); after != before {
		t.Fatal("the next pass counted a skip")
	}
}
