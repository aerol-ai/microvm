package service

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"
)

// fakeRotationStore lets the table-driven tests stage the candidate
// list each tick observes. Mirrors the in-process style used by the
// other reconciler tests in this package.
type fakeRotationStore struct {
	mu         sync.Mutex
	candidates []*templateRotationCandidate
	err        error
	listCalls  int
	lastCutoff time.Time
}

func (f *fakeRotationStore) ListTemplatesReadyBefore(_ context.Context, cutoff time.Time) ([]*templateRotationCandidate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listCalls++
	f.lastCutoff = cutoff
	if f.err != nil {
		return nil, f.err
	}
	// Defensive copy so the test can mutate the staging slice between
	// ticks without breaking referential equality.
	out := make([]*templateRotationCandidate, len(f.candidates))
	copy(out, f.candidates)
	return out, nil
}

// fakeRotationMarker satisfies rotationMarker. Captures every ID it's
// asked to queue so the test can assert ordering; refuse makes it report
// each one not queued.
type fakeRotationMarker struct {
	mu     sync.Mutex
	calls  []rotationMarkCall
	refuse bool
}

type rotationMarkCall struct {
	ID string
}

func (f *fakeRotationMarker) QueueTemplateRotation(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, rotationMarkCall{ID: id})
	return !f.refuse
}

func newTestRotationReconciler(t *testing.T, cfg TemplateRotationConfig, store TemplateRotationStore, marker rotationMarker) *TemplateRotationReconciler {
	t.Helper()
	r, err := NewTemplateRotationReconciler(cfg, store, marker, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewTemplateRotationReconciler: %v", err)
	}
	if r == nil {
		t.Fatal("NewTemplateRotationReconciler returned nil despite config being enabled")
	}
	return r
}

// TestTemplateRotation_DisabledConfigReturnsNil proves the opt-in
// invariant: cfg.IsEnabled() false must hand back a nil reconciler so
// main.go's `if r == nil { return }` keeps the goroutine off. Without
// this, operators who upgrade past Phase 6 with default config would
// silently start a ticker that scans every interval and finds nothing.
func TestTemplateRotation_DisabledConfigReturnsNil(t *testing.T) {
	for _, tc := range []TemplateRotationConfig{
		{},                                // both zero
		{Interval: time.Hour, MaxAge: 0},  // interval set, max-age unset
		{Interval: 0, MaxAge: time.Hour},  // max-age set, interval unset
		{Interval: -1, MaxAge: time.Hour}, // negative interval (defensive)
		{Interval: time.Hour, MaxAge: -1}, // negative max-age (defensive)
	} {
		r, err := NewTemplateRotationReconciler(tc, &fakeRotationStore{}, &fakeRotationMarker{}, nil)
		if err != nil {
			t.Errorf("config %+v: err = %v, want nil", tc, err)
		}
		if r != nil {
			t.Errorf("config %+v: reconciler = %v, want nil (disabled)", tc, r)
		}
	}
}

// TestTemplateRotation_RejectsNilDepsWhenEnabled pins the validation
// arm. An operator enabling rotation but failing to wire the store or
// marker should surface immediately at boot, not silently no-op every
// tick.
func TestTemplateRotation_RejectsNilDepsWhenEnabled(t *testing.T) {
	cfg := TemplateRotationConfig{Interval: time.Hour, MaxAge: time.Hour}
	if _, err := NewTemplateRotationReconciler(cfg, nil, &fakeRotationMarker{}, nil); err == nil {
		t.Error("nil store accepted")
	}
	if _, err := NewTemplateRotationReconciler(cfg, &fakeRotationStore{}, nil, nil); err == nil {
		t.Error("nil marker accepted")
	}
}

// TestTemplateRotation_MarksEachStaleRow proves the happy path: every
// candidate returned by the store is queued exactly once, in the store's
// order.
func TestTemplateRotation_MarksEachStaleRow(t *testing.T) {
	store := &fakeRotationStore{
		candidates: []*templateRotationCandidate{
			{ID: "tpl-a", SavedAt: time.Now().Add(-40 * 24 * time.Hour)},
			{ID: "tpl-b", SavedAt: time.Now().Add(-31 * 24 * time.Hour)},
		},
	}
	marker := &fakeRotationMarker{}
	r := newTestRotationReconciler(t,
		TemplateRotationConfig{Interval: time.Hour, MaxAge: 30 * 24 * time.Hour},
		store, marker)

	stats, err := r.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if stats.Scanned != 2 || stats.Marked != 2 || stats.Skipped != 0 {
		t.Errorf("stats = %+v, want {Scanned:2 Marked:2 Skipped:0}", stats)
	}
	if len(marker.calls) != 2 || marker.calls[0].ID != "tpl-a" || marker.calls[1].ID != "tpl-b" {
		t.Fatalf("marker.calls = %+v, want tpl-a then tpl-b", marker.calls)
	}
}

// TestTemplateRotation_EmptyCandidateListIsFastNoop pins the
// steady-state behaviour: a tick with no stale rows must not queue
// anything.
func TestTemplateRotation_EmptyCandidateListIsFastNoop(t *testing.T) {
	store := &fakeRotationStore{candidates: nil}
	marker := &fakeRotationMarker{}
	r := newTestRotationReconciler(t,
		TemplateRotationConfig{Interval: time.Hour, MaxAge: time.Hour},
		store, marker)
	stats, err := r.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if stats.Scanned != 0 || stats.Marked != 0 {
		t.Errorf("stats = %+v, want zero-marked", stats)
	}
	if len(marker.calls) != 0 {
		t.Errorf("marker called %d times on empty candidate list", len(marker.calls))
	}
}

// TestTemplateRotation_PerRowFailureSkippedNotAborted proves the
// resilience contract: a row that is not queued (already queued, held
// off after a failed save) must not stop the reconciler from trying the
// next, or one such row could starve rotation for every other stale
// template in the same tick.
func TestTemplateRotation_PerRowFailureSkippedNotAborted(t *testing.T) {
	// A marker that queues nothing: the reconciler should record Skipped
	// for each, scan to the end, and return successfully.
	store := &fakeRotationStore{
		candidates: []*templateRotationCandidate{
			{ID: "tpl-a"},
			{ID: "tpl-b"},
			{ID: "tpl-c"},
		},
	}
	marker := &fakeRotationMarker{refuse: true}
	r := newTestRotationReconciler(t,
		TemplateRotationConfig{Interval: time.Hour, MaxAge: time.Hour},
		store, marker)

	stats, err := r.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce returned error: %v", err)
	}
	if stats.Scanned != 3 || stats.Marked != 0 || stats.Skipped != 3 {
		t.Errorf("stats = %+v, want {Scanned:3 Marked:0 Skipped:3}", stats)
	}
	if len(marker.calls) != 3 {
		t.Errorf("marker.calls = %d, want 3 (every row should be attempted)", len(marker.calls))
	}
}

// TestTemplateRotation_StoreErrorReturnedNotSwallowed pins the inverse
// arm: a store-list failure must propagate. The ticker wrapper in
// main.go logs and waits for the next tick; treating "DB down" as
// "scan returned zero rows" would silently disable rotation.
func TestTemplateRotation_StoreErrorReturnedNotSwallowed(t *testing.T) {
	store := &fakeRotationStore{err: errors.New("db down")}
	marker := &fakeRotationMarker{}
	r := newTestRotationReconciler(t,
		TemplateRotationConfig{Interval: time.Hour, MaxAge: time.Hour},
		store, marker)
	_, err := r.RunOnce(context.Background())
	if err == nil {
		t.Fatal("RunOnce swallowed store error")
	}
	if len(marker.calls) != 0 {
		t.Errorf("marker called %d times despite store failure", len(marker.calls))
	}
}

// TestTemplateRotation_CutoffComputedFromNow proves the time-math
// invariant: the store query cutoff must be now-MaxAge, not now alone
// (which would mark every ready template) and not zero (which would
// mark none). This is the easiest knob to misconfigure; pin it.
func TestTemplateRotation_CutoffComputedFromNow(t *testing.T) {
	fixedNow := time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC)
	store := &fakeRotationStore{}
	marker := &fakeRotationMarker{}
	r := newTestRotationReconciler(t,
		TemplateRotationConfig{Interval: time.Hour, MaxAge: 30 * 24 * time.Hour},
		store, marker)
	r.now = func() time.Time { return fixedNow }

	if _, err := r.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	wantCutoff := fixedNow.Add(-30 * 24 * time.Hour)
	if !store.lastCutoff.Equal(wantCutoff) {
		t.Errorf("cutoff = %v, want %v", store.lastCutoff, wantCutoff)
	}
}

func TestTemplateRotation_RunOnceEdgeBranches(t *testing.T) {
	t.Run("nil receiver", func(t *testing.T) {
		stats, err := (*TemplateRotationReconciler)(nil).RunOnce(context.Background())
		if err != nil {
			t.Fatalf("RunOnce(nil) error = %v, want nil", err)
		}
		if stats != (TemplateRotationStats{}) {
			t.Fatalf("RunOnce(nil) stats = %+v, want zero", stats)
		}
	})

	t.Run("skips nil and blank candidates", func(t *testing.T) {
		store := &fakeRotationStore{
			candidates: []*templateRotationCandidate{
				nil,
				{ID: ""},
				{ID: "tpl-ok", SavedAt: time.Now().Add(-31 * 24 * time.Hour)},
			},
		}
		marker := &fakeRotationMarker{}
		r := newTestRotationReconciler(t,
			TemplateRotationConfig{Interval: time.Hour, MaxAge: 30 * 24 * time.Hour},
			store, marker)

		stats, err := r.RunOnce(context.Background())
		if err != nil {
			t.Fatalf("RunOnce: %v", err)
		}
		if stats.Scanned != 3 || stats.Marked != 1 || stats.Skipped != 2 {
			t.Fatalf("stats = %+v, want {Scanned:3 Marked:1 Skipped:2}", stats)
		}
		if len(marker.calls) != 1 || marker.calls[0].ID != "tpl-ok" {
			t.Fatalf("marker.calls = %+v, want one replay for tpl-ok", marker.calls)
		}
	})

	t.Run("canceled context returns error before first mark", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		store := &fakeRotationStore{
			candidates: []*templateRotationCandidate{{ID: "tpl-a", SavedAt: time.Now().Add(-31 * 24 * time.Hour)}},
		}
		marker := &fakeRotationMarker{}
		r := newTestRotationReconciler(t,
			TemplateRotationConfig{Interval: time.Hour, MaxAge: 30 * 24 * time.Hour},
			store, marker)

		stats, err := r.RunOnce(ctx)
		if err == nil {
			t.Fatal("RunOnce(ctx canceled) returned nil error")
		}
		if stats.Scanned != 1 || stats.Marked != 0 || stats.Skipped != 0 {
			t.Fatalf("stats = %+v, want one scanned row and no marks", stats)
		}
		if len(marker.calls) != 0 {
			t.Fatalf("marker.calls = %+v, want none after cancellation", marker.calls)
		}
	})
}
