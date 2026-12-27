package wasm

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/wasm/worker"
)

// fakeGapTimers stands in workerGapAfter: it keeps each trailing mark's
// timer, for the test to fire or to see stopped.
type fakeGapTimers struct {
	mu     sync.Mutex
	timers []*fakeGapTimer
}

type fakeGapTimer struct {
	wait    time.Duration
	fire    func()
	stopped bool
}

func (t *fakeGapTimer) Stop() bool {
	was := !t.stopped
	t.stopped = true
	return was
}

func standInGapTimers(t *testing.T) *fakeGapTimers {
	t.Helper()
	f := &fakeGapTimers{}
	prev := workerGapAfter
	workerGapAfter = func(d time.Duration, fire func()) gapTimer {
		f.mu.Lock()
		defer f.mu.Unlock()
		tm := &fakeGapTimer{wait: d}
		// A timer that fired is spent, as a time.Timer's is.
		tm.fire = func() {
			f.mu.Lock()
			tm.stopped = true
			f.mu.Unlock()
			fire()
		}
		f.timers = append(f.timers, tm)
		return tm
	}
	t.Cleanup(func() { workerGapAfter = prev })
	return f
}

// armed is how many timers are armed and not stopped.
func (f *fakeGapTimers) armed() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, tm := range f.timers {
		if !tm.stopped {
			n++
		}
	}
	return n
}

func (f *fakeGapTimers) last() *fakeGapTimer {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.timers[len(f.timers)-1]
}

// TestTrailingGapMark (#2057): an end the once-a-minute limit skips is not
// left without a mark. The sandbox is owed one, written when its minute is
// up, with the worse cause of the ends it covers; a mark that gets through
// first covers it; Destroy writes it at once, and TakeWorkerGapMarks hands
// it over. One
// timer per owed mark, never more, and none once it is written.
func TestTrailingGapMark(t *testing.T) {
	t0 := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	now := t0
	prev := workerGapClock
	workerGapClock = func() time.Time { return now }
	t.Cleanup(func() { workerGapClock = prev })
	timers := standInGapTimers(t)
	d, sup, marks := gapDriver(t, new(bytes.Buffer))
	d.byID["sb-3"] = &sandboxInstance{sandboxID: "sb-3", workerKey: "rh-a-0"}
	trailing0 := workerGapMarksTrailing.Value()
	at := func(off time.Duration) { now = t0.Add(off) }
	check := func(step string, wantMarks []string, wantArmed int) {
		t.Helper()
		if got := marks.list(); !slices.Equal(got, wantMarks) {
			t.Fatalf("%s: marks %v, want %v", step, got, wantMarks)
		}
		if got := timers.armed(); got != wantArmed {
			t.Fatalf("%s: %d timers armed, want %d", step, got, wantArmed)
		}
		d.mu.Lock()
		owed := len(d.gapTrailing)
		d.mu.Unlock()
		if owed != wantArmed {
			t.Fatalf("%s: %d marks owed, want %d (one timer each)", step, owed, wantArmed)
		}
	}

	at(0)
	sup.end("rh-a-0", worker.WorkerEndCrashed)
	check("the first end", []string{"sb-3:crashed"}, 0)

	at(time.Second)
	sup.end("rh-a-0", worker.WorkerEndKilledWriting)
	check("a second end in the minute", []string{"sb-3:crashed"}, 1)
	if w := timers.last().wait; w != 59*time.Second {
		t.Fatalf("the trailing mark waits %v, want the rest of the minute, 59s", w)
	}
	at(2 * time.Second)
	sup.end("rh-a-0", worker.WorkerEndKilled)
	check("a third end folds into the owed mark", []string{"sb-3:crashed"}, 1)

	at(time.Minute)
	timers.last().fire()
	check("the minute is up", []string{"sb-3:crashed", "sb-3:killed"}, 0)
	if got := workerGapMarksTrailing.Value() - trailing0; got != 1 {
		t.Fatalf("aerolvm_wasm_worker_gap_marks_trailing_total +%d, want +1", got)
	}

	// The trailing mark starts the next minute: an end in it is owed a
	// mark again, and a mark that gets through first covers it.
	at(time.Minute + time.Second)
	sup.end("rh-a-0", worker.WorkerEndKilledWriting)
	check("an end in the trailing mark's minute", []string{"sb-3:crashed", "sb-3:killed"}, 1)
	owed := timers.last()
	at(2*time.Minute + time.Second)
	sup.end("rh-a-0", worker.WorkerEndCrashed)
	check("a mark that gets through covers the owed one", []string{"sb-3:crashed", "sb-3:crashed", "sb-3:killed"}, 0)
	owed.fire()
	check("a timer that fires after it was covered writes nothing", []string{"sb-3:crashed", "sb-3:crashed", "sb-3:killed"}, 0)

	// Destroy writes the owed mark at once, with only killed_writing ends
	// in it, and leaves no timer behind its sandbox.
	at(2*time.Minute + 2*time.Second)
	sup.end("rh-a-0", worker.WorkerEndKilledWriting)
	check("owed before Destroy", []string{"sb-3:crashed", "sb-3:crashed", "sb-3:killed"}, 1)
	d.byID["sb-3"].fromResidentHost = true
	if err := d.Destroy(context.Background(), &models.Sandbox{ID: "sb-3"}); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	check("after Destroy", []string{"sb-3:crashed", "sb-3:crashed", "sb-3:killed", "sb-3:killed_writing"}, 0)
	if got := workerGapMarksTrailing.Value() - trailing0; got != 2 {
		t.Fatalf("aerolvm_wasm_worker_gap_marks_trailing_total +%d, want +2", got)
	}
	d.flushTrailingMark("sb-3")
	if owed := d.TakeWorkerGapMarks(); len(owed) != 0 {
		t.Fatalf("TakeWorkerGapMarks handed over %v with none owed", owed)
	}
}

// TestGapMarkForSeveralEndsSaysTheWorse (#2057): a mark that covers two
// ends says the worse cause. worker_killed_writing says some records may
// be in the spill file; any other cause says they are lost, so it is the
// worse, and of two such the first stands. That holds where a skipped end
// folds into the owed mark, and where a mark the limit lets through covers
// the owed one: it is written at once, the owed one never.
func TestGapMarkForSeveralEndsSaysTheWorse(t *testing.T) {
	for _, tc := range []struct {
		name string
		// owed is skipped in the minute; then is skipped too (fold), or
		// comes when the minute is up and gets through (through).
		owed, then worker.WorkerEnd
		through    bool
		want       worker.WorkerEnd
	}{
		{name: "fold: a loss, then killed in the last write", owed: worker.WorkerEndCrashed, then: worker.WorkerEndKilledWriting, want: worker.WorkerEndCrashed},
		{name: "fold: killed in the last write, then a loss", owed: worker.WorkerEndKilledWriting, then: worker.WorkerEndKilled, want: worker.WorkerEndKilled},
		{name: "fold: killed in the last write twice", owed: worker.WorkerEndKilledWriting, then: worker.WorkerEndKilledWriting, want: worker.WorkerEndKilledWriting},
		{name: "fold: two losses, the first stands", owed: worker.WorkerEndKilled, then: worker.WorkerEndCrashed, want: worker.WorkerEndKilled},
		{name: "through: a loss owed, then killed in the last write", owed: worker.WorkerEndCrashed, then: worker.WorkerEndKilledWriting, through: true, want: worker.WorkerEndCrashed},
		{name: "through: killed in the last write owed, then a loss", owed: worker.WorkerEndKilledWriting, then: worker.WorkerEndCrashed, through: true, want: worker.WorkerEndCrashed},
		{name: "through: killed in the last write twice", owed: worker.WorkerEndKilledWriting, then: worker.WorkerEndKilledWriting, through: true, want: worker.WorkerEndKilledWriting},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t0 := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
			now := t0
			prev := workerGapClock
			workerGapClock = func() time.Time { return now }
			t.Cleanup(func() { workerGapClock = prev })
			timers := standInGapTimers(t)
			d, sup, marks := gapDriver(t, new(bytes.Buffer))
			d.byID["sb-3"] = &sandboxInstance{sandboxID: "sb-3", workerKey: "rh-a-0"}
			sup.end("rh-a-0", worker.WorkerEndKilledWriting) // the minute's mark
			now = t0.Add(time.Second)
			sup.end("rh-a-0", tc.owed)
			if tc.through {
				// The minute is up and the timer has not run yet: it waits
				// on d.mu, or on the scheduler.
				now = t0.Add(time.Minute)
				sup.end("rh-a-0", tc.then)
			} else {
				now = t0.Add(2 * time.Second)
				sup.end("rh-a-0", tc.then)
				now = t0.Add(time.Minute)
				timers.last().fire()
			}
			want := []string{"sb-3:" + string(worker.WorkerEndKilledWriting), "sb-3:" + string(tc.want)}
			slices.Sort(want)
			if got := marks.list(); !slices.Equal(got, want) {
				t.Fatalf("marks %v, want %v", got, want)
			}
			if n := timers.armed(); n != 0 {
				t.Fatalf("%d timers still armed", n)
			}
		})
	}
}

// TestTrailingGapMarksAreBoundedAt100kSandboxes (#2057): one resident host
// serving 100,000 sandboxes ends three times in a minute. The first end
// marks each sandbox; the second has each owed one mark, with one timer
// each; the third adds none. TakeWorkerGapMarks, which sandboxd runs
// before its audit log closes, hands all of them over and stops every
// timer.
// With real timers it logs what the owed marks cost in memory.
func TestTrailingGapMarksAreBoundedAt100kSandboxes(t *testing.T) {
	if testing.Short() {
		t.Skip("100,000 sandboxes")
	}
	const sandboxes = 100_000
	t0 := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	now := t0
	prev := workerGapClock
	workerGapClock = func() time.Time { return now }
	t.Cleanup(func() { workerGapClock = prev })
	var armed, stopped countingAfter
	prevAfter := workerGapAfter
	workerGapAfter = func(d time.Duration, f func()) gapTimer {
		armed.add()
		return countedTimer{Timer: time.AfterFunc(d, f), stopped: &stopped}
	}
	t.Cleanup(func() { workerGapAfter = prevAfter })
	d, sup, marks := gapDriver(t, new(bytes.Buffer))
	for i := range sandboxes {
		id := fmt.Sprintf("sb-%06d", i)
		d.byID[id] = &sandboxInstance{sandboxID: id, workerKey: "rh-a-0"}
	}
	sup.end("rh-a-0", worker.WorkerEndCrashed)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	now = t0.Add(time.Second)
	sup.end("rh-a-0", worker.WorkerEndCrashed)
	runtime.GC()
	runtime.ReadMemStats(&after)
	now = t0.Add(2 * time.Second)
	sup.end("rh-a-0", worker.WorkerEndKilled)
	if got := armed.n(); got != sandboxes {
		t.Fatalf("%d timers armed for %d sandboxes, want one each", got, sandboxes)
	}
	t.Logf("%d owed marks: %.0f bytes of heap each, %.1f MiB in all", sandboxes,
		float64(after.HeapAlloc-before.HeapAlloc)/sandboxes, float64(after.HeapAlloc-before.HeapAlloc)/(1<<20))
	taken := d.TakeWorkerGapMarks()
	if len(taken) != sandboxes {
		t.Fatalf("TakeWorkerGapMarks handed over %d, want %d", len(taken), sandboxes)
	}
	if got := stopped.n(); got != sandboxes {
		t.Fatalf("%d of %d timers stopped by the take", got, sandboxes)
	}
	d.mu.Lock()
	owed := len(d.gapTrailing)
	d.mu.Unlock()
	if owed != 0 {
		t.Fatalf("%d marks still owed after the take", owed)
	}
	if got := len(marks.list()); got != sandboxes {
		t.Fatalf("%d marks written, want %d: one per sandbox, the trailing ones handed over", got, sandboxes)
	}
}

type countingAfter struct {
	mu    sync.Mutex
	count int
}

func (c *countingAfter) add() {
	c.mu.Lock()
	c.count++
	c.mu.Unlock()
}

func (c *countingAfter) n() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.count
}

type countedTimer struct {
	*time.Timer
	stopped *countingAfter
}

func (t countedTimer) Stop() bool {
	if t.Timer.Stop() {
		t.stopped.add()
		return true
	}
	return false
}

// TestTakeWorkerGapMarks (#2057): the take hands over each owed mark with
// its cause and stops its timer, on a driver with no mark yet (its limit's
// map never made) without a panic, and starts each sandbox's next minute:
// an end right after it is owed a mark again, not let through. A second
// take hands over nothing.
func TestTakeWorkerGapMarks(t *testing.T) {
	t0 := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	prev := workerGapClock
	workerGapClock = func() time.Time { return t0 }
	t.Cleanup(func() { workerGapClock = prev })
	timers := standInGapTimers(t)
	d, sup, marks := gapDriver(t, new(bytes.Buffer))
	d.byID["sb-1"] = &sandboxInstance{sandboxID: "sb-1", workerKey: "rh-a-0"}
	tm := &fakeGapTimer{}
	d.gapTrailing = map[string]*trailingGapMark{"sb-1": {cause: worker.WorkerEndKilled, timer: tm}}
	trailing0 := workerGapMarksTrailing.Value()
	if got := d.TakeWorkerGapMarks(); !maps.Equal(got, map[string]string{"sb-1": "killed"}) {
		t.Fatalf("TakeWorkerGapMarks = %v, want sb-1's killed", got)
	}
	if !tm.stopped || len(d.gapTrailing) != 0 {
		t.Fatalf("timer stopped %v, %d still owed", tm.stopped, len(d.gapTrailing))
	}
	if got := workerGapMarksTrailing.Value() - trailing0; got != 1 {
		t.Fatalf("aerolvm_wasm_worker_gap_marks_trailing_total +%d, want +1", got)
	}
	sup.end("rh-a-0", worker.WorkerEndCrashed)
	if got := marks.list(); len(got) != 0 || timers.armed() != 1 {
		t.Fatalf("an end in the minute the take started: marks %v, %d timers; want it owed", got, timers.armed())
	}
	d.mu.Lock()
	d.dropTrailingMark("sb-1")
	d.mu.Unlock()
	if got := d.TakeWorkerGapMarks(); got != nil {
		t.Fatalf("a take with none owed = %v", got)
	}
}
