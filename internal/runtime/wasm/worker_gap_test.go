package wasm

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/wasm/worker"
)

// endingSupervisor reports undrained ends as worker.Supervisor does: a
// Stop's before Stop returns (stopEnds), a crash's from its watch (end).
type endingSupervisor struct {
	fakeSupervisor
	obs      func(string, worker.WorkerEnd)
	stopEnds map[string]worker.WorkerEnd
}

func (s *endingSupervisor) SetEndObserver(obs func(string, worker.WorkerEnd)) { s.obs = obs }

func (s *endingSupervisor) Stop(key string) error {
	if end := s.stopEnds[key]; end != "" {
		s.obs(key, end)
	}
	return s.fakeSupervisor.Stop(key)
}

func (s *endingSupervisor) end(key string, end worker.WorkerEnd) { s.obs(key, end) }

// gapMarks records the marks the driver files, as "sandbox:cause".
type gapMarks struct {
	mu  sync.Mutex
	got []string
}

func (g *gapMarks) note(sandboxID, cause string) {
	g.mu.Lock()
	g.got = append(g.got, sandboxID+":"+cause)
	g.mu.Unlock()
}

func (g *gapMarks) list() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := append([]string(nil), g.got...)
	slices.Sort(out)
	return out
}

func gapDriver(t *testing.T, log *bytes.Buffer) (*Driver, *endingSupervisor, *gapMarks) {
	t.Helper()
	d := New(Config{RunDir: t.TempDir()}, slog.New(slog.NewTextHandler(log, nil)))
	sup := &endingSupervisor{stopEnds: map[string]worker.WorkerEnd{}}
	marks := &gapMarks{}
	d.SetWorkerGapRecorder(marks.note)
	d.SetWorkerSupervisor(sup)
	d.SetWorkerClientFactory(func(string) WorkerClient { return &recordingWorkerClient{} })
	return d, sup, marks
}

// TestWorkerEndMarksTheSandboxesItServed (#2335): a worker's undrained end
// is marked under each sandbox the driver runs on it, and under no other.
func TestWorkerEndMarksTheSandboxesItServed(t *testing.T) {
	for _, tc := range []struct {
		name string
		// insts: sandbox -> the worker key it runs on ("" for its own).
		insts map[string]string
		key   string
		want  []string
	}{
		{name: "a sandbox's own worker", insts: map[string]string{"sb-1": "", "sb-2": ""}, key: "sb-1", want: []string{"sb-1:crashed"}},
		{name: "a claimed warm slot", insts: map[string]string{"sb-2": "warm-7"}, key: "warm-7", want: []string{"sb-2:crashed"}},
		{name: "a warm slot no sandbox claimed", insts: map[string]string{"sb-2": "warm-7"}, key: "warm-8"},
		{name: "a resident host runs many", insts: map[string]string{"sb-3": "rh-a-0", "sb-4": "rh-a-0", "sb-5": "rh-b-0"}, key: "rh-a-0",
			want: []string{"sb-3:crashed", "sb-4:crashed"}},
		{name: "a resident host reaped idle", key: "rh-a-0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var log bytes.Buffer
			d, sup, marks := gapDriver(t, &log)
			for id, key := range tc.insts {
				d.byID[id] = &sandboxInstance{sandboxID: id, workerKey: key}
			}
			sup.end(tc.key, worker.WorkerEndCrashed)
			if got := marks.list(); !slices.Equal(got, tc.want) {
				t.Fatalf("marks %v, want %v", got, tc.want)
			}
			if !strings.Contains(log.String(), "records may be missing") || !strings.Contains(log.String(), "worker="+tc.key) {
				t.Fatalf("no log line for the end of %s:\n%s", tc.key, log.String())
			}
		})
	}
}

// TestDestroyMarksItsWorkersEnd: Destroy takes the sandbox off the driver's
// list before it stops the worker, and the worker's end is still marked
// under it; a drained end and a resident host's sandbox leave none.
func TestDestroyMarksItsWorkersEnd(t *testing.T) {
	for _, tc := range []struct {
		name     string
		inst     *sandboxInstance
		stopEnds map[string]worker.WorkerEnd
		want     []string
	}{
		{name: "its own worker, killed", inst: &sandboxInstance{sandboxID: "sb-1"},
			stopEnds: map[string]worker.WorkerEnd{"sb-1": worker.WorkerEndKilled}, want: []string{"sb-1:killed"}},
		{name: "a warm slot it claimed, unwritten", inst: &sandboxInstance{sandboxID: "sb-1", workerKey: "warm-3", fromWarmPool: true},
			stopEnds: map[string]worker.WorkerEnd{"warm-3": worker.WorkerEndUnwritten}, want: []string{"sb-1:unwritten"}},
		{name: "a sandbox the driver does not list", stopEnds: map[string]worker.WorkerEnd{"sb-1": worker.WorkerEndKilled}, want: []string{"sb-1:killed"}},
		{name: "its own worker, drained", inst: &sandboxInstance{sandboxID: "sb-1"}},
		{name: "a resident host's sandbox", inst: &sandboxInstance{sandboxID: "sb-1", workerKey: "rh-a-0", fromResidentHost: true},
			stopEnds: map[string]worker.WorkerEnd{"rh-a-0": worker.WorkerEndKilled}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, sup, marks := gapDriver(t, new(bytes.Buffer))
			sup.stopEnds = tc.stopEnds
			if tc.inst != nil {
				d.byID["sb-1"] = tc.inst
			}
			if err := d.Destroy(context.Background(), &models.Sandbox{ID: "sb-1"}); err != nil {
				t.Fatalf("Destroy: %v", err)
			}
			if got := marks.list(); !slices.Equal(got, tc.want) {
				t.Fatalf("marks %v, want %v", got, tc.want)
			}
			d.mu.Lock()
			left := len(d.destroying)
			d.mu.Unlock()
			if left != 0 {
				t.Fatalf("Destroy left %d workers named for it", left)
			}
		})
	}
}

// TestWorkerEndWiring: both supervisors report to the driver; one that
// cannot (a test fake) is still taken; no recorder means the log alone.
func TestWorkerEndWiring(t *testing.T) {
	var log bytes.Buffer
	d := New(Config{RunDir: t.TempDir()}, slog.New(slog.NewTextHandler(&log, nil)))
	resident := &endingSupervisor{}
	d.SetResidentHostSupervisor(resident)
	d.SetWorkerSupervisor(&fakeSupervisor{})
	if resident.obs == nil {
		t.Fatal("the resident-host supervisor reports no ends to the driver")
	}
	d.byID["sb-9"] = &sandboxInstance{sandboxID: "sb-9", workerKey: "rh-a-0", fromResidentHost: true}
	resident.end("rh-a-0", worker.WorkerEndCrashed)
	if !strings.Contains(log.String(), "sandboxes=1") {
		t.Fatalf("log:\n%s", log.String())
	}
	marks := &gapMarks{}
	d.SetWorkerGapRecorder(marks.note)
	resident.end("rh-a-0", worker.WorkerEndQuarantined)
	if got := marks.list(); !slices.Equal(got, []string{"sb-9:quarantined"}) {
		t.Fatalf("marks %v", got)
	}
}

// TestWorkerGapMarksOncePerMinute (#2379 review): a mark is written past
// the sandbox's audit budget, so a worker that serves and then crashes in
// a loop gets at most one mark per sandbox per minute, and one log line
// per minute; the rest are counted.
func TestWorkerGapMarksOncePerMinute(t *testing.T) {
	t0 := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	now := t0
	prev := workerGapClock
	workerGapClock = func() time.Time { return now }
	t.Cleanup(func() { workerGapClock = prev })
	var log bytes.Buffer
	d, sup, marks := gapDriver(t, &log)
	d.byID["sb-3"] = &sandboxInstance{sandboxID: "sb-3", workerKey: "rh-a-0"}
	d.byID["sb-4"] = &sandboxInstance{sandboxID: "sb-4", workerKey: "rh-a-0"}
	d.byID["sb-5"] = &sandboxInstance{sandboxID: "sb-5", workerKey: "rh-b-0"}
	skipped0 := workerGapMarksSkipped.Value()
	for _, step := range []struct {
		at        time.Duration
		key       string
		wantMarks []string // all marks so far
		wantLines int      // log lines so far
		wantSkip  int64    // marks skipped so far
	}{
		{at: 0, key: "rh-a-0", wantMarks: []string{"sb-3:crashed", "sb-4:crashed"}, wantLines: 1},
		{at: time.Second, key: "rh-a-0", wantMarks: []string{"sb-3:crashed", "sb-4:crashed"}, wantLines: 1, wantSkip: 2},
		{at: 2 * time.Second, key: "rh-b-0", wantMarks: []string{"sb-3:crashed", "sb-4:crashed", "sb-5:crashed"}, wantLines: 2, wantSkip: 2},
		{at: 59 * time.Second, key: "rh-a-0", wantMarks: []string{"sb-3:crashed", "sb-4:crashed", "sb-5:crashed"}, wantLines: 2, wantSkip: 4},
		{at: time.Minute, key: "rh-a-0", wantMarks: []string{"sb-3:crashed", "sb-3:crashed", "sb-4:crashed", "sb-4:crashed", "sb-5:crashed"}, wantLines: 3, wantSkip: 4},
	} {
		now = t0.Add(step.at)
		sup.end(step.key, worker.WorkerEndCrashed)
		if got := marks.list(); !slices.Equal(got, step.wantMarks) {
			t.Fatalf("at %v: marks %v, want %v", step.at, got, step.wantMarks)
		}
		if got := strings.Count(log.String(), "records may be missing"); got != step.wantLines {
			t.Fatalf("at %v: %d log lines, want %d:\n%s", step.at, got, step.wantLines, log.String())
		}
		if got := workerGapMarksSkipped.Value() - skipped0; got != step.wantSkip {
			t.Fatalf("at %v: %d marks skipped, want %d", step.at, got, step.wantSkip)
		}
	}
	// The line a minute on says how many ends the quiet minute hid.
	if !strings.Contains(log.String(), "ends_not_logged=2") {
		t.Fatalf("the next line does not count the ends it did not log:\n%s", log.String())
	}
}

// TestGapLimitPrunes: the limit forgets names past the window once it
// holds workerGapPruneAt of them, keeps the ones inside it, and names each
// one it forgets.
func TestGapLimitPrunes(t *testing.T) {
	t0 := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	var l gapLimit
	var dropped []string
	drop := func(n string) { dropped = append(dropped, n) }
	for i := 0; i < workerGapPruneAt-1; i++ {
		l.take(fmt.Sprintf("old-%d", i), t0, drop)
	}
	l.take("recent", t0.Add(30*time.Second), drop)
	if !l.take("new", t0.Add(time.Minute), drop) {
		t.Fatal("a new name was refused")
	}
	if len(l.last) != 2 || l.last["recent"].IsZero() || l.last["new"].IsZero() {
		t.Fatalf("after the prune the limit holds %d names, want recent and new", len(l.last))
	}
	if len(dropped) != workerGapPruneAt-1 || slices.Contains(dropped, "recent") {
		t.Fatalf("the prune named %d dropped names (recent among them: %v), want the %d old ones",
			len(dropped), slices.Contains(dropped, "recent"), workerGapPruneAt-1)
	}
	if l.take("recent", t0.Add(time.Minute), drop) {
		t.Fatal("a name inside its window was let through")
	}
}

// TestGapLimitPrunesInLinearTime (#2379 review): a mass crash puts more
// fresh names in the limit than workerGapPruneAt. A take must not then
// scan the whole map each time, which made n takes O(n²) under d.mu: the
// prunes over n takes visit at most 2n names. A minute on, the names
// past their window go at the next take.
func TestGapLimitPrunesInLinearTime(t *testing.T) {
	t0 := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	var l gapLimit
	const n = 5000
	for i := 0; i < n; i++ {
		if !l.take(fmt.Sprintf("sb-%d", i), t0.Add(time.Duration(i)*time.Millisecond), nil) {
			t.Fatalf("take %d refused a new name", i)
		}
	}
	if len(l.last) != n {
		t.Fatalf("the limit holds %d names, want all %d: each is inside its minute", len(l.last), n)
	}
	if l.scanned > 2*n {
		t.Fatalf("the prunes visited %d names over %d takes, want at most %d", l.scanned, n, 2*n)
	}
	late := t0.Add(2 * time.Minute)
	if !l.take("sb-late", late, nil) {
		t.Fatal("a new name was refused")
	}
	if len(l.last) != 1 {
		t.Fatalf("a minute after the crashes the limit still holds %d names, want 1", len(l.last))
	}
	if !l.take("sb-0", late.Add(time.Second), nil) {
		t.Fatal("a name past its window was refused")
	}
}

// TestWorkerGapForgetsUnloggedEnds (#2379 review): a worker's count of
// ends not logged goes when its entry in the log limit goes, so a node
// whose workers come and go keeps no count for a worker that is gone. A
// worker still inside its minute keeps its count.
func TestWorkerGapForgetsUnloggedEnds(t *testing.T) {
	t0 := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	now := t0
	prev := workerGapClock
	workerGapClock = func() time.Time { return now }
	t.Cleanup(func() { workerGapClock = prev })
	d, sup, _ := gapDriver(t, &bytes.Buffer{})
	for i := 0; i < workerGapPruneAt; i++ {
		sup.end(fmt.Sprintf("w-%d", i), worker.WorkerEndCrashed)
	}
	// w-0 ends again inside its minute: not logged, counted.
	sup.end("w-0", worker.WorkerEndCrashed)
	// A prune that finds nothing past its window yet; the next comes a
	// minute after it.
	now = t0.Add(30 * time.Second)
	sup.end("w-tick", worker.WorkerEndCrashed)
	now = t0.Add(60 * time.Second)
	sup.end("w-fresh", worker.WorkerEndCrashed)
	now = t0.Add(61 * time.Second)
	sup.end("w-fresh", worker.WorkerEndCrashed)
	d.mu.Lock()
	before := maps.Clone(d.gapUnlogged)
	d.mu.Unlock()
	if !maps.Equal(before, map[string]int{"w-0": 1, "w-fresh": 1}) {
		t.Fatalf("ends not logged %v, want w-0 and w-fresh at 1", before)
	}
	// The w-* and w-tick are past their minute; w-fresh is not.
	now = t0.Add(95 * time.Second)
	sup.end("w-new", worker.WorkerEndCrashed)
	d.mu.Lock()
	defer d.mu.Unlock()
	if !maps.Equal(d.gapUnlogged, map[string]int{"w-fresh": 1}) {
		t.Fatalf("after the prune, ends not logged %v, want only w-fresh at 1", d.gapUnlogged)
	}
	if len(d.gapLogs.last) != 2 {
		t.Fatalf("the log limit holds %d workers, want w-fresh and w-new", len(d.gapLogs.last))
	}
}

// TestWorkerCrashLoopMarksOnce: a real supervisor whose worker says it
// serves and then fails, respawned in a loop (after a short wait that
// doubles, #2381) until it has started 5 times, leaves one mark under its
// sandbox, and one trailing mark for the ends the limit skipped (#2057). A
// worker that fails before it serves leaves none.
func TestWorkerCrashLoopMarksOnce(t *testing.T) {
	for _, tc := range []struct {
		name   string
		script string
		want   []string
	}{
		{name: "fails at its start", script: "exit 1"},
		{name: "serves, then fails", script: `printf x >&"$` + worker.ReadyFDEnv + `"; exit 1`, want: []string{"sb-loop:crashed", "sb-loop:crashed"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := New(Config{RunDir: t.TempDir()}, slog.New(slog.NewTextHandler(io.Discard, nil)))
			var spawns atomic.Int64
			sup := worker.NewSupervisor(func(context.Context, string) (*exec.Cmd, error) {
				spawns.Add(1)
				return exec.Command("/bin/sh", "-c", tc.script), nil
			})
			marks := &gapMarks{}
			d.SetWorkerGapRecorder(marks.note)
			d.SetWorkerSupervisor(sup)
			d.byID["sb-loop"] = &sandboxInstance{sandboxID: "sb-loop"}
			// The shell never listens: the path only names the slot.
			sock := filepath.Join(t.TempDir(), "s.sock")
			if err := sup.Ensure(context.Background(), "sb-loop", sock); err != nil {
				t.Fatal(err)
			}
			// The waits before the 5th start add up to 1.5 s.
			deadline := time.Now().Add(20 * time.Second)
			for spawns.Load() < 5 && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if err := sup.Stop("sb-loop"); err != nil {
				t.Fatal(err)
			}
			// The loop's later ends owe the sandbox one trailing mark
			// (#2057), taken here as before the log closes.
			for id, cause := range d.TakeWorkerGapMarks() {
				marks.note(id, cause)
			}
			if s := spawns.Load(); s < 5 {
				t.Fatalf("only %d starts: the loop did not run", s)
			}
			if got := marks.list(); !slices.Equal(got, tc.want) {
				t.Fatalf("%d starts left marks %v, want %v", spawns.Load(), got, tc.want)
			}
		})
	}
}

// residentServedBytesPerDelete streams deletes on one resident host at rate
// a window (residentServedFor), past a full window first, so each remember
// drops about one entry as it adds one. It returns the bytes allocated per
// remember.
func residentServedBytesPerDelete(t *testing.T, rate int) float64 {
	t.Helper()
	d := New(Config{RunDir: t.TempDir()}, nil)
	d.mu.Lock()
	defer d.mu.Unlock()
	ids := make([]string, 2*rate)
	for i := range ids {
		ids[i] = fmt.Sprintf("sb-%d", i)
	}
	gap := residentServedFor / time.Duration(rate)
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	for i := range rate {
		d.rememberResidentServed("rh-0-0", ids[i], now)
		now = now.Add(gap)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := range rate {
		d.rememberResidentServed("rh-0-0", ids[rate+i], now)
		now = now.Add(gap)
	}
	runtime.ReadMemStats(&after)
	if n := len(d.residentServed["rh-0-0"]); n < rate-1 || n > rate+1 {
		t.Fatalf("the host lists %d sandboxes, want about %d: the stream is not steady", n, rate)
	}
	return float64(after.TotalAlloc-before.TotalAlloc) / float64(rate)
}

// TestResidentServedCostIsFlat (#2449): with a steady stream of deletes on
// one resident host, a remember costs about the same at 20,000 deletes a
// window as at 1,000. Before, each one that dropped an entry copied the
// whole list: 20 times the bytes, and the stream the square of it, under
// d.mu.
func TestResidentServedCostIsFlat(t *testing.T) {
	small := residentServedBytesPerDelete(t, 1_000)
	large := residentServedBytesPerDelete(t, 20_000)
	t.Logf("%.0f bytes a delete at 1,000 deletes a window, %.0f at 20,000", small, large)
	if large > 3*small+256 {
		t.Fatalf("%.0f bytes a delete at 20,000 a window, %.0f at 1,000: the cost grows with the list", large, small)
	}
}

// TestResidentServedGivesBackABurst (#2449): once a burst's entries pass
// their time, the few left are copied out of the burst's array, so it can
// go. A drop that leaves most of an array in use copies nothing.
func TestResidentServedGivesBackABurst(t *testing.T) {
	t0 := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	d := New(Config{RunDir: t.TempDir()}, nil)
	d.mu.Lock()
	defer d.mu.Unlock()
	const burst = 10_000
	for i := range burst {
		d.rememberResidentServed("rh-0-0", fmt.Sprintf("sb-%d", i), t0.Add(time.Duration(i)*time.Millisecond))
	}
	all := d.residentServed["rh-0-0"]
	// Entry i is kept until t0+i ms+residentServedFor, and an entry at its
	// time is past it: this is the time of the 11th from last.
	now := t0.Add(residentServedFor + (burst-11)*time.Millisecond)
	left := d.liveResidentServed("rh-0-0", now)
	if len(left) != 10 || left[0].sandboxID != fmt.Sprintf("sb-%d", burst-10) {
		t.Fatalf("%d left, first %+v: want the burst's last 10", len(left), left[0])
	}
	if &left[0] == &all[burst-10] {
		t.Fatal("the 10 left are still in the burst's array: its memory is held")
	}
	if all[0].sandboxID != "" {
		t.Fatalf("a dropped entry still names %q in the old array", all[0].sandboxID)
	}
	next := d.liveResidentServed("rh-0-0", now.Add(time.Millisecond))
	if len(next) != 9 || &next[0] != &left[1] {
		t.Fatal("dropping one of 10 copied the other 9")
	}
}
