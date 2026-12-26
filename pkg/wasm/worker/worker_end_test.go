package worker

import (
	"context"
	"expvar"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// TestWorkerEndOf: which ends may have lost records (#2335). Exit 0 is the
// worker's own drained stop, and a SIGTERM death came before the worker
// served; both leave no mark. Without a status, only a kill or an end Stop
// did not ask for does.
func TestWorkerEndOf(t *testing.T) {
	exited := func(code int) workerExitStatus { return workerExitStatus{known: true, code: code} }
	signalled := func(sig syscall.Signal) workerExitStatus { return workerExitStatus{known: true, code: -1, signal: sig} }
	unknown := workerExitStatus{}
	for _, tc := range []struct {
		name                         string
		exit                         workerExitStatus
		quarantined, stopped, killed bool
		want                         WorkerEnd
	}{
		{name: "drained on Stop's SIGTERM", exit: exited(0), stopped: true},
		{name: "drained on someone else's SIGTERM", exit: exited(0)},
		{name: "exited 0 as Stop's SIGKILL went out", exit: exited(0), stopped: true, killed: true},
		{name: "SIGTERM before the handler", exit: signalled(syscall.SIGTERM), stopped: true},
		{name: "its last write failed", exit: exited(workerStopUnwritten), stopped: true, want: WorkerEndUnwritten},
		{name: "its last write failed, outside a Stop", exit: exited(workerStopUnwritten), want: WorkerEndUnwritten},
		{name: "Stop killed it after the grace", exit: signalled(syscall.SIGKILL), stopped: true, killed: true, want: WorkerEndKilled},
		{name: "a kernel SIGKILL during the grace", exit: signalled(syscall.SIGKILL), stopped: true, want: WorkerEndCrashed},
		{name: "a panic during the grace", exit: exited(2), stopped: true, killed: true, want: WorkerEndCrashed},
		{name: "a panic", exit: exited(2), want: WorkerEndCrashed},
		{name: "a start-up error", exit: exited(1), want: WorkerEndCrashed},
		{name: "its syscall filter", exit: signalled(syscall.SIGSYS), want: WorkerEndCrashed},
		{name: "quarantined, killed by the quarantine", exit: signalled(syscall.SIGKILL), quarantined: true, want: WorkerEndQuarantined},
		{name: "quarantined, then stopped", exit: exited(0), quarantined: true, stopped: true, killed: true, want: WorkerEndQuarantined},
		{name: "no status: exited within the grace", exit: unknown, stopped: true},
		{name: "no status: Stop killed it", exit: unknown, stopped: true, killed: true, want: WorkerEndKilled},
		{name: "no status: ended unasked", exit: unknown, want: WorkerEndCrashed},
		{name: "no status: quarantined", exit: unknown, quarantined: true, want: WorkerEndQuarantined},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := workerEndOf(tc.exit, tc.quarantined, tc.stopped, tc.killed); got != tc.want {
				t.Fatalf("workerEndOf = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestExitStatusOf reads a real process's status; nil is no status.
func TestExitStatusOf(t *testing.T) {
	if st := exitStatusOf(nil); st.known {
		t.Fatalf("no process state read as %+v", st)
	}
	for _, tc := range []struct {
		script string
		want   workerExitStatus
	}{
		{"exit 0", workerExitStatus{known: true}},
		{"exit 4", workerExitStatus{known: true, code: 4}},
		{"kill -KILL $$", workerExitStatus{known: true, code: -1, signal: syscall.SIGKILL}},
		{"kill -TERM $$", workerExitStatus{known: true, code: -1, signal: syscall.SIGTERM}},
	} {
		t.Run(tc.script, func(t *testing.T) {
			cmd := exec.Command("sh", "-c", tc.script)
			_ = cmd.Run()
			if got := exitStatusOf(cmd.ProcessState); got != tc.want {
				t.Fatalf("status %+v, want %+v", got, tc.want)
			}
		})
	}
}

// endNotes collects what an end observer hears.
type endNotes struct {
	mu    sync.Mutex
	got   []WorkerEnd
	keys  []string
	heard chan struct{}
}

func observeEnds(s *Supervisor) *endNotes {
	n := &endNotes{heard: make(chan struct{}, 16)}
	s.SetEndObserver(func(key string, end WorkerEnd) {
		n.mu.Lock()
		n.got = append(n.got, end)
		n.keys = append(n.keys, key)
		n.mu.Unlock()
		n.heard <- struct{}{}
	})
	return n
}

func (n *endNotes) list() ([]string, []WorkerEnd) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.keys...), append([]WorkerEnd(nil), n.got...)
}

func (n *endNotes) wait(t *testing.T) {
	t.Helper()
	select {
	case <-n.heard:
	case <-time.After(20 * time.Second):
		t.Fatal("no end was noted")
	}
}

func endCount(end WorkerEnd) int64 {
	if v, ok := workerEndedUndrained.Get(string(end)).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

// endSupervisor starts one TestStopChild under "sb-end": the first start in
// modes[0], every later one (a respawn) in the last mode.
func endSupervisor(t *testing.T, modes ...string) (*Supervisor, *endNotes, string) {
	t.Helper()
	var mu sync.Mutex
	starts := 0
	sup := NewSupervisor(func(ctx context.Context, socketPath string) (*exec.Cmd, error) {
		mu.Lock()
		mode := modes[min(starts, len(modes)-1)]
		starts++
		mu.Unlock()
		cmd := exec.Command(os.Args[0], "-test.run=^TestStopChild$")
		cmd.Env = noRaceExitSleep(append(os.Environ(), stopChildEnv+"="+mode, stopChildEnv+"_SOCK="+socketPath))
		return cmd, nil
	})
	notes := observeEnds(sup)
	sock := shortTempDir(t) + "/s.sock"
	t.Cleanup(func() {
		sup.mu.Lock()
		st := sup.slots["sb-end"]
		sup.mu.Unlock()
		_ = sup.Stop("sb-end")
		// A test that failed part way may leave an "ignore" child.
		if st != nil && st.cmd != nil && st.cmd.Process != nil {
			_ = st.cmd.Process.Kill()
		}
	})
	if err := sup.Ensure(context.Background(), "sb-end", sock); err != nil {
		t.Fatal(err)
	}
	// A child that ends by itself right after it says it is ready
	// ("selfkill", "panic") can lose that byte: its watch closes the ready
	// pipe when it sees the exit, which can come before the poller hands
	// the byte to the waiting read, and the read then fails. So the first
	// child's end stands in for its ready: done closes only after the
	// watch noted the end.
	sup.mu.Lock()
	first := sup.slots["sb-end"]
	sup.mu.Unlock()
	select {
	case <-first.ready:
	case <-first.done:
	case <-time.After(20 * time.Second):
		t.Fatalf("the %s child never said it was ready", modes[0])
	}
	return sup, notes, sock
}

// TestSupervisorNotesUndrainedEnds (#2335): a worker that ends without
// writing what it held is noted once, under its key, with why; Stop
// returns only after the note. A worker whose last write landed, or that
// had not served, is not noted.
func TestSupervisorNotesUndrainedEnds(t *testing.T) {
	for _, tc := range []struct {
		name string
		// modes: the first start's, then a respawn's.
		modes []string
		// how: "stop" (Stop ends it), "self" (it ends by itself) or
		// "quarantine" (the reaper kills it).
		how  string
		want WorkerEnd
	}{
		{name: "a worker that drains on SIGTERM", modes: []string{"serve"}, how: "stop"},
		{name: "a worker that has not served yet", modes: []string{"early"}, how: "stop"},
		{name: "a worker that ignores SIGTERM", modes: []string{"ignore"}, how: "stop", want: WorkerEndKilled},
		{name: "a worker whose last write failed", modes: []string{"unwritten"}, how: "stop", want: WorkerEndUnwritten},
		{name: "a worker that panics", modes: []string{"panic", "serve"}, how: "self", want: WorkerEndCrashed},
		{name: "a worker the kernel kills", modes: []string{"selfkill", "serve"}, how: "self", want: WorkerEndCrashed},
		{name: "a quarantined worker, then its Stop", modes: []string{"ignore"}, how: "quarantine", want: WorkerEndQuarantined},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sup, notes, sock := endSupervisor(t, tc.modes...)
			before := endCount(tc.want)
			switch tc.how {
			case "self":
				notes.wait(t)
			case "quarantine":
				sup.quarantine(sock)
				notes.wait(t)
			}
			if err := sup.Stop("sb-end"); err != nil {
				t.Fatalf("Stop: %v", err)
			}
			keys, ends := notes.list()
			if tc.want == "" {
				if len(ends) != 0 {
					t.Fatalf("noted %v, want none", ends)
				}
				return
			}
			if len(ends) != 1 || ends[0] != tc.want || keys[0] != "sb-end" {
				t.Fatalf("noted %v under %v, want one %q under sb-end", ends, keys, tc.want)
			}
			if got := endCount(tc.want) - before; got != 1 {
				t.Fatalf("aerolvm_wasm_worker_ended_undrained_total{%s} +%d, want +1", tc.want, got)
			}
		})
	}
}

// TestSupervisorNotesAdoptedEnds (#2335): a worker sandboxd does not wait
// on has no exit status, so Stop goes by whether it had to kill it, and an
// end nobody asked for is a crash.
func TestSupervisorNotesAdoptedEnds(t *testing.T) {
	for _, tc := range []struct {
		name string
		// ignoreTerm: the worker does not exit on SIGTERM.
		ignoreTerm bool
		// how: "stop", "self" or "quarantine", as above.
		how  string
		want WorkerEnd
	}{
		{name: "exits within the grace", how: "stop"},
		{name: "outlives the grace", ignoreTerm: true, how: "stop", want: WorkerEndKilled},
		{name: "dies by itself", how: "self", want: WorkerEndCrashed},
		{name: "quarantined, then stopped", ignoreTerm: true, how: "quarantine", want: WorkerEndQuarantined},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewSupervisor(mockSpawnerSleep)
			notes := observeEnds(s)
			proc := newAdoptedProc(4242)
			proc.ignoreTerm = tc.ignoreTerm
			sock := filepath.Join(t.TempDir(), "w.sock")
			if !s.Adopt("sb-ad", sock, proc) {
				t.Fatal("Adopt refused")
			}
			switch tc.how {
			case "self":
				proc.exit()
				notes.wait(t)
			case "quarantine":
				s.quarantine(sock)
				notes.wait(t)
			}
			// After a crash this stops the respawned sleep, which SIGTERM
			// ends: it served nothing, so no second note.
			if err := s.Stop("sb-ad"); err != nil {
				t.Fatalf("Stop: %v", err)
			}
			_, ends := notes.list()
			if tc.want == "" && len(ends) != 0 || tc.want != "" && (len(ends) != 1 || ends[0] != tc.want) {
				t.Fatalf("noted %v, want %q", ends, tc.want)
			}
		})
	}
}

// TestSupervisorNotesAnEndOnceWhenStopRaces: a worker that dies by itself
// as Stop takes its slot is noted once, by its watch or by Stop, whichever
// sees it first. The worker ignores SIGTERM, so Stop's signal never turns
// its crash into a SIGTERM death, which reads as a worker that had not
// served.
func TestSupervisorNotesAnEndOnceWhenStopRaces(t *testing.T) {
	for i := 0; i < 20; i++ {
		sup, notes, _ := endSupervisor(t, "termpanic", "early")
		// Stop at once and again: the first may come after the watch's
		// respawn, which it ends; the second then finds no slot.
		_ = sup.Stop("sb-end")
		_ = sup.Stop("sb-end")
		_, ends := notes.list()
		if len(ends) != 1 || ends[0] != WorkerEndCrashed {
			t.Fatalf("round %d: noted %v, want one %q", i, ends, WorkerEndCrashed)
		}
	}
}

// TestSupervisorStopWaitsForTheWatchsNote: the end of a worker that died by
// itself is noted before a Stop that comes in meanwhile returns. Destroy
// forgets its sandbox once Stop returns, so a note that came later would
// find no sandbox to mark.
func TestSupervisorStopWaitsForTheWatchsNote(t *testing.T) {
	s := NewSupervisor(mockSpawnerSleep)
	entered, release := make(chan struct{}), make(chan struct{})
	var notes atomic.Int32
	s.SetEndObserver(func(string, WorkerEnd) {
		if notes.Add(1) == 1 {
			close(entered)
			<-release
		}
	})
	proc := newAdoptedProc(31)
	if !s.Adopt("sb-w", filepath.Join(t.TempDir(), "w.sock"), proc) {
		t.Fatal("Adopt refused")
	}
	proc.exit()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the watch never noted the end")
	}
	stopped := make(chan struct{})
	go func() {
		_ = s.Stop("sb-w")
		close(stopped)
	}()
	select {
	case <-stopped:
		close(release)
		t.Fatal("Stop returned while the watch was still noting the end")
	case <-time.After(workerStopGrace + 100*time.Millisecond):
	}
	close(release)
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("Stop never returned after the note")
	}
	if n := notes.Load(); n != 1 {
		t.Fatalf("noted %d times, want once", n)
	}
}
