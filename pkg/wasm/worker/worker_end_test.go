package worker

import (
	"context"
	"expvar"
	"math"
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

// TestWorkerExitStatusString: ErrWorkerKeepsEnding's message says how the
// last worker ended, so each kind of status reads as itself.
func TestWorkerExitStatusString(t *testing.T) {
	for _, tc := range []struct {
		exit workerExitStatus
		want string
	}{
		{workerExitStatus{}, "an unknown exit status"},
		{workerExitStatus{known: true, code: 3}, "exit status 3"},
		// The signal's name differs by OS ("killed" on Linux).
		{workerExitStatus{known: true, code: -1, signal: syscall.SIGKILL}, "signal " + syscall.SIGKILL.String()},
	} {
		if got := tc.exit.String(); got != tc.want {
			t.Errorf("%+v reads %q, want %q", tc.exit, got, tc.want)
		}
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
	// ("selfkill", "panic") still gets its ready read: the watch waits for
	// the byte ahead of the pipe's end (awaitReadyWatch).
	if stopChildUnready[modes[0]] {
		// It never says ready: its ready step ends with the pipe's end
		// instead. A ready byte is waited for too, so a worker that says
		// ready after all fails on what Stop notes, not here.
		sup.mu.Lock()
		ready, readyDone := sup.slots["sb-end"].ready, sup.slots["sb-end"].readyDone
		sup.mu.Unlock()
		select {
		case <-ready:
		case <-readyDone:
		case <-time.After(20 * time.Second):
			t.Fatalf("the %s child never ended its ready step", modes[0])
		}
		return sup, notes, sock
	}
	if !readyWithin(sup.Ready("sb-end"), 20*time.Second) {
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
		// Its stop drained before it said ready, so it never says it: it
		// served nothing, though Stop kills it after the grace.
		{name: "a worker stopped before it says ready, then slow to exit", modes: []string{"stop-before-ready"}, how: "stop"},
		{name: "a worker that ignores SIGTERM", modes: []string{"ignore"}, how: "stop", want: WorkerEndKilled},
		{name: "a worker whose last write failed", modes: []string{"unwritten"}, how: "stop", want: WorkerEndUnwritten},
		// #2620: Stop kills these after the grace, but the drain landed.
		{name: "a worker that drained, then is slow to exit", modes: []string{"serve-slow-exit"}, how: "stop"},
		{name: "a worker that says it drained, then hangs", modes: []string{"drained-hang"}, how: "stop"},
		{name: "a worker that writes another byte, then hangs", modes: []string{"wrongbyte-hang"}, how: "stop", want: WorkerEndKilled},
		// No drained byte: today's rules. An older worker's pipe closes
		// after its ready byte; a worker killed in its drain never wrote
		// the byte.
		{name: "an older worker that outlives the grace", modes: []string{"oldpipe-hang"}, how: "stop", want: WorkerEndKilled},
		{name: "a worker killed before its drain ends", modes: []string{"serve-slow-drain"}, how: "stop", want: WorkerEndKilled},
		{name: "a worker that panics", modes: []string{"panic", "serve"}, how: "self", want: WorkerEndCrashed},
		{name: "a worker the kernel kills", modes: []string{"selfkill", "serve"}, how: "self", want: WorkerEndCrashed},
		{name: "a quarantined worker, then its Stop", modes: []string{"ignore"}, how: "quarantine", want: WorkerEndQuarantined},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Read before the worker starts: a "self" worker ends right
			// after it says it is ready, so its watch may count the end
			// before endSupervisor returns.
			before := endCount(tc.want)
			sup, notes, sock := endSupervisor(t, tc.modes...)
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
			if !s.Adopt(context.Background(), "sb-ad", sock, proc) {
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
	if !s.Adopt(context.Background(), "sb-w", filepath.Join(t.TempDir(), "w.sock"), proc) {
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

// TestSupervisorNotesNoEndBeforeReady (#2379 review): a worker that ends
// before it says it serves held nothing, so its end is not noted, however
// often the respawn loop repeats it. One that says it serves and then
// ends is noted every time, even when it exits right after the byte: the
// watch reads the byte ahead of the pipe's end. A worker Stop has to kill
// before it serves is not noted either.
func TestSupervisorNotesNoEndBeforeReady(t *testing.T) {
	const starts = 50
	for _, tc := range []struct {
		name   string
		script string
		served bool
		// stop: Stop it once it runs, rather than let it loop.
		stop bool
	}{
		{name: "fails at its start", script: "exit 1"},
		{name: "says it serves, then fails", script: `printf x >&"$` + ReadyFDEnv + `"; exit 1`, served: true},
		{name: "ignores SIGTERM before it serves; Stop kills it", script: "trap '' TERM; while :; do sleep 0.05; done", stop: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// No wait and no limit: the loop of #2381, which this test
			// needs many ends of.
			respawnPolicy(t, 0, 0, math.MaxInt, time.Minute)
			var spawns atomic.Int64
			sup := NewSupervisor(func(ctx context.Context, socketPath string) (*exec.Cmd, error) {
				spawns.Add(1)
				return exec.Command("/bin/sh", "-c", tc.script), nil
			})
			var notes, crashed atomic.Int64
			sup.SetEndObserver(func(_ string, end WorkerEnd) {
				notes.Add(1)
				if end == WorkerEndCrashed {
					crashed.Add(1)
				}
			})
			if err := sup.Ensure(context.Background(), "sb-loop", shortTempDir(t)+"/s.sock"); err != nil {
				t.Fatal(err)
			}
			if tc.stop {
				time.Sleep(100 * time.Millisecond)
				killed := workerStopKilled.Value()
				if err := sup.Stop("sb-loop"); err != nil {
					t.Fatalf("Stop: %v", err)
				}
				if workerStopKilled.Value() == killed {
					t.Fatal("Stop did not have to kill the shell")
				}
				if n := notes.Load(); n != 0 {
					t.Fatalf("a worker killed before it served gave %d notes, want 0", n)
				}
				return
			}
			// With no wait, exited respawns at once: let it start this many
			// workers.
			deadline := time.Now().Add(20 * time.Second)
			for spawns.Load() < starts && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if err := sup.Stop("sb-loop"); err != nil {
				t.Fatalf("Stop: %v", err)
			}
			n, s := notes.Load(), spawns.Load()
			if s < starts {
				t.Fatalf("only %d starts in 20s", s)
			}
			if !tc.served {
				if n != 0 {
					t.Fatalf("%d starts that never served gave %d notes, want 0", s, n)
				}
				return
			}
			// Every end is noted but the last, which Stop's SIGTERM may end
			// before the shell exits by itself (sh dies of it: no mark).
			if n < s-1 || n > s || crashed.Load() != n {
				t.Fatalf("%d starts that served gave %d notes (%d crashed), want %d or %d, all crashed", s, n, crashed.Load(), s-1, s)
			}
		})
	}
}

// TestSupervisorKeepsAReadyByteReadLate: a worker that says it serves and
// dies at once can be reaped before its ready watcher reads the byte. The
// byte must still count: dropped, the crash of a worker that served would
// read as an end before it served, with no mark. The watcher here starts
// its read only once the worker is reaped.
func TestSupervisorKeepsAReadyByteReadLate(t *testing.T) {
	prevWatcher, prevWait := readyWatcher, readyEOFWait
	// Only the late read is under test: no bound may fire on a slow box.
	readyEOFWait = 10 * time.Second
	t.Cleanup(func() { readyWatcher, readyEOFWait = prevWatcher, prevWait })
	started := make(chan *exec.Cmd, 64)
	readyWatcher = func(r *os.File, ready chan struct{}) bool {
		cmd := <-started
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
			if syscall.Kill(cmd.Process.Pid, 0) == syscall.ESRCH {
				break
			}
		}
		// The watch reaps, then acts on the pipe at once: give it time to.
		time.Sleep(50 * time.Millisecond)
		return watchReady(r, ready)
	}
	sup := NewSupervisor(func(ctx context.Context, socketPath string) (*exec.Cmd, error) {
		cmd := exec.Command("/bin/sh", "-c", `printf x >&"$`+ReadyFDEnv+`"; exit 1`)
		started <- cmd
		return cmd, nil
	})
	notes := make(chan WorkerEnd, 64)
	sup.SetEndObserver(func(_ string, end WorkerEnd) { notes <- end })
	if err := sup.Ensure(context.Background(), "sb-late", shortTempDir(t)+"/s.sock"); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sup.Stop("sb-late") }()
	select {
	case end := <-notes:
		if end != WorkerEndCrashed {
			t.Fatalf("noted %q, want %q", end, WorkerEndCrashed)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a worker that wrote its ready byte, then crashed, was not noted: its byte was lost")
	}
}

// TestAwaitReadyWatch: the watch waits for the ready watcher to read up to
// the pipe's end, so a byte written before the end counts, and a pipe some
// other process keeps open holds the watch for readyEOFWait at most. On
// every path the watcher has returned by then: neverServed reads ready
// only after (#2379 review). The watcher here lags before it says so, so a
// wait that ends early shows.
func TestAwaitReadyWatch(t *testing.T) {
	if readyEOFWait != time.Second {
		t.Fatalf("readyEOFWait = %v, want 1s: a Stop of a worker that handed its pipe on waits this long", readyEOFWait)
	}
	prev := readyEOFWait
	readyEOFWait = 100 * time.Millisecond
	t.Cleanup(func() { readyEOFWait = prev })
	for _, tc := range []struct {
		name        string
		act         func(w *os.File)
		neverServed bool
		atLeast     time.Duration
	}{
		{name: "a byte, then the end", act: func(w *os.File) { _, _ = w.Write([]byte{1}); _ = w.Close() }},
		{name: "the end alone", act: func(w *os.File) { _ = w.Close() }, neverServed: true},
		{name: "a pipe still held", act: func(*os.File) {}, neverServed: true, atLeast: 100 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer w.Close()
			st := &slotState{readyR: r, ready: make(chan struct{}), readyDone: make(chan struct{})}
			go func() {
				watchReady(r, st.ready)
				time.Sleep(20 * time.Millisecond)
				close(st.readyDone)
			}()
			tc.act(w)
			start := time.Now()
			back := make(chan struct{})
			go func() {
				st.awaitReadyWatch()
				close(back)
			}()
			select {
			case <-back:
			case <-time.After(5 * time.Second):
				_ = r.Close() // let the watcher go
				t.Fatal("awaitReadyWatch did not return within 5s")
			}
			if took := time.Since(start); took < tc.atLeast {
				t.Fatalf("awaitReadyWatch took %v, want at least %v", took, tc.atLeast)
			}
			select {
			case <-st.readyDone:
			default:
				t.Fatal("awaitReadyWatch returned before the ready watcher did")
			}
			if got := st.neverServed(); got != tc.neverServed {
				t.Fatalf("neverServed = %v, want %v", got, tc.neverServed)
			}
		})
	}
	if got := (&slotState{}).neverServed(); got {
		t.Fatal("a worker with no ready pipe read as never served")
	}
}

// TestStopNotesAQuarantineItTookTheSlotOf: the reaper marks a slot
// quarantined before it kills the worker. A Stop that takes the slot in
// between notes the end itself, and still as "quarantined".
func TestStopNotesAQuarantineItTookTheSlotOf(t *testing.T) {
	sup, notes, _ := endSupervisor(t, "ignore")
	sup.mu.Lock()
	sup.slots["sb-end"].quarantined = true
	sup.mu.Unlock()
	before := endCount(WorkerEndQuarantined)
	if err := sup.Stop("sb-end"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if _, got := notes.list(); len(got) != 1 || got[0] != WorkerEndQuarantined {
		t.Fatalf("noted %v, want [quarantined]", got)
	}
	if got := endCount(WorkerEndQuarantined) - before; got != 1 {
		t.Fatalf("quarantined count rose by %d, want 1", got)
	}
}
