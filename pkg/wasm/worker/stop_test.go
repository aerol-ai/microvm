package worker

import (
	"context"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
)

// stopWorker's exit status says whether the last write landed. When it
// landed the worker also writes the drained byte on its ready pipe
// (#2620); an older sandboxd closed its end after the ready byte, and the
// failed write changes nothing. A worker stopped before it said ready
// never says it after (workerStopBegan), whatever the stop's end.
func TestStopWorkerExitStatus(t *testing.T) {
	for _, tc := range []struct {
		name string
		// folder: a spill folder that takes the write, or a file in its
		// place that does not.
		folder bool
		// pipe: "" none, "waits" a sandboxd that reads the drained byte,
		// "gone" an older one that closed its end after the ready byte,
		// "after" a worker that reaches its ready step after the stop.
		pipe string
		want int
	}{
		{"the last write landed", true, "", 0},
		{"the last write landed, sandboxd waits for the drained byte", true, "waits", 0},
		{"the last write landed, an older sandboxd closed the pipe", true, "gone", 0},
		{"the last write failed", false, "", workerStopUnwritten},
		{"the last write failed, sandboxd waits for the drained byte", false, "waits", workerStopUnwritten},
		{"the last write landed before the worker said ready", true, "after", 0},
		{"the last write failed before the worker said ready", false, "after", workerStopUnwritten},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stopDrainState(t)
			dir := t.TempDir()
			if !tc.folder {
				dir = filepath.Join(dir, "not-a-folder")
				if err := os.WriteFile(dir, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			spill := newWorkerEgressSpiller(dir, "n-exit")
			workerEgressSpill.Store(spill)
			spill.enqueueRecord(workerEgressSpillRecord{Event: workerEgressAuditEvent{Kind: "egress", SandboxID: "sb-1", Destination: "d:443"}})
			m := newNetMediator()
			srv := &Server{}
			srv.net.Store(m)
			var r *os.File
			if tc.pipe == "waits" || tc.pipe == "gone" {
				pr, pw, err := os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				r = pr
				workerReadyPipe.Store(pw)
				t.Cleanup(func() {
					if f := workerReadyPipe.Swap(nil); f != nil {
						_ = f.Close()
					}
					_ = pr.Close()
				})
				if tc.pipe == "gone" {
					_ = pr.Close()
				}
			}
			hooked := false
			workerStopRefused = func(s workerServer) {
				// The hook runs after the refusal and before the drain.
				hooked = s == workerServer(srv) && m.stopping.Load() && !workerEgressDraining.Load()
			}
			t.Cleanup(func() { workerStopRefused = nil })
			if got := stopWorker(srv); got != tc.want {
				t.Fatalf("exit status %d, want %d", got, tc.want)
			}
			if !hooked {
				t.Fatal("the stop did not refuse egress before it drained")
			}
			switch tc.pipe {
			case "waits":
				// A failed stop keeps the pipe; the worker's exit closes it.
				if f := workerReadyPipe.Swap(nil); f != nil {
					_ = f.Close()
				}
				got, _ := io.ReadAll(r)
				want := ""
				if tc.want == 0 {
					want = string(rune(workerDrainedByte))
				}
				if string(got) != want {
					t.Fatalf("sandboxd read %q, want %q", got, want)
				}
			case "gone":
				if workerReadyPipe.Load() != nil {
					t.Fatal("the pipe was kept after the drained byte")
				}
			case "after":
				// runWorker takes SIGTERM before it says ready. Its ready
				// step after the stop closes the pipe unwritten: sandboxd
				// reads "never served", and marks nothing.
				pr, pw, err := os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				defer pr.Close()
				if !signalReady(pw) {
					t.Error("signalReady did not say stopped after the stop")
				}
				if workerReadyPipe.Load() != nil {
					t.Fatal("the worker kept the pipe after its stop")
				}
				got, err := io.ReadAll(pr)
				if err != nil || len(got) != 0 {
					t.Fatalf("sandboxd read %q %v after the stop, want the end of the pipe", got, err)
				}
			}
		})
	}
	// A resident host refuses through its own mediator.
	r := &ResidentServer{net: newNetMediator()}
	r.refuseEgress()
	if !r.net.stopping.Load() {
		t.Fatal("a resident host did not refuse new egress")
	}
	(&ResidentServer{}).refuseEgress() // no mediator yet: nothing to refuse
}

// SIGTERM reaches the handler, which stops the worker and exits with the
// stop's status; exited closes once that exit returned (a stood-in one).
// unwatch takes the handler away again.
func TestWatchStopSignal(t *testing.T) {
	stopDrainState(t)
	workerEgressSpill.Store(nil)
	// A worker run in this process by another test may have left its
	// handler: only this one must see the signal.
	signal.Reset(syscall.SIGTERM)
	codes := make(chan int, 1)
	workerExit = func(code int) { codes <- code }
	t.Cleanup(func() { workerExit = os.Exit })
	unwatch, exited := watchStopSignal(&Server{})
	defer unwatch()
	select {
	case <-exited:
		t.Fatal("exited closed before any stop")
	default:
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-codes:
		if code != 0 {
			t.Fatalf("exit status %d, want 0", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("SIGTERM did not stop the worker")
	}
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
		t.Fatal("exited did not close after the stop's exit returned")
	}
}

const stopChildEnv = "AEROL_WASM_STOP_CHILD"

// stopChildUnready: the TestStopChild modes that never say ready.
var stopChildUnready = map[string]bool{"stop-before-ready": true}

// TestStopChild is the worker for the Supervisor.Stop tests. "serve": a
// real worker (RunCLI). "ignore": a worker that ignores SIGTERM, as one
// stuck in a write would; it says it is ready once it does. "spill": a
// worker that holds one record for its last write, in the spill folder
// sandboxd names for it. The rest are the ends of #2335, each after it
// says it is ready: "unwritten" exits workerStopUnwritten on SIGTERM, as
// stopWorker does when its last write fails; "panic" panics ("termpanic"
// too, ignoring SIGTERM); "selfkill" is SIGKILLed, as by the OOM killer;
// "early" has no SIGTERM handler yet, as a worker that has not served.
// "serve-slow-exit" serves and drains, then takes a minute to exit;
// "serve-slow-drain" is killed in its drain; "oldpipe-hang" closes the
// ready pipe after its byte, as an older worker does, and hangs;
// "drained-hang" says it drained and hangs, "wrongbyte-hang" writes
// another byte and hangs (#2620). "stop-before-ready" is a real worker
// stopped before its ready step, which then takes a minute to exit.
func TestStopChild(t *testing.T) {
	mode, sock := os.Getenv(stopChildEnv), os.Getenv(stopChildEnv+"_SOCK")
	switch mode {
	case "":
		t.Skip("child half of the Supervisor.Stop tests")
	case "serve":
		_ = RunCLI([]string{sock})
	case "ignore":
		signal.Ignore(syscall.SIGTERM)
		signalReady(takeReadyFD())
		time.Sleep(time.Minute)
	case "spill":
		s := newWorkerEgressSpiller(filepath.Join(os.Getenv(spillEnv), spillLabel(spawnSpec{}, sock)), "n-child")
		workerEgressSpill.Store(s)
		s.enqueueRecord(workerEgressSpillRecord{Event: workerEgressAuditEvent{Kind: "egress", SandboxID: "sb-stop", Destination: "held.example:443"}, Capability: "cap"})
		unwatch, _ := watchStopSignal(&Server{})
		defer unwatch()
		signalReady(takeReadyFD())
		time.Sleep(time.Minute)
	case "unwritten":
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM)
		signalReady(takeReadyFD())
		<-sig
		os.Exit(workerStopUnwritten)
	case "panic":
		signalReady(takeReadyFD())
		panic("a worker's own crash")
	case "termpanic":
		signal.Ignore(syscall.SIGTERM)
		signalReady(takeReadyFD())
		panic("a worker's own crash, as it is stopped")
	case "selfkill":
		signalReady(takeReadyFD())
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		time.Sleep(time.Minute)
	case "early":
		signalReady(takeReadyFD())
		time.Sleep(time.Minute)
	case "serve-slow-exit":
		// A real worker whose exit, after its drain, outlasts the grace
		// (#2620).
		workerExit = func(code int) {
			time.Sleep(time.Minute)
			os.Exit(code)
		}
		_ = RunCLI([]string{sock})
	case "stop-before-ready":
		// A real worker stopped between its stop handler and its ready
		// step: the stop drains, the ready step runs after that, and the
		// exit outlasts the grace. The worker stops itself, so its stop
		// comes first every time.
		exiting := make(chan struct{})
		workerExit = func(code int) {
			close(exiting)
			time.Sleep(time.Minute)
			os.Exit(code)
		}
		beforeReadyStep = func() {
			_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
			<-exiting
		}
		_ = RunCLI([]string{sock})
	case "serve-slow-drain":
		// A real worker whose drain outlasts the grace: Stop kills it
		// before its last write, so before any drained byte.
		workerStopRefused = func(workerServer) { time.Sleep(time.Minute) }
		_ = RunCLI([]string{sock})
	case "oldpipe-hang":
		// An older worker: it closes the pipe after its ready byte, so it
		// has no drained byte to write. It hangs on SIGTERM, as one whose
		// exit outlasts the grace.
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM)
		if f := takeReadyFD(); f != nil {
			_, _ = f.Write([]byte{1})
			_ = f.Close()
		}
		<-sig
		time.Sleep(time.Minute)
	case "drained-hang", "wrongbyte-hang":
		// Say the drain landed (or write another byte), then hang.
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM)
		signalReady(takeReadyFD())
		<-sig
		if mode == "drained-hang" {
			signalDrained()
		} else if f := workerReadyPipe.Load(); f != nil {
			_, _ = f.Write([]byte{'X'})
		}
		time.Sleep(time.Minute)
	case "writing-hang", "done-hang", "draining-exit", "two-hang", "fifo-hang":
		// Leave a stop file on SIGTERM, as a worker in that step of its
		// stop does, then hang (and be killed) or exit 0 (#2057).
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM)
		signalReady(takeReadyFD())
		<-sig
		dir := filepath.Join(os.Getenv(spillEnv), spillLabel(spawnSpec{}, sock))
		_ = os.MkdirAll(dir, 0o700)
		switch mode {
		case "writing-hang":
			_ = os.WriteFile(filepath.Join(dir, auditlog.WorkerStopWriting), nil, 0o600)
		case "done-hang":
			_ = os.WriteFile(filepath.Join(dir, auditlog.WorkerStopDone), nil, 0o600)
		case "draining-exit":
			_ = os.WriteFile(filepath.Join(dir, auditlog.WorkerStopDraining), nil, 0o600)
			os.Exit(0)
		case "two-hang":
			_ = os.WriteFile(filepath.Join(dir, auditlog.WorkerStopWriting), nil, 0o600)
			_ = os.WriteFile(filepath.Join(dir, auditlog.WorkerStopDone), nil, 0o600)
		case "fifo-hang":
			_ = syscall.Mkfifo(filepath.Join(dir, auditlog.WorkerStopDone), 0o600)
		}
		time.Sleep(time.Minute)
	}
	os.Exit(3)
}

// stopSupervisor starts one TestStopChild in mode and waits until it says
// it is ready. It returns the slot, for the exit status Stop waits for.
// noRaceExitSleep turns off the race runtime's sleep at exit for a child.
// A -race binary that exits 0 sleeps first (GORACE atexit_sleep_ms,
// default 1000 ms), far past workerStopGrace, so a test that times a
// worker's own exit after SIGTERM would see it killed. The sleep is
// test-only: sandboxd is not built with -race.
func noRaceExitSleep(env []string) []string {
	return append(env, "GORACE="+strings.TrimSpace(os.Getenv("GORACE")+" atexit_sleep_ms=0"))
}

func stopSupervisor(t *testing.T, mode string) (*Supervisor, *slotState) {
	t.Helper()
	sup := NewSupervisor(func(ctx context.Context, socketPath string) (*exec.Cmd, error) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestStopChild$")
		cmd.Env = noRaceExitSleep(append(os.Environ(), stopChildEnv+"="+mode, stopChildEnv+"_SOCK="+socketPath))
		return cmd, nil
	})
	sock := shortTempDir(t) + "/s.sock"
	t.Cleanup(func() { _ = sup.Stop("sb-stop") })
	if err := sup.Ensure(context.Background(), "sb-stop", sock); err != nil {
		t.Fatal(err)
	}
	if !readyWithin(sup.Ready("sb-stop"), 20*time.Second) {
		t.Fatalf("the %s child never said it was ready", mode)
	}
	sup.mu.Lock()
	defer sup.mu.Unlock()
	return sup, sup.slots["sb-stop"]
}

// #2315: Supervisor.Stop sends SIGTERM and gives the worker workerStopGrace
// to drain; a quarantined worker gets none.
func TestSupervisorStopGrace(t *testing.T) {
	for _, tc := range []struct {
		name        string
		mode        string
		quarantined bool
		// killed: Stop had to SIGKILL after the grace.
		killed bool
	}{
		{name: "a worker exits by itself on SIGTERM", mode: "serve"},
		{name: "a worker that ignores SIGTERM is killed after the grace", mode: "ignore", killed: true},
		{name: "a quarantined worker gets no grace", mode: "ignore", quarantined: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sup, st := stopSupervisor(t, tc.mode)
			if tc.quarantined {
				// Flagged, its kill not yet landed: Stop must not wait.
				sup.mu.Lock()
				st.quarantined = true
				sup.mu.Unlock()
			}
			killed := workerStopKilled.Value()
			start := time.Now()
			stopped := make(chan error, 1)
			go func() { stopped <- sup.Stop("sb-stop") }()
			select {
			case err := <-stopped:
				if err != nil {
					t.Fatalf("Stop: %v", err)
				}
			case <-time.After(10 * time.Second):
				// Kill the child here: it ignores SIGTERM, and a Stop that
				// never sends SIGKILL would leave it running after the test.
				_ = st.cmd.Process.Kill()
				t.Fatal("Stop never returned: no SIGKILL after the grace")
			}
			took := time.Since(start)
			ws, _ := st.cmd.ProcessState.Sys().(syscall.WaitStatus)
			switch {
			case tc.killed:
				if took < workerStopGrace || workerStopKilled.Value() != killed+1 || !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
					t.Fatalf("took %v, killed count +%d, status %v: want SIGKILL after %v", took, workerStopKilled.Value()-killed, st.cmd.ProcessState, workerStopGrace)
				}
			case tc.quarantined:
				if took >= workerStopGrace || workerStopKilled.Value() != killed || ws.Signal() != syscall.SIGKILL {
					t.Fatalf("took %v, killed count +%d, status %v: want SIGKILL at once", took, workerStopKilled.Value()-killed, st.cmd.ProcessState)
				}
			default:
				if took >= workerStopGrace || workerStopKilled.Value() != killed || st.cmd.ProcessState.ExitCode() != 0 {
					t.Fatalf("took %v, killed count +%d, status %v: want exit 0 within %v", took, workerStopKilled.Value()-killed, st.cmd.ProcessState, workerStopGrace)
				}
			}
		})
	}
}

// endWorker's signal errors: a worker already gone is waited for; a
// SIGTERM that cannot be sent falls through to SIGKILL; a SIGKILL that
// cannot be sent is the error.
func TestEndWorkerSignalErrors(t *testing.T) {
	closed := make(chan struct{})
	close(closed)
	refused := os.ErrPermission
	for _, tc := range []struct {
		name    string
		term    error
		kill    error
		grace   time.Duration
		wantErr bool
		sent    []syscall.Signal
		// killed: endWorker says it sent SIGKILL (#2335).
		killed bool
	}{
		{name: "gone before SIGTERM", term: os.ErrProcessDone, grace: time.Second, sent: []syscall.Signal{syscall.SIGTERM}},
		{name: "SIGTERM refused, SIGKILL sent", term: refused, grace: time.Second, sent: []syscall.Signal{syscall.SIGTERM, syscall.SIGKILL}, killed: true},
		{name: "SIGKILL refused", kill: refused, wantErr: true, sent: []syscall.Signal{syscall.SIGKILL}, killed: true},
		{name: "no grace: SIGKILL alone", sent: []syscall.Signal{syscall.SIGKILL}, killed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sent []syscall.Signal
			killed, err := endWorker(func(sig syscall.Signal) error {
				sent = append(sent, sig)
				if sig == syscall.SIGTERM {
					return tc.term
				}
				return tc.kill
			}, closed, tc.grace)
			if (err != nil) != tc.wantErr || len(sent) != len(tc.sent) || killed != tc.killed {
				t.Fatalf("err %v, sent %v, killed %v; want error %v, sent %v, killed %v", err, sent, killed, tc.wantErr, tc.sent, tc.killed)
			}
			for i := range sent {
				if sent[i] != tc.sent[i] {
					t.Fatalf("sent %v, want %v", sent, tc.sent)
				}
			}
		})
	}
}

// #2315 review: Stop retires the worker's spill folder only once the
// worker has exited. The last write runs in the grace: a folder retired
// before it would be made again by the write (the worker's own, 0700 in
// privilege mode split), under the live name, and its records would wait
// there for a worker that never comes.
//
// The test gives the worker a 10 s grace, not 250 ms. It checks the
// order of the exit and the retire, not the grace (TestSupervisorStopGrace
// does that). The last write ends in an fsync, and on a disk busy with
// other writes one fsync can take longer than 250 ms. Stop then kills
// the worker in the fsync, as it should, and this test failed with
// "exited -1" (#2375's arm64 run).
func TestSupervisorStopRetiresTheSpillAfterTheLastWrite(t *testing.T) {
	root := t.TempDir()
	t.Setenv(spillEnv, root)
	grace := workerStopGrace
	workerStopGrace = 10 * time.Second
	t.Cleanup(func() { workerStopGrace = grace })
	sup, st := stopSupervisor(t, "spill")
	label := spillLabel(st.spec, st.socketPath)
	if err := sup.Stop("sb-stop"); err != nil {
		t.Fatal(err)
	}
	if code := st.cmd.ProcessState.ExitCode(); code != 0 {
		t.Fatalf("the worker exited %d (%v), want 0", code, st.cmd.ProcessState)
	}
	if _, err := os.Lstat(filepath.Join(root, label)); !os.IsNotExist(err) {
		t.Fatalf("the worker's live folder is there after Stop (%v): its last write landed after the folder was retired", err)
	}
	got := readWorkerSpillRecords(t, filepath.Join(root, auditlog.WorkerSpillRetiredPrefix+label))
	if len(got) != 1 || got[0].Destination != "held.example:443" {
		t.Fatalf("the retired folder holds %+v, want the held record", got)
	}
}
