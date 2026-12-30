package worker

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// readyPipeState gives a test the ready-pipe state of a worker that has not
// said ready, and puts it back after: no pipe kept, no stop begun.
func readyPipeState(t *testing.T) {
	t.Helper()
	reset := func() {
		workerReadyMu.Lock()
		workerStopBegan = false
		f := workerReadyPipe.Swap(nil)
		workerReadyMu.Unlock()
		if f != nil {
			_ = f.Close()
		}
	}
	reset()
	t.Cleanup(reset)
}

func TestTakeReadyFD(t *testing.T) {
	readyPipeState(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	reg, err := os.CreateTemp(t.TempDir(), "f")
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()
	for name, raw := range map[string]string{"unset": "", "not a number": "x", "stdio": "1", "a regular file": strconv.Itoa(int(reg.Fd())), "closed": "999"} {
		t.Setenv(ReadyFDEnv, raw)
		if f := takeReadyFD(); f != nil {
			t.Errorf("%s: took %v", name, f.Name())
		}
		if raw != "" && os.Getenv(ReadyFDEnv) != "" {
			t.Errorf("%s: %s left in the environment", name, ReadyFDEnv)
		}
	}
	if st, _ := reg.Stat(); st.Size() != 0 {
		t.Fatal("something was written to a descriptor that is not a pipe")
	}
	// A pipe is taken, made close-on-exec, and written: the ready byte, and
	// the drained byte once.
	dup, err := unix.Dup(int(w.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(ReadyFDEnv, strconv.Itoa(dup))
	f := takeReadyFD()
	if f == nil {
		t.Fatal("the pipe was not taken")
	}
	if flags, err := unix.FcntlInt(uintptr(dup), unix.F_GETFD, 0); err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatalf("the pipe is not close-on-exec: %#x %v", flags, err)
	}
	signalReady(f)
	signalReady(nil)
	_ = w.Close()
	// The worker keeps the pipe after its byte (#2620): one byte now, then
	// the drained byte and the end of the pipe.
	one := make([]byte, 1)
	if _, err := io.ReadFull(r, one); err != nil || one[0] != 1 {
		t.Fatalf("read %v %v, want the ready byte", one, err)
	}
	signalDrained()
	signalDrained()
	got, err := io.ReadAll(r)
	if err != nil || string(got) != string(rune(workerDrainedByte)) {
		t.Fatalf("read %q %v, want the drained byte and the end of the pipe", got, err)
	}
}

// The slot ended before the worker said ready, so sandboxd's end is closed:
// the write fails with EPIPE, and the worker must not keep a pipe nobody
// reads, so its drained byte later is a no-op.
func TestSignalReadyToAGoneSandboxd(t *testing.T) {
	readyPipeState(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	signalReady(w)
	if workerReadyPipe.Load() != nil {
		t.Fatal("the worker kept a pipe nobody reads")
	}
	if _, err := w.Write([]byte{0}); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("the pipe was left open: %v", err)
	}
	signalDrained()
}

// signalReady says stopped once a stop began, with or without a ready pipe:
// runWorker then waits for the stop's exit, and never serves. A worker
// sandboxd passed no pipe must not serve after a stop either.
func TestSignalReadyStopped(t *testing.T) {
	for _, tc := range []struct {
		name      string
		pipe      bool
		stopBegan bool
		// want: what signalReady says, and what sandboxd reads.
		want     bool
		wantRead string
	}{
		{name: "no pipe, no stop", pipe: false, stopBegan: false, want: false},
		{name: "no pipe, a stop began", pipe: false, stopBegan: true, want: true},
		{name: "a pipe, no stop", pipe: true, stopBegan: false, want: false, wantRead: "\x01"},
		{name: "a pipe, a stop began", pipe: true, stopBegan: true, want: true, wantRead: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			readyPipeState(t)
			if tc.stopBegan {
				markWorkerStopBegan()
			}
			if !tc.pipe {
				if got := signalReady(nil); got != tc.want {
					t.Fatalf("signalReady(nil) = %v, want %v", got, tc.want)
				}
				return
			}
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			stopped := signalReady(w)
			kept := workerReadyPipe.Swap(nil)
			if tc.stopBegan {
				if kept != nil {
					t.Error("the worker kept the pipe after a stop")
				}
				if _, err := w.Write([]byte{0}); !errors.Is(err, os.ErrClosed) {
					t.Errorf("the pipe was left open after a stop: %v", err)
				}
			}
			// Closed here, kept or not (a second close does nothing), so the
			// read below ends.
			_ = w.Close()
			if stopped != tc.want {
				t.Fatalf("signalReady = %v, want %v", stopped, tc.want)
			}
			got, err := io.ReadAll(r)
			if err != nil || string(got) != tc.wantRead {
				t.Fatalf("sandboxd read %q %v, want %q", got, err, tc.wantRead)
			}
		})
	}
}

// A stop whose drain runs after the ready byte went out, and before the
// worker kept the pipe, still sends the drained byte. sandboxd may stop a
// worker as soon as it reads the ready byte, so its SIGTERM can land in
// that gap. The drain used to find no pipe there and send nothing: a
// worker whose exit then outlasted the grace was marked killed though its
// drain landed (CI, TestSupervisorNotesUndrainedEnds).
func TestSignalDrainedWaitsForTheReadyPipe(t *testing.T) {
	readyPipeState(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	written, release, readied := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	letGo := func() { releaseOnce.Do(func() { close(release) }) }
	readyByteWritten = func() {
		close(written)
		<-release
	}
	// A failure below must not leave signalReady holding workerReadyMu:
	// every later test that signals would hang on it. Runs before
	// readyPipeState's cleanup, which closes the pipe signalReady keeps.
	t.Cleanup(func() {
		letGo()
		<-readied
		readyByteWritten = nil
	})
	go func() {
		signalReady(w)
		close(readied)
	}()
	select {
	case <-written:
	case <-readied:
		t.Fatal("signalReady returned without writing the ready byte")
	}
	one := make([]byte, 1)
	if _, err := io.ReadFull(r, one); err != nil || one[0] != 1 {
		t.Fatalf("read %v %v, want the ready byte", one, err)
	}
	// sandboxd read the ready byte and stops the worker: the drain runs
	// now, before the pipe is kept.
	drained := make(chan struct{})
	go func() {
		signalDrained()
		close(drained)
	}()
	// A drain that does not wait for the pipe returns at once, having sent
	// nothing. One that waits is still waiting after this bound, which only
	// lets the ready step go on.
	select {
	case <-drained:
	case <-time.After(100 * time.Millisecond):
	}
	letGo()
	<-drained
	<-readied
	// A pipe still kept here was missed by the drain: close it, so the read
	// below ends.
	if f := workerReadyPipe.Swap(nil); f != nil {
		_ = f.Close()
	}
	got, err := io.ReadAll(r)
	if err != nil || string(got) != string(rune(workerDrainedByte)) {
		t.Fatalf("read %q %v after the ready byte, want the drained byte and the end of the pipe", got, err)
	}
}

func TestAttachReadyPipe(t *testing.T) {
	cmd := exec.Command("true")
	other, err := os.CreateTemp(t.TempDir(), "x")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	cmd.ExtraFiles = []*os.File{other}
	r, w, err := attachReadyPipe(cmd)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if len(cmd.ExtraFiles) != 2 || cmd.ExtraFiles[1] != w || cmd.Env[len(cmd.Env)-1] != ReadyFDEnv+"=4" {
		t.Fatalf("extra files %v, env tail %q", cmd.ExtraFiles, cmd.Env[len(cmd.Env)-1])
	}
	cmd = exec.Command("true")
	cmd.Env = []string{"A=1"}
	r2, w2, err := attachReadyPipe(cmd)
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Close()
	defer w2.Close()
	if strings.Join(cmd.Env, " ") != "A=1 "+ReadyFDEnv+"=3" {
		t.Fatalf("env %v", cmd.Env)
	}
}

// waitWatchers waits for the ready watchers to come back to n.
func waitWatchers(t *testing.T, n int64) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if readyWatchers.Load() == n {
			return
		}
	}
	t.Fatalf("ready watchers = %d, want %d", readyWatchers.Load(), n)
}

// The watcher closes ready on the byte and only on it, reads one byte
// more for the drain (#2620), and ends when the worker's end closes or
// sandboxd closes its own.
func TestWatchReady(t *testing.T) {
	base := readyWatchers.Load()
	for _, tc := range []struct {
		name           string
		act            func(r, w *os.File)
		ready, drained bool
	}{
		{"byte", func(_, w *os.File) { _, _ = w.Write([]byte{1, 2, 3}) }, true, false},
		{"byte, then drained", func(_, w *os.File) { _, _ = w.Write([]byte{1, workerDrainedByte}) }, true, true},
		{"byte, then the worker gone", func(_, w *os.File) { _, _ = w.Write([]byte{1}); _ = w.Close() }, true, false},
		{"the drained byte first", func(_, w *os.File) { _, _ = w.Write([]byte{workerDrainedByte}); _ = w.Close() }, true, false},
		{"worker gone", func(_, w *os.File) { _ = w.Close() }, false, false},
		{"slot ended", func(r, _ *os.File) { _ = r.Close() }, false, false},
	} {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		ready := make(chan struct{})
		done := make(chan struct{})
		var drained bool
		go func() { drained = watchReady(r, ready); close(done) }()
		tc.act(r, w)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the watcher did not end", tc.name)
		}
		select {
		case <-ready:
			if !tc.ready {
				t.Errorf("%s: ready closed", tc.name)
			}
		default:
			if tc.ready {
				t.Errorf("%s: ready not closed", tc.name)
			}
		}
		if drained != tc.drained {
			t.Errorf("%s: drained %v, want %v", tc.name, drained, tc.drained)
		}
		// Its end is closed: later writes fail, they fill nothing.
		if _, err := w.Write([]byte{1}); err == nil {
			t.Errorf("%s: a write after the watcher ended went into the pipe", tc.name)
		}
		_ = w.Close()
	}
	waitWatchers(t, base)
}

// The read for the drained byte (#2620) does not hold the ready byte back:
// ready closes at the first byte, while the watcher still waits for a
// second one for as long as the worker runs.
func TestWatchReadySignalsAtTheFirstByte(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	ready := make(chan struct{})
	done := make(chan bool, 1)
	go func() { done <- watchReady(r, ready) }()
	if _, err := w.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("ready did not close at the first byte")
	}
	select {
	case <-done:
		t.Fatal("the watcher returned before the worker wrote its second byte or ended")
	case <-time.After(100 * time.Millisecond):
	}
	if _, err := w.Write([]byte{workerDrainedByte}); err != nil {
		t.Fatal(err)
	}
	select {
	case drained := <-done:
		if !drained {
			t.Fatal("the drained byte was not read as drained")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the watcher did not return after the drained byte")
	}
}

const readyChildEnv = "AEROL_WASM_READY_CHILD"

// TestReadyChild is a worker for the tests below. "serve": a real worker
// (RunCLI), which says it serves. "early": writes the ready byte and never
// listens. "silent": a real worker that is not told of the pipe, so it
// serves and never writes, while the pipe stays open in it. "never": holds
// the pipe, never writes, never listens.
func TestReadyChild(t *testing.T) {
	mode, sock := os.Getenv(readyChildEnv), os.Getenv(readyChildEnv+"_SOCK")
	switch mode {
	case "":
		t.Skip("child half of the ready tests")
	case "serve":
		_ = RunCLI([]string{sock})
	case "early":
		signalReady(takeReadyFD())
		time.Sleep(time.Minute)
	case "silent":
		_ = os.Unsetenv(ReadyFDEnv)
		_ = RunCLI([]string{sock})
	case "never":
		time.Sleep(time.Minute)
	}
	os.Exit(0)
}

func readySupervisor(t *testing.T, mode string) (*Supervisor, string) {
	t.Helper()
	sup := NewSupervisor(func(ctx context.Context, socketPath string) (*exec.Cmd, error) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestReadyChild$")
		cmd.Env = append(os.Environ(), readyChildEnv+"="+mode, readyChildEnv+"_SOCK="+socketPath)
		return cmd, nil
	})
	sock := shortTempDir(t) + "/r.sock"
	t.Cleanup(func() { _ = sup.Stop("sb-ready") })
	if err := sup.Ensure(context.Background(), "sb-ready", sock); err != nil {
		t.Fatal(err)
	}
	return sup, sock
}

func readyWithin(ch <-chan struct{}, d time.Duration) bool {
	select {
	case <-ch:
		return true
	default:
	}
	select {
	case <-ch:
		return true
	case <-time.After(d):
		return false
	}
}

// A worker says it serves, and does: the first ping after the signal
// answers.
func TestSupervisorReadySignal(t *testing.T) {
	sup, sock := readySupervisor(t, "serve")
	if !readyWithin(sup.Ready("sb-ready"), 20*time.Second) {
		t.Fatal("the worker never said it serves")
	}
	if err := NewClient(sock).Ping("sb-ready"); err != nil {
		t.Fatalf("ping right after the signal: %v", err)
	}
	if sup.Ready("other") != nil {
		t.Fatal("a slot that does not exist has a ready signal")
	}
	// Ensure on the live worker starts nothing; the signal stays given.
	if err := sup.Ensure(context.Background(), "sb-ready", sock); err != nil || !readyWithin(sup.Ready("sb-ready"), 0) {
		t.Fatalf("ensure again: %v", err)
	}
}

// A byte from a worker that does not serve is only a byte: the slot says
// ready, and a ping still fails, so the driver keeps polling (waitWorker).
func TestSupervisorReadyWithoutServing(t *testing.T) {
	sup, sock := readySupervisor(t, "early")
	if !readyWithin(sup.Ready("sb-ready"), 20*time.Second) {
		t.Fatal("no signal")
	}
	if err := NewClient(sock).Ping("sb-ready"); err == nil {
		t.Fatal("a worker that never listened answered")
	}
}

// A worker that serves without saying so is found by polling; its signal
// never comes.
func TestSupervisorServesWithoutSignal(t *testing.T) {
	sup, sock := readySupervisor(t, "silent")
	c := NewClient(sock)
	ok := false
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if c.Ping("sb-ready") == nil {
			ok = true
			break
		}
	}
	if !ok {
		t.Fatal("the worker never answered")
	}
	if readyWithin(sup.Ready("sb-ready"), 100*time.Millisecond) {
		t.Fatal("a worker that never wrote was taken as ready")
	}
}

// A worker that holds the pipe and never writes costs sandboxd one parked
// watcher, which ends with the slot.
func TestSupervisorReadyNeverWritten(t *testing.T) {
	base := readyWatchers.Load()
	sup, _ := readySupervisor(t, "never")
	if readyWithin(sup.Ready("sb-ready"), 200*time.Millisecond) {
		t.Fatal("ready without a byte")
	}
	if readyWatchers.Load() != base+1 {
		t.Fatalf("watchers %d, want %d", readyWatchers.Load(), base+1)
	}
	if err := sup.Stop("sb-ready"); err != nil {
		t.Fatal(err)
	}
	waitWatchers(t, base)
}

// An adopted worker was started by another sandboxd: there is no pipe to
// wait on, and it is polled.
func TestSupervisorReadyAdopted(t *testing.T) {
	sup := NewSupervisor(nil)
	if !sup.Adopt(context.Background(), "sb-adopted", "/x.sock", blockedProc{}) {
		t.Fatal("not adopted")
	}
	if sup.Ready("sb-adopted") != nil {
		t.Fatal("an adopted worker has a ready signal")
	}
}

// blockedProc is a process that never ends.
type blockedProc struct{}

func (blockedProc) Pid() int                    { return 1 }
func (blockedProc) Signal(syscall.Signal) error { return errors.New("not signalled") }
func (blockedProc) Done() <-chan struct{}       { return make(chan struct{}) }
func (blockedProc) Close() error                { return nil }

// ReadyPollSleepOr ends at the signal, at the step, or when ctx ends.
func TestReadyPollSleepOr(t *testing.T) {
	closed := make(chan struct{})
	close(closed)
	if ReadyPollSleepOr(context.Background(), 0, closed) {
		t.Fatal("attempt 0 does not wait, so no signal ends it")
	}
	if !ReadyPollSleepOr(context.Background(), 5, closed) {
		t.Fatal("the signal did not end the wait")
	}
	start := time.Now()
	if ReadyPollSleepOr(context.Background(), 1, nil) || time.Since(start) < time.Millisecond {
		t.Fatal("a nil signal changed the wait")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if ReadyPollSleepOr(ctx, 9, make(chan struct{})) {
		t.Fatal("a cancelled wait reported the signal")
	}
}
