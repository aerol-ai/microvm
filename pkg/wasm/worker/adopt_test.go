package worker

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/hostproc"
)

// adoptedProc is a worker process a test controls: it exits when killed,
// and on SIGTERM unless ignoreTerm (a worker stuck in its last write).
type adoptedProc struct {
	pid        int
	mu         sync.Mutex
	done       chan struct{}
	closed     bool
	sigs       []syscall.Signal
	sigErr     error
	ignoreTerm bool
}

func newAdoptedProc(pid int) *adoptedProc { return &adoptedProc{pid: pid, done: make(chan struct{})} }

func (p *adoptedProc) Pid() int { return p.pid }
func (p *adoptedProc) Signal(sig syscall.Signal) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sigs = append(p.sigs, sig)
	if p.sigErr != nil {
		return p.sigErr
	}
	if sig == syscall.SIGKILL || sig == syscall.SIGTERM && !p.ignoreTerm {
		p.exitLocked()
	}
	return nil
}
func (p *adoptedProc) exitLocked() {
	select {
	case <-p.done:
	default:
		close(p.done)
	}
}
func (p *adoptedProc) exit() {
	p.mu.Lock()
	p.exitLocked()
	p.mu.Unlock()
}
func (p *adoptedProc) Done() <-chan struct{} { return p.done }
func (p *adoptedProc) Close() error {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	return nil
}

// TestSupervisorAdoptsARunningWorker: an adopted worker is alive to Ensure
// (no second worker), counts as one spawn, and Stop ends it by its pidfd.
func TestSupervisorAdoptsARunningWorker(t *testing.T) {
	var spawned int
	s := NewSupervisor(func(ctx context.Context, sock string) (*exec.Cmd, error) {
		spawned++
		return exec.CommandContext(ctx, "sleep", "10"), nil
	})
	if s.Adopt(context.Background(), "sb-1", "/tmp/a.sock", nil) {
		t.Fatal("adopted a nil process")
	}
	proc := newAdoptedProc(4242)
	if !s.Adopt(context.Background(), "sb-1", "/tmp/a.sock", proc) {
		t.Fatal("Adopt refused a free slot")
	}
	if err := s.Ensure(context.Background(), "sb-1", "/tmp/a.sock"); err != nil {
		t.Fatal(err)
	}
	if spawned != 0 || s.SpawnCount("sb-1") != 1 {
		t.Fatalf("spawned %d, spawn count %d; want the adopted worker kept", spawned, s.SpawnCount("sb-1"))
	}
	// A second adopt of a live slot is refused: the first worker stays.
	if s.Adopt(context.Background(), "sb-1", "/tmp/a.sock", newAdoptedProc(1)) {
		t.Fatal("Adopt replaced a live worker")
	}
	if err := s.Stop("sb-1"); err != nil {
		t.Fatal(err)
	}
	// #2315: SIGTERM, and the worker drains and exits by itself.
	if len(proc.sigs) != 1 || proc.sigs[0] != syscall.SIGTERM {
		t.Fatalf("signals = %v, want SIGTERM", proc.sigs)
	}
	if spawned != 0 {
		t.Fatalf("Stop respawned the worker (%d spawns)", spawned)
	}
	// One that does not exit is killed by its pidfd after the grace.
	stuck := newAdoptedProc(4343)
	stuck.ignoreTerm = true
	s.Adopt(context.Background(), "sb-1", "/tmp/a.sock", stuck)
	killed := workerStopKilled.Value()
	if err := s.Stop("sb-1"); err != nil {
		t.Fatal(err)
	}
	if len(stuck.sigs) != 2 || stuck.sigs[0] != syscall.SIGTERM || stuck.sigs[1] != syscall.SIGKILL || workerStopKilled.Value() != killed+1 {
		t.Fatalf("signals = %v, killed count +%d; want SIGTERM then SIGKILL", stuck.sigs, workerStopKilled.Value()-killed)
	}
}

// TestSupervisorRespawnsACrashedAdoptedWorker: an adopted worker that dies
// while still wanted is replaced, like a child that crashes.
func TestSupervisorRespawnsACrashedAdoptedWorker(t *testing.T) {
	respawned := make(chan string, 1)
	s := NewSupervisor(func(ctx context.Context, sock string) (*exec.Cmd, error) {
		respawned <- sock
		return exec.CommandContext(ctx, "sleep", "10"), nil
	})
	proc := newAdoptedProc(77)
	sock := filepath.Join(t.TempDir(), "w.sock")
	s.Adopt(context.Background(), "sb-2", sock, proc)
	proc.exit()
	select {
	case got := <-respawned:
		if got != sock {
			t.Fatalf("respawned on %q, want %q", got, sock)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("crashed adopted worker was not respawned")
	}
	deadline := time.Now().Add(5 * time.Second)
	for s.SpawnCount("sb-2") != 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if s.SpawnCount("sb-2") != 2 {
		t.Fatalf("spawn count = %d, want 2", s.SpawnCount("sb-2"))
	}
	proc.mu.Lock()
	closed := proc.closed
	proc.mu.Unlock()
	if !closed {
		t.Fatal("the dead worker's pidfd was not released")
	}
	_ = s.Stop("sb-2")
}

// TestSupervisorStopAdoptedSignalError: a kill that fails for another
// reason than "gone" is reported; "gone" is not an error.
func TestSupervisorStopAdoptedSignalError(t *testing.T) {
	s := NewSupervisor(mockSpawnerSleep)
	proc := newAdoptedProc(5)
	proc.sigErr = errors.New("operation not permitted")
	s.Adopt(context.Background(), "sb-3", "/tmp/c.sock", proc)
	if err := s.Stop("sb-3"); err == nil {
		t.Fatal("Stop hid a failed kill")
	}
	gone := newAdoptedProc(6)
	gone.sigErr = hostproc.ErrGone
	s.Adopt(context.Background(), "sb-4", "/tmp/d.sock", gone)
	gone.exit()
	if err := s.Stop("sb-4"); err != nil {
		t.Fatalf("Stop of a gone worker = %v", err)
	}
}

// TestSupervisorStartsInItsCgroup: with a cgroup set, a worker starts
// through it; Survives says whether workers outlive sandboxd.
func TestSupervisorStartsInItsCgroup(t *testing.T) {
	s := NewSupervisor(mockSpawnerSleep)
	if s.Survives() {
		t.Fatal("survives without a cgroup")
	}
	cg := hostproc.NewCgroup(nil, t.TempDir(), "aerolvm-wasm", "WASM workers")
	s.SetCgroup(cg)
	// A temp dir is no cgroup v2 root: the cgroup turns itself off and the
	// worker starts in place, as before.
	if err := s.Ensure(context.Background(), "sb-5", "/tmp/e.sock"); err != nil {
		t.Fatal(err)
	}
	if s.Survives() {
		t.Fatal("survives with a cgroup that is off")
	}
	if s.SpawnCount("sb-5") != 1 {
		t.Fatalf("spawn count = %d", s.SpawnCount("sb-5"))
	}
	_ = s.Stop("sb-5")
	// A failing build is reported through the cgroup path too.
	bad := NewSupervisor(func(context.Context, string) (*exec.Cmd, error) { return nil, errors.New("no binary") })
	bad.SetCgroup(cg)
	if err := bad.Ensure(context.Background(), "sb-6", "/tmp/f.sock"); err == nil {
		t.Fatal("Ensure hid a failed build")
	}
}

// TestFindWorkers reads modes and sockets off command lines and holds each
// process; processes that are gone are left out, and a non-worker is a
// stray with no socket. A socket counts only when the process is the one
// listening on it: one named by a process that is not (a rewritten command
// line), or that does not answer, is only Claimed. A socket the caller's
// dialable refuses is never connected to, even when the process listens
// there: it too is only Claimed.
func TestFindWorkers(t *testing.T) {
	root := t.TempDir()
	cgDir := filepath.Join(root, "aerolvm-wasm")
	if err := os.MkdirAll(cgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cgDir, "cgroup.procs"), []byte("10\n11\n12\n13\n14\n15\n16\n17\n18\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmdlines := map[int][]string{
		10: {"/usr/local/bin/sandboxd", WorkerFlag, "/run/sandboxd/wasm/sb-a/worker.sock"},
		11: {"/usr/local/bin/sandboxd", ResidentHostFlag, "/run/sandboxd/wasm/resident/abc-256mb.sock"},
		12: {"/bin/sh"},
		// 13 has no cmdline (exited); 14 cannot be opened.
		14: {"/usr/local/bin/sandboxd", WorkerFlag, "/run/x.sock"},
		// 15 and 16 name sockets 10 and 11 listen on; 17 names one no
		// process answers on.
		15: {"/usr/local/bin/sandboxd", WorkerFlag, "/run/sandboxd/wasm/sb-a/worker.sock"},
		16: {"/usr/local/bin/sandboxd", ResidentHostFlag, "/run/sandboxd/wasm/resident/abc-256mb.sock"},
		17: {"/usr/local/bin/sandboxd", WorkerFlag, "/run/sandboxd/wasm/sb-gone/worker.sock"},
		// 18 listens on a socket the caller would not connect to.
		18: {"/usr/local/bin/sandboxd", WorkerFlag, "/run/elsewhere.sock"},
	}
	listeners := map[string]int{
		"/run/sandboxd/wasm/sb-a/worker.sock":        10,
		"/run/sandboxd/wasm/resident/abc-256mb.sock": 11,
		"/run/elsewhere.sock":                        18,
	}
	oldCmd, oldOpen, oldListener := workerCmdline, openWorkerPID, socketListener
	t.Cleanup(func() { workerCmdline, openWorkerPID, socketListener = oldCmd, oldOpen, oldListener })
	var dialed []string
	socketListener = func(socket string) (int, error) {
		dialed = append(dialed, socket)
		if pid, ok := listeners[socket]; ok {
			return pid, nil
		}
		return 0, syscall.ECONNREFUSED
	}
	workerCmdline = func(pid int) ([]string, error) {
		if argv, ok := cmdlines[pid]; ok {
			return argv, nil
		}
		return nil, os.ErrNotExist
	}
	openWorkerPID = func(pid int) (hostproc.Process, error) {
		if pid == 14 {
			return nil, hostproc.ErrGone
		}
		return newAdoptedProc(pid), nil
	}
	dialable := func(socket string) bool { return strings.HasPrefix(socket, "/run/sandboxd/wasm/") }
	cg := hostproc.NewCgroup(nil, root, "aerolvm-wasm", "WASM workers")
	found, err := FindWorkers(cg, dialable)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 7 {
		t.Fatalf("found %d, want 7: %+v", len(found), found)
	}
	if slices.Contains(dialed, "/run/elsewhere.sock") {
		t.Fatalf("connected to %v; never to a socket dialable refuses", dialed)
	}
	byPID := map[int]FoundWorker{}
	for _, f := range found {
		byPID[f.PID] = f
	}
	if w := byPID[10]; w.Resident || w.Socket != "/run/sandboxd/wasm/sb-a/worker.sock" || w.Proc == nil {
		t.Fatalf("per-sandbox worker = %+v", w)
	}
	if w := byPID[11]; !w.Resident || w.Socket != "/run/sandboxd/wasm/resident/abc-256mb.sock" {
		t.Fatalf("resident host = %+v", w)
	}
	if w := byPID[12]; w.Socket != "" || w.Claimed != "" || w.Proc == nil {
		t.Fatalf("stray = %+v", w)
	}
	for _, pid := range []int{10, 11} {
		if w := byPID[pid]; w.Claimed != "" {
			t.Fatalf("a worker on its own socket = %+v", w)
		}
	}
	for pid, claimed := range map[int]string{
		15: "/run/sandboxd/wasm/sb-a/worker.sock",
		16: "/run/sandboxd/wasm/resident/abc-256mb.sock",
		17: "/run/sandboxd/wasm/sb-gone/worker.sock",
		18: "/run/elsewhere.sock",
	} {
		if w := byPID[pid]; w.Socket != "" || w.Resident || w.Claimed != claimed || w.Proc == nil {
			t.Fatalf("pid %d names %s, which it does not listen on: found %+v, want it only Claimed", pid, claimed, w)
		}
	}
	// With no dialable, nothing is connected to and nothing is proved.
	dialed = nil
	if found, err = FindWorkers(cg, nil); err != nil {
		t.Fatal(err)
	}
	for _, f := range found {
		if f.Socket != "" {
			t.Fatalf("with no dialable, pid %d was taken on %s", f.PID, f.Socket)
		}
	}
	if len(dialed) != 0 {
		t.Fatalf("with no dialable, connected to %v", dialed)
	}
	// An unreadable cgroup is an error, not an empty list.
	if err := os.Remove(filepath.Join(cgDir, "cgroup.procs")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(cgDir, "cgroup.procs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := FindWorkers(cg, dialable); err == nil {
		t.Fatal("unreadable cgroup listed")
	}
}

// TestSlotAlive covers the liveness rule Ensure and Adopt share.
func TestSlotAlive(t *testing.T) {
	var none *slotState
	if none.alive() {
		t.Fatal("nil slot alive")
	}
	if (&slotState{done: make(chan struct{})}).alive() {
		t.Fatal("slot with no process alive")
	}
	ended := &slotState{proc: newAdoptedProc(1), done: make(chan struct{})}
	close(ended.done)
	if ended.alive() {
		t.Fatal("ended slot alive")
	}
	// Stop of a slot with no process is a no-op.
	s := NewSupervisor(mockSpawnerSleep)
	s.slots["empty"] = &slotState{done: make(chan struct{})}
	if err := s.Stop("empty"); err != nil {
		t.Fatal(err)
	}
}

// TestAdoptedWorkerKeepsItsSpec (#2382): Adopt keeps the spec its ctx
// carries, so a crash respawns the worker the way the previous sandboxd
// started it: in the sandbox's own spill folder, with its owner's compile
// cache, and root only when the ctx says so. With no spec (a warm slot),
// the respawn gets none, confined, as before.
func TestAdoptedWorkerKeepsItsSpec(t *testing.T) {
	bg := context.Background()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		want spawnSpec
	}{
		{"a sandbox's own worker", WithSpillLabel(WithCompileCache(bg, "/cache/acme"), "sb-x"), spawnSpec{cacheDir: "/cache/acme", spillLabel: "sb-x"}},
		{"a legacy-root sandbox's worker", WithoutConfinement(WithSpillLabel(bg, "sb-x")), spawnSpec{spillLabel: "sb-x", rootOnly: true}},
		{"no spec: confined, the folder named for the socket", bg, spawnSpec{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			specs := make(chan spawnSpec, 4)
			s := NewSupervisor(func(ctx context.Context, sock string) (*exec.Cmd, error) {
				specs <- specFrom(ctx)
				return exec.CommandContext(ctx, "sleep", "10"), nil
			})
			proc := newAdoptedProc(77)
			if !s.Adopt(tc.ctx, "sb-x", filepath.Join(t.TempDir(), "w.sock"), proc) {
				t.Fatal("Adopt refused")
			}
			t.Cleanup(func() { _ = s.Stop("sb-x") })
			proc.exit()
			select {
			case got := <-specs:
				if got != tc.want {
					t.Fatalf("the crash respawn got spec %+v, want %+v", got, tc.want)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the adopted worker's crash was never respawned")
			}
		})
	}
}

// TestAdoptedWorkerStopReadsItsOwnFolder (#2382): Stop reads an adopted
// worker's stop file in the spill folder Adopt's ctx names, where the
// worker wrote it, and clears it. With no spec it looks in the folder named
// for the socket, so a sandbox's own worker killed in its last write read
// as a plain kill, and one whose last write failed and that then exited by
// itself got no mark at all (an adopted worker's exit status is never
// known): a loss with no mark of it, for every sandbox's own worker at
// each sandboxd restart.
func TestAdoptedWorkerStopReadsItsOwnFolder(t *testing.T) {
	for _, tc := range []struct {
		name string
		ctx  context.Context
		// exits: the worker ends on SIGTERM, within the grace. Otherwise
		// it is stuck in its last write and is killed.
		exits bool
		want  WorkerEnd // "" is no mark
	}{
		{"the sandbox's folder, killed", WithSpillLabel(context.Background(), "sb-x"), false, WorkerEndKilledWriting},
		{"the sandbox's folder, exits by itself", WithSpillLabel(context.Background(), "sb-x"), true, WorkerEndUnwritten},
		{"no spec, killed", context.Background(), false, WorkerEndKilled},
		{"no spec, exits by itself", context.Background(), true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv(spillEnv, root)
			if err := os.Mkdir(filepath.Join(root, "sb-x"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "sb-x", auditlog.WorkerStopWriting), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			s := NewSupervisor(mockSpawnerSleep)
			notes := observeEnds(s)
			proc := newAdoptedProc(78)
			proc.ignoreTerm = !tc.exits
			if !s.Adopt(tc.ctx, "sb-x", filepath.Join(t.TempDir(), "w.sock"), proc) {
				t.Fatal("Adopt refused")
			}
			if err := s.Stop("sb-x"); err != nil {
				t.Fatalf("Stop: %v", err)
			}
			_, ends := notes.list()
			switch {
			case tc.want == "" && len(ends) != 0:
				t.Fatalf("noted %v, want no mark", ends)
			case tc.want != "" && (len(ends) != 1 || ends[0] != tc.want):
				t.Fatalf("noted %v, want one %q", ends, tc.want)
			}
			// Read is cleared: the next worker in the folder starts clean.
			_, err := os.Lstat(filepath.Join(root, "sb-x", auditlog.WorkerStopWriting))
			if read := SpillLabel(tc.ctx, "") == "sb-x"; errors.Is(err, os.ErrNotExist) != read {
				t.Fatalf("the stop file after Stop: %v; want it cleared only where Stop reads it (%v)", err, read)
			}
		})
	}
}

// TestCacheMadeOnStartIsMadeAtTheRespawn (#2382): a compile cache given
// with WithCompileCacheOnStart is not made when the worker is adopted. The
// supervisor makes it once, when it starts the worker again, starts the
// worker with its folder, and keeps that folder for the next start. It
// makes it outside its lock: the lock is every worker's, and making a
// cache links the shared one in, so under it one respawn would hold up
// every sandbox's Start and Stop on the node.
func TestCacheMadeOnStartIsMadeAtTheRespawn(t *testing.T) {
	var made atomic.Int32
	var underLock atomic.Bool
	var s *Supervisor
	ctx := WithCompileCacheOnStart(WithSpillLabel(context.Background(), "sb-x"), func() string {
		made.Add(1)
		if s.mu.TryLock() {
			s.mu.Unlock()
		} else {
			underLock.Store(true)
		}
		return "/cache/acme"
	})
	if got := CompileCacheOf(ctx); got != "" {
		t.Fatalf("the cache %q is named before any start", got)
	}
	specs := make(chan spawnSpec, 4)
	s = NewSupervisor(func(ctx context.Context, sock string) (*exec.Cmd, error) {
		specs <- specFrom(ctx)
		return exec.CommandContext(ctx, "sleep", "10"), nil
	})
	proc := newAdoptedProc(79)
	if !s.Adopt(ctx, "sb-x", filepath.Join(t.TempDir(), "w.sock"), proc) {
		t.Fatal("Adopt refused")
	}
	t.Cleanup(func() { _ = s.Stop("sb-x") })
	if n := made.Load(); n != 0 {
		t.Fatalf("Adopt made the cache %d times", n)
	}
	proc.exit()
	select {
	case got := <-specs:
		if want := (spawnSpec{cacheDir: "/cache/acme", spillLabel: "sb-x"}); got != want {
			t.Fatalf("respawned with %+v, want %+v", got, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the adopted worker's crash was never respawned")
	}
	if n := made.Load(); n != 1 {
		t.Fatalf("the respawn made the cache %d times, want 1", n)
	}
	if underLock.Load() {
		t.Fatal("the respawn made the cache under the supervisor's lock")
	}
	s.mu.Lock()
	kept := s.slots["sb-x"].spec
	s.mu.Unlock()
	if kept.cacheDir != "/cache/acme" || kept.cacheOnStart != nil {
		t.Fatalf("the next start would use %+v", kept)
	}
	// WithCompileCache names a folder made already: it drops one to make.
	if c := WithCompileCache(ctx, "/cache/made"); specFrom(c).cacheOnStart != nil || CompileCacheOf(c) != "/cache/made" {
		t.Fatalf("WithCompileCache after WithCompileCacheOnStart = %+v", specFrom(c))
	}
	if c := WithCompileCacheOnStart(WithCompileCache(context.Background(), "/cache/made"), nil); specFrom(c) != (spawnSpec{}) {
		t.Fatalf("WithCompileCacheOnStart(nil) = %+v, want no cache", specFrom(c))
	}
}
