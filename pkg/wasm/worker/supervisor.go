package worker

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/aerol-ai/microvm/pkg/egresspolicy"
	"github.com/aerol-ai/microvm/pkg/hostproc"
)

// Spawner starts a worker subprocess bound to socketPath. Production wiring uses
// `sandboxd --wasm-worker <socket>`; tests inject a subprocess of this test binary.
type Spawner func(ctx context.Context, socketPath string) (*exec.Cmd, error)

// The flags a worker process is started with. FindWorkers reads them back
// off a running worker's command line at boot.
const (
	WorkerFlag       = "--wasm-worker"
	ResidentHostFlag = "--wasm-resident-host"
)

// DefaultSpawner runs the current executable in worker mode. Requires main to
// delegate --wasm-worker to worker.RunCLI (wired from cmd/sandboxd in Phase 1).
func DefaultSpawner(ctx context.Context, socketPath string) (*exec.Cmd, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, exe, WorkerFlag, socketPath)
	cmd.Env = workerEnvironment(ctx)
	// The worker writes where sandboxd does (the journal), never to a pipe
	// sandboxd reads: a worker that outlives sandboxd would get SIGPIPE on
	// its next write to a pipe whose reader is gone. Where that is a socket
	// the supervisor gives the worker a stream of its own at the start
	// (hostproc.OwnOutput): a shared one a worker could shut down for
	// sandboxd too.
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd, nil
}

// workerLogIdentifier is what the journal names workers' lines with.
const workerLogIdentifier = "sandboxd-wasm-worker"

// DefaultResidentSpawner runs the current executable as a resident-module host
// (--wasm-resident-host → RunCLIResident): one process compiles a module once
// and hosts many isolated sandbox instances. Used by the driver's resident-host
// supervisor when SB_WASM_RESIDENT_HOST_ENABLED is set.
func DefaultResidentSpawner(ctx context.Context, socketPath string) (*exec.Cmd, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, exe, ResidentHostFlag, socketPath)
	cmd.Env = workerEnvironment(ctx)
	// As DefaultSpawner's.
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd, nil
}

// workerEnvironment is an allowlist. A worker does not need the daemon PAT,
// encryption/KMS credentials, registry credentials, or the audit master key.
// Nor the node-wide compile cache (AEROL_WASM_COMPILE_CACHE_DIR): a worker
// gets its owner's cache from ctx (WithCompileCache), or none.
func workerEnvironment(ctx context.Context) []string {
	allowed := map[string]struct{}{
		"PATH": {}, "TMPDIR": {}, "LANG": {}, "LC_ALL": {}, "TZ": {},
		"SSL_CERT_FILE": {}, "SSL_CERT_DIR": {}, "LD_LIBRARY_PATH": {},
		"AEROL_WASM_ENGINE":    {},
		ListenFallbackEnv:      {},
		"SB_AUDIT_INGEST_PORT": {}, "SB_AUDIT_SPILL_DIR": {},
		"SB_EGRESS_ATTRIBUTION_ENABLED": {}, "SB_NODE_ID": {},
		"SB_EGRESS_OPERATOR_FILE": {},
		// The node ports host-mediated sandboxes may reach (node guard).
		egresspolicy.NodePortsEnv: {},
		// The private-range default and the node's extra deny floor and
		// private ranges (C24): a worker without them would let a WASM
		// sandbox reach what the host firewall keeps every container
		// sandbox from.
		egresspolicy.BlockPrivateEnv: {}, egresspolicy.DenyFloorEnv: {}, egresspolicy.PrivateRangesEnv: {},
		// The deny-floor file, which the worker watches (review R4).
		egresspolicy.FloorFileEnv: {},
	}
	out := make([]string, 0, len(allowed))
	for _, entry := range os.Environ() {
		name, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if _, ok := allowed[name]; ok {
			out = append(out, entry)
		}
	}
	if dir := compileCacheFrom(ctx); dir != "" {
		out = append(out, cacheDirEnv+"="+dir)
	}
	return out
}

// Slot tracks one sandbox worker subprocess.
type Slot struct {
	SandboxID  string
	SocketPath string
	spawnCount atomic.Int32
}

// Supervisor owns worker subprocesses for WASM sandboxes. A worker crash kills
// only that subprocess; the supervisor respawns the slot while sandboxd keeps running.
//
// A worker outlives sandboxd when the supervisor has a cgroup (SetCgroup):
// it starts there, outside sandboxd's unit, and the next sandboxd takes it
// over with Adopt instead of starting a new one.
type Supervisor struct {
	spawn Spawner

	mu     sync.Mutex
	cgroup *hostproc.Cgroup
	slots  map[string]*slotState
	// launcher starts workers in another process instead of spawn
	// (SetLauncher).
	launcher HostLauncher
	// onEnd hears of each worker that ended without writing the egress
	// records it held (SetEndObserver).
	onEnd func(key string, end WorkerEnd)
}

// HostLauncher starts a worker in another process: the root helper, in
// privilege mode split (plans/security-gaps-m1-m4.md, M1 PR 9), which
// starts and holds every worker as the worker user, on a socket it binds
// for sandboxd's group (rootpolicy.WasmHostSocket). The worker it answers
// has said it serves; the supervisor holds it as it holds one an earlier
// sandboxd started (Adopt): stopped and watched through the Process.
type HostLauncher interface {
	// Launch makes sure the worker for key runs on socketPath, with the
	// compile cache cacheDir ("" for none).
	Launch(ctx context.Context, key, socketPath, cacheDir string) (hostproc.Process, error)
}

// SetLauncher makes every later worker start through l. Workers it starts
// outlive sandboxd: they are the helper's.
func (s *Supervisor) SetLauncher(l HostLauncher) {
	s.mu.Lock()
	s.launcher = l
	s.mu.Unlock()
}

type slotState struct {
	sandboxID  string
	socketPath string
	// spec is what the slot's worker was started with (its cache, its
	// spill folder, whether it stays root): a respawn after a crash keeps
	// it.
	spec spawnSpec
	cmd  *exec.Cmd
	// proc is a worker a previous sandboxd started and this one adopted.
	// It has no cmd: it is waited on and signalled through its pidfd.
	proc       hostproc.Process
	spawnCount int
	done       chan struct{}
	// quarantined: the worker broke the protocol (reaper.go). It was killed
	// and is not restarted; the slot refuses Ensure until Stop.
	quarantined bool
	// ready closes once the worker said it serves; readyR is the pipe it
	// says so on (ready.go), and readyDone closes once its watcher
	// returned. All nil for an adopted worker; a launched one has ready
	// closed from the start.
	ready     chan struct{}
	readyR    *os.File
	readyDone chan struct{}
	// drained: the worker wrote workerDrainedByte, so its stop's last
	// write landed (#2620). Set before readyDone closes, so Stop reads it
	// after done.
	drained bool
	// exit is the worker's exit status, and selfEnded says it ended while
	// its slot was still wanted (a crash, a quarantine's kill), so its
	// watch noted the end and Stop does not note it again. Both are set by
	// the watch, under the supervisor's lock, before done closes; Stop
	// reads them after done.
	exit      workerExitStatus
	selfEnded bool
	// startedAt is when the worker started, or was adopted. quick counts
	// the slot's workers in a row that ended sooner than
	// workerRespawnSettled after it, and wait is how long the last respawn
	// waited (#2381). A start carries both over from the slot it replaces.
	startedAt time.Time
	quick     int
	wait      time.Duration
	// respawn is a respawn that waits; Stop and the next start stop it.
	// gaveUp is set once quick reached workerRespawnMaxQuick: the slot is
	// not restarted, and the next Ensure answers with it.
	respawn *time.Timer
	gaveUp  error
}

// stopRespawn stops a respawn that waits. Under the supervisor's lock.
func (st *slotState) stopRespawn() {
	if st.respawn != nil {
		st.respawn.Stop()
	}
}

// closeReady ends the slot's ready watcher, if it still waits.
func (st *slotState) closeReady() {
	if st.readyR != nil {
		_ = st.readyR.Close()
	}
}

// readyEOFWait bounds how long a watch waits, after its worker exited, for
// the ready watcher to see the pipe's end. The worker's exit closes the
// only write end at once (it is close-on-exec in sandboxd and in the
// worker), so this wait is only ever reached by a worker that handed the
// pipe to a process that outlives it.
var readyEOFWait = time.Second

// readyWatcher is watchReady, as a var so a test can start the read only
// after the worker is gone. That is the order in which a close at the exit
// used to drop the byte; the scheduler gives it only now and then.
var readyWatcher = watchReady

// awaitReadyWatch waits for the ready watcher to return, once the worker
// exited. A ready byte the worker wrote before it ended is in the pipe
// ahead of its end, so the watcher reads it first: an end can then be
// told from an end before the worker served (neverServed). Closing the
// pipe on the exit instead, as before, could drop a byte the poller had
// not handed over yet.
func (st *slotState) awaitReadyWatch() {
	if st.readyDone == nil {
		return
	}
	t := time.NewTimer(readyEOFWait)
	defer t.Stop()
	select {
	case <-st.readyDone:
		return
	case <-t.C:
	}
	st.closeReady()
	<-st.readyDone
}

// neverServed reports whether the worker ended before it said it serves:
// it was started with a ready pipe and its byte never came. Such a worker
// had not accepted a connection, so it held no egress record, and its end
// is not a possible gap (#2335). That includes a worker whose stop began
// before its ready step: it closes the pipe unwritten and never serves
// after (runWorker). A worker with no pipe (adopted, or one
// the pipe could not be made for) may have served. Read once its watch
// awaited the ready watcher.
func (st *slotState) neverServed() bool {
	if st.readyDone == nil {
		return false
	}
	select {
	case <-st.ready:
		return false
	default:
		return true
	}
}

// alive reports whether the slot's worker is still running.
func (st *slotState) alive() bool {
	if st == nil || (st.proc == nil && (st.cmd == nil || st.cmd.Process == nil)) {
		return false
	}
	select {
	case <-st.done:
		return false
	default:
		return true
	}
}

// NewSupervisor constructs a supervisor. spawn must be non-nil.
func NewSupervisor(spawn Spawner) *Supervisor {
	if spawn == nil {
		spawn = DefaultSpawner
	}
	s := &Supervisor{
		spawn: spawn,
		slots: make(map[string]*slotState),
	}
	registerSupervisor(s)
	return s
}

// SetCgroup makes every later worker start in cg, outside sandboxd's unit,
// so a sandboxd restart does not stop it. Nil keeps workers in place.
func (s *Supervisor) SetCgroup(cg *hostproc.Cgroup) {
	s.mu.Lock()
	s.cgroup = cg
	s.mu.Unlock()
}

// Survives reports whether workers this supervisor starts outlive sandboxd.
func (s *Supervisor) Survives() bool {
	s.mu.Lock()
	cg, l := s.cgroup, s.launcher
	s.mu.Unlock()
	return l != nil || cg != nil && cg.Active()
}

// Ensure starts (or restarts) the worker for sandboxID at socketPath.
func (s *Supervisor) Ensure(ctx context.Context, sandboxID, socketPath string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if st, ok := s.slots[sandboxID]; ok {
		if st.quarantined {
			return workerQuarantinedSlot(st.socketPath)
		}
		if st.alive() {
			return nil
		}
		if err := st.gaveUp; err != nil {
			// Answered once. The caller's next Ensure is a new try, with
			// the count of quick ends reset: a sandbox's start is not
			// refused for good.
			st.gaveUp, st.quick, st.wait = nil, 0, 0
			return err
		}
	}
	// No worker, or it crashed: start one.
	return s.startLocked(ctx, sandboxID, socketPath)
}

// workerQuarantinedSlot is the error a quarantined slot answers with.
func workerQuarantinedSlot(path string) error {
	if err := workerQuarantined(path); err != nil {
		return err
	}
	return ErrWorkerQuarantined
}

func (s *Supervisor) startLocked(ctx context.Context, sandboxID, socketPath string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	if err := workerQuarantined(socketPath); err != nil {
		return err
	}
	if s.launcher != nil {
		return s.launchLocked(ctx, sandboxID, socketPath)
	}
	_ = os.Remove(socketPath)
	spawnCtx := context.WithoutCancel(ctx)
	// Output of the worker's own where sandboxd's is a socket (the
	// journal): sandboxd's copies of it close once the start is done.
	var opened []*os.File
	defer func() { closeFiles(opened) }()
	// A ready pipe per command built (a cgroup start may build twice): the
	// started one's read end is kept, every other end closes after the
	// start (ready.go).
	type readyPipe struct {
		cmd  *exec.Cmd
		r, w *os.File
	}
	var pipes []readyPipe
	build := func() (*exec.Cmd, error) {
		cmd, err := s.spawn(spawnCtx, socketPath)
		if err != nil {
			return nil, err
		}
		opened = append(opened, hostproc.OwnOutput(cmd, workerLogIdentifier)...)
		// Without a pipe the worker is found by the poll, as before.
		if r, w, err := attachReadyPipe(cmd); err == nil {
			pipes = append(pipes, readyPipe{cmd: cmd, r: r, w: w})
		}
		return cmd, nil
	}
	var cmd *exec.Cmd
	var err error
	if s.cgroup != nil {
		cmd, err = s.cgroup.Start(build)
	} else if cmd, err = build(); err == nil {
		err = cmd.Start()
	}
	var readyR *os.File
	for _, p := range pipes {
		_ = p.w.Close()
		if err == nil && p.cmd == cmd {
			readyR = p.r
		} else {
			_ = p.r.Close()
		}
	}
	if err != nil {
		return err
	}
	st := &slotState{
		sandboxID:  sandboxID,
		socketPath: socketPath,
		spec:       specFrom(ctx),
		cmd:        cmd,
		done:       make(chan struct{}),
	}
	if readyR != nil {
		st.readyR, st.ready, st.readyDone = readyR, make(chan struct{}), make(chan struct{})
		go func(ready, done chan struct{}) {
			st.drained = readyWatcher(readyR, ready)
			close(done)
		}(st.ready, st.readyDone)
	}
	st.carryFrom(s.slots[sandboxID])
	s.slots[sandboxID] = st
	go s.watch(st)
	return nil
}

// carryFrom makes st the next start of the slot prev held (nil: none),
// and stops prev's respawn if it still waits. Under the supervisor's lock.
func (st *slotState) carryFrom(prev *slotState) {
	st.startedAt = time.Now()
	st.spawnCount = 1
	if prev == nil {
		return
	}
	st.spawnCount = prev.spawnCount + 1
	st.quick, st.wait = prev.quick, prev.wait
	prev.stopRespawn()
}

// launchLocked is startLocked through the launcher.
func (s *Supervisor) launchLocked(ctx context.Context, key, socketPath string) error {
	spec := specFrom(ctx)
	proc, err := s.launcher.Launch(context.WithoutCancel(ctx), key, socketPath, spec.cacheDir)
	if err != nil {
		return err
	}
	// The launcher answers once the worker serves: ping it now.
	ready := make(chan struct{})
	close(ready)
	st := &slotState{sandboxID: key, socketPath: socketPath, spec: spec, proc: proc, done: make(chan struct{}), ready: ready}
	st.carryFrom(s.slots[key])
	s.slots[key] = st
	go s.watchAdopted(st)
	return nil
}

func (s *Supervisor) watch(st *slotState) {
	_ = st.cmd.Wait()
	st.awaitReadyWatch()
	s.ended(st, exitStatusOf(st.cmd.ProcessState))
}

// watchAdopted is watch for an adopted worker: its exit comes from its
// pidfd, and init reaps it.
func (s *Supervisor) watchAdopted(st *slotState) {
	<-st.proc.Done()
	_ = st.proc.Close()
	s.ended(st, workerExitStatus{})
}

// ended is the end of a watch. A worker whose slot is still wanted ended
// by itself or by a quarantine: the watch notes that end (#2335), before
// done closes, so a Stop that comes in meanwhile returns only once it is
// noted. A worker Stop took the slot of is Stop's to note: only Stop knows
// whether it had to kill it. A worker that never said it serves is not
// noted at all: it held nothing, and a worker that fails at its start is
// respawned at once, so noting it would file a mark per sandbox per
// respawn.
func (s *Supervisor) ended(st *slotState, exit workerExitStatus) {
	var end WorkerEnd
	s.mu.Lock()
	st.exit = exit
	if cur, ok := s.slots[st.sandboxID]; ok && cur == st {
		st.selfEnded = true
		if !st.neverServed() {
			end = workerEndOf(exit, st.quarantined, false, false)
		}
	}
	s.mu.Unlock()
	s.noteEnd(st.sandboxID, end)
	close(st.done)
	s.exited(st)
}

// A worker that ends soon after its start (a broken module cache, a
// missing file) would end again at once: restarted at once each time, one
// sandbox's slot started about 175 workers a second, for as long as the
// sandbox lived (#2381). So a respawn after a quick end waits, and the slot
// gives up after a few in a row. Vars for tests.
var (
	// workerRespawnSettled: a worker that ran this long is restarted at
	// once, as before, and its slot's count of quick ends starts over.
	workerRespawnSettled = time.Minute
	// workerRespawnFirstWait is the wait after the first quick end; each
	// quick end after it waits twice the last, up to workerRespawnMaxWait.
	workerRespawnFirstWait = 100 * time.Millisecond
	workerRespawnMaxWait   = 30 * time.Second
	// workerRespawnMaxQuick quick ends in a row and the slot gives up: the
	// 10th comes after about 51 s of waits, which a passing fault (a file
	// being replaced) outlasts.
	workerRespawnMaxQuick = 10
)

// ErrWorkerKeepsEnding is what Ensure answers, once, for a slot that gave
// up restarting a worker that kept ending soon after its start (#2381).
var ErrWorkerKeepsEnding = errors.New("wasm worker keeps ending soon after its start; not restarted")

// exited respawns a slot whose worker ended while it was still wanted: at
// once after a worker that ran workerRespawnSettled, after a wait that
// doubles after one that ended sooner, and not at all once the slot gave
// up (respawnWait).
func (s *Supervisor) exited(st *slotState) {
	s.mu.Lock()
	cur, ok := s.slots[st.sandboxID]
	if !ok || cur != st || st.quarantined {
		s.mu.Unlock()
		return
	}
	wait, ok := st.respawnWait(time.Now())
	if !ok {
		ends, last := st.quick, st.exit.String()
		st.gaveUp = fmt.Errorf("%w: %d workers in a row ended within %v of their start, the last with %s",
			ErrWorkerKeepsEnding, ends, workerRespawnSettled, last)
		s.mu.Unlock()
		slog.Warn("wasm worker keeps ending soon after its start: not restarted until the next start of its slot",
			"key", st.sandboxID, "ends", ends, "last", last)
		return
	}
	if wait > 0 {
		st.respawn = time.AfterFunc(wait, func() { s.respawnSlot(st) })
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	s.respawnSlot(st)
}

// respawnWait counts the end of st's worker at now. It returns how long
// the respawn waits, and false when the slot gives up instead. Under the
// supervisor's lock.
func (st *slotState) respawnWait(now time.Time) (time.Duration, bool) {
	if now.Sub(st.startedAt) >= workerRespawnSettled {
		st.quick, st.wait = 0, 0
		return 0, true
	}
	st.quick++
	if st.quick >= workerRespawnMaxQuick {
		return 0, false
	}
	st.wait = min(max(2*st.wait, workerRespawnFirstWait), workerRespawnMaxWait)
	return st.wait, true
}

// respawnSlot starts the next worker of st's slot, unless a Stop, a
// quarantine or another start took the slot meanwhile.
func (s *Supervisor) respawnSlot(st *slotState) {
	// A cache made only at a start (an adopted worker's, #2382) is made
	// here, before the lock: making it links the shared cache in, and
	// s.mu is every worker's (each Start's Ensure waits on it). A normal
	// start makes its cache before Ensure too (the driver's
	// workerStartCtx). st.spec is set once, when the slot is made. The
	// start keeps the made folder in its spec, so the next respawn makes
	// nothing. A slot a Stop took meanwhile is not started: the cache
	// stays made, as for any start.
	spec := st.spec.readyToStart()
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.slots[st.sandboxID]
	if !ok || cur != st || st.quarantined {
		return
	}
	_ = s.startLocked(withSpec(context.Background(), spec), st.sandboxID, st.socketPath)
}

// Adopt takes over a running worker a previous sandboxd started (found at
// boot by FindWorkers), as if this supervisor had started it: Ensure finds
// it alive, Stop ends it, and a crash respawns it. It counts as the slot's
// first spawn. A slot that already has a live worker keeps it and Adopt
// returns false; proc is then still the caller's.
//
// ctx carries the spec the worker was started with (WithSpillLabel,
// WithCompileCache, WithoutConfinement), as Ensure's does: Stop reads the
// worker's stop file in its own spill folder, and a crash respawns it the
// way it was started (#2382). Without it, both used the folder named for
// the socket, where a sandbox's own worker writes nothing.
func (s *Supervisor) Adopt(ctx context.Context, sandboxID, socketPath string, proc hostproc.Process) bool {
	if proc == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if st, ok := s.slots[sandboxID]; ok && (st.alive() || st.quarantined) {
		return false
	}
	st := &slotState{
		sandboxID:  sandboxID,
		socketPath: socketPath,
		spec:       specFrom(ctx),
		proc:       proc,
		spawnCount: 1,
		done:       make(chan struct{}),
		startedAt:  time.Now(),
	}
	s.slots[sandboxID] = st
	go s.watchAdopted(st)
	return true
}

// Ready is closed once the worker for sandboxID says it serves (ready.go):
// a hint to ping it now. nil when there is no such signal to wait for (no
// slot, or a worker adopted from a previous sandboxd), and never closed
// for a worker that does not say so: callers keep polling either way.
func (s *Supervisor) Ready(sandboxID string) <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st, ok := s.slots[sandboxID]; ok && st.ready != nil {
		return st.ready
	}
	return nil
}

// SpawnCount returns how many times the worker for sandboxID has been started.
func (s *Supervisor) SpawnCount(sandboxID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.slots[sandboxID]
	if !ok {
		return 0
	}
	return st.spawnCount
}

// workerStopGrace is how long Stop lets a worker drain after SIGTERM
// before SIGKILL (#2315). The drain is one append and one fsync of what
// the worker holds in memory: at most its spill queue (4096 records,
// about 3 MB), a few milliseconds on a working disk. It never waits on
// the network. 250 ms covers that with room for a slow fsync, and keeps a
// stuck worker's stop, and every caller waiting on it (a delete, a
// checkpoint's stop, the warm pool), short. A worker that has not exited
// by then is killed as before, and its unwritten records are the gap
// #2335 marks. That includes a worker whose fsync waits behind other
// writes to a busy disk, which can take seconds.
//
// A var only so a test that checks something other than the grace can
// make it longer (TestSupervisorStopRetiresTheSpillAfterTheLastWrite).
var workerStopGrace = 250 * time.Millisecond

// workerStopKilled counts stops that had to SIGKILL a worker after the
// grace: each may have lost records the worker still held.
var workerStopKilled = expvar.NewInt("aerolvm_wasm_worker_stop_killed_total")

// Stop terminates the worker for sandboxID: SIGTERM, so it can write the
// egress records it holds, then SIGKILL after workerStopGrace. A
// quarantined worker is killed at once: it broke the protocol and gets no
// grace. Stop also ends a quarantine: the next Ensure starts a new worker.
// A worker that ended without writing the records it held is noted to the
// end observer before Stop returns (#2335).
func (s *Supervisor) Stop(sandboxID string) error {
	s.mu.Lock()
	st, ok := s.slots[sandboxID]
	grace := workerStopGrace
	quarantinedSlot := false
	if ok {
		delete(s.slots, sandboxID)
		st.stopRespawn()
		if quarantinedSlot = st.quarantined; quarantinedSlot {
			grace = 0
		}
	}
	s.mu.Unlock()
	if !ok {
		return nil
	}
	defer quarantined.Delete(st.socketPath)
	// The ready watcher is left to end with the worker (awaitReadyWatch),
	// so a byte the worker already wrote still counts below.
	var signal func(syscall.Signal) error
	switch {
	case st.proc != nil:
		signal = st.proc.Signal
	case st.cmd != nil && st.cmd.Process != nil:
		signal = func(sig syscall.Signal) error { return st.cmd.Process.Signal(sig) }
	default:
		return nil
	}
	killed, err := endWorker(signal, st.done, grace)
	if err != nil {
		return err
	}
	// Read, and removed, after the exit and before the folder is retired:
	// the worker can no longer change it, and it must not travel with the
	// folder to the drain.
	stop := readStopState(st.spillFolder())
	if seen := stopStateRead; seen != nil {
		seen(sandboxID, stop)
	}
	// The worker said its last write landed (#2620). That is what a done
	// stop file says, and it reaches sandboxd from a worker that keeps no
	// stop file (an unconfined one) too. A worker can write the byte
	// without having drained, as it can leave a done stop file it did not
	// earn: stopEndOf trusts the worker that far already, since a worker
	// can keep records back without a mark anyway. The byte adds no trust.
	if st.drained {
		stop = stopStateDone
	}
	if !st.selfEnded && !st.neverServed() {
		s.noteEnd(sandboxID, stopEndOf(workerEndOf(st.exit, quarantinedSlot, true, killed), stop, quarantinedSlot, killed))
	}
	st.removeSpill()
	return nil
}

// endWorker sends SIGTERM, waits up to grace for the worker to exit, then
// sends SIGKILL; it returns once the worker's watch has seen the exit. A
// worker already gone (a quarantine killed it) is waited for all the same.
// With no grace it sends SIGKILL alone. killed says it sent SIGKILL.
func endWorker(signal func(syscall.Signal) error, done <-chan struct{}, grace time.Duration) (killed bool, err error) {
	if grace > 0 {
		err := signal(syscall.SIGTERM)
		if err == nil || workerGone(err) {
			t := time.NewTimer(grace)
			defer t.Stop()
			select {
			case <-done:
				return false, nil
			case <-t.C:
			}
			workerStopKilled.Add(1)
		}
		// A SIGTERM that could not be sent falls through to SIGKILL, which
		// reports the error if it fails too.
	}
	if err := signal(syscall.SIGKILL); err != nil && !workerGone(err) {
		return true, err
	}
	<-done
	return true, nil
}

// workerGone reports whether a signal failed only because the worker had
// already exited.
func workerGone(err error) bool {
	return errors.Is(err, hostproc.ErrGone) || errors.Is(err, os.ErrProcessDone)
}

// quarantine kills the worker at path, if this supervisor runs it, and
// keeps its slot down: no restart after the kill, and Ensure refuses it
// until Stop (reaper.go). It does not wait for the exit.
func (s *Supervisor) quarantine(path string) {
	s.mu.Lock()
	var hit []*slotState
	for _, st := range s.slots {
		if st.socketPath == path {
			st.quarantined = true
			hit = append(hit, st)
		}
	}
	s.mu.Unlock()
	for _, st := range hit {
		switch {
		case st.proc != nil:
			_ = st.proc.Signal(syscall.SIGKILL)
		case st.cmd != nil && st.cmd.Process != nil:
			_ = st.cmd.Process.Kill()
		}
	}
}

// removeSpill removes the stopped worker's own spill folder, so warm-pool
// slots and resident hosts do not each leave one behind. An adopted
// worker's is the one its spec names (Adopt), as for a worker this
// supervisor started.
func (st *slotState) removeSpill() {
	if !st.spec.rootOnly {
		RemoveSpillFolder(spillLabel(st.spec, st.socketPath))
	}
}

// spillFolder is the path of the worker's own spill folder; "" for a
// worker kept root, which spills into the folder such workers share.
func (st *slotState) spillFolder() string {
	if st.spec.rootOnly {
		return ""
	}
	return spillFolderPath(spillLabel(st.spec, st.socketPath))
}

// RunCLI is the `--wasm-worker <socket>` entrypoint shared by sandboxd and tests.
func RunCLI(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: --wasm-worker <socket-path>")
	}
	return runWorker(args[0], &Server{})
}
