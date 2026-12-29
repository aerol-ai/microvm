package rootd

import (
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/aerol-ai/microvm/internal/rootpolicy"
	"github.com/aerol-ai/microvm/pkg/hostproc"
	"github.com/aerol-ai/microvm/pkg/wasm/worker"
)

// The WASM workers privilege mode single started (#2341).
//
// Single's sandboxd starts its WASM workers and resident hosts itself, as
// root, in the workers' cgroup (<cgroup root>/aerolvm-wasm, pkg/daemon
// wasmWorkerCgroup), and they outlive it on purpose. So a switch to split
// leaves them running, and split's sandboxd cannot stop them: it lists only
// the hosts the helper holds (ListHosts), and it is not root. Each one would
// run its guest forever, with the egress policy it had, on the /work and the
// spill folder of a sandbox that split's sandboxd starts again with a worker
// of its own; and no destroy would reach it.
//
// So `aerolvm-rootd agent-folders`, as root before every sandboxd start in
// split, stops them, before the folder walk: what a worker writes as it
// stops (its audit spill drains on SIGTERM) gets split's layout in the
// same run. The helper never starts a process in that group itself, only in
// a group of its own below it (rootpolicy.HostGroup: aerolvm-wasm/w-<id>,
// r-<id>), so a process listed in the group's own cgroup.procs is one single
// started. On a node that was always split there is none, and nothing is
// stopped. Groups below it are never read. A process there is stopped only
// when it is a WASM worker: sandboxd's binary, started as one (the worker
// flag and its socket, as single's spawner starts it). Anything else is
// left as it is, and said.

// singleWorkerExe is the binary single mode starts its WASM workers from:
// sandboxd's own (pkg/wasm/worker DefaultSpawner, os.Executable).
const singleWorkerExe = "sandboxd"

// How long a worker has to stop, and how long the kernel has to end one
// killed. The stop runs before sandboxd starts, so it is bounded: a worker
// still there after both is said, and the start goes on.
const (
	singleWorkerGrace    = 3 * time.Second
	singleWorkerKillWait = 2 * time.Second
)

// SingleWasmWorkers is where privilege mode single's WASM workers run.
type SingleWasmWorkers struct {
	// Mount is the cgroup v2 mount, and Group the workers' group under it,
	// as /proc/<pid>/cgroup names it ("/aerolvm-wasm", or under the
	// host-process parent).
	Mount, Group string
	// Grace is how long a worker has after SIGTERM, KillWait how long the
	// kernel has after SIGKILL.
	Grace, KillWait time.Duration
}

// Dir is the group's folder.
func (w SingleWasmWorkers) Dir() string { return filepath.Join(w.Mount, filepath.FromSlash(w.Group)) }

// SingleWasmWorkersFromEnv is the workers' group from sandboxd's own
// settings, by sandboxd's rule (internal/config HostProcessCgroupRoot):
// under SB_HOST_PROCESS_CGROUP_PARENT, else SB_CONTAINERD_CGROUP_PARENT,
// else the mount itself.
func SingleWasmWorkersFromEnv(getenv func(string) string) (SingleWasmWorkers, error) {
	parent, err := singleHostParent(getenv)
	if err != nil {
		return SingleWasmWorkers{}, fmt.Errorf("WASM workers' cgroup: %w", err)
	}
	return SingleWasmWorkers{
		Mount: defaultCgroupRoot, Group: path.Join("/", parent, rootpolicy.WasmHostsGroup),
		Grace: singleWorkerGrace, KillWait: singleWorkerKillWait,
	}, nil
}

// singleHostParent is sandboxd's host-process cgroup parent, by its own
// rule (internal/config HostProcessCgroupRoot): SB_HOST_PROCESS_CGROUP_PARENT,
// else SB_CONTAINERD_CGROUP_PARENT, else "" (the mount itself).
func singleHostParent(getenv func(string) string) (string, error) {
	parent := strings.TrimSpace(getenv("SB_HOST_PROCESS_CGROUP_PARENT"))
	if parent == "" {
		parent = strings.TrimSpace(getenv("SB_CONTAINERD_CGROUP_PARENT"))
	}
	if parent != "" && (!strings.HasPrefix(parent, "/") || path.Clean(parent) != parent || parent == "/") {
		return "", fmt.Errorf("parent %q: want a clean absolute cgroup path below the root", parent)
	}
	return parent, nil
}

// SingleWorkerProc is one process the stop found in the group.
type SingleWorkerProc struct {
	PID int
	// Exe is what /proc/<pid>/exe names.
	Exe string
	// Resident is a resident host; Socket the socket it serves. Both are
	// what single's spawner started it with.
	Resident bool
	Socket   string
	// Why it was left as it was: not a WASM worker.
	Why string
}

// SingleWorkersResult is what one stop did.
type SingleWorkersResult struct {
	// Stopped are the workers that are gone now.
	Stopped []SingleWorkerProc
	// Left are processes in the group that are not WASM workers: left
	// running.
	Left []SingleWorkerProc
	// Errors say what could not be read or stopped: a worker still there
	// after SIGKILL, say. The next start tries again.
	Errors []string
}

// Host seams, replaced in tests.
var (
	singleGroupPIDs = hostproc.ReadPIDs
	openSingleProc  = func(pid int) (hostproc.Process, error) {
		p, _, err := hostproc.OpenPID(pid)
		return p, err
	}
	singleProcCgroup  = hostproc.PIDCgroup
	singleProcExe     = hostproc.Exe
	singleProcCmdline = hostproc.Cmdline
)

// StopSingleWasmWorkers stops the WASM workers privilege mode single left
// in w's group: SIGTERM to each, SIGKILL to those still there after Grace,
// and at most KillWait more for the kernel to end them. Then it lets go of
// every handle at once, which takes up to a second more for one whose
// process still runs (closeAll). So the stop holds a start for Grace +
// KillWait + about a second, unless a /proc read of a process stuck in
// the kernel blocks first: reading another process's command line waits
// for its memory lock.
func StopSingleWasmWorkers(w SingleWasmWorkers) SingleWorkersResult {
	var res SingleWorkersResult
	var handles []hostproc.Process
	defer func() { closeAll(handles) }()
	pids, err := singleGroupPIDs(filepath.Join(w.Dir(), "cgroup.procs"))
	if err != nil {
		res.Errors = append(res.Errors, fmt.Sprintf("list %s: %v", w.Dir(), err))
		return res
	}
	type held struct {
		SingleWorkerProc
		proc hostproc.Process
	}
	var workers []held
	for _, pid := range pids {
		// Held first, then checked: what is read below is about the process
		// the handle holds, which no later process with its pid can be.
		p, err := openSingleProc(pid)
		if errors.Is(err, hostproc.ErrGone) {
			continue
		}
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("pid %d in %s: %v", pid, w.Dir(), err))
			continue
		}
		handles = append(handles, p)
		found, ok := singleWorker(w, pid)
		if !ok {
			if found.Why != "" {
				res.Left = append(res.Left, found)
			}
			continue
		}
		workers = append(workers, held{found, p})
	}
	if len(workers) == 0 {
		return res
	}
	procs := make([]hostproc.Process, len(workers))
	for i, h := range workers {
		procs[i] = h.proc
		_ = h.proc.Signal(syscall.SIGTERM)
	}
	waitForExits(procs, w.Grace)
	for _, p := range procs {
		if !exited(p) {
			_ = p.Signal(syscall.SIGKILL)
		}
	}
	waitForExits(procs, w.KillWait)
	for _, h := range workers {
		if exited(h.proc) {
			res.Stopped = append(res.Stopped, h.SingleWorkerProc)
		} else {
			res.Errors = append(res.Errors, fmt.Sprintf("WASM worker pid %d (socket %s) is still there %s after SIGKILL", h.PID, h.Socket, w.KillWait))
		}
	}
	return res
}

// closeAll lets go of the handles together. A pidfd handle's Close waits
// up to a second for its watcher when the process still runs (hostproc),
// so one after another would hold the start a second for each process
// left running: one that is not a worker, or a worker stuck in the kernel.
func closeAll(procs []hostproc.Process) {
	var wg sync.WaitGroup
	for _, p := range procs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = p.Close()
		}()
	}
	wg.Wait()
}

// singleWorker reads what pid is. ok is true for a WASM worker single
// started; otherwise Why says what it is not, and is empty for a process
// that is gone or has left the group.
func singleWorker(w SingleWasmWorkers, pid int) (SingleWorkerProc, bool) {
	found := SingleWorkerProc{PID: pid}
	group, err := singleProcCgroup(pid)
	if err != nil || group != w.Group {
		// Gone, or moved: it is no longer the group's to stop.
		return found, false
	}
	exe, err := singleProcExe(pid)
	if err != nil {
		found.Why = fmt.Sprintf("its binary cannot be read: %v", err)
		return found, false
	}
	found.Exe = exe
	if filepath.Base(strings.TrimSuffix(exe, " (deleted)")) != singleWorkerExe {
		found.Why = "it does not run " + singleWorkerExe
		return found, false
	}
	argv, err := singleProcCmdline(pid)
	if err != nil {
		found.Why = fmt.Sprintf("its command line cannot be read: %v", err)
		return found, false
	}
	if len(argv) != 3 || argv[2] == "" || (argv[1] != worker.WorkerFlag && argv[1] != worker.ResidentHostFlag) {
		found.Why = fmt.Sprintf("it was not started as a WASM worker (%d arguments)", len(argv))
		return found, false
	}
	found.Resident, found.Socket = argv[1] == worker.ResidentHostFlag, argv[2]
	return found, true
}

// waitForExits waits until every one has exited, or d has passed.
func waitForExits(procs []hostproc.Process, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	for _, p := range procs {
		select {
		case <-p.Done():
		case <-t.C:
			return
		}
	}
}

// exited reports whether p is done, without waiting.
func exited(p hostproc.Process) bool {
	select {
	case <-p.Done():
		return true
	default:
		return false
	}
}
