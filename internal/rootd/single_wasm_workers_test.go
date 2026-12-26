package rootd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/hostproc"
	"github.com/aerol-ai/microvm/pkg/wasm/worker"
)

// fakeWorker is a process the stop holds. It exits on the signals in
// exitOn, and records every signal it gets.
type fakeWorker struct {
	pid    int
	exitOn map[syscall.Signal]bool
	mu     sync.Mutex
	got    []syscall.Signal
	done   chan struct{}
	closed bool
}

func newFakeWorker(pid int, exitOn ...syscall.Signal) *fakeWorker {
	w := &fakeWorker{pid: pid, exitOn: map[syscall.Signal]bool{}, done: make(chan struct{})}
	for _, s := range exitOn {
		w.exitOn[s] = true
	}
	return w
}

func (w *fakeWorker) Pid() int { return w.pid }
func (w *fakeWorker) Signal(sig syscall.Signal) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.got = append(w.got, sig)
	if w.exitOn[sig] {
		select {
		case <-w.done:
		default:
			close(w.done)
		}
	}
	return nil
}
func (w *fakeWorker) Done() <-chan struct{} { return w.done }
func (w *fakeWorker) Close() error          { w.mu.Lock(); w.closed = true; w.mu.Unlock(); return nil }
func (w *fakeWorker) signals() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []string
	for _, s := range w.got {
		out = append(out, s.String())
	}
	return strings.Join(out, ",")
}

var _ hostproc.Process = (*fakeWorker)(nil)

// fakeProcInfo is what /proc says about one pid.
type fakeProcInfo struct {
	cgroup  string
	exe     string
	argv    []string
	openErr error
	exeErr  error
	argvErr error
}

// fakeSingleHost replaces the stop's host seams: the group lists pids, and
// each pid is a fakeWorker with what /proc says about it.
func fakeSingleHost(t *testing.T, procs map[int]fakeProcInfo, held map[int]*fakeWorker, listErr error) {
	t.Helper()
	old := [...]any{singleGroupPIDs, openSingleProc, singleProcCgroup, singleProcExe, singleProcCmdline}
	t.Cleanup(func() {
		singleGroupPIDs = old[0].(func(string) ([]int, error))
		openSingleProc = old[1].(func(int) (hostproc.Process, error))
		singleProcCgroup = old[2].(func(int) (string, error))
		singleProcExe = old[3].(func(int) (string, error))
		singleProcCmdline = old[4].(func(int) ([]string, error))
	})
	singleGroupPIDs = func(path string) ([]int, error) {
		if path != "/sys/fs/cgroup/aerolvm-wasm/cgroup.procs" {
			t.Errorf("listed %s", path)
		}
		var pids []int
		for pid := range procs {
			pids = append(pids, pid)
		}
		return pids, listErr
	}
	openSingleProc = func(pid int) (hostproc.Process, error) {
		if err := procs[pid].openErr; err != nil {
			return nil, err
		}
		return held[pid], nil
	}
	singleProcCgroup = func(pid int) (string, error) {
		if procs[pid].cgroup == "" {
			return "", os.ErrNotExist
		}
		return procs[pid].cgroup, nil
	}
	singleProcExe = func(pid int) (string, error) { return procs[pid].exe, procs[pid].exeErr }
	singleProcCmdline = func(pid int) ([]string, error) { return procs[pid].argv, procs[pid].argvErr }
}

func singleWorkersAt() SingleWasmWorkers {
	return SingleWasmWorkers{Mount: "/sys/fs/cgroup", Group: "/aerolvm-wasm", Grace: 50 * time.Millisecond, KillWait: 50 * time.Millisecond}
}

// TestStopSingleWasmWorkers (#2341): the WASM workers privilege mode
// single left in the workers' cgroup are stopped before split's sandboxd
// starts; nothing else is.
func TestStopSingleWasmWorkers(t *testing.T) {
	const exe = "/usr/local/bin/sandboxd"
	workerArgv := func(flag, sock string) []string { return []string{exe, flag, sock} }
	for _, tc := range []struct {
		name    string
		procs   map[int]fakeProcInfo
		exitOn  map[int][]syscall.Signal
		listErr error
		stopped []int
		left    map[int]string // pid -> part of why
		errs    []string
		signals map[int]string
	}{
		{name: "a node that was always split: nothing in the group itself"},
		{
			name:    "a worker and a resident host that stop on SIGTERM",
			procs:   map[int]fakeProcInfo{10: {cgroup: "/aerolvm-wasm", exe: exe, argv: workerArgv(worker.WorkerFlag, "/run/sandboxd/wasm/.sockets/sb-1.sock")}, 11: {cgroup: "/aerolvm-wasm", exe: exe + " (deleted)", argv: workerArgv(worker.ResidentHostFlag, "/run/sandboxd/wasm/resident/b.sock")}},
			exitOn:  map[int][]syscall.Signal{10: {syscall.SIGTERM}, 11: {syscall.SIGTERM}},
			stopped: []int{10, 11},
			signals: map[int]string{10: "terminated", 11: "terminated"},
		},
		{
			name:    "a worker that ignores SIGTERM is killed",
			procs:   map[int]fakeProcInfo{12: {cgroup: "/aerolvm-wasm", exe: exe, argv: workerArgv(worker.WorkerFlag, "/s.sock")}},
			exitOn:  map[int][]syscall.Signal{12: {syscall.SIGKILL}},
			stopped: []int{12},
			signals: map[int]string{12: "terminated,killed"},
		},
		{
			name:    "a worker still there after SIGKILL is said",
			procs:   map[int]fakeProcInfo{13: {cgroup: "/aerolvm-wasm", exe: exe, argv: workerArgv(worker.WorkerFlag, "/s.sock")}},
			errs:    []string{"pid 13 (socket /s.sock) is still there"},
			signals: map[int]string{13: "terminated,killed"},
		},
		{
			name: "a process that is not a WASM worker is left alone and said",
			procs: map[int]fakeProcInfo{
				20: {cgroup: "/aerolvm-wasm", exe: "/usr/bin/sleep", argv: []string{"sleep", "--wasm-worker", "x"}},
				21: {cgroup: "/aerolvm-wasm", exe: exe, argv: []string{exe}},
				22: {cgroup: "/aerolvm-wasm", exe: exe, argv: workerArgv("--wasm-precompile", "x")},
				23: {cgroup: "/aerolvm-wasm", exe: exe, argv: workerArgv(worker.WorkerFlag, "")},
				24: {cgroup: "/aerolvm-wasm", exeErr: errors.New("permission denied")},
				25: {cgroup: "/aerolvm-wasm", exe: exe, argvErr: errors.New("no such process")},
			},
			left: map[int]string{20: "does not run sandboxd", 21: "(1 arguments)", 22: "not started as a WASM worker", 23: "not started as a WASM worker",
				24: "binary cannot be read", 25: "command line cannot be read"},
			signals: map[int]string{20: "", 21: "", 22: "", 23: "", 24: "", 25: ""},
		},
		{
			name: "a process gone, or in a group below, is not the group's to stop",
			procs: map[int]fakeProcInfo{
				30: {cgroup: "/aerolvm-wasm/w-sb-1", exe: exe, argv: workerArgv(worker.WorkerFlag, "/h/w-sb-1.sock")},
				31: {exe: exe, argv: workerArgv(worker.WorkerFlag, "/s.sock")},
				32: {openErr: hostproc.ErrGone},
			},
			signals: map[int]string{30: "", 31: ""},
		},
		{
			name:  "a pid that cannot be held is said",
			procs: map[int]fakeProcInfo{40: {openErr: hostproc.ErrUnsupported}},
			errs:  []string{"pid 40 in /sys/fs/cgroup/aerolvm-wasm"},
		},
		{
			name:    "a group that cannot be listed is said",
			listErr: errors.New("permission denied"),
			errs:    []string{"list /sys/fs/cgroup/aerolvm-wasm: permission denied"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			held := map[int]*fakeWorker{}
			for pid := range tc.procs {
				held[pid] = newFakeWorker(pid, tc.exitOn[pid]...)
			}
			fakeSingleHost(t, tc.procs, held, tc.listErr)
			res := StopSingleWasmWorkers(singleWorkersAt())
			var stopped []int
			for _, p := range res.Stopped {
				stopped = append(stopped, p.PID)
				if info := tc.procs[p.PID]; p.Socket != info.argv[2] || p.Resident != (info.argv[1] == worker.ResidentHostFlag) || p.Exe != info.exe {
					t.Errorf("stopped %+v, want what /proc says: %+v", p, info)
				}
			}
			slices.Sort(stopped)
			if fmt.Sprint(stopped) != fmt.Sprint(tc.stopped) {
				t.Errorf("stopped %v, want %v", stopped, tc.stopped)
			}
			if len(res.Left) != len(tc.left) {
				t.Errorf("left %+v, want %v", res.Left, tc.left)
			}
			for _, p := range res.Left {
				if !strings.Contains(p.Why, tc.left[p.PID]) || tc.left[p.PID] == "" {
					t.Errorf("left pid %d because %q, want %q", p.PID, p.Why, tc.left[p.PID])
				}
			}
			if len(res.Errors) != len(tc.errs) {
				t.Fatalf("errors %q, want %q", res.Errors, tc.errs)
			}
			for i, want := range tc.errs {
				if !strings.Contains(res.Errors[i], want) {
					t.Errorf("error %q, want %q", res.Errors[i], want)
				}
			}
			for pid, want := range tc.signals {
				if got := held[pid].signals(); got != want {
					t.Errorf("pid %d got signals %q, want %q", pid, got, want)
				}
			}
			for pid, w := range held {
				if tc.procs[pid].openErr == nil && !w.closed {
					t.Errorf("pid %d still held", pid)
				}
			}
		})
	}
}

// TestSingleWasmWorkersFromEnv: the workers' group is where single's
// sandboxd makes it, by sandboxd's own rule for the host-process parent.
func TestSingleWasmWorkersFromEnv(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  map[string]string
		dir  string
		err  string
	}{
		{name: "a VM: the mount itself", dir: "/sys/fs/cgroup/aerolvm-wasm"},
		{name: "the host-process parent", env: map[string]string{"SB_HOST_PROCESS_CGROUP_PARENT": "/aerolvm.slice", "SB_CONTAINERD_CGROUP_PARENT": "/other"}, dir: "/sys/fs/cgroup/aerolvm.slice/aerolvm-wasm"},
		{name: "else containerd's parent", env: map[string]string{"SB_CONTAINERD_CGROUP_PARENT": " /kubepods/x "}, dir: "/sys/fs/cgroup/kubepods/x/aerolvm-wasm"},
		{name: "a relative parent", env: map[string]string{"SB_HOST_PROCESS_CGROUP_PARENT": "aerolvm"}, err: "want a clean absolute cgroup path"},
		{name: "an unclean parent", env: map[string]string{"SB_HOST_PROCESS_CGROUP_PARENT": "/a/../b"}, err: "want a clean absolute cgroup path"},
		{name: "the root", env: map[string]string{"SB_HOST_PROCESS_CGROUP_PARENT": "/"}, err: "want a clean absolute cgroup path"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, err := SingleWasmWorkersFromEnv(func(k string) string { return tc.env[k] })
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil || w.Dir() != tc.dir || w.Group != strings.TrimPrefix(tc.dir, "/sys/fs/cgroup") ||
				w.Grace != singleWorkerGrace || w.KillWait != singleWorkerKillWait {
				t.Fatalf("%+v dir %s, %v; want %s", w, w.Dir(), err, tc.dir)
			}
		})
	}
	// The group single's sandboxd makes is the helper's kind group: one
	// name for both, as the stop depends on.
	if filepath.Base(singleWorkersAt().Dir()) != "aerolvm-wasm" {
		t.Fatal("group name")
	}
}
