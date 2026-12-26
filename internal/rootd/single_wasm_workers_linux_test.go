//go:build linux

package rootd

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/wasm/worker"
)

// singleWorkerModeEnv makes this test binary a stand-in for a WASM worker
// single started (TestMain): it says "ready" once its SIGTERM handling is
// set, then waits to be stopped.
const singleWorkerModeEnv = "AEROLVM_TEST_SINGLE_WORKER"

func TestMain(m *testing.M) {
	switch os.Getenv(singleWorkerModeEnv) {
	case "":
		os.Exit(m.Run())
	case "ignore-term":
		signal.Ignore(syscall.SIGTERM)
	}
	fmt.Println("ready")
	for {
		time.Sleep(time.Hour)
	}
}

// startStandIn starts exe with argv[1:], as a WASM worker stand-in in mode
// (or a plain process when mode is ""), and waits until it is ready.
func startStandIn(t *testing.T, mode string, argv ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), singleWorkerModeEnv+"="+mode)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	if mode != "" {
		line, err := bufio.NewReader(out).ReadString('\n')
		if err != nil || line != "ready\n" {
			t.Fatalf("stand-in %v: %q, %v", argv, line, err)
		}
	}
	return cmd
}

// alive reports whether pid still runs (and is not a zombie).
func alive(pid int) bool {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return false
	}
	end := strings.LastIndexByte(string(raw), ')')
	return end > 0 && len(raw) > end+2 && raw[end+2] != 'Z'
}

// TestStopSingleWasmWorkersOnLinux (#2341): real processes, real pidfds,
// real /proc. A worker that stops on SIGTERM and one that ignores it are
// both gone after the stop; a process that does not run sandboxd, and a
// worker in a group below (one of the helper's), keep running. As root
// on a writable cgroup v2 mount the group is a real one; elsewhere its
// listing stands in, and everything else is the kernel's.
func TestStopSingleWasmWorkersOnLinux(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Single starts its workers from sandboxd's binary.
	bin := filepath.Join(t.TempDir(), "sandboxd")
	raw, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, raw, 0o755); err != nil {
		t.Fatal(err)
	}
	// The group first: its cleanup then runs after the processes' own.
	group, ownGroup := realSingleGroup(t)
	stops := startStandIn(t, "term", bin, worker.WorkerFlag, "/run/sandboxd/wasm/.sockets/sb-1.sock")
	stubborn := startStandIn(t, "ignore-term", bin, worker.ResidentHostFlag, "/run/sandboxd/wasm/resident/b.sock")
	other := startStandIn(t, "", "sleep", "60")
	below := startStandIn(t, "term", bin, worker.WorkerFlag, "/run/aerolvm-rootd/shared/wasm/w-sb-2.sock")
	// In the group when it is listed, below it when it is checked: the
	// check, not only the kernel's listing, keeps a group below out.
	moved := startStandIn(t, "term", bin, worker.WorkerFlag, "/run/sandboxd/wasm/.sockets/sb-3.sock")

	w := SingleWasmWorkers{Mount: "/sys/fs/cgroup", Grace: 300 * time.Millisecond, KillWait: 5 * time.Second}
	if ownGroup {
		w.Group = group
		for pid, g := range map[int]string{stops.Process.Pid: group, stubborn.Process.Pid: group, other.Process.Pid: group,
			below.Process.Pid: group + "/w-sb-2", moved.Process.Pid: group} {
			if err := os.WriteFile(filepath.Join(w.Mount, g, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		oldPIDs := singleGroupPIDs
		t.Cleanup(func() { singleGroupPIDs = oldPIDs })
		singleGroupPIDs = func(path string) ([]int, error) {
			pids, err := oldPIDs(path)
			if err == nil {
				err = os.WriteFile(filepath.Join(w.Mount, group, "w-sb-2", "cgroup.procs"), []byte(strconv.Itoa(moved.Process.Pid)), 0o644)
			}
			return pids, err
		}
	} else {
		w.Group = "/aerolvm-wasm"
		listed := []int{stops.Process.Pid, stubborn.Process.Pid, other.Process.Pid, below.Process.Pid, moved.Process.Pid}
		oldPIDs, oldCgroup := singleGroupPIDs, singleProcCgroup
		t.Cleanup(func() { singleGroupPIDs, singleProcCgroup = oldPIDs, oldCgroup })
		singleGroupPIDs = func(string) ([]int, error) { return listed, nil }
		singleProcCgroup = func(pid int) (string, error) {
			if pid == below.Process.Pid || pid == moved.Process.Pid {
				return w.Group + "/w-sb-2", nil
			}
			return w.Group, nil
		}
	}

	start := time.Now()
	res := StopSingleWasmWorkers(w)
	took := time.Since(start)
	var stopped []int
	for _, p := range res.Stopped {
		stopped = append(stopped, p.PID)
	}
	slices.Sort(stopped)
	want := []int{stops.Process.Pid, stubborn.Process.Pid}
	slices.Sort(want)
	if fmt.Sprint(stopped) != fmt.Sprint(want) || len(res.Errors) != 0 {
		t.Fatalf("stopped %v, want %v; errors %q", stopped, want, res.Errors)
	}
	if len(res.Left) != 1 || res.Left[0].PID != other.Process.Pid || !strings.Contains(res.Left[0].Why, "does not run sandboxd") {
		t.Fatalf("left %+v", res.Left)
	}
	for _, c := range []*exec.Cmd{stops, stubborn} {
		if err := c.Wait(); err == nil {
			t.Errorf("pid %d exited cleanly; want it ended by a signal", c.Process.Pid)
		}
	}
	if ws := stubborn.ProcessState.Sys().(syscall.WaitStatus); !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
		t.Errorf("the worker that ignores SIGTERM ended with %v, want SIGKILL", stubborn.ProcessState)
	}
	if ws := stops.ProcessState.Sys().(syscall.WaitStatus); !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
		t.Errorf("the worker that stops ended with %v, want SIGTERM", stops.ProcessState)
	}
	if !alive(other.Process.Pid) || !alive(below.Process.Pid) || !alive(moved.Process.Pid) {
		t.Fatalf("a process the stop must leave is gone: other %v, below %v, moved %v",
			alive(other.Process.Pid), alive(below.Process.Pid), alive(moved.Process.Pid))
	}
	// SIGKILL came after the grace, and the whole stop is bounded.
	if took < w.Grace || took > w.Grace+w.KillWait {
		t.Fatalf("the stop took %v", took)
	}
	// Run again: nothing is left to stop.
	if res := StopSingleWasmWorkers(w); len(res.Stopped) != 0 || len(res.Errors) != 0 {
		t.Fatalf("second stop %+v", res)
	}
}

// TestStopSingleWasmWorkersLeavesOthersQuickly: real pidfds. Letting go
// of a handle whose process still runs waits for its watcher's poll, up to
// a second; four processes left running hold the start about a second,
// not four.
func TestStopSingleWasmWorkersLeavesOthersQuickly(t *testing.T) {
	var listed []int
	for i := 0; i < 4; i++ {
		listed = append(listed, startStandIn(t, "", "sleep", "60").Process.Pid)
	}
	w := SingleWasmWorkers{Mount: "/sys/fs/cgroup", Group: "/aerolvm-wasm", Grace: singleWorkerGrace, KillWait: singleWorkerKillWait}
	oldPIDs, oldCgroup := singleGroupPIDs, singleProcCgroup
	t.Cleanup(func() { singleGroupPIDs, singleProcCgroup = oldPIDs, oldCgroup })
	singleGroupPIDs = func(string) ([]int, error) { return listed, nil }
	singleProcCgroup = func(int) (string, error) { return w.Group, nil }
	start := time.Now()
	res := StopSingleWasmWorkers(w)
	took := time.Since(start)
	if len(res.Left) != 4 || len(res.Stopped) != 0 || len(res.Errors) != 0 {
		t.Fatalf("result %+v", res)
	}
	for _, pid := range listed {
		if !alive(pid) {
			t.Fatalf("pid %d, not a worker, is gone", pid)
		}
	}
	if took > 2*time.Second {
		t.Fatalf("the stop took %v with four processes left running, want about a second", took)
	}
}

// realSingleGroup makes a WASM workers' group of its own, with a group
// below it, under the cgroup v2 mount, when this process may (root on a
// writable mount), and removes both at the end.
func realSingleGroup(t *testing.T) (string, bool) {
	if os.Geteuid() != 0 {
		return "", false
	}
	group := fmt.Sprintf("/aerolvm-test-%d/aerolvm-wasm", os.Getpid())
	dir := filepath.Join("/sys/fs/cgroup", group)
	if err := os.MkdirAll(filepath.Join(dir, "w-sb-2"), 0o755); err != nil {
		t.Logf("no cgroup of its own (%v): the group's listing stands in", err)
		return "", false
	}
	t.Cleanup(func() {
		// The processes' own cleanups ran first and reaped them; a group
		// is removed only once the kernel has emptied it.
		for _, d := range []string{filepath.Join(dir, "w-sb-2"), dir, filepath.Dir(dir)} {
			for i := 0; i < 50 && os.Remove(d) != nil; i++ {
				time.Sleep(20 * time.Millisecond)
			}
		}
	})
	return group, true
}
