//go:build linux

package worker

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestConfinedWorkerDrainsOnStop (#2315): a worker confined as sandboxd
// confines one (dropped to the worker user, filtered, PID 1 of its own PID
// namespace) gets Stop's SIGTERM, runs its stop and exits by itself, with
// status 0, inside the grace. TestStopDrainsUnderTheWorkerFilter covers
// the last write under the filter; this covers the signal's way in.
func TestConfinedWorkerDrainsOnStop(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: the worker drops from root")
	}
	if !canMakePIDNamespace() {
		t.Skip("needs a host (or privileged container) that allows new PID namespaces, as sandboxd's does")
	}
	spawn := Confine(func(ctx context.Context, socketPath string) (*exec.Cmd, error) {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestConfinedWorkerChild$")
		cmd.Env = noRaceExitSleep(append(workerEnvironment(ctx), confinedChildEnv+"="+socketPath))
		cmd.Stderr = os.Stderr
		return cmd, nil
	}, Confinement{UID: e2eWorkerUID, GID: e2eWorkerUID})
	sup := NewSupervisor(spawn)
	sock := filepath.Join(t.TempDir(), "w.sock")
	t.Cleanup(func() { _ = sup.Stop("sb-drain") })
	if err := sup.Ensure(context.Background(), "sb-drain", sock); err != nil {
		t.Fatal(err)
	}
	if !readyWithin(sup.Ready("sb-drain"), 20*time.Second) {
		t.Fatal("the confined worker never said it serves")
	}
	sup.mu.Lock()
	st := sup.slots["sb-drain"]
	sup.mu.Unlock()
	if status := procStatus(t, st.cmd.Process.Pid); status["Seccomp"] != "2" || status["NoNewPrivs"] != "1" {
		t.Fatalf("worker status %v: not confined", status)
	}
	killed := workerStopKilled.Value()
	start := time.Now()
	if err := sup.Stop("sb-drain"); err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	ws, _ := st.cmd.ProcessState.Sys().(syscall.WaitStatus)
	if ws.Signaled() || ws.ExitStatus() != 0 || workerStopKilled.Value() != killed || took >= workerStopGrace {
		t.Fatalf("took %v, status %v, killed count +%d: want exit 0 by itself within %v", took, st.cmd.ProcessState, workerStopKilled.Value()-killed, workerStopGrace)
	}
}

// TestConfinedWorkerLeavesItsStopFileDone (#2057): a worker confined as
// sandboxd confines one keeps its stop file in its own spill folder under
// its real syscall filter, through the folder it holds open after the
// drop, and ends with stop.done. Stop reads it, removes it, and the folder
// goes with it.
func TestConfinedWorkerLeavesItsStopFileDone(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: the worker drops from root")
	}
	if !canMakePIDNamespace() {
		t.Skip("needs a host (or privileged container) that allows new PID namespaces, as sandboxd's does")
	}
	root := t.TempDir()
	t.Setenv(spillEnv, root)
	var seen []workerStopState
	stopStateRead = func(_ string, s workerStopState) { seen = append(seen, s) }
	t.Cleanup(func() { stopStateRead = nil })
	spawn := Confine(func(ctx context.Context, socketPath string) (*exec.Cmd, error) {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestConfinedWorkerChild$")
		cmd.Env = noRaceExitSleep(append(workerEnvironment(ctx), confinedChildEnv+"="+socketPath))
		cmd.Stderr = os.Stderr
		return cmd, nil
	}, Confinement{UID: e2eWorkerUID, GID: e2eWorkerUID})
	sup := NewSupervisor(spawn)
	var ends []WorkerEnd
	sup.SetEndObserver(func(_ string, end WorkerEnd) { ends = append(ends, end) })
	sock := filepath.Join(t.TempDir(), "w.sock")
	t.Cleanup(func() { _ = sup.Stop("sb-stopfile") })
	if err := sup.Ensure(context.Background(), "sb-stopfile", sock); err != nil {
		t.Fatal(err)
	}
	if !readyWithin(sup.Ready("sb-stopfile"), 20*time.Second) {
		t.Fatal("the confined worker never said it serves")
	}
	dir := filepath.Join(root, spillLabel(spawnSpec{}, sock))
	if _, err := os.Lstat(dir); err != nil {
		t.Fatalf("the worker's spill folder: %v", err)
	}
	if err := sup.Stop("sb-stopfile"); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 1 || seen[0] != stopStateDone {
		t.Fatalf("Stop read %v, want one stop.done", seen)
	}
	if len(ends) != 0 {
		t.Fatalf("noted %v, want none: the last write landed", ends)
	}
	if _, err := os.Lstat(dir); err == nil {
		t.Fatalf("the worker's spill folder is still there after Stop")
	}
}
