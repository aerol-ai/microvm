package worker

import (
	"errors"

	"context"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func mockSpawner(ctx context.Context, socketPath string) (*exec.Cmd, error) {
	// a simple command that runs and exits
	return exec.CommandContext(ctx, "echo", "mock"), nil
}

func mockSpawnerSleep(ctx context.Context, socketPath string) (*exec.Cmd, error) {
	// a simple command that sleeps, so we can test kill/stop
	return exec.CommandContext(ctx, "sleep", "10"), nil
}

func TestNewSupervisor(t *testing.T) {
	// With default
	s := NewSupervisor(nil)
	if s == nil {
		t.Fatal("expected supervisor")
	}

	// With mock
	s = NewSupervisor(mockSpawner)
	if s == nil {
		t.Fatal("expected supervisor")
	}
}

func TestSupervisor_EnsureAndStop(t *testing.T) {
	s := NewSupervisor(mockSpawnerSleep)
	ctx := context.Background()
	sb := "sb-1"

	// Ensure starts the process
	err := s.Ensure(ctx, sb, "/tmp/dummy.sock")
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}

	count := s.SpawnCount(sb)
	if count != 1 {
		t.Fatalf("expected 1 spawn, got %d", count)
	}

	// Ensure again does not spawn if it's already running
	err = s.Ensure(ctx, sb, "/tmp/dummy.sock")
	if err != nil {
		t.Fatalf("Ensure again: %v", err)
	}

	count = s.SpawnCount(sb)
	if count != 1 {
		t.Fatalf("expected 1 spawn, got %d", count)
	}

	// Stop kills it
	err = s.Stop(sb)
	if err != nil {
		t.Fatalf("Stop: %v", err)
	}

	count = s.SpawnCount(sb)
	if count != 0 {
		t.Fatalf("expected 0 spawn after stop, got %d", count)
	}

	// Stop again is no-op
	err = s.Stop(sb)
	if err != nil {
		t.Fatalf("Stop again: %v", err)
	}
}

func TestSupervisor_Respawn(t *testing.T) {
	s := NewSupervisor(mockSpawner)
	ctx := context.Background()
	sb := "sb-2"

	err := s.Ensure(ctx, sb, "/tmp/dummy2.sock")
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}

	deadline := time.Now().Add(time.Second)
	for s.SpawnCount(sb) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if count := s.SpawnCount(sb); count < 2 {
		t.Fatalf("expected it to respawn, got count %d", count)
	}

	s.Stop(sb)
}

func TestDefaultSpawner(t *testing.T) {
	cmd, err := DefaultSpawner(context.Background(), "/tmp/test.sock")
	if err != nil {
		t.Fatalf("DefaultSpawner: %v", err)
	}
	if cmd == nil {
		t.Fatal("expected cmd")
	}
}

func TestDefaultResidentSpawner(t *testing.T) {
	cmd, err := DefaultResidentSpawner(context.Background(), "/tmp/test-resident.sock")
	if err != nil {
		t.Fatalf("DefaultResidentSpawner: %v", err)
	}
	if cmd == nil {
		t.Fatal("expected cmd")
	}
}

func TestDefaultSpawnerDoesNotInheritDaemonSecrets(t *testing.T) {
	t.Setenv("SB_PAT_TOKEN", "fleet-secret")
	t.Setenv("SB_AUDIT_INGEST_TOKEN", "audit-master")
	t.Setenv("SB_AUDIT_INGEST_TOKEN_PREVIOUS", "audit-master-before-rotation")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")
	t.Setenv("SB_AUDIT_INGEST_PORT", "32123")
	t.Setenv("SB_AUDIT_SPILL_DIR", "/var/lib/sandboxd/audit")
	cmd, err := DefaultSpawner(context.Background(), "/tmp/test-filtered.sock")
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(cmd.Env, "\n")
	for _, secretName := range []string{"SB_PAT_TOKEN=", "SB_AUDIT_INGEST_TOKEN=", "SB_AUDIT_INGEST_TOKEN_PREVIOUS=", "audit-master", "AWS_SECRET_ACCESS_KEY="} {
		if strings.Contains(joined, secretName) {
			t.Fatalf("worker inherited %s", secretName)
		}
	}
	if !strings.Contains(joined, "SB_AUDIT_INGEST_PORT=32123") {
		t.Fatalf("worker environment omitted audit port: %v", cmd.Env)
	}
	if !strings.Contains(joined, "SB_AUDIT_SPILL_DIR=/var/lib/sandboxd/audit") {
		t.Fatalf("worker environment omitted audit spill directory: %v", cmd.Env)
	}
}

func TestRunCLI(t *testing.T) {
	// wrong args
	err := RunCLI([]string{})
	if err == nil {
		t.Fatal("expected error on empty args")
	}

	// this should try to serve on invalid path and error out fast
	err = RunCLI([]string{"/invalid/path/that/does/not/exist.sock"})
	if err == nil {
		t.Fatal("expected error on invalid socket path")
	}
}

func TestSupervisor_StartErrors(t *testing.T) {
	s := NewSupervisor(func(ctx context.Context, socketPath string) (*exec.Cmd, error) {
		return nil, errors.New("mock spawn error")
	})

	err := s.Ensure(context.Background(), "sb", "socket")
	if err == nil {
		t.Error("expected spawn error")
	}

	s2 := NewSupervisor(func(ctx context.Context, socketPath string) (*exec.Cmd, error) {
		return exec.CommandContext(ctx, "nonexistent-command-1234"), nil
	})

	err = s2.Ensure(context.Background(), "sb", "socket")
	if err == nil {
		t.Error("expected start error")
	}
}

// respawnPolicy stands in the respawn waits and limits for one test (#2381).
func respawnPolicy(t *testing.T, firstWait, maxWait time.Duration, maxQuick int, settled time.Duration) {
	t.Helper()
	f, m, q, s := workerRespawnFirstWait, workerRespawnMaxWait, workerRespawnMaxQuick, workerRespawnSettled
	workerRespawnFirstWait, workerRespawnMaxWait, workerRespawnMaxQuick, workerRespawnSettled = firstWait, maxWait, maxQuick, settled
	t.Cleanup(func() {
		workerRespawnFirstWait, workerRespawnMaxWait, workerRespawnMaxQuick, workerRespawnSettled = f, m, q, s
	})
}

// eventually polls cond for up to 20 s, as the supervisor's other tests do
// for a worker's start or end on a busy runner.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// slotOf is the supervisor's slot for key, read under its lock with what
// the test needs of it.
func slotOf(s *Supervisor, key string) (st *slotState, gaveUp error, waiting bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st = s.slots[key]
	if st == nil {
		return nil, nil, false
	}
	return st, st.gaveUp, st.respawn != nil && !st.alive()
}

// exitSpawner starts a shell that runs script, and counts the starts.
func exitSpawner(spawns *atomic.Int64, script func(n int64) string) Spawner {
	return func(context.Context, string) (*exec.Cmd, error) {
		n := spawns.Add(1)
		return exec.Command("/bin/sh", "-c", script(n)), nil
	}
}

// TestSlotRespawnWait is the respawn policy (#2381): after a worker that
// ended soon after its start the respawn waits 100 ms, then twice the last
// wait each time, up to 30 s; the 10th such end in a row gives up. A worker
// that ran a minute is restarted at once, and the count starts over.
func TestSlotRespawnWait(t *testing.T) {
	respawnPolicy(t, 100*time.Millisecond, 30*time.Second, 10, time.Minute)
	start := time.Unix(1_000_000, 0)
	for _, tc := range []struct {
		name      string
		quick     int
		wait      time.Duration
		ran       time.Duration
		wantWait  time.Duration
		wantOK    bool
		wantQuick int
	}{
		{name: "the first quick end", ran: 10 * time.Millisecond, wantWait: 100 * time.Millisecond, wantOK: true, wantQuick: 1},
		{name: "the next waits twice as long", quick: 1, wait: 100 * time.Millisecond, ran: time.Second, wantWait: 200 * time.Millisecond, wantOK: true, wantQuick: 2},
		{name: "the wait stops at its cap", quick: 8, wait: 25600 * time.Millisecond, ran: time.Second, wantWait: 30 * time.Second, wantOK: true, wantQuick: 9},
		{name: "the 10th quick end in a row gives up", quick: 9, wait: 25600 * time.Millisecond, ran: time.Second, wantOK: false, wantQuick: 10},
		{name: "a worker that ran a minute is restarted at once", quick: 9, wait: 25600 * time.Millisecond, ran: time.Minute, wantWait: 0, wantOK: true, wantQuick: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := &slotState{startedAt: start, quick: tc.quick, wait: tc.wait}
			w, ok := st.respawnWait(start.Add(tc.ran))
			if w != tc.wantWait || ok != tc.wantOK || st.quick != tc.wantQuick {
				t.Fatalf("respawnWait = %v, %v with %d quick ends; want %v, %v with %d", w, ok, st.quick, tc.wantWait, tc.wantOK, tc.wantQuick)
			}
		})
	}
	// The whole run of a worker that never stays up: 9 waits, about 51 s
	// in all, then the slot gives up.
	st := &slotState{startedAt: start}
	var waits []time.Duration
	var total time.Duration
	for {
		w, ok := st.respawnWait(start.Add(time.Second))
		if !ok {
			break
		}
		waits = append(waits, w)
		total += w
	}
	if len(waits) != 9 || total != 51100*time.Millisecond {
		t.Fatalf("waits %v (%v in all), want 9 waits, 51.1s in all", waits, total)
	}
}

// TestSupervisorBacksOffAWorkerThatFailsAtItsStart (#2381): with the real
// waits, a worker that fails at its start is started about 4 times in its
// first second (at 0, 0.1, 0.3 and 0.7 s), not at once each time: before,
// one sandbox's slot started about 175 a second.
func TestSupervisorBacksOffAWorkerThatFailsAtItsStart(t *testing.T) {
	var spawns atomic.Int64
	sup := NewSupervisor(exitSpawner(&spawns, func(int64) string { return "exit 1" }))
	t.Cleanup(func() { _ = sup.Stop("sb-fail") })
	if err := sup.Ensure(context.Background(), "sb-fail", shortTempDir(t)+"/s.sock"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	if n := spawns.Load(); n > 5 {
		t.Fatalf("%d starts in the first second, want at most 5", n)
	}
	eventually(t, "a respawn", func() bool { return spawns.Load() >= 2 })
}

// TestSupervisorGivesUpOnAWorkerThatKeepsEnding (#2381): after
// workerRespawnMaxQuick quick ends in a row the slot is not restarted, and
// the next Ensure answers why, once, without a start. The Ensure after it
// is a new try, with the count reset.
func TestSupervisorGivesUpOnAWorkerThatKeepsEnding(t *testing.T) {
	respawnPolicy(t, time.Millisecond, 4*time.Millisecond, 4, time.Minute)
	var spawns atomic.Int64
	sup := NewSupervisor(exitSpawner(&spawns, func(int64) string { return "exit 3" }))
	t.Cleanup(func() { _ = sup.Stop("sb-gone") })
	sock := shortTempDir(t) + "/s.sock"
	if err := sup.Ensure(context.Background(), "sb-gone", sock); err != nil {
		t.Fatal(err)
	}
	gaveUp := func() bool { _, err, _ := slotOf(sup, "sb-gone"); return err != nil }
	eventually(t, "the slot to give up", gaveUp)
	if n := spawns.Load(); n != 4 {
		t.Fatalf("%d starts before the slot gave up, want 4", n)
	}
	err := sup.Ensure(context.Background(), "sb-gone", sock)
	if !errors.Is(err, ErrWorkerKeepsEnding) || !strings.Contains(err.Error(), "exit status 3") {
		t.Fatalf("Ensure on a slot that gave up = %v, want ErrWorkerKeepsEnding with the last exit status", err)
	}
	if n := spawns.Load(); n != 4 {
		t.Fatalf("Ensure on a slot that gave up started a worker (%d starts)", n)
	}
	// A new try: four more quick ends before it gives up again.
	if err := sup.Ensure(context.Background(), "sb-gone", sock); err != nil {
		t.Fatalf("the next Ensure = %v, want a new start", err)
	}
	eventually(t, "the slot to give up again", gaveUp)
	if n := spawns.Load(); n != 8 {
		t.Fatalf("%d starts in all, want 8: the new try did not start its count over", n)
	}
}

// TestSupervisorRespawnWaitEndsWithTheSlot (#2381): a respawn that waits
// starts nothing once a Stop took the slot, or an Ensure started a worker
// in it meanwhile.
func TestSupervisorRespawnWaitEndsWithTheSlot(t *testing.T) {
	for _, tc := range []struct {
		name      string
		then      func(s *Supervisor, sock string) error
		wantStart int64
	}{
		{name: "Stop", then: func(s *Supervisor, _ string) error { return s.Stop("sb-wait") }, wantStart: 1},
		{name: "Ensure", then: func(s *Supervisor, sock string) error { return s.Ensure(context.Background(), "sb-wait", sock) }, wantStart: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			respawnPolicy(t, 300*time.Millisecond, time.Second, 10, time.Minute)
			var spawns atomic.Int64
			// The first worker fails at its start; any later one stays up.
			sup := NewSupervisor(exitSpawner(&spawns, func(n int64) string {
				if n == 1 {
					return "exit 1"
				}
				return "exec sleep 30"
			}))
			t.Cleanup(func() { _ = sup.Stop("sb-wait") })
			sock := shortTempDir(t) + "/s.sock"
			if err := sup.Ensure(context.Background(), "sb-wait", sock); err != nil {
				t.Fatal(err)
			}
			eventually(t, "a respawn that waits", func() bool { _, _, waiting := slotOf(sup, "sb-wait"); return waiting })
			if err := tc.then(sup, sock); err != nil {
				t.Fatal(err)
			}
			time.Sleep(600 * time.Millisecond)
			if n := spawns.Load(); n != tc.wantStart {
				t.Fatalf("%d starts, want %d: the waiting respawn started a worker too", n, tc.wantStart)
			}
		})
	}
}
