package service

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	storepkg "github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The fence on a node the cell deleted (self_delete_fence.go, #2010).

// selfDeleteCluster is a cluster client that can be deleted: done closes
// when the cluster side latches.
type selfDeleteCluster struct {
	*cluster.Noop
	done chan struct{}
}

func (c *selfDeleteCluster) SelfDeleted() <-chan struct{} { return c.done }

// confidentialRecording is a confidential Firecracker engine (no KMS on
// the node, so its sandboxes' disk keys live only in their guests).
type confidentialRecording struct{ *recordingRuntime }

func (confidentialRecording) Confidential() bool { return true }

func seedSelfDeleteRow(t *testing.T, st *storepkg.Store, id string, status models.SandboxStatus, rt string, edit ...func(*models.Sandbox)) {
	t.Helper()
	now := time.Now().UTC()
	sb := &models.Sandbox{
		ID: id, Image: "alpine:3.20", Status: status, Runtime: rt,
		CPU: 1, MemoryMB: 512, DiskGB: 2, ContainerID: "ctr-" + id, ContainerIP: "10.0.0.9",
		CreatedAt: now, UpdatedAt: now, LastActiveAt: now,
	}
	for _, e := range edit {
		e(sb)
	}
	if err := st.Create(context.Background(), sb); err != nil {
		t.Fatal(err)
	}
}

func waitSelfDeleteStatus(t *testing.T, st *storepkg.Store, id string, want models.SandboxStatus) *models.Sandbox {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		sb, err := st.Get(context.Background(), id)
		if err == nil && sb.Status == want {
			return sb
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: status %v (err %v), want %s", id, sb, err, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestSelfDeleteFenceStopsAndRefuses is #2010: once the cluster side says
// the cell deleted this node, every running sandbox stops (its disk and row
// kept), and nothing starts again: no start, create or failover recreate.
// The stop is a manual one, so it arms no serverless sandbox's wake.
// A confidential sandbox whose disk key lives only in its guest is left
// running, since a stop would lose its disk.
func TestSelfDeleteFenceStopsAndRefuses(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	svc.firecracker = confidentialRecording{&recordingRuntime{}}
	svc.cfg.EnableCluster = true
	svc.cfg.EnableServerless = true
	c := &selfDeleteCluster{Noop: &cluster.Noop{}, done: make(chan struct{})}
	svc.cluster = c
	seedSelfDeleteRow(t, st, "sb-run", models.SandboxStatusStarted, models.RuntimeDocker)
	// A serverless sandbox open to public traffic: a lifecycle stop would
	// arm its wake.
	seedSelfDeleteRow(t, st, "sb-wake", models.SandboxStatusStarted, models.RuntimeDocker, func(sb *models.Sandbox) {
		public := true
		sb.AllowPublicTraffic = &public
		sb.Lifecycle.Serverless = true
	})
	seedSelfDeleteRow(t, st, "sb-down", models.SandboxStatusStopped, models.RuntimeDocker)
	seedSelfDeleteRow(t, st, "sb-conf", models.SandboxStatusStarted, models.RuntimeFirecracker)
	seedSelfDeleteRow(t, st, "sb-pod", models.SandboxStatusStarted, models.RuntimeDocker, func(sb *models.Sandbox) {
		sb.Engine = models.ContainerEngineKubepod
	})
	stopped, failed := mapCount(selfDeleteStops, "stopped"), mapCount(selfDeleteStops, "failed")
	selfDeleteKeptRunning.Set(0)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	svc.StartSelfDeleteFence(runCtx)
	svc.StartSelfDeleteFence(runCtx) // a second start is a no-op
	if svc.selfDelete.deleted.Load() {
		t.Fatal("fenced before the cluster side latched")
	}
	close(c.done)

	// The sweep sets the gauge last: once it reads 2, the first sweep is
	// done (and the atomic orders what it did before the reads below).
	deadline := time.Now().Add(5 * time.Second)
	for selfDeleteKeptRunning.Value() != 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	got := waitSelfDeleteStatus(t, st, "sb-run", models.SandboxStatusStopped)
	if got.StatusReason != statusReasonNodeDeleted || got.WakeArmed {
		t.Fatalf("sb-run: reason %q, wake %v; want %q and no wake", got.StatusReason, got.WakeArmed, statusReasonNodeDeleted)
	}
	// The fence's stop is a manual one, like an operator's stop. A
	// lifecycle stop would arm the serverless sandbox's wake: its route
	// would say it is asleep, and each HTTP request would try a start
	// that the fence then refuses.
	wake := waitSelfDeleteStatus(t, st, "sb-wake", models.SandboxStatusStopped)
	if wake.StatusReason != statusReasonNodeDeleted || wake.WakeArmed {
		t.Fatalf("sb-wake: reason %q, wake %v; want %q and no wake", wake.StatusReason, wake.WakeArmed, statusReasonNodeDeleted)
	}
	if mode, reason := svc.consumeExpectedStopReason("sb-wake"); mode != stopModeManual || reason != statusReasonNodeDeleted {
		t.Fatalf("sb-wake: recorded stop mode %v, reason %q; want manual, %q", mode, reason, statusReasonNodeDeleted)
	}
	if !slices.Contains(rt.stopRefs, "ctr-sb-run") || !slices.Contains(rt.stopRefs, "ctr-sb-wake") || len(rt.destroyIDs) != 0 {
		t.Fatalf("stops %v, destroys %v; want sb-run and sb-wake stopped and nothing destroyed", rt.stopRefs, rt.destroyIDs)
	}
	// A stop would lose these two sandboxes' files: the confidential one's
	// disk key lives only in its guest, and the pod's stop deletes the pod.
	for _, id := range []string{"sb-conf", "sb-pod"} {
		if sb, err := st.Get(ctx, id); err != nil || sb.Status != models.SandboxStatusStarted {
			t.Fatalf("%s was stopped: %+v, %v", id, sb, err)
		}
		if slices.Contains(rt.stopRefs, "ctr-"+id) {
			t.Fatalf("%s: the runtime was asked to stop it", id)
		}
	}
	if n := selfDeleteKeptRunning.Value(); n != 2 {
		t.Fatalf("kept running = %d, want 2", n)
	}
	if d := mapCount(selfDeleteStops, "stopped") - stopped; d != 2 {
		t.Fatalf("stopped counted %d, want 2", d)
	}

	// The fence: nothing comes up again on this node.
	if _, err := svc.StartSandbox(ctx, "sb-down"); !errors.Is(err, ErrNodeDeleted) {
		t.Fatalf("start = %v, want ErrNodeDeleted", err)
	}
	if _, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine:3.20"}); !errors.Is(err, ErrNodeDeleted) {
		t.Fatalf("create = %v, want ErrNodeDeleted", err)
	}
	if _, err := svc.RecreateSandboxReport(ctx, "sb-moved-in", models.CreateSandboxRequest{Image: "alpine:3.20"}, cluster.PlacementSecrets{}, nil, 0); !errors.Is(err, ErrNodeDeleted) {
		t.Fatalf("recreate = %v, want ErrNodeDeleted", err)
	}
	if len(rt.startRefs) != 0 || rt.createCalls != 0 {
		t.Fatalf("the runtime was asked to start %v / create %d times", rt.startRefs, rt.createCalls)
	}

	// A stop that fails is counted and tried again by the next sweep.
	seedSelfDeleteRow(t, st, "sb-stuck", models.SandboxStatusStarted, models.RuntimeDocker)
	rt.stopErr = errors.New("engine busy")
	svc.sweepSelfDeleted(ctx)
	if d := mapCount(selfDeleteStops, "failed") - failed; d != 1 {
		t.Fatalf("failed counted %d, want 1", d)
	}
	if sb, _ := st.Get(ctx, "sb-stuck"); sb.Status != models.SandboxStatusStarted {
		t.Fatalf("a failed stop moved the row to %s", sb.Status)
	}
	rt.stopErr = nil
	svc.sweepSelfDeleted(ctx)
	waitSelfDeleteStatus(t, st, "sb-stuck", models.SandboxStatusStopped)
	for _, id := range []string{"sb-run", "sb-down", "sb-conf", "sb-pod", "sb-stuck"} {
		if _, err := st.Get(ctx, id); err != nil {
			t.Fatalf("%s: the row is gone: %v", id, err)
		}
	}
}

// TestSelfDeleteFenceStopsLifecycleTimers (review of #2010, P2-2): the
// fence's stops make sandboxes look idle, and their idle, age and exit
// timers would destroy them on a cell that still answers. Once the node is
// fenced, a sandbox past each of those timers keeps its row and its disk.
// Unfenced, the same sandbox is destroyed, so the timer is really due.
func TestSelfDeleteFenceStopsLifecycleTimers(t *testing.T) {
	old := time.Now().UTC().Add(-2 * time.Hour)
	cases := []struct {
		name      string
		lifecycle models.Lifecycle
		exited    bool
	}{
		{name: "idle", lifecycle: models.Lifecycle{DestroyIfIdleFor: time.Minute}},
		{name: "age", lifecycle: models.Lifecycle{DestroyAtAge: time.Minute}},
		{name: "after exit", lifecycle: models.Lifecycle{DestroyAfterExitFor: time.Minute}, exited: true},
	}
	for _, tc := range cases {
		for _, fenced := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, fenced=%v", tc.name, fenced), func(t *testing.T) {
				ctx := t.Context()
				rt := &recordingRuntime{}
				svc, st, _ := newServiceRuntimeHarness(t, rt)
				// Cluster mode stays off so the unfenced destroy completes
				// with no cell to finalize it; the fence check reads only
				// the latch.
				svc.selfDelete.deleted.Store(fenced)
				seedSelfDeleteRow(t, st, "sb-idle", models.SandboxStatusStopped, models.RuntimeDocker, func(sb *models.Sandbox) {
					sb.StatusReason = statusReasonNodeDeleted
					sb.AuditIncarnationID = "inc-sb-idle"
					sb.Lifecycle = tc.lifecycle
					sb.CreatedAt, sb.UpdatedAt, sb.LastActiveAt = old, old, old
					if tc.exited {
						exitedAt := old
						sb.ProgramExitedAt = &exitedAt
					}
				})
				if err := svc.runLifecycleAction(ctx, "sb-idle", time.Now().UTC(), 0, false); err != nil {
					t.Fatal(err)
				}
				sb, err := st.Get(ctx, "sb-idle")
				kept := err == nil && sb.Status != models.SandboxStatusDestroyed && len(rt.destroyIDs) == 0
				if kept != fenced {
					t.Fatalf("kept %v (row %+v, err %v, destroys %v); want kept only when fenced", kept, sb, err, rt.destroyIDs)
				}
			})
		}
	}
}

// TestSelfDeleteFenceIsANoOpOffCluster: with cluster mode off, or a client
// that cannot be deleted (Noop), nothing waits, stops or refuses.
func TestSelfDeleteFenceIsANoOpOffCluster(t *testing.T) {
	cases := []struct {
		name    string
		enable  bool
		cluster func(done chan struct{}) cluster.Client
	}{
		{name: "cluster mode off", enable: false, cluster: func(done chan struct{}) cluster.Client {
			return &selfDeleteCluster{Noop: &cluster.Noop{}, done: done}
		}},
		{name: "a single node's Noop", enable: true, cluster: func(chan struct{}) cluster.Client { return &cluster.Noop{} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			rt := &recordingRuntime{}
			svc, st, _ := newServiceRuntimeHarness(t, rt)
			svc.cfg.EnableCluster = tc.enable
			done := make(chan struct{})
			close(done)
			svc.cluster = tc.cluster(done)
			seedSelfDeleteRow(t, st, "sb-run", models.SandboxStatusStarted, models.RuntimeDocker)
			svc.StartSelfDeleteFence(ctx)
			time.Sleep(50 * time.Millisecond)
			if svc.selfDelete.started.Load() || svc.selfDelete.deleted.Load() {
				t.Fatal("the fence started")
			}
			svc.sweepSelfDeleted(ctx)
			if sb, _ := st.Get(ctx, "sb-run"); sb.Status != models.SandboxStatusStarted || len(rt.stopRefs) != 0 {
				t.Fatalf("a sandbox was stopped: %s, %v", sb.Status, rt.stopRefs)
			}
			if _, err := svc.StartSandbox(ctx, "sb-run"); errors.Is(err, ErrNodeDeleted) {
				t.Fatal("a start was refused as on a deleted node")
			}
		})
	}
}

// TestSelfDeleteFenceAfterRestart: the fence is not written down. After a
// restart, the stopped rows stay stopped. A process whose cluster side
// latches again (the old identity, refused again) is fenced again; one
// that does not (a fresh join) starts the kept sandbox as usual.
func TestSelfDeleteFenceAfterRestart(t *testing.T) {
	ctx := t.Context()
	db := filepath.Join(t.TempDir(), "state.db")
	boot := func(t *testing.T) (*Service, *storepkg.Store, *recordingRuntime, *selfDeleteCluster) {
		t.Helper()
		rt := &recordingRuntime{}
		svc, st, _ := newServiceRuntimeHarnessAtPath(t, db, rt)
		svc.cfg.EnableCluster = true
		c := &selfDeleteCluster{Noop: &cluster.Noop{}, done: make(chan struct{})}
		svc.cluster = c
		svc.StartSelfDeleteFence(ctx)
		return svc, st, rt, c
	}

	first, st, _, c := boot(t)
	seedSelfDeleteRow(t, st, "sb-kept", models.SandboxStatusStarted, models.RuntimeDocker)
	close(c.done)
	waitSelfDeleteStatus(t, st, "sb-kept", models.SandboxStatusStopped)
	_ = first

	t.Run("the old identity, refused again", func(t *testing.T) {
		svc, st, rt, c := boot(t)
		if sb, _ := st.Get(ctx, "sb-kept"); sb.Status != models.SandboxStatusStopped || sb.StatusReason != statusReasonNodeDeleted {
			t.Fatalf("after the restart: %s (%s)", sb.Status, sb.StatusReason)
		}
		close(c.done)
		deadline := time.Now().Add(5 * time.Second)
		for !svc.selfDelete.deleted.Load() && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if _, err := svc.StartSandbox(ctx, "sb-kept"); !errors.Is(err, ErrNodeDeleted) {
			t.Fatalf("start = %v, want ErrNodeDeleted", err)
		}
		if len(rt.startRefs) != 0 {
			t.Fatalf("started %v", rt.startRefs)
		}
	})

	t.Run("a fresh join", func(t *testing.T) {
		svc, st, rt, _ := boot(t)
		if _, err := svc.StartSandbox(ctx, "sb-kept"); err != nil {
			t.Fatalf("start after a fresh join: %v", err)
		}
		if sb, _ := st.Get(ctx, "sb-kept"); sb.Status != models.SandboxStatusStarted || !slices.Contains(rt.startRefs, "ctr-sb-kept") {
			t.Fatalf("after the start: %s, starts %v", sb.Status, rt.startRefs)
		}
	})
}
