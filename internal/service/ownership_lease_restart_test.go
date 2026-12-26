package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/runtime"
	storepkg "github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// podLeaseHarness is a pod-mode cluster worker whose lease restarts are
// queued, not run, so a test runs them after the read that queued them (a
// restart may send a read of its own, which waits for that read's lock).
type podLeaseHarness struct {
	svc *Service
	st  *storepkg.Store
	lc  *leaseCluster
	rt  *freezeRuntime

	mu      sync.Mutex
	pending []func()
}

func newPodLeaseHarness(t *testing.T, grace time.Duration) *podLeaseHarness {
	t.Helper()
	rt := newFreezeRuntime()
	return newPodLeaseHarnessOn(t, grace, rt, rt)
}

// newPodLeaseHarnessOn is newPodLeaseHarness whose kubepod runtime is run,
// which wraps rt.
func newPodLeaseHarnessOn(t *testing.T, grace time.Duration, rt *freezeRuntime, run runtime.Runtime) *podLeaseHarness {
	t.Helper()
	rt.startResult = &models.SandboxRuntimeState{Status: models.SandboxStatusStarted, ContainerIP: "10.0.0.9"}
	svc, st, lc := newLeaseService(t, run)
	svc.cfg.ClusterDeadOwnerGrace = grace
	svc.SetKubepodRuntime(run)
	// Pod mode: the kubepod driver renews its pods after each read.
	svc.OnOwnershipRead(func() {})
	h := &podLeaseHarness{svc: svc, st: st, lc: lc, rt: rt}
	svc.ownership.goRestart = func(f func()) {
		h.mu.Lock()
		h.pending = append(h.pending, f)
		h.mu.Unlock()
	}
	return h
}

// tries is id's restart count and the time left before its next try; 0 and
// 0 with no record.
func (h *podLeaseHarness) tries(id string) (int, time.Duration) {
	r := &h.svc.ownership.restarts
	r.mu.Lock()
	defer r.mu.Unlock()
	t := r.tries[id]
	if t == nil {
		return 0, 0
	}
	return t.n, time.Until(t.notBefore)
}

// pastTheWait ends id's wait before its next restart, as time would.
func (h *podLeaseHarness) pastTheWait(id string) {
	r := &h.svc.ownership.restarts
	r.mu.Lock()
	defer r.mu.Unlock()
	if t := r.tries[id]; t != nil {
		t.notBefore = time.Now().Add(-time.Second)
	}
}

// runRestarts runs the queued restarts and says how many there were.
func (h *podLeaseHarness) runRestarts() int {
	h.mu.Lock()
	pending := h.pending
	h.pending = nil
	h.mu.Unlock()
	for _, f := range pending {
		f()
	}
	return len(pending)
}

func seedPodLeaseRow(t *testing.T, st *storepkg.Store, id string, recreate bool) {
	t.Helper()
	seedPodLeaseRowLife(t, st, id, "inc-"+id, recreate)
}

func seedPodLeaseRowLife(t *testing.T, st *storepkg.Store, id, incarnation string, recreate bool) {
	t.Helper()
	now := time.Now().UTC()
	sb := &models.Sandbox{
		ID: id, Image: "alpine:3.20", Status: models.SandboxStatusStarted, Runtime: models.RuntimeDocker,
		Engine: models.ContainerEngineKubepod, ContainerID: id + "-0", AuditIncarnationID: incarnation,
		CPU: 1, MemoryMB: 256, DiskGB: 1, OSUser: "root",
		CreatedAt: now, UpdatedAt: now, LastActiveAt: now,
	}
	if recreate {
		sb.Failover = &models.Failover{Policy: models.FailoverPolicyRecreate}
	}
	if err := st.Create(context.Background(), sb); err != nil {
		t.Fatalf("seed %s: %v", id, err)
	}
}

// leaseEndEvent is the die the kubepod driver sends for a pod its lease
// ended.
func leaseEndEvent(id string) docker.DockerEvent {
	return docker.DockerEvent{SandboxID: id, ContainerID: id + "-0", Action: "die", ExitCode: 75, LeaseEnded: true}
}

func getRow(t *testing.T, st *storepkg.Store, id string) *models.Sandbox {
	t.Helper()
	sb, err := st.Get(context.Background(), id)
	if err != nil {
		t.Fatalf("get %s: %v", id, err)
	}
	return sb
}

// cutAndEnd is a cut of the control plane that the pod's lease does not
// survive: the reads fail, the pod ends itself, and the lease fence closes.
// It returns when the reads come back, cut after t0.
func (h *podLeaseHarness) cutAndEnd(t *testing.T, t0 time.Time, cut time.Duration, id string) time.Time {
	t.Helper()
	ctx := context.Background()
	h.lc.down()
	if err := h.svc.confirmOwnership(ctx, t0.Add(time.Second)); err == nil {
		t.Fatal("a read succeeded with the control plane down")
	}
	if err := h.svc.handleDockerEvent(ctx, leaseEndEvent(id)); err != nil {
		t.Fatalf("the pod's lease end: %v", err)
	}
	lease := cluster.OwnershipLease(h.svc.cfg)
	h.svc.enforceOwnershipLease(ctx, t0.Add(lease+time.Millisecond))
	if !h.svc.OwnershipFenced(id) {
		t.Fatalf("%s not fenced %v after the last read", id, lease)
	}
	return t0.Add(cut)
}

// TestPodLeaseEndIsStartedAgainOnceOwnershipIsProven is #2241. In pod mode a
// recreate-policy sandbox's pod ends itself when its worker cannot renew its
// lease. When the worker is back in touch and the leader still gives it the
// sandbox (a cut shorter than the grace, or a longer one the remote cell's
// brake held), nothing started it again: it stayed stopped as "crashed".
func TestPodLeaseEndIsStartedAgainOnceOwnershipIsProven(t *testing.T) {
	cases := []struct {
		name  string
		grace time.Duration
		cut   time.Duration
	}{
		// The lab's 90 s cut on a remote cell: lease 60 s, grace 120 s.
		{name: "remote cell, cut shorter than the grace", grace: 120 * time.Second, cut: 90 * time.Second},
		// 180 s: past the grace, but the brake holds every node whose
		// death the cell cannot hear, so the placement never moved.
		{name: "remote cell, long cut held by the brake", grace: 120 * time.Second, cut: 180 * time.Second},
		// A flat cluster: lease 15 s, grace 30 s.
		{name: "flat cluster, cut between the lease and the grace", grace: 30 * time.Second, cut: 25 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			h := newPodLeaseHarness(t, tc.grace)
			seedPodLeaseRow(t, h.st, "sb-ha", true)
			seedPodLeaseRow(t, h.st, "sb-plain", false)
			h.lc.up(selfPlacement("sb-ha"), selfPlacement("sb-plain"))
			t0 := time.Unix(10_000, 0)
			h.svc.beginOwnershipLease(t0)
			if err := h.svc.confirmOwnership(ctx, t0); err != nil {
				t.Fatalf("first read: %v", err)
			}
			ends := podLeaseEndsTotal.Value()
			back := h.cutAndEnd(t, t0, tc.cut, "sb-ha")

			sb := getRow(t, h.st, "sb-ha")
			if sb.Status != models.SandboxStatusStopped || sb.StatusReason != statusReasonOwnershipLeaseExpired {
				t.Fatalf("after its pod's lease end the row is %s/%q, want stopped/%q", sb.Status, sb.StatusReason, statusReasonOwnershipLeaseExpired)
			}
			if sb.ExitCode == nil || *sb.ExitCode != 75 || sb.LastError != podLeaseEndError {
				t.Fatalf("exit %v last_error %q, want 75 and %q", sb.ExitCode, sb.LastError, podLeaseEndError)
			}
			if got := podLeaseEndsTotal.Value() - ends; got != 1 {
				t.Fatalf("lease ends counted %d, want 1", got)
			}
			if n := h.runRestarts(); n != 0 {
				t.Fatalf("%d restarts queued during the cut", n)
			}

			startedBefore := expvarMapValue(podLeaseRestartsTotal, leaseRestartStarted)
			h.lc.up(selfPlacement("sb-ha"), selfPlacement("sb-plain"))
			if err := h.svc.confirmOwnership(ctx, back); err != nil {
				t.Fatalf("read after the cut: %v", err)
			}
			if h.svc.OwnershipFenced("sb-ha") {
				t.Fatal("still fenced after a read proved ownership")
			}
			if n := h.runRestarts(); n != 1 {
				t.Fatalf("restarts queued after the cut = %d, want 1", n)
			}
			sb = getRow(t, h.st, "sb-ha")
			if sb.Status != models.SandboxStatusStarted || sb.StatusReason != models.StatusReasonFailover {
				t.Fatalf("after the restart the row is %s/%q, want started/%q", sb.Status, sb.StatusReason, models.StatusReasonFailover)
			}
			if h.rt.startCount != 1 {
				t.Fatalf("runtime starts = %d, want 1", h.rt.startCount)
			}
			if got := expvarMapValue(podLeaseRestartsTotal, leaseRestartStarted) - startedBefore; got != 1 {
				t.Fatalf("restarts counted started = %d, want 1", got)
			}

			// Repeated reads start nothing more: it is no longer a lease stop.
			for i := 1; i <= 3; i++ {
				if err := h.svc.confirmOwnership(ctx, back.Add(time.Duration(i)*time.Second)); err != nil {
					t.Fatalf("read %d after the restart: %v", i, err)
				}
			}
			if n := h.runRestarts(); n != 0 || h.rt.startCount != 1 {
				t.Fatalf("after more reads: %d restarts queued, %d runtime starts; want 0 and 1", n, h.rt.startCount)
			}
			if getRow(t, h.st, "sb-plain").Status != models.SandboxStatusStarted {
				t.Fatal("the sandbox with no policy changed")
			}
		})
	}
}

// leaseStoppedHarness is a pod-mode worker whose sb-ha its pod lease
// stopped during a cut that has just ended: the next proven read queues its
// restart. It returns the time the reads came back.
func leaseStoppedHarness(t *testing.T) (*podLeaseHarness, time.Time) {
	t.Helper()
	ctx := context.Background()
	h := newPodLeaseHarness(t, 120*time.Second)
	seedPodLeaseRow(t, h.st, "sb-ha", true)
	h.lc.up(selfPlacement("sb-ha"))
	t0 := time.Unix(10_000, 0)
	h.svc.beginOwnershipLease(t0)
	if err := h.svc.confirmOwnership(ctx, t0); err != nil {
		t.Fatalf("first read: %v", err)
	}
	return h, h.cutAndEnd(t, t0, 90*time.Second, "sb-ha")
}

// The restart starts nothing it should not: no proof, a moved or orphaned
// placement, another lifetime, a row the user stopped, paused, started or
// deleted, a pod still running, a crash, and any node that is not a
// pod-mode cluster worker.
func TestPodLeaseRestartRefuses(t *testing.T) {
	moved := selfPlacement("sb-ha")
	moved.OwnerNodeID = "worker-b"
	orphaned := selfPlacement("sb-ha")
	orphaned.OwnerState = cluster.PlacementOwnerStateOrphaned
	otherLife := selfPlacement("sb-ha")
	otherLife.IncarnationID = "inc-later"
	deleting := selfPlacement("sb-ha")
	deleting.State = cluster.PlacementStateDeleting

	cases := []struct {
		name string
		// before runs before the read that would queue the restart.
		before func(t *testing.T, h *podLeaseHarness)
		// placements is what that read answers; nil fails it.
		placements []cluster.Placement
		// between runs after the read queued the restart, before it runs.
		between    func(t *testing.T, h *podLeaseHarness)
		wantQueued int
		wantResult string
		wantStatus models.SandboxStatus
		wantReason string
	}{
		{name: "the placement moved to another worker", placements: []cluster.Placement{moved},
			wantStatus: models.SandboxStatusStopped, wantReason: statusReasonOwnershipLeaseExpired},
		{name: "the placement is orphaned", placements: []cluster.Placement{orphaned},
			wantStatus: models.SandboxStatusStopped, wantReason: statusReasonOwnershipLeaseExpired},
		{name: "the placement is being deleted", placements: []cluster.Placement{deleting},
			wantStatus: models.SandboxStatusStopped, wantReason: statusReasonOwnershipLeaseExpired},
		{name: "the placement is another lifetime", placements: []cluster.Placement{otherLife},
			wantStatus: models.SandboxStatusStopped, wantReason: statusReasonOwnershipLeaseExpired},
		{name: "the leader has no placement for it", placements: []cluster.Placement{},
			wantStatus: models.SandboxStatusStopped, wantReason: statusReasonOwnershipLeaseExpired},
		{name: "the read fails", placements: nil,
			wantStatus: models.SandboxStatusStopped, wantReason: statusReasonOwnershipLeaseExpired},
		{name: "the user stopped it during the cut",
			before: func(t *testing.T, h *podLeaseHarness) {
				// A stop of a fenced sandbox is not refused: it only stops.
				if _, err := h.svc.StopSandbox(context.Background(), "sb-ha"); err != nil {
					t.Fatalf("stop: %v", err)
				}
			},
			placements: []cluster.Placement{selfPlacement("sb-ha")},
			wantStatus: models.SandboxStatusStopped, wantReason: models.StatusReasonUserStop},
		{name: "the user paused it during the cut",
			before: func(t *testing.T, h *podLeaseHarness) {
				if _, err := h.svc.PauseSandbox(context.Background(), "sb-ha"); err != nil {
					t.Fatalf("pause: %v", err)
				}
			},
			placements: []cluster.Placement{selfPlacement("sb-ha")},
			wantStatus: models.SandboxStatusStopped, wantReason: models.StatusReasonUserStop},
		{name: "the user stopped it after the read queued the restart",
			placements: []cluster.Placement{selfPlacement("sb-ha")},
			between: func(t *testing.T, h *podLeaseHarness) {
				if _, err := h.svc.StopSandbox(context.Background(), "sb-ha"); err != nil {
					t.Fatalf("stop: %v", err)
				}
			},
			wantQueued: 1, wantResult: leaseRestartChanged,
			wantStatus: models.SandboxStatusStopped, wantReason: models.StatusReasonUserStop},
		{name: "the user started it after the read queued the restart",
			placements: []cluster.Placement{selfPlacement("sb-ha")},
			between: func(t *testing.T, h *podLeaseHarness) {
				if _, err := h.svc.StartSandbox(context.Background(), "sb-ha"); err != nil {
					t.Fatalf("start: %v", err)
				}
			},
			wantQueued: 1, wantResult: leaseRestartChanged,
			wantStatus: models.SandboxStatusStarted, wantReason: ""},
		{name: "it was deleted after the read queued the restart",
			placements: []cluster.Placement{selfPlacement("sb-ha")},
			between: func(t *testing.T, h *podLeaseHarness) {
				if err := h.st.Delete(context.Background(), "sb-ha"); err != nil {
					t.Fatalf("delete: %v", err)
				}
			},
			wantQueued: 1, wantResult: leaseRestartDeleted},
		// The new lifetime has no proof: the placement names the old one.
		{name: "it was deleted and made again, and its pod lease ended that one too",
			placements: []cluster.Placement{selfPlacement("sb-ha")},
			between: func(t *testing.T, h *podLeaseHarness) {
				ctx := context.Background()
				if err := h.st.Delete(ctx, "sb-ha"); err != nil {
					t.Fatalf("delete: %v", err)
				}
				seedPodLeaseRowLife(t, h.st, "sb-ha", "inc-later", true)
				if err := h.svc.handleDockerEvent(ctx, leaseEndEvent("sb-ha")); err != nil {
					t.Fatalf("die: %v", err)
				}
			},
			wantQueued: 1, wantResult: leaseRestartNotOwned,
			wantStatus: models.SandboxStatusStopped, wantReason: statusReasonOwnershipLeaseExpired},
		{name: "a later read no longer proves it",
			placements: []cluster.Placement{selfPlacement("sb-ha")},
			between: func(t *testing.T, h *podLeaseHarness) {
				h.lc.up(moved)
				if err := h.svc.confirmOwnership(context.Background(), time.Now()); err != nil {
					t.Fatalf("read: %v", err)
				}
			},
			wantQueued: 1, wantResult: leaseRestartNotOwned,
			wantStatus: models.SandboxStatusStopped, wantReason: statusReasonOwnershipLeaseExpired},
		{name: "its old pod still runs",
			placements: []cluster.Placement{selfPlacement("sb-ha")},
			between: func(t *testing.T, h *podLeaseHarness) {
				h.rt.inspect = map[string]*models.SandboxRuntimeState{"sb-ha-0": {Status: models.SandboxStatusStarted}}
			},
			wantQueued: 1, wantResult: leaseRestartPodAlive,
			wantStatus: models.SandboxStatusStopped, wantReason: statusReasonOwnershipLeaseExpired},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			h, back := leaseStoppedHarness(t)
			if tc.before != nil {
				tc.before(t, h)
			}
			if tc.placements == nil {
				h.lc.down()
			} else {
				h.lc.up(tc.placements...)
			}
			_ = h.svc.confirmOwnership(ctx, back)
			if tc.between != nil {
				tc.between(t, h)
			}
			startsBefore := h.rt.startCount
			before := map[string]int64{}
			for _, r := range []string{leaseRestartChanged, leaseRestartDeleted, leaseRestartNotOwned, leaseRestartPodAlive, leaseRestartStarted} {
				before[r] = expvarMapValue(podLeaseRestartsTotal, r)
			}
			if n := h.runRestarts(); n != tc.wantQueued {
				t.Fatalf("restarts queued = %d, want %d", n, tc.wantQueued)
			}
			if tc.wantResult != "" {
				if got := expvarMapValue(podLeaseRestartsTotal, tc.wantResult) - before[tc.wantResult]; got != 1 {
					t.Fatalf("result %q counted %d times, want 1", tc.wantResult, got)
				}
			}
			if got := expvarMapValue(podLeaseRestartsTotal, leaseRestartStarted) - before[leaseRestartStarted]; got != 0 {
				t.Fatalf("a restart started the sandbox (%d)", got)
			}
			if h.rt.startCount != startsBefore {
				t.Fatalf("runtime starts went from %d to %d during the restart", startsBefore, h.rt.startCount)
			}
			if tc.wantStatus == "" {
				if _, err := h.st.Get(ctx, "sb-ha"); !errors.Is(err, storepkg.ErrNotFound) {
					t.Fatalf("row after delete: %v", err)
				}
				if n, _ := h.tries("sb-ha"); n != 0 {
					t.Fatalf("a deleted sandbox kept its restart count %d", n)
				}
				return
			}
			sb := getRow(t, h.st, "sb-ha")
			if sb.Status != tc.wantStatus || sb.StatusReason != tc.wantReason {
				t.Fatalf("row is %s/%q, want %s/%q", sb.Status, sb.StatusReason, tc.wantStatus, tc.wantReason)
			}
			// A try that failed waits before the next, as a failed start
			// does; one whose row changed or went leaves nothing to wait for.
			n, wait := h.tries("sb-ha")
			switch tc.wantResult {
			case leaseRestartNotOwned, leaseRestartPodAlive:
				if n != 1 || wait <= 0 {
					t.Fatalf("after %s the count is %d and the wait %v, want 1 and a wait", tc.wantResult, n, wait)
				}
				// Inside the wait even a read that proves the row's lifetime
				// queues nothing; past it, that read queues a try.
				proves := selfPlacement("sb-ha")
				proves.IncarnationID = sb.AuditIncarnationID
				h.lc.up(proves)
				for _, past := range []bool{false, true} {
					if past {
						h.pastTheWait("sb-ha")
					}
					if err := h.svc.confirmOwnership(ctx, time.Now()); err != nil {
						t.Fatalf("read (past the wait %v): %v", past, err)
					}
					want := 0
					if past {
						want = 1
					}
					if q := h.runRestarts(); q != want {
						t.Fatalf("after %s a proving read past the wait %v queued %d, want %d", tc.wantResult, past, q, want)
					}
				}
			case leaseRestartChanged, leaseRestartDeleted:
				if n != 0 {
					t.Fatalf("after %s the count is %d, want no record", tc.wantResult, n)
				}
			}
		})
	}
}

// A crash is a crash: exit 75 that the driver did not mark, any other exit,
// and a marked end of a pod with no recreate policy are not lease stops,
// and no read starts them.
func TestPodCrashIsNotALeaseStop(t *testing.T) {
	cases := []struct {
		name     string
		recreate bool
		event    docker.DockerEvent
	}{
		{name: "exit 75 not marked by the driver", recreate: true, event: docker.DockerEvent{Action: "die", ExitCode: 75}},
		{name: "exit 1", recreate: true, event: docker.DockerEvent{Action: "die", ExitCode: 1}},
		{name: "a marked end of a pod with no recreate policy", recreate: false, event: docker.DockerEvent{Action: "die", ExitCode: 75, LeaseEnded: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			h := newPodLeaseHarness(t, 120*time.Second)
			seedPodLeaseRow(t, h.st, "sb-x", tc.recreate)
			h.lc.up(selfPlacement("sb-x"))
			ev := tc.event
			ev.SandboxID, ev.ContainerID = "sb-x", "sb-x-0"
			if err := h.svc.handleDockerEvent(ctx, ev); err != nil {
				t.Fatalf("die: %v", err)
			}
			sb := getRow(t, h.st, "sb-x")
			if sb.StatusReason != models.StatusReasonCrashed || strings.Contains(sb.LastError, "lease") {
				t.Fatalf("row reason %q last_error %q, want crashed", sb.StatusReason, sb.LastError)
			}
			if err := h.svc.confirmOwnership(ctx, time.Now()); err != nil {
				t.Fatalf("read: %v", err)
			}
			if n := h.runRestarts(); n != 0 || h.rt.startCount != 0 {
				t.Fatalf("%d restarts, %d starts for a crash", n, h.rt.startCount)
			}
		})
	}
}

// A lease end schedules no restart on failure, even on a sandbox that asked
// for one: during the cut a start is refused, and after it the lease
// restart starts it.
func TestPodLeaseEndSchedulesNoRestartOnFailure(t *testing.T) {
	ctx := context.Background()
	h := newPodLeaseHarness(t, 120*time.Second)
	seedPodLeaseRow(t, h.st, "sb-ha", true)
	if err := h.st.UpdateLifecycle(ctx, "sb-ha", models.Lifecycle{RestartOnFailure: true}); err != nil {
		t.Fatalf("lifecycle: %v", err)
	}
	if err := h.svc.handleDockerEvent(ctx, leaseEndEvent("sb-ha")); err != nil {
		t.Fatalf("die: %v", err)
	}
	sb := getRow(t, h.st, "sb-ha")
	if sb.StatusReason != statusReasonOwnershipLeaseExpired || sb.RestartAt != nil {
		t.Fatalf("reason %q restart_at %v, want %q and none", sb.StatusReason, sb.RestartAt, statusReasonOwnershipLeaseExpired)
	}
	// Restart on failure's own pass leaves it alone, and the proven read
	// then starts it once: one start for one stop.
	h.svc.restartIfDue(ctx, "sb-ha")
	if h.rt.startCount != 0 {
		t.Fatalf("restart on failure started a lease stop (%d starts)", h.rt.startCount)
	}
	h.lc.up(selfPlacement("sb-ha"))
	if err := h.svc.confirmOwnership(ctx, time.Now()); err != nil {
		t.Fatalf("read: %v", err)
	}
	if n := h.runRestarts(); n != 1 {
		t.Fatalf("lease restarts queued = %d, want 1", n)
	}
	h.svc.restartIfDue(ctx, "sb-ha")
	if sb := getRow(t, h.st, "sb-ha"); sb.Status != models.SandboxStatusStarted || h.rt.startCount != 1 {
		t.Fatalf("row %s after %d starts, want started after 1", sb.Status, h.rt.startCount)
	}
}

// Only a pod-mode cluster worker restarts: a node with the lease file (its
// supervisor stopped a sandbox it could not freeze, with the same reason)
// keeps it stopped, as the docs say, and cluster mode off has no lease.
func TestPodLeaseRestartOnlyOnPodModeWorkers(t *testing.T) {
	t.Run("a default-install worker", func(t *testing.T) {
		ctx := context.Background()
		rt := newFreezeRuntime()
		svc, st, lc := newLeaseService(t, rt)
		svc.SetKubepodRuntime(rt)
		var queued int
		svc.ownership.goRestart = func(func()) { queued++ }
		seedPodLeaseRow(t, st, "sb-ha", true)
		if _, err := st.SetStatusReasonIfStatus(ctx, "sb-ha", models.SandboxStatusStarted, "", nil); err != nil {
			t.Fatal(err)
		}
		if err := st.UpdateStatus(ctx, "sb-ha", models.SandboxStatusStopped, ""); err != nil {
			t.Fatal(err)
		}
		if err := st.SetStatusReason(ctx, "sb-ha", statusReasonOwnershipLeaseExpired, nil); err != nil {
			t.Fatal(err)
		}
		lc.up(selfPlacement("sb-ha"))
		if err := svc.confirmOwnership(ctx, time.Now()); err != nil {
			t.Fatalf("read: %v", err)
		}
		if queued != 0 || rt.startCount != 0 {
			t.Fatalf("%d restarts queued, %d starts on a worker that is not in pod mode", queued, rt.startCount)
		}
	})
	// The fence's stop of a sandbox it could not freeze carries the same
	// reason and stays stopped until someone starts it. It needs the lease
	// file, which pod mode refuses; a pod-mode worker given one anyway
	// restarts nothing.
	t.Run("a pod-mode worker that writes the lease file", func(t *testing.T) {
		h := newPodLeaseHarness(t, 120*time.Second)
		h.svc.cfg.OwnershipLeaseFile = filepath.Join(t.TempDir(), "ownership-lease")
		seedPodLeaseRow(t, h.st, "sb-ha", true)
		if err := h.svc.handleDockerEvent(context.Background(), leaseEndEvent("sb-ha")); err != nil {
			t.Fatalf("die: %v", err)
		}
		h.lc.up(selfPlacement("sb-ha"))
		if err := h.svc.confirmOwnership(context.Background(), time.Now()); err != nil {
			t.Fatalf("read: %v", err)
		}
		if n := h.runRestarts(); n != 0 || h.rt.startCount != 0 {
			t.Fatalf("%d restarts, %d starts on a node with the lease file", n, h.rt.startCount)
		}
	})
	t.Run("a container sandbox the fence stopped, on a pod-mode worker", func(t *testing.T) {
		ctx := context.Background()
		h := newPodLeaseHarness(t, 120*time.Second)
		seedLeaseRow(t, h.st, "sb-ctr", true, models.SandboxStatusStopped)
		if err := h.st.SetStatusReason(ctx, "sb-ctr", statusReasonOwnershipLeaseExpired, nil); err != nil {
			t.Fatal(err)
		}
		h.lc.up(selfPlacement("sb-ctr"))
		if err := h.svc.confirmOwnership(ctx, time.Now()); err != nil {
			t.Fatalf("read: %v", err)
		}
		if n := h.runRestarts(); n != 0 || h.rt.startCount != 0 {
			t.Fatalf("%d restarts, %d starts of a sandbox that is not a pod", n, h.rt.startCount)
		}
		if sb := getRow(t, h.st, "sb-ctr"); sb.Status != models.SandboxStatusStopped || sb.StatusReason != statusReasonOwnershipLeaseExpired {
			t.Fatalf("row %s/%q, want it left stopped/%q", sb.Status, sb.StatusReason, statusReasonOwnershipLeaseExpired)
		}
	})
	t.Run("cluster mode off", func(t *testing.T) {
		h := newPodLeaseHarness(t, 120*time.Second)
		h.svc.cfg.EnableCluster = false
		seedPodLeaseRow(t, h.st, "sb-ha", true)
		if err := h.svc.handleDockerEvent(context.Background(), leaseEndEvent("sb-ha")); err != nil {
			t.Fatalf("die: %v", err)
		}
		if err := h.svc.confirmOwnership(context.Background(), time.Now()); err != nil {
			t.Fatalf("read: %v", err)
		}
		if n := h.runRestarts(); n != 0 || h.lc.readCount() != 0 {
			t.Fatalf("cluster off: %d restarts, %d reads", n, h.lc.readCount())
		}
	})
}

// One restart at a time per sandbox, and a failed one waits before a later
// read tries it again.
func TestPodLeaseRestartIsSingleFlightAndBacksOff(t *testing.T) {
	ctx := context.Background()
	h, back := leaseStoppedHarness(t)
	h.lc.up(selfPlacement("sb-ha"))
	h.rt.startErr = errors.New("kubepod: the API server is down")
	for i := 0; i < 3; i++ {
		if err := h.svc.confirmOwnership(ctx, back.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
	}
	failed := expvarMapValue(podLeaseRestartsTotal, leaseRestartStartFailed)
	if n := h.runRestarts(); n != 1 {
		t.Fatalf("restarts queued by three reads = %d, want 1 (single flight)", n)
	}
	if got := expvarMapValue(podLeaseRestartsTotal, leaseRestartStartFailed) - failed; got != 1 {
		t.Fatalf("start_failed counted %d, want 1", got)
	}
	// A failed restart leaves the row as it was, for a later read: not in
	// error, which would need a person.
	if sb := getRow(t, h.st, "sb-ha"); sb.Status != models.SandboxStatusStopped || sb.StatusReason != statusReasonOwnershipLeaseExpired {
		t.Fatalf("after a failed restart the row is %s/%q, want stopped/%q", sb.Status, sb.StatusReason, statusReasonOwnershipLeaseExpired)
	}

	// Inside the backoff a read queues nothing.
	if err := h.svc.confirmOwnership(ctx, time.Now()); err != nil {
		t.Fatalf("read: %v", err)
	}
	if n := h.runRestarts(); n != 0 {
		t.Fatalf("restarts queued inside the backoff = %d, want 0", n)
	}
	// Past it, the next read tries again, and this time it starts.
	h.pastTheWait("sb-ha")
	h.rt.startErr = nil
	if err := h.svc.confirmOwnership(ctx, time.Now()); err != nil {
		t.Fatalf("read: %v", err)
	}
	if n := h.runRestarts(); n != 1 {
		t.Fatalf("restarts queued past the backoff = %d, want 1", n)
	}
	if sb := getRow(t, h.st, "sb-ha"); sb.Status != models.SandboxStatusStarted || sb.StatusReason != models.StatusReasonFailover || sb.LastError != "" {
		t.Fatalf("row is %s/%q (last_error %q) after a restart past the backoff, want started/%q with none", sb.Status, sb.StatusReason, sb.LastError, models.StatusReasonFailover)
	}
	// The start counts too: the count goes on until it has run a while.
	if n, wait := h.tries("sb-ha"); n != 2 || wait <= 0 {
		t.Fatalf("after a failed try and a start the count is %d and the wait %v, want 2 and a wait", n, wait)
	}
}

// A restart needs the last read's proof under the lifecycle lock: a fence
// that closed since, a proof older than two thirds of a lease, or a proof
// of another lifetime of the same ID refuses it with no read of its own.
func TestLeaseRestartProven(t *testing.T) {
	h := newPodLeaseHarness(t, 30*time.Second)
	lease := cluster.OwnershipLease(h.svc.cfg)
	set := func(at time.Time, incarnation string, fenced bool) {
		h.svc.ownership.mu.Lock()
		h.svc.ownership.leaseProven = map[string]leaseProof{"sb-ha": {at: at, incarnation: incarnation}}
		if fenced {
			h.svc.fenceLocked("sb-ha")
		} else {
			delete(h.svc.ownership.fenced, "sb-ha")
		}
		h.svc.ownership.mu.Unlock()
	}
	cases := []struct {
		name        string
		at          time.Time
		proved      string
		fenced      bool
		id, startAt string
		want        bool
	}{
		{name: "a fresh proof", at: time.Now(), proved: "inc-sb-ha", id: "sb-ha", startAt: "inc-sb-ha", want: true},
		{name: "spaces around the lifetime", at: time.Now(), proved: "inc-sb-ha", id: "sb-ha", startAt: " inc-sb-ha ", want: true},
		{name: "older than two thirds of a lease", at: time.Now().Add(-(lease - lease/3) - time.Second), proved: "inc-sb-ha", id: "sb-ha", startAt: "inc-sb-ha"},
		{name: "fenced since", at: time.Now(), proved: "inc-sb-ha", fenced: true, id: "sb-ha", startAt: "inc-sb-ha"},
		{name: "another lifetime of the same ID", at: time.Now(), proved: "inc-sb-ha", id: "sb-ha", startAt: "inc-later"},
		{name: "no proof", at: time.Now(), proved: "inc-sb-ha", id: "sb-other", startAt: "inc-sb-other"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			set(tc.at, tc.proved, tc.fenced)
			if got := h.svc.leaseRestartProven(tc.id, tc.startAt); got != tc.want {
				t.Fatalf("leaseRestartProven = %v, want %v", got, tc.want)
			}
		})
	}
}

// A daemon that restarts keeps the row's reason, and its first proven read
// starts the sandbox.
func TestPodLeaseRestartAfterADaemonRestart(t *testing.T) {
	ctx := context.Background()
	h := newPodLeaseHarness(t, 120*time.Second)
	seedPodLeaseRow(t, h.st, "sb-ha", true)
	if err := h.svc.handleDockerEvent(ctx, leaseEndEvent("sb-ha")); err != nil {
		t.Fatalf("die: %v", err)
	}
	// A new process: nothing in memory, the row as it was.
	h.svc.ownership = ownershipLease{}
	h.svc.OnOwnershipRead(func() {})
	h.svc.ownership.goRestart = func(f func()) {
		h.mu.Lock()
		h.pending = append(h.pending, f)
		h.mu.Unlock()
	}
	h.lc.up(selfPlacement("sb-ha"))
	if err := h.svc.confirmOwnership(ctx, time.Now()); err != nil {
		t.Fatalf("first read: %v", err)
	}
	if n := h.runRestarts(); n != 1 {
		t.Fatalf("restarts queued by the first read = %d, want 1", n)
	}
	if sb := getRow(t, h.st, "sb-ha"); sb.Status != models.SandboxStatusStarted {
		t.Fatalf("row is %s, want started", sb.Status)
	}
}

// A restart reads the row again under the lifecycle lock: a step that held
// the lock while the restart proved ownership wins, and so does a new
// lifetime of the same ID, whose own lease stop has no proof yet (the
// proof the restart holds is the old lifetime's).
func TestPodLeaseRestartRechecksUnderTheLifecycleLock(t *testing.T) {
	cases := []struct {
		name       string
		meanwhile  func(t *testing.T, h *podLeaseHarness)
		wantResult string
	}{
		{name: "deleted and made again, its pod lease ended too",
			meanwhile: func(t *testing.T, h *podLeaseHarness) {
				ctx := context.Background()
				if err := h.st.Delete(ctx, "sb-ha"); err != nil {
					t.Fatalf("delete: %v", err)
				}
				seedPodLeaseRowLife(t, h.st, "sb-ha", "inc-later", true)
				code := 75
				if err := h.st.UpdateStatusWithReason(ctx, "sb-ha", models.SandboxStatusStopped, podLeaseEndError, statusReasonOwnershipLeaseExpired, &code); err != nil {
					t.Fatalf("stop the new lifetime: %v", err)
				}
			},
			wantResult: leaseRestartChanged},
		{name: "deleted",
			meanwhile: func(t *testing.T, h *podLeaseHarness) {
				if err := h.st.Delete(context.Background(), "sb-ha"); err != nil {
					t.Fatalf("delete: %v", err)
				}
			},
			wantResult: leaseRestartDeleted},
		{name: "started by a call",
			meanwhile: func(t *testing.T, h *podLeaseHarness) {
				if err := h.st.UpdateStatusWithReason(context.Background(), "sb-ha", models.SandboxStatusStarted, "", "", nil); err != nil {
					t.Fatalf("start: %v", err)
				}
			},
			wantResult: leaseRestartChanged},
		// A row that cannot be read again is not started blind.
		{name: "the store fails",
			meanwhile: func(t *testing.T, h *podLeaseHarness) {
				if err := h.st.Close(); err != nil {
					t.Fatalf("close the store: %v", err)
				}
			},
			wantResult: leaseRestartStartFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, back := leaseStoppedHarness(t)
			h.lc.up(selfPlacement("sb-ha"))
			if err := h.svc.confirmOwnership(context.Background(), back); err != nil {
				t.Fatalf("read after the cut: %v", err)
			}
			unlock := h.svc.lifecycleLocks.lock("sb-ha")
			before := expvarMapValue(podLeaseRestartsTotal, tc.wantResult)
			done := make(chan int, 1)
			go func() { done <- h.runRestarts() }()
			deadline := time.Now().Add(10 * time.Second)
			for h.svc.lifecycleLocks.refs("sb-ha") < 2 {
				if time.Now().After(deadline) {
					unlock()
					t.Fatal("the restart never waited for the lifecycle lock")
				}
				time.Sleep(time.Millisecond)
			}
			tc.meanwhile(t, h)
			unlock()
			if n := <-done; n != 1 {
				t.Fatalf("restarts queued = %d, want 1", n)
			}
			if got := expvarMapValue(podLeaseRestartsTotal, tc.wantResult) - before; got != 1 {
				t.Fatalf("result %q counted %d times, want 1", tc.wantResult, got)
			}
			if h.rt.startCount != 0 {
				t.Fatalf("runtime starts = %d, want 0", h.rt.startCount)
			}
		})
	}
}

// pullWaitRuntime is a kubepod runtime whose pod start waits until the
// test lets it go, as a create does behind a slow image pull.
type pullWaitRuntime struct {
	*freezeRuntime
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (g *pullWaitRuntime) Start(ctx context.Context, ref string) (*models.SandboxRuntimeState, error) {
	g.once.Do(func() { close(g.entered) })
	<-g.release
	return g.freezeRuntime.Start(ctx, ref)
}

// A restart runs off the lease's action lock: while its pod create waits
// on an image pull, the worker's lease reads (lease/5 apart in pod mode,
// each holding that lock) still go out and renew every other pod's lease.
// Under that lock a slow create would hold them up, and the other pods
// would end too.
func TestPodLeaseRestartNeverHoldsTheReadLock(t *testing.T) {
	rt := newFreezeRuntime()
	g := &pullWaitRuntime{freezeRuntime: rt, entered: make(chan struct{}), release: make(chan struct{})}
	h := newPodLeaseHarnessOn(t, 120*time.Second, rt, g)
	h.svc.ownership.goRestart = nil // a goroutine, as in the daemon
	ctx := context.Background()
	seedPodLeaseRow(t, h.st, "sb-ha", true)
	seedPodLeaseRow(t, h.st, "sb-other", true)
	h.lc.up(selfPlacement("sb-ha"), selfPlacement("sb-other"))
	t0 := time.Unix(10_000, 0)
	h.svc.beginOwnershipLease(t0)
	if err := h.svc.confirmOwnership(ctx, t0); err != nil {
		t.Fatalf("first read: %v", err)
	}
	back := h.cutAndEnd(t, t0, 90*time.Second, "sb-ha")
	h.lc.up(selfPlacement("sb-ha"), selfPlacement("sb-other"))
	if err := h.svc.confirmOwnership(ctx, back); err != nil {
		t.Fatalf("read after the cut: %v", err)
	}
	select {
	case <-g.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the restart never reached the pod create")
	}
	// The create waits. The next reads must not.
	reads := h.lc.readCount()
	for i := 1; i <= 3; i++ {
		rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		err := h.svc.confirmOwnership(rctx, back.Add(time.Duration(i)*time.Second))
		cancel()
		if err != nil {
			close(g.release)
			t.Fatalf("read %d while a restart's pod create waits: %v", i, err)
		}
	}
	if h.lc.readCount()-reads < 3 {
		close(g.release)
		t.Fatalf("reads sent while the create waits = %d, want 3", h.lc.readCount()-reads)
	}
	if !h.svc.ownership.actionMu.TryLock() {
		close(g.release)
		t.Fatal("the lease's action lock is held while a restart's pod create waits")
	}
	h.svc.ownership.actionMu.Unlock()
	close(g.release)
	deadline := time.Now().Add(10 * time.Second)
	for getRow(t, h.st, "sb-ha").Status != models.SandboxStatusStarted {
		if time.Now().After(deadline) {
			t.Fatal("the restart never finished")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// The proof that lets a restart start is the proof of the row's own
// lifetime. A sandbox deleted and made again under the same ID right after
// a read proved the old one is not started on the old proof, even when the
// last read is recent enough that the restart sends none of its own.
func TestPodLeaseRestartNeedsTheProofOfItsOwnLifetime(t *testing.T) {
	ctx := context.Background()
	h, _ := leaseStoppedHarness(t)
	h.lc.up(selfPlacement("sb-ha"))
	// A real-time read, so requireFreshOwnership finds it recent.
	if err := h.svc.confirmOwnership(ctx, time.Now()); err != nil {
		t.Fatalf("read after the cut: %v", err)
	}
	if err := h.st.Delete(ctx, "sb-ha"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	seedPodLeaseRowLife(t, h.st, "sb-ha", "inc-later", true)
	if err := h.svc.handleDockerEvent(ctx, leaseEndEvent("sb-ha")); err != nil {
		t.Fatalf("die: %v", err)
	}
	reads := h.lc.readCount()
	notOwned := expvarMapValue(podLeaseRestartsTotal, leaseRestartNotOwned)
	if n := h.runRestarts(); n != 1 {
		t.Fatalf("restarts queued = %d, want 1", n)
	}
	if h.lc.readCount() != reads {
		t.Fatalf("the restart sent %d reads, want none (the last one is recent)", h.lc.readCount()-reads)
	}
	if got := expvarMapValue(podLeaseRestartsTotal, leaseRestartNotOwned) - notOwned; got != 1 || h.rt.startCount != 0 {
		t.Fatalf("not_owned counted %d, runtime starts %d; want 1 and 0", got, h.rt.startCount)
	}
}

// In the daemon the reads come every lease/5 in real time, so a restart's
// ownership check finds the last read recent and sends none of its own:
// the proof the reads keep is then the only gate. A read after the one that
// queued the restart, which no longer gives the sandbox to this node at
// this lifetime, must take that proof away before the restart runs.
func TestPodLeaseRestartOnARecentRead(t *testing.T) {
	moved := selfPlacement("sb-ha")
	moved.OwnerNodeID = "worker-b"
	orphaned := selfPlacement("sb-ha")
	orphaned.OwnerState = cluster.PlacementOwnerStateOrphaned
	reserved := selfPlacement("sb-ha")
	reserved.State = cluster.PlacementStateReserved
	deleting := selfPlacement("sb-ha")
	deleting.State = cluster.PlacementStateDeleting
	otherLife := selfPlacement("sb-ha")
	otherLife.IncarnationID = "inc-later"
	cases := []struct {
		name  string
		later []cluster.Placement
	}{
		{name: "moved to another worker", later: []cluster.Placement{moved}},
		{name: "orphaned", later: []cluster.Placement{orphaned}},
		{name: "reserved for a move", later: []cluster.Placement{reserved}},
		{name: "being deleted", later: []cluster.Placement{deleting}},
		{name: "another lifetime", later: []cluster.Placement{otherLife}},
		{name: "no placement", later: []cluster.Placement{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			h, _ := leaseStoppedHarness(t)
			h.lc.up(selfPlacement("sb-ha"))
			if err := h.svc.confirmOwnership(ctx, time.Now()); err != nil {
				t.Fatalf("the read that proves it: %v", err)
			}
			h.lc.up(tc.later...)
			_ = h.svc.confirmOwnership(ctx, time.Now())
			reads := h.lc.readCount()
			notOwned := expvarMapValue(podLeaseRestartsTotal, leaseRestartNotOwned)
			if n := h.runRestarts(); n != 1 {
				t.Fatalf("restarts queued = %d, want 1 (by the first read)", n)
			}
			if h.lc.readCount() != reads {
				t.Fatalf("the restart sent %d reads, want none (the last one is recent)", h.lc.readCount()-reads)
			}
			if got := expvarMapValue(podLeaseRestartsTotal, leaseRestartNotOwned) - notOwned; got != 1 || h.rt.startCount != 0 {
				t.Fatalf("not_owned counted %d, runtime starts %d; want 1 and 0", got, h.rt.startCount)
			}
			// The control: a later read that still proves it lets it start.
			h.lc.up(selfPlacement("sb-ha"))
			if err := h.svc.confirmOwnership(ctx, time.Now()); err != nil {
				t.Fatalf("a read that proves it again: %v", err)
			}
			h.pastTheWait("sb-ha")
			if err := h.svc.confirmOwnership(ctx, time.Now()); err != nil {
				t.Fatalf("read past the backoff: %v", err)
			}
			h.runRestarts()
			if sb := getRow(t, h.st, "sb-ha"); sb.Status != models.SandboxStatusStarted || h.rt.startCount != 1 {
				t.Fatalf("row %s after %d starts once a read proves it again, want started after 1", sb.Status, h.rt.startCount)
			}
		})
	}
}

// #2249: a worker whose sandboxd was down longer than the lease (an upgrade
// that outlasted it, a crash loop) never sees its pods' die events. Its
// reconcile finds them ended and reads how off each pod: a lease end is
// recorded as the lease's stop, as the die event would have, and the next
// proven read starts it again. Anything else keeps the reason it had.
func TestPodLeaseEndFoundByReconcile(t *testing.T) {
	cases := []struct {
		name        string
		recreate    bool
		leaseEnded  bool
		userStopped bool
		inError     bool
		wantReason  string
		wantRestart bool
	}{
		{name: "a lease end", recreate: true, leaseEnded: true,
			wantReason: statusReasonOwnershipLeaseExpired, wantRestart: true},
		{name: "a crash", recreate: true,
			wantReason: models.StatusReasonReconcile},
		{name: "a lease end of a sandbox with no recreate policy", leaseEnded: true,
			wantReason: models.StatusReasonReconcile},
		{name: "stopped by its user before the worker went down", recreate: true, leaseEnded: true, userStopped: true,
			wantReason: models.StatusReasonUserStop},
		// Only a row that says started missed its pod's end; one in error
		// needs a person, as before.
		{name: "a row in error", recreate: true, leaseEnded: true, inError: true,
			wantReason: models.StatusReasonReconcile},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			h := newPodLeaseHarness(t, 30*time.Second)
			seedPodLeaseRow(t, h.st, "sb-ha", tc.recreate)
			if tc.userStopped {
				code := 0
				if err := h.st.UpdateStatusWithReason(ctx, "sb-ha", models.SandboxStatusStopped, "", models.StatusReasonUserStop, &code); err != nil {
					t.Fatal(err)
				}
			}
			if tc.inError {
				if err := h.st.UpdateStatus(ctx, "sb-ha", models.SandboxStatusError, "kubepod: start failed"); err != nil {
					t.Fatal(err)
				}
			}
			h.rt.managed = map[string]*models.SandboxRuntimeState{"sb-ha": {
				SandboxID: "sb-ha", ContainerID: "sb-ha-0", Status: models.SandboxStatusStopped, LeaseEnded: tc.leaseEnded,
			}}
			ends := podLeaseEndsTotal.Value()
			sink := captureAudit(h.svc)
			h.svc.clusterMu.Lock()
			h.svc.cluster = auditingLeaseCluster{h.lc}
			h.svc.clusterMu.Unlock()
			if err := h.svc.Reconcile(withAuditSubsystem(ctx, auditSubsystemReconcile)); err != nil {
				t.Fatalf("reconcile: %v", err)
			}
			// The found_stopped record says why, as the docs promise; a row
			// that did not say started gets none.
			if tc.userStopped || tc.inError {
				wantRecords(t, systemRecords(sink, "sb-ha"))
			} else {
				wantRecords(t, systemRecords(sink, "sb-ha"), auditRecord{ref: sys(systemActionFoundStopped), reason: tc.wantReason, caller: "system:reconcile"})
			}
			sb := getRow(t, h.st, "sb-ha")
			if sb.Status != models.SandboxStatusStopped || sb.StatusReason != tc.wantReason {
				t.Fatalf("after reconcile the row is %s/%q, want stopped/%q", sb.Status, sb.StatusReason, tc.wantReason)
			}
			leaseStop := tc.wantReason == statusReasonOwnershipLeaseExpired
			if leaseStop && (sb.ExitCode == nil || *sb.ExitCode != 75 || sb.LastError != podLeaseEndError) {
				t.Fatalf("exit %v last_error %q, want 75 and %q", sb.ExitCode, sb.LastError, podLeaseEndError)
			}
			wantEnds := int64(0)
			if leaseStop {
				wantEnds = 1
			}
			if got := podLeaseEndsTotal.Value() - ends; got != wantEnds {
				t.Fatalf("lease ends counted %d, want %d", got, wantEnds)
			}
			// The worker is back in touch: the next proven read decides.
			h.lc.up(selfPlacement("sb-ha"))
			if err := h.svc.confirmOwnership(ctx, time.Now()); err != nil {
				t.Fatalf("read: %v", err)
			}
			h.runRestarts()
			sb = getRow(t, h.st, "sb-ha")
			if started := sb.Status == models.SandboxStatusStarted; started != tc.wantRestart || (h.rt.startCount == 1) != tc.wantRestart {
				t.Fatalf("after a proven read the row is %s/%q after %d starts; want restarted %v", sb.Status, sb.StatusReason, h.rt.startCount, tc.wantRestart)
			}
			if tc.wantRestart && sb.StatusReason != models.StatusReasonFailover {
				t.Fatalf("restarted with reason %q, want %q", sb.StatusReason, models.StatusReasonFailover)
			}
		})
	}
}

// A pod whose lease keeps ending soon after each start (its renewals fail
// while the worker's reads succeed) waits longer before each restart, as
// restart on failure does: a start counts as a try, and the count starts
// over only once a start has run restartResetAfter.
func TestPodLeaseRestartWaitGrowsWhileTheLeaseKeepsEnding(t *testing.T) {
	ctx := context.Background()
	h, _ := leaseStoppedHarness(t)
	h.lc.up(selfPlacement("sb-ha"))
	end := func() {
		t.Helper()
		if err := h.svc.handleDockerEvent(ctx, leaseEndEvent("sb-ha")); err != nil {
			t.Fatalf("the pod's lease end: %v", err)
		}
		if sb := getRow(t, h.st, "sb-ha"); sb.Status != models.SandboxStatusStopped || sb.StatusReason != statusReasonOwnershipLeaseExpired {
			t.Fatalf("after its lease ended the row is %s/%q", sb.Status, sb.StatusReason)
		}
	}
	restart := func(want int) {
		t.Helper()
		if err := h.svc.confirmOwnership(ctx, time.Now()); err != nil {
			t.Fatalf("read: %v", err)
		}
		if n := h.runRestarts(); n != want {
			t.Fatalf("restarts queued = %d, want %d", n, want)
		}
	}
	for i := 1; i <= 4; i++ {
		if i > 1 {
			end()
			// Inside the wait the next restart does not go.
			restart(0)
			h.pastTheWait("sb-ha")
		}
		restart(1)
		if sb := getRow(t, h.st, "sb-ha"); sb.Status != models.SandboxStatusStarted {
			t.Fatalf("try %d: the row is %s, want started", i, sb.Status)
		}
		n, wait := h.tries("sb-ha")
		if want := restartBackoff(i); n != i || wait <= want-time.Second || wait > want {
			t.Fatalf("after start %d the count is %d and the wait %v, want %d and %v", i, n, wait, i, want)
		}
	}
	if h.rt.startCount != 4 {
		t.Fatalf("runtime starts = %d, want 4", h.rt.startCount)
	}
	// It ran a while since its last start: the count starts over.
	r := &h.svc.ownership.restarts
	r.mu.Lock()
	r.tries["sb-ha"].started = time.Now().Add(-restartResetAfter - time.Second)
	r.mu.Unlock()
	end()
	h.pastTheWait("sb-ha")
	restart(1)
	if n, wait := h.tries("sb-ha"); n != 1 || wait > restartBackoff(1) {
		t.Fatalf("after a long run the count is %d and the wait %v, want 1 and at most %v", n, wait, restartBackoff(1))
	}
}

// The proof and the restart count of a sandbox deleted while it waits are
// dropped at the next read, a read with nothing left to send too.
func TestPodLeaseRestartForgetsADeletedSandbox(t *testing.T) {
	for _, other := range []bool{true, false} {
		t.Run(fmt.Sprintf("another recreate sandbox %v", other), func(t *testing.T) {
			ctx := context.Background()
			h, back := leaseStoppedHarness(t)
			h.lc.up(selfPlacement("sb-ha"))
			h.rt.startErr = errors.New("kubepod: the API server is down")
			if err := h.svc.confirmOwnership(ctx, back); err != nil {
				t.Fatalf("read: %v", err)
			}
			h.runRestarts()
			proof := func() bool {
				h.svc.ownership.mu.Lock()
				defer h.svc.ownership.mu.Unlock()
				_, ok := h.svc.ownership.leaseProven["sb-ha"]
				return ok
			}
			if n, _ := h.tries("sb-ha"); !proof() || n != 1 {
				t.Fatalf("after a failed restart: proof %v, count %d; want a proof and 1", proof(), n)
			}
			if err := h.st.Delete(ctx, "sb-ha"); err != nil {
				t.Fatalf("delete: %v", err)
			}
			if other {
				seedPodLeaseRow(t, h.st, "sb-other", true)
				h.lc.up(selfPlacement("sb-other"))
			}
			_ = h.svc.confirmOwnership(ctx, time.Now())
			if n, _ := h.tries("sb-ha"); proof() || n != 0 {
				t.Fatalf("after the delete: proof %v, count %d; want neither", proof(), n)
			}
		})
	}
}

// startEventRuntime sends the new pod's start event before Start returns,
// as the kubepod watch can: it sees the pod run while the start still
// waits for it.
type startEventRuntime struct {
	*freezeRuntime
	onStart func()
}

func (r *startEventRuntime) Start(ctx context.Context, ref string) (*models.SandboxRuntimeState, error) {
	st, err := r.freezeRuntime.Start(ctx, ref)
	if err == nil && r.onStart != nil {
		r.onStart()
	}
	return st, err
}

// The new pod's start event can write started before the restart does
// (lab run r12): the store writes a reason only with the status change, so
// the restart says failover again once the row runs.
func TestPodLeaseRestartKeepsFailoverWhenTheStartEventIsFirst(t *testing.T) {
	ctx := context.Background()
	rt := newFreezeRuntime()
	ev := &startEventRuntime{freezeRuntime: rt}
	h := newPodLeaseHarnessOn(t, 120*time.Second, rt, ev)
	seedPodLeaseRow(t, h.st, "sb-ha", true)
	h.lc.up(selfPlacement("sb-ha"))
	t0 := time.Unix(10_000, 0)
	h.svc.beginOwnershipLease(t0)
	if err := h.svc.confirmOwnership(ctx, t0); err != nil {
		t.Fatalf("first read: %v", err)
	}
	h.cutAndEnd(t, t0, 90*time.Second, "sb-ha")
	events := 0
	ev.onStart = func() {
		events++
		// The new pod runs; the event reads it from the runtime.
		rt.inspect = map[string]*models.SandboxRuntimeState{"sb-ha-0": {SandboxID: "sb-ha", ContainerID: "sb-ha-0", Status: models.SandboxStatusStarted, ContainerIP: "10.0.0.9"}}
		if err := h.svc.handleDockerEvent(ctx, docker.DockerEvent{SandboxID: "sb-ha", ContainerID: "sb-ha-0", Action: "start"}); err != nil {
			t.Errorf("start event: %v", err)
		}
		if sb := getRow(t, h.st, "sb-ha"); sb.Status != models.SandboxStatusStarted || sb.StatusReason != "" {
			t.Errorf("the start event wrote %s/%q, want started with no reason (the race this test is about)", sb.Status, sb.StatusReason)
		}
	}
	h.lc.up(selfPlacement("sb-ha"))
	if err := h.svc.confirmOwnership(ctx, time.Now()); err != nil {
		t.Fatalf("read: %v", err)
	}
	if n := h.runRestarts(); n != 1 || events != 1 {
		t.Fatalf("restarts %d, start events %d; want 1 and 1", n, events)
	}
	if sb := getRow(t, h.st, "sb-ha"); sb.Status != models.SandboxStatusStarted || sb.StatusReason != models.StatusReasonFailover {
		t.Fatalf("after the restart the row is %s/%q, want started/%q", sb.Status, sb.StatusReason, models.StatusReasonFailover)
	}
}

// Each way the restart can fail before it starts anything ends in a result
// that waits and retries, with no start; and a daemon with no logger still
// keeps its books.
func TestPodLeaseRestartErrorPaths(t *testing.T) {
	cases := []struct {
		name       string
		before     func(t *testing.T, h *podLeaseHarness) (context.Context, func())
		wantResult string
	}{
		{name: "the store fails at the first read",
			before: func(t *testing.T, h *podLeaseHarness) (context.Context, func()) {
				if err := h.st.Close(); err != nil {
					t.Fatalf("close the store: %v", err)
				}
				return context.Background(), func() {}
			},
			wantResult: leaseRestartStartFailed},
		{name: "the lifecycle lock stays held past the restart's deadline",
			before: func(t *testing.T, h *podLeaseHarness) (context.Context, func()) {
				unlock := h.svc.lifecycleLocks.lock("sb-ha")
				ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
				return ctx, func() { cancel(); unlock() }
			},
			wantResult: leaseRestartBusy},
		{name: "no pod runtime on this worker",
			before: func(t *testing.T, h *podLeaseHarness) (context.Context, func()) {
				h.svc.SetKubepodRuntime(nil)
				return context.Background(), func() {}
			},
			wantResult: leaseRestartStartFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, back := leaseStoppedHarness(t)
			h.lc.up(selfPlacement("sb-ha"))
			if err := h.svc.confirmOwnership(context.Background(), back); err != nil {
				t.Fatalf("read after the cut: %v", err)
			}
			ctx, done := tc.before(t, h)
			defer done()
			result, err := h.svc.restartLeaseEnded(ctx, "sb-ha")
			if result != tc.wantResult || err == nil {
				t.Fatalf("restart = %q, %v; want %q with an error", result, err, tc.wantResult)
			}
			if h.rt.startCount != 0 {
				t.Fatalf("runtime starts = %d, want 0", h.rt.startCount)
			}
		})
	}
	t.Run("no logger", func(t *testing.T) {
		h, back := leaseStoppedHarness(t)
		h.svc.logger = nil
		h.lc.up(selfPlacement("sb-ha"))
		h.rt.startErr = errors.New("kubepod: the API server is down")
		if err := h.svc.confirmOwnership(context.Background(), back); err != nil {
			t.Fatalf("read after the cut: %v", err)
		}
		if n := h.runRestarts(); n != 1 {
			t.Fatalf("restarts = %d, want 1", n)
		}
		if n, wait := h.tries("sb-ha"); n != 1 || wait <= 0 {
			t.Fatalf("count %d, wait %v; want 1 and a wait", n, wait)
		}
	})
}

// auditingLeaseCluster is the lease test cluster with caller records on, as
// a cluster whose members all write them is.
type auditingLeaseCluster struct{ *leaseCluster }

func (auditingLeaseCluster) AuditCallerWritesAllowed() bool { return true }

// A user's start or stop that comes between a queued try and its run drops
// the restart's count and wait (result changed): the sandbox's next lease
// end is a new run of tries, with no wait carried over from before.
func TestPodLeaseRestartCountEndsWhenItsUserActs(t *testing.T) {
	cases := []struct {
		name string
		act  func(t *testing.T, h *podLeaseHarness)
	}{
		{name: "the user starts it",
			act: func(t *testing.T, h *podLeaseHarness) {
				if _, err := h.svc.StartSandbox(context.Background(), "sb-ha"); err != nil {
					t.Fatalf("start: %v", err)
				}
			}},
		{name: "the user stops it, then starts it",
			act: func(t *testing.T, h *podLeaseHarness) {
				ctx := context.Background()
				if _, err := h.svc.StopSandbox(ctx, "sb-ha"); err != nil {
					t.Fatalf("stop: %v", err)
				}
				// The stop's own die, which the stop is waiting for.
				if err := h.svc.handleDockerEvent(ctx, docker.DockerEvent{SandboxID: "sb-ha", ContainerID: "sb-ha-0", Action: "die", ExitCode: 143}); err != nil {
					t.Fatalf("the stop's die: %v", err)
				}
				if _, err := h.svc.StartSandbox(ctx, "sb-ha"); err != nil {
					t.Fatalf("start: %v", err)
				}
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			h, back := leaseStoppedHarness(t)
			h.lc.up(selfPlacement("sb-ha"))
			// A failed try: a count and a wait.
			h.rt.startErr = errors.New("kubepod: the API server is down")
			if err := h.svc.confirmOwnership(ctx, back); err != nil {
				t.Fatalf("read: %v", err)
			}
			h.runRestarts()
			if n, wait := h.tries("sb-ha"); n != 1 || wait <= 0 {
				t.Fatalf("after a failed try: count %d, wait %v", n, wait)
			}
			// The next try is queued; the user acts before it runs.
			h.rt.startErr = nil
			h.pastTheWait("sb-ha")
			if err := h.svc.confirmOwnership(ctx, time.Now()); err != nil {
				t.Fatalf("read: %v", err)
			}
			tc.act(t, h)
			changed := expvarMapValue(podLeaseRestartsTotal, leaseRestartChanged)
			if n := h.runRestarts(); n != 1 {
				t.Fatalf("restarts = %d, want 1", n)
			}
			if got := expvarMapValue(podLeaseRestartsTotal, leaseRestartChanged) - changed; got != 1 {
				t.Fatalf("changed counted %d, want 1", got)
			}
			if n, _ := h.tries("sb-ha"); n != 0 {
				t.Fatalf("after the user's action the count is %d, want no record", n)
			}
			// Its lease ends again: the next proven read starts it at once,
			// and the count starts at 1.
			if err := h.svc.handleDockerEvent(ctx, leaseEndEvent("sb-ha")); err != nil {
				t.Fatalf("the pod's lease end: %v", err)
			}
			starts := h.rt.startCount
			if err := h.svc.confirmOwnership(ctx, time.Now()); err != nil {
				t.Fatalf("read: %v", err)
			}
			if n := h.runRestarts(); n != 1 || h.rt.startCount != starts+1 {
				t.Fatalf("restarts %d, runtime starts %d; want 1 and %d", n, h.rt.startCount, starts+1)
			}
			if n, wait := h.tries("sb-ha"); n != 1 || wait > restartBackoff(1) {
				t.Fatalf("after the new lease end's start: count %d, wait %v; want 1 and at most %v", n, wait, restartBackoff(1))
			}
		})
	}
}

// The first failed try's Warn line names the result and says why, in the
// error's own words, so an operator can act on it from the log alone; a
// try with no error (the old pod still runs) logs an empty error.
func TestPodLeaseRestartWarnSaysWhy(t *testing.T) {
	cases := []struct {
		name      string
		before    func(t *testing.T, h *podLeaseHarness) // before the read
		after     func(t *testing.T, h *podLeaseHarness) // after it, before the try
		want      []string
		wantError string
	}{
		{name: "the runtime refuses the start",
			before: func(t *testing.T, h *podLeaseHarness) {
				h.rt.startErr = errors.New("kubepod: the API server is down")
			},
			want:      []string{"result=" + leaseRestartStartFailed},
			wantError: `error="kubepod: the API server is down"`},
		{name: "the store fails",
			after: func(t *testing.T, h *podLeaseHarness) {
				if err := h.st.Close(); err != nil {
					t.Fatalf("close the store: %v", err)
				}
			},
			want:      []string{"result=" + leaseRestartStartFailed},
			wantError: "database is closed"},
		{name: "its old pod still runs",
			before: func(t *testing.T, h *podLeaseHarness) {
				h.rt.inspect = map[string]*models.SandboxRuntimeState{"sb-ha-0": {Status: models.SandboxStatusStarted}}
			},
			want:      []string{"result=" + leaseRestartPodAlive},
			wantError: `error=""`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, back := leaseStoppedHarness(t)
			var buf bytes.Buffer
			h.svc.logger = slog.New(slog.NewTextHandler(&buf, nil))
			h.lc.up(selfPlacement("sb-ha"))
			if tc.before != nil {
				tc.before(t, h)
			}
			if err := h.svc.confirmOwnership(context.Background(), back); err != nil {
				t.Fatalf("read after the cut: %v", err)
			}
			if tc.after != nil {
				tc.after(t, h)
			}
			if n := h.runRestarts(); n != 1 {
				t.Fatalf("restarts = %d, want 1", n)
			}
			var line string
			for _, l := range strings.Split(buf.String(), "\n") {
				if strings.Contains(l, "could not start a sandbox again that its pod lease ended") {
					line = l
				}
			}
			if line == "" {
				t.Fatalf("no Warn line in:\n%s", buf.String())
			}
			for _, w := range append(tc.want, "level=WARN", "sandbox_id=sb-ha", tc.wantError) {
				if !strings.Contains(line, w) {
					t.Fatalf("Warn line %q lacks %q", line, w)
				}
			}
		})
	}
}
