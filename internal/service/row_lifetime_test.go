package service

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	storepkg "github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/internal/usagemetrics"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A sandbox row's teardown belongs to one lifetime and one path (#1954).
// An id lives again after a destroy, and two paths could tear down the
// same lifetime: an API destroy removes the container, a reconcile pass
// then sees it gone and reaps the row, a create of the id writes the next
// lifetime, and the destroy's own delete, by id, removed the new row (or
// took the new lifetime's run start, so the old container's late die and
// destroy acted on the new sandbox: #1890 again). Now:
//
//   - every row delete is of one lifetime (store.DeleteLifetime), and only
//     the path whose delete removed the row tears the lifetime down;
//   - the reconcile reap and the stale-ownership finalize hold the id's
//     destroy lock, as an API destroy and the destroy event do, and skip a
//     sandbox whose teardown is under way.
//
// The tests drive the service's own entry points; the other deleter is
// played by a hook at the moment the review found it lands.

// rowLifeRuntime adds a hook inside ClearNetworkRules, a destroy event's
// step before its row delete.
type rowLifeRuntime struct {
	*slotLifeRuntime
	onClear func()
}

func (r *rowLifeRuntime) ClearNetworkRules(string) error {
	if f := r.onClear; f != nil {
		r.onClear = nil
		f()
	}
	return nil
}

// heldCreate is a same-id create run in the background and held after it
// noted its run start and before its row's INSERT (sealEnv).
type heldCreate struct {
	gate, in, done chan struct{}
	err            error
	released       bool
}

func holdCreateBeforeItsRow(t *testing.T, ctx context.Context, svc *Service, rt *slotLifeRuntime, id, ref string, start time.Time) *heldCreate {
	t.Helper()
	h := &heldCreate{gate: make(chan struct{}), in: make(chan struct{}), done: make(chan struct{})}
	rt.createState = &models.SandboxRuntimeState{SandboxID: id, ContainerID: ref,
		ContainerIP: "10.0.0.3", Status: models.SandboxStatusStarted, StartedAt: start}
	var once sync.Once
	svc.testDuringSealEnv = func() { once.Do(func() { close(h.in); <-h.gate }) }
	go func() {
		defer close(h.done)
		h.err = slotLifeCreate(ctx, svc, id, 3, 2048)
	}()
	select {
	case <-h.in:
	case <-h.done:
		t.Fatalf("the same-id create ended before its row: %v", h.err)
	case <-time.After(15 * time.Second):
		t.Fatal("the same-id create never reached its row")
	}
	return h
}

func (h *heldCreate) finish(t *testing.T, svc *Service) {
	t.Helper()
	if !h.released {
		h.released = true
		close(h.gate)
	}
	select {
	case <-h.done:
	case <-time.After(15 * time.Second):
		t.Fatal("the same-id create did not finish")
	}
	svc.testDuringSealEnv = nil
	if h.err != nil {
		t.Fatalf("same-id create: %v", h.err)
	}
}

// within runs f and fails the test if it does not return in time.
func within(t *testing.T, what string, f func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		return err
	case <-time.After(30 * time.Second):
		t.Fatalf("%s did not return", what)
		return nil
	}
}

// reservedCPUOf is the owner's reserved vCPU-seconds in the meter.
func reservedCPUOf(m *usagemetrics.Meter, owner string) float64 {
	for _, f := range m.Collect() {
		if f.Name != usagemetrics.MetricReservedCPU {
			continue
		}
		for _, s := range f.Samples {
			for _, l := range s.Labels {
				if l.Name == "owner" && l.Value == owner {
					return s.Value
				}
			}
		}
	}
	return -1
}

var rowLifeShapes = []struct{ name, oldRef, newRef string }{
	{name: "docker", oldRef: "4f1c0aa1d2", newRef: "9b7e33c0e8"},
	{name: "containerd", oldRef: "sb-row-life", newRef: "sb-row-life"},
	{name: "kubepod", oldRef: "sb-row-life-sbx", newRef: "sb-row-life-sbx"},
}

// TestSecondRowDeleterLeavesTheNextLifetime: each row-delete path, coming
// second to the row, finds it already removed by another path. A create of
// the id has either noted its run start and not yet written its row (the
// review's R2-1), or written its row too (N1). The path must remove
// nothing, keep the new lifetime's run start and slot, and destroy no
// runtime; the old container's late die or destroy then leaves the new
// sandbox standing.
func TestSecondRowDeleterLeavesTheNextLifetime(t *testing.T) {
	const id = "sb-row-life"
	type path struct {
		name string
		run  func(t *testing.T, ctx context.Context, svc *Service, rt *rowLifeRuntime, old *models.Sandbox, oldRef string, oldStart time.Time) error
	}
	paths := []path{
		{name: "api destroy", run: func(t *testing.T, ctx context.Context, svc *Service, _ *rowLifeRuntime, _ *models.Sandbox, _ string, _ time.Time) error {
			return svc.DestroySandbox(ctx, id)
		}},
		{name: "destroy event", run: func(t *testing.T, ctx context.Context, svc *Service, _ *rowLifeRuntime, _ *models.Sandbox, oldRef string, oldStart time.Time) error {
			return svc.handleDockerEvent(ctx, docker.DockerEvent{SandboxID: id, ContainerID: oldRef, Action: "destroy", Time: oldStart.Add(20 * time.Second)})
		}},
		{name: "reconcile reaps it", run: func(t *testing.T, ctx context.Context, svc *Service, _ *rowLifeRuntime, _ *models.Sandbox, _ string, _ time.Time) error {
			return svc.Reconcile(ctx)
		}},
		{name: "stale local copy", run: func(t *testing.T, ctx context.Context, svc *Service, _ *rowLifeRuntime, old *models.Sandbox, _ string, _ time.Time) error {
			return svc.finalizeStaleLocalSandbox(ctx, old, cluster.Placement{SandboxID: id, OwnerNodeID: "other", IncarnationID: "inc-elsewhere"}, false)
		}},
	}
	for _, p := range paths {
		for _, sh := range rowLifeShapes {
			for _, rowWritten := range []bool{false, true} {
				for _, action := range []string{"die", "destroy"} {
					variant := "create before its row"
					if rowWritten {
						variant = "create wrote its row"
					}
					t.Run(p.name+"/"+sh.name+"/"+variant+"/"+action, func(t *testing.T) {
						ctx := context.Background()
						svc, srt, admitter := newSlotLifeHarness(t)
						rt := &rowLifeRuntime{slotLifeRuntime: srt}
						svc.docker = rt
						svc.usageReporter = &captureReporter{}
						oldStart := time.Now().UTC().Add(-time.Minute)
						srt.createState = &models.SandboxRuntimeState{SandboxID: id, ContainerID: sh.oldRef,
							ContainerIP: "10.0.0.2", Status: models.SandboxStatusStarted, StartedAt: oldStart}
						if err := slotLifeCreate(ctx, svc, id, 1, 512); err != nil {
							t.Fatal(err)
						}
						old, err := svc.store.Get(ctx, id)
						if err != nil {
							t.Fatal(err)
						}
						newStart := oldStart.Add(40 * time.Second)
						usageCursorKept := func() bool {
							svc.usageMu.Lock()
							defer svc.usageMu.Unlock()
							_, ok := svc.usageCursor[id]
							return ok
						}
						// The usage meter charges each open sandbox; a delete
						// closes its sandbox there. The new lifetime is opened
						// at newStart and must still be open 10 s later.
						meter := usagemetrics.NewMeter("row-life", oldStart.Add(-time.Hour))
						svc.usageMeter.Store(meter)
						newInMeter := []usagemetrics.Sandbox{{ID: id, Owner: "owner-new", CPU: 3, MemoryMB: 2048, Running: true, CreatedAt: newStart}}
						var held *heldCreate
						destroysBefore := 0
						reached := false
						svc.testBeforeSandboxRowDelete = func(string) {
							svc.testBeforeSandboxRowDelete = nil
							reached = true
							// The other deleter: it removed this lifetime's row
							// and tore it down.
							if removed, err := svc.store.DeleteLifetime(ctx, id, old.AuditIncarnationID); err != nil || !removed {
								t.Errorf("the other deleter: %v %v", removed, err)
							}
							svc.releaseSlot(old)
							svc.runStarts.forgetIf(id, oldStart)
							// A create of the id, which has no row now.
							if rowWritten {
								srt.createState = &models.SandboxRuntimeState{SandboxID: id, ContainerID: sh.newRef,
									ContainerIP: "10.0.0.3", Status: models.SandboxStatusStarted, StartedAt: newStart}
								if err := slotLifeCreate(ctx, svc, id, 3, 2048); err != nil {
									t.Errorf("same-id create: %v", err)
								}
							} else {
								held = holdCreateBeforeItsRow(t, ctx, svc, srt, id, sh.newRef, newStart)
							}
							// The new lifetime's usage window, as its start event
							// seeds it.
							svc.noteLifecycleStart(id, newStart)
							meter.Observe(newStart, newInMeter, 0)
							srt.mu.Lock()
							destroysBefore = len(srt.destroyIDs)
							srt.mu.Unlock()
						}
						if err := within(t, p.name, func() error { return p.run(t, ctx, svc, rt, old, sh.oldRef, oldStart) }); err != nil {
							t.Fatalf("%s: %v", p.name, err)
						}
						if !reached {
							t.Fatal("the path never reached its row delete")
						}
						srt.mu.Lock()
						destroysAfter := len(srt.destroyIDs)
						srt.mu.Unlock()
						if destroysAfter != destroysBefore {
							t.Fatalf("the path destroyed a runtime after its row was gone (%d destroys), which may be the new lifetime's", destroysAfter-destroysBefore)
						}
						if !usageCursorKept() {
							t.Fatal("the path ended the new lifetime's usage window")
						}
						meter.Observe(newStart.Add(10*time.Second), newInMeter, 0)
						if got := reservedCPUOf(meter, "owner-new"); got != 30 {
							t.Fatalf("the new lifetime's meter charged %v vCPU-s over its first 10 s, want 30: the path closed it", got)
						}
						if held != nil {
							held.finish(t, svc)
						}
						row, err := svc.store.Get(ctx, id)
						if err != nil {
							t.Fatalf("the new lifetime's row: %v", err)
						}
						if row.AuditIncarnationID == old.AuditIncarnationID || row.ContainerID != sh.newRef {
							t.Fatalf("row is lifetime %q on %q, want a new lifetime on %q", row.AuditIncarnationID, row.ContainerID, sh.newRef)
						}
						if got := svc.runStarts.at(id); !got.Equal(newStart) {
							t.Fatalf("run start = %v, want the new lifetime's %v", got, newStart)
						}
						assertSlot(t, admitter, 1, 3, 2048, "after the second deleter")
						late := docker.DockerEvent{SandboxID: id, ContainerID: sh.oldRef, Action: action, ExitCode: 137, Time: oldStart.Add(30 * time.Second)}
						if err := svc.handleDockerEvent(ctx, late); err != nil {
							t.Fatalf("late %s: %v", action, err)
						}
						row, err = svc.store.Get(ctx, id)
						if err != nil {
							t.Fatalf("the old lifetime's late %s: %v", action, err)
						}
						if row.Status != models.SandboxStatusStarted {
							t.Fatalf("the old lifetime's late %s left the new sandbox %q (%q)", action, row.Status, row.StatusReason)
						}
						assertSlot(t, admitter, 1, 3, 2048, "after the old lifetime's late "+action)
					})
				}
			}
		}
	}
}

// TestReapSkipsASandboxWhoseTeardownIsUnderWay is the review's double
// delete (probe "API destroy, reconcile reaps first"): a reconcile pass
// runs while an API destroy, or the destroy event, is part way through
// the same lifetime's teardown, with its runtime already gone. The pass
// must leave the row to that teardown. A create of the id then waits for
// the row to be gone, and the new lifetime is whole.
func TestReapSkipsASandboxWhoseTeardownIsUnderWay(t *testing.T) {
	const id = "sb-row-life"
	type path struct {
		name string
		run  func(ctx context.Context, svc *Service, rt *rowLifeRuntime, oldRef string, oldStart time.Time, during func()) error
	}
	paths := []path{
		{name: "api destroy", run: func(ctx context.Context, svc *Service, _ *rowLifeRuntime, _ string, _ time.Time, during func()) error {
			// After its runtime destroy: the reap's "runtime gone" holds.
			svc.testAfterRuntimeDestroy = func() {
				svc.testAfterRuntimeDestroy = nil
				during()
			}
			return svc.DestroySandbox(ctx, id)
		}},
		{name: "destroy event", run: func(ctx context.Context, svc *Service, rt *rowLifeRuntime, oldRef string, oldStart time.Time, during func()) error {
			rt.onClear = during
			return svc.handleDockerEvent(ctx, docker.DockerEvent{SandboxID: id, ContainerID: oldRef, Action: "destroy", Time: oldStart.Add(20 * time.Second)})
		}},
	}
	for _, p := range paths {
		for _, sh := range rowLifeShapes {
			t.Run(p.name+"/"+sh.name, func(t *testing.T) {
				ctx := context.Background()
				svc, srt, admitter := newSlotLifeHarness(t)
				rt := &rowLifeRuntime{slotLifeRuntime: srt}
				svc.docker = rt
				oldStart := time.Now().UTC().Add(-time.Minute)
				srt.createState = &models.SandboxRuntimeState{SandboxID: id, ContainerID: sh.oldRef,
					ContainerIP: "10.0.0.2", Status: models.SandboxStatusStarted, StartedAt: oldStart}
				if err := slotLifeCreate(ctx, svc, id, 1, 512); err != nil {
					t.Fatal(err)
				}
				old, err := svc.store.Get(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				ran := false
				during := func() {
					ran = true
					if err := svc.Reconcile(ctx); err != nil {
						t.Errorf("Reconcile: %v", err)
					}
					row, err := svc.store.Get(ctx, id)
					if err != nil || row.AuditIncarnationID != old.AuditIncarnationID {
						t.Errorf("the pass reaped a row whose teardown was under way: %v", err)
					}
				}
				if err := within(t, p.name, func() error { return p.run(ctx, svc, rt, sh.oldRef, oldStart, during) }); err != nil {
					t.Fatalf("%s: %v", p.name, err)
				}
				if !ran {
					t.Fatal("the teardown never reached the window")
				}
				if _, err := svc.store.Get(ctx, id); !errors.Is(err, storepkg.ErrNotFound) {
					t.Fatalf("after the teardown: %v, want the row gone", err)
				}
				assertSlot(t, admitter, 0, 0, 0, "after the teardown")
				// The next lifetime.
				newStart := oldStart.Add(40 * time.Second)
				srt.createState = &models.SandboxRuntimeState{SandboxID: id, ContainerID: sh.newRef,
					ContainerIP: "10.0.0.3", Status: models.SandboxStatusStarted, StartedAt: newStart}
				if err := slotLifeCreate(ctx, svc, id, 3, 2048); err != nil {
					t.Fatal(err)
				}
				if got := svc.runStarts.at(id); !got.Equal(newStart) {
					t.Fatalf("run start = %v, want %v", got, newStart)
				}
				for _, action := range []string{"die", "destroy"} {
					late := docker.DockerEvent{SandboxID: id, ContainerID: sh.oldRef, Action: action, ExitCode: 137, Time: oldStart.Add(30 * time.Second)}
					if err := svc.handleDockerEvent(ctx, late); err != nil {
						t.Fatalf("late %s: %v", action, err)
					}
				}
				row, err := svc.store.Get(ctx, id)
				if err != nil || row.Status != models.SandboxStatusStarted {
					t.Fatalf("the new sandbox after the old lifetime's late events: %v %v", row, err)
				}
				assertSlot(t, admitter, 1, 3, 2048, "the new lifetime")
			})
		}
	}
}

// TestDestroyOfASandboxThatMovedFinalizesItsLocalCopy: an API destroy holds
// the destroy lock when it finds the placement moved to another node and
// finalizes the local copy. That finalize must not take the lock again: a
// try of a lock its own caller holds fails, and the destroy then did
// nothing and reported success.
func TestDestroyOfASandboxThatMovedFinalizesItsLocalCopy(t *testing.T) {
	const id = "sb-row-life"
	ctx := context.Background()
	svc, srt, admitter := newSlotLifeHarness(t)
	srt.createState = &models.SandboxRuntimeState{SandboxID: id, ContainerID: id,
		ContainerIP: "10.0.0.2", Status: models.SandboxStatusStarted, StartedAt: time.Now().UTC()}
	if err := slotLifeCreate(ctx, svc, id, 1, 512); err != nil {
		t.Fatal(err)
	}
	svc.cfg.EnableCluster = true
	svc.AttachCluster(&stubStaleCluster{Noop: cluster.NewNoop("self", "http://self", ""), otherNode: "node-b", otherURL: "http://node-b"})
	srt.mu.Lock()
	destroys := len(srt.destroyIDs)
	srt.mu.Unlock()
	if err := within(t, "DestroySandbox", func() error { return svc.DestroySandbox(ctx, id) }); err != nil {
		t.Fatalf("DestroySandbox: %v", err)
	}
	if _, err := svc.store.Get(ctx, id); !errors.Is(err, storepkg.ErrNotFound) {
		t.Fatalf("the local copy's row after the destroy: %v, want it gone", err)
	}
	srt.mu.Lock()
	destroyed := len(srt.destroyIDs) - destroys
	srt.mu.Unlock()
	if destroyed != 1 {
		t.Fatalf("runtime destroys = %d, want 1", destroyed)
	}
	assertSlot(t, admitter, 0, 0, 0, "after the destroy")
}

// TestStaleOwnershipFinalizeKeepsToItsLifetime: reconcileStaleOwnership
// finalizes a row it listed long before. It skips a sandbox whose teardown
// holds the destroy lock, leaves a row that is now a later lifetime's (and
// its runtime), and finalizes the lifetime it listed.
func TestStaleOwnershipFinalizeKeepsToItsLifetime(t *testing.T) {
	const id = "sb-row-life"
	placement := cluster.Placement{SandboxID: id, OwnerNodeID: "other", IncarnationID: "inc-elsewhere"}
	ctx := context.Background()
	svc, srt, _ := newSlotLifeHarness(t)
	srt.createState = &models.SandboxRuntimeState{SandboxID: id, ContainerID: id,
		ContainerIP: "10.0.0.2", Status: models.SandboxStatusStarted, StartedAt: time.Now().UTC()}
	if err := slotLifeCreate(ctx, svc, id, 1, 512); err != nil {
		t.Fatal(err)
	}
	listed, err := svc.store.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}

	// A teardown of the sandbox holds its destroy lock.
	unlock := svc.destroyLocks.lock(id)
	if err := svc.reapStaleLocalSandbox(ctx, listed, placement); err != nil {
		t.Fatal(err)
	}
	unlock()
	if _, err := svc.store.Get(ctx, id); err != nil {
		t.Fatalf("finalized a sandbox whose teardown held the lock: %v", err)
	}

	// The id holds a later lifetime now.
	if removed, err := svc.store.DeleteLifetime(ctx, id, listed.AuditIncarnationID); err != nil || !removed {
		t.Fatal(removed, err)
	}
	svc.releaseSlot(listed)
	if err := slotLifeCreate(ctx, svc, id, 3, 2048); err != nil {
		t.Fatal(err)
	}
	srt.mu.Lock()
	destroys := len(srt.destroyIDs)
	srt.mu.Unlock()
	if err := svc.reapStaleLocalSandbox(ctx, listed, placement); err != nil {
		t.Fatal(err)
	}
	later, err := svc.store.Get(ctx, id)
	if err != nil || later.AuditIncarnationID == listed.AuditIncarnationID {
		t.Fatalf("the later lifetime's row: %v %v", later, err)
	}
	srt.mu.Lock()
	if len(srt.destroyIDs) != destroys {
		t.Fatal("destroyed the runtime of the later lifetime")
	}
	srt.mu.Unlock()

	// Its own lifetime: finalized.
	if err := svc.reapStaleLocalSandbox(ctx, later, placement); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.store.Get(ctx, id); !errors.Is(err, storepkg.ErrNotFound) {
		t.Fatalf("the listed lifetime was not finalized: %v", err)
	}

	// A row gone by the time of the pass: nothing to do.
	if err := svc.reapStaleLocalSandbox(ctx, later, placement); err != nil {
		t.Fatal(err)
	}

	// A row that cannot be read is not finalized; the pass sees the error.
	_ = svc.store.Close()
	if err := svc.reapStaleLocalSandbox(ctx, later, placement); err == nil {
		t.Fatal("finalized a sandbox whose row could not be read")
	}
}
