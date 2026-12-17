package service

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	storepkg "github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
)

// A host admission slot belongs to one lifetime of a sandbox id (create to
// destroy), not to the id. Each test below is one pair of paths from the
// slot-path list: a path holding an older lifetime's view, and a create of
// the same id that ends up holding the slot. The older view must never
// release, replace or resize the newer lifetime's slot (#1881). They drive
// only the service's own entry points, so each runs unchanged against the
// code before the fix.

// slotLifeRuntime is a recordingRuntime with hooks at the points where a
// path holds its view of an older lifetime: right after a reconcile
// pass's listing, inside a resize, and inside a create after its admission.
type slotLifeRuntime struct {
	*recordingRuntime
	onList   func()
	onResize func() error
	// createGate, when set, holds the next create inside the runtime (after
	// its admission) until it is closed; createIn is closed once it waits.
	createGate chan struct{}
	createIn   chan struct{}
	gateOnce   sync.Once
}

func (r *slotLifeRuntime) ListManaged(ctx context.Context) (map[string]*models.SandboxRuntimeState, error) {
	out, err := r.recordingRuntime.ListManaged(ctx)
	if f := r.onList; f != nil {
		r.onList = nil
		f()
	}
	return out, err
}

func (r *slotLifeRuntime) Resize(context.Context, string, models.ResizeSandboxRequest) error {
	if f := r.onResize; f != nil {
		r.onResize = nil
		return f()
	}
	return nil
}

func (r *slotLifeRuntime) Create(ctx context.Context, req models.CreateSandboxRequest, id, token string, binds []mounts.ContainerBind) (*models.SandboxRuntimeState, error) {
	if r.createGate != nil {
		gate := r.createGate
		r.gateOnce.Do(func() {
			r.createGate = nil
			close(r.createIn)
			<-gate
		})
	}
	return r.recordingRuntime.Create(ctx, req, id, token, binds)
}

func newSlotLifeHarness(t *testing.T) (*Service, *slotLifeRuntime, *capacity.Admitter) {
	t.Helper()
	rec := &recordingRuntime{}
	svc, _, admitter := newServiceRuntimeHarness(t, rec)
	rt := &slotLifeRuntime{recordingRuntime: rec}
	svc.docker = rt
	return svc, rt, admitter
}

// slotLifeCreate makes a started sandbox of the given size under id.
func slotLifeCreate(ctx context.Context, svc *Service, id string, cpu float64, mem int) error {
	_, err := svc.CreateSandboxWithID(ctx, models.CreateSandboxRequest{Image: "alpine:3.20", CPU: cpu, MemoryMB: mem}, id)
	return err
}

func assertSlot(t *testing.T, admitter *capacity.Admitter, active int, cpu float64, mem int, why string) {
	t.Helper()
	snap := admitter.Snapshot()
	if snap.SandboxesActive != active || snap.ReservedCPU != cpu || snap.ReservedMemoryMB != mem {
		t.Fatalf("%s: slot active=%d cpu=%v mem=%d, want %d/%v/%d",
			why, snap.SandboxesActive, snap.ReservedCPU, snap.ReservedMemoryMB, active, cpu, mem)
	}
}

// Path 6 x path 1: a destroy deletes the row, then releases the slot. A
// create of the same id that admits in between owns the slot; the destroy's
// late release dropped it, and the new sandbox ran uncounted. After a
// restart the slot is the one boot replay restored from the row (path 20),
// and the same holds.
func TestSlotLateDestroyReleaseLeavesTheNewLifetimesSlot(t *testing.T) {
	for _, tc := range []struct {
		name    string
		restart bool
	}{
		{name: "the slot its create admitted"},
		{name: "the slot replay restored after a restart", restart: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			const id = "sb-slot-late-destroy"
			svc, _, admitter := newSlotLifeHarness(t)
			if err := slotLifeCreate(ctx, svc, id, 1, 512); err != nil {
				t.Fatal(err)
			}
			if tc.restart {
				admitter = capacity.New(capacity.HostInfo{CPUCores: 8, MemoryTotalMB: 16384}, capacity.Limits{CPUReservationRatio: 1, MemoryReservationRatio: 1}, nil)
				svc.admitter = admitter
				svc.ReplayReservations(ctx)
				assertSlot(t, admitter, 1, 1, 512, "after the replay")
			}
			var createErr error
			svc.testAfterStoreDeleteOnDestroy = func() {
				svc.testAfterStoreDeleteOnDestroy = nil
				createErr = slotLifeCreate(ctx, svc, id, 3, 2048)
			}
			if err := svc.DestroySandbox(ctx, id); err != nil {
				t.Fatalf("DestroySandbox: %v", err)
			}
			if createErr != nil {
				t.Fatalf("same-id create: %v", createErr)
			}
			assertSlot(t, admitter, 1, 3, 2048, "after the old lifetime's destroy")
			// The new lifetime's own destroy still frees it.
			if err := svc.DestroySandbox(ctx, id); err != nil {
				t.Fatalf("DestroySandbox: %v", err)
			}
			assertSlot(t, admitter, 0, 0, 0, "after the new lifetime's destroy")
		})
	}
}

// A create that retries after a failed create of its id finishes that
// create's rollback (rollback-pending row) and creates afresh under the
// lease. A slot an older lifetime still holds (here: a stale reserve that
// outlived its row) is then that lifetime's leftover, and the create takes
// it over, as one that found no row does. Left to the older lifetime, it
// stayed held after the new sandbox's own destroy (#1888 review).
func TestSlotCreateAfterARollbackTakesOverAnOlderLifetimesSlot(t *testing.T) {
	ctx := context.Background()
	const id = "sb-slot-rollback-retry"
	svc, _, admitter := newSlotLifeHarness(t)
	if err := slotLifeCreate(ctx, svc, id, 1, 512); err != nil {
		t.Fatal(err)
	}
	if err := svc.MarkRollbackPending(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := admitter.Admit(id, capacity.Request{CPU: 1, MemoryMB: 512, Owner: "an-older-lifetime"}); err != nil {
		t.Fatal(err)
	}
	if err := slotLifeCreate(ctx, svc, id, 2, 1024); err != nil {
		t.Fatalf("create after the rollback: %v", err)
	}
	assertSlot(t, admitter, 1, 2, 1024, "after the create that finished the rollback")
	if err := svc.DestroySandbox(ctx, id); err != nil {
		t.Fatalf("DestroySandbox: %v", err)
	}
	assertSlot(t, admitter, 0, 0, 0, "after the new lifetime's destroy")
}

// Path 9 x path 1: finalizeStaleLocalSandbox deletes the row before the
// runtime destroy, then releases (on success and on failure alike).
func TestSlotStaleFinalizeReleaseLeavesTheNewLifetimesSlot(t *testing.T) {
	for _, tc := range []struct {
		name       string
		destroyErr error
	}{
		{name: "runtime destroyed"},
		{name: "runtime destroy failed", destroyErr: errors.New("the VM will not stop")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			const id = "sb-slot-finalize"
			svc, rt, admitter := newSlotLifeHarness(t)
			if err := slotLifeCreate(ctx, svc, id, 1, 512); err != nil {
				t.Fatal(err)
			}
			old, err := svc.store.Get(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			var createErr error
			rt.onDestroy = func() {
				rt.onDestroy = nil
				// The runtime destroy runs after the row delete: a create of
				// the id lands here.
				createErr = slotLifeCreate(ctx, svc, id, 3, 2048)
				rt.destroyErr = tc.destroyErr
			}
			finErr := svc.finalizeStaleLocalSandbox(ctx, old, cluster.Placement{
				SandboxID: id, OwnerNodeID: "other", IncarnationID: "inc-elsewhere",
			}, false)
			if (finErr != nil) != (tc.destroyErr != nil) {
				t.Fatalf("finalize = %v, want error %v", finErr, tc.destroyErr != nil)
			}
			if createErr != nil {
				t.Fatalf("same-id create: %v", createErr)
			}
			assertSlot(t, admitter, 1, 3, 2048, "after the old lifetime's finalize")
		})
	}
}

// Path 11 x path 1: a reconcile pass read the old row; the sandbox is
// destroyed and created again under its id, bigger, before the pass
// reaches the row. Whether the create is still running or done, the pass's
// reserve for the old row must leave the new slot as it is (#1881 item 2).
func TestSlotReconcileReserveLeavesTheNewLifetimesSlot(t *testing.T) {
	for _, tc := range []struct {
		name     string
		finished bool
	}{
		{name: "the create is running"},
		{name: "the create finished", finished: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			const id = "sb-slot-recon-reserve"
			svc, rt, admitter := newSlotLifeHarness(t)
			if err := slotLifeCreate(ctx, svc, id, 1, 512); err != nil {
				t.Fatal(err)
			}
			rt.managed = map[string]*models.SandboxRuntimeState{
				id: {SandboxID: id, ContainerID: "ctr-" + id, ContainerIP: "10.0.0.2", Status: models.SandboxStatusStarted},
			}
			created := make(chan error, 1)
			release := func() {}
			rt.onList = func() {
				if err := svc.DestroySandbox(ctx, id); err != nil {
					t.Errorf("DestroySandbox: %v", err)
				}
				if !tc.finished {
					gate := make(chan struct{})
					rt.createGate, rt.createIn = gate, make(chan struct{})
					in := rt.createIn
					release = func() { close(gate) }
					go func() { created <- slotLifeCreate(ctx, svc, id, 3, 2048) }()
					<-in
					return
				}
				created <- slotLifeCreate(ctx, svc, id, 3, 2048)
			}
			if err := svc.Reconcile(ctx); err != nil {
				t.Fatalf("Reconcile: %v", err)
			}
			mid := admitter.Snapshot()
			release()
			if err := <-created; err != nil {
				t.Fatalf("same-id create: %v", err)
			}
			if mid.SandboxesActive != 1 || mid.ReservedCPU != 3 || mid.ReservedMemoryMB != 2048 {
				t.Fatalf("after the pass: slot active=%d cpu=%v mem=%d, want 1/3/2048 (the new lifetime's)",
					mid.SandboxesActive, mid.ReservedCPU, mid.ReservedMemoryMB)
			}
			assertSlot(t, admitter, 1, 3, 2048, "after the create")
		})
	}
}

// Path 11 x path 1, then the create fails (#1881 item 4): the pass reserved
// for the old row while a create of the id held its lease and had not
// admitted. The create then found the slot held, did not own it, and its
// rollback freed nothing: the slot stayed until a restart.
func TestSlotReconcileReserveDuringASameIDCreateLeavesNothingWhenItFails(t *testing.T) {
	ctx := context.Background()
	const id = "sb-slot-recon-fail"
	svc, rt, admitter := newSlotLifeHarness(t)
	if err := slotLifeCreate(ctx, svc, id, 1, 512); err != nil {
		t.Fatal(err)
	}
	rt.managed = map[string]*models.SandboxRuntimeState{
		id: {SandboxID: id, ContainerID: "ctr-" + id, ContainerIP: "10.0.0.2", Status: models.SandboxStatusStarted},
	}
	var releaseLease func()
	rt.onList = func() {
		if err := svc.DestroySandbox(ctx, id); err != nil {
			t.Errorf("DestroySandbox: %v", err)
		}
		// The new create has taken its lease and not admitted yet.
		var err error
		if _, releaseLease, err = svc.beginCreateLease(ctx, id, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := svc.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	releaseLease()
	rt.createErr = errors.New("image pull failed")
	if err := slotLifeCreate(ctx, svc, id, 3, 2048); err == nil {
		t.Fatal("the create was meant to fail")
	}
	assertSlot(t, admitter, 0, 0, 0, "after the failed create")
}

// Path 10 x path 1: the pass read the old row as started and the runtime
// lists the id stopped. Its release named only the id, and dropped the
// slot of a new sandbox created under it since the pass read the rows.
func TestSlotReconcileStoppedReleaseLeavesTheNewLifetimesSlot(t *testing.T) {
	ctx := context.Background()
	const id = "sb-slot-recon-stopped"
	svc, rt, admitter := newSlotLifeHarness(t)
	if err := slotLifeCreate(ctx, svc, id, 1, 512); err != nil {
		t.Fatal(err)
	}
	rt.managed = map[string]*models.SandboxRuntimeState{
		id: {SandboxID: id, ContainerID: "ctr-" + id, Status: models.SandboxStatusStopped},
	}
	rt.onList = func() {
		if err := svc.DestroySandbox(ctx, id); err != nil {
			t.Errorf("DestroySandbox: %v", err)
		}
		if err := slotLifeCreate(ctx, svc, id, 3, 2048); err != nil {
			t.Errorf("same-id create: %v", err)
		}
	}
	if err := svc.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	assertSlot(t, admitter, 1, 3, 2048, "after the pass")
}

// Path 17 x path 1: a resize read the old row; inside its runtime call the
// sandbox is destroyed and created again under its id, and the runtime
// refuses. The put-back for the old row must leave the new slot alone.
func TestSlotResizePutBackLeavesTheNewLifetimesSlot(t *testing.T) {
	ctx := context.Background()
	const id = "sb-slot-resize-putback"
	svc, rt, admitter := newSlotLifeHarness(t)
	if err := slotLifeCreate(ctx, svc, id, 1, 512); err != nil {
		t.Fatal(err)
	}
	rt.onResize = func() error {
		if err := svc.DestroySandbox(ctx, id); err != nil {
			t.Errorf("DestroySandbox: %v", err)
		}
		if err := slotLifeCreate(ctx, svc, id, 3, 2048); err != nil {
			t.Errorf("same-id create: %v", err)
		}
		return errors.New("container gone")
	}
	if _, err := svc.ResizeSandbox(ctx, id, models.ResizeSandboxRequest{CPU: 2}); err == nil {
		t.Fatal("resize of a destroyed sandbox succeeded")
	}
	assertSlot(t, admitter, 1, 3, 2048, "after the resize")
}

// Path 16 x path 1: a resize read the old row; before its re-admission the
// sandbox is destroyed and created again under its id. Its Admit replaced
// the new sandbox's slot with the old row's size grown by the resize.
func TestSlotResizeAdmitLeavesTheNewLifetimesSlot(t *testing.T) {
	ctx := context.Background()
	const id = "sb-slot-resize-admit"
	svc, _, admitter := newSlotLifeHarness(t)
	if err := slotLifeCreate(ctx, svc, id, 1, 512); err != nil {
		t.Fatal(err)
	}
	svc.testBeforeResizeAdmit = func() {
		svc.testBeforeResizeAdmit = nil
		if err := svc.DestroySandbox(ctx, id); err != nil {
			t.Errorf("DestroySandbox: %v", err)
		}
		if err := slotLifeCreate(ctx, svc, id, 3, 2048); err != nil {
			t.Errorf("same-id create: %v", err)
		}
	}
	if _, err := svc.ResizeSandbox(ctx, id, models.ResizeSandboxRequest{CPU: 2}); !errors.Is(err, storepkg.ErrNotFound) {
		t.Fatalf("resize of a destroyed sandbox = %v, want not found", err)
	}
	assertSlot(t, admitter, 1, 3, 2048, "after the resize")
}

// Path 8 x path 1: the pass read the old row, then listed the runtimes
// after its container was gone and before a create of the same id made a
// new one. The pass reaped by id: it ended the new sandbox's toolbox calls
// and tore down its routes and mounts, and then the audit ACL's lifetime
// fence failed the whole pass. Only the ACL stood between the reap and the
// new sandbox's row; past it the new lifetime's slot would have had no
// row left to release it.
func TestSlotReconcileReapLeavesTheNewLifetime(t *testing.T) {
	ctx := context.Background()
	const id = "sb-slot-recon-reap"
	svc, rt, admitter := newSlotLifeHarness(t)
	if err := slotLifeCreate(ctx, svc, id, 1, 512); err != nil {
		t.Fatal(err)
	}
	rt.onList = func() {
		if err := svc.DestroySandbox(ctx, id); err != nil {
			t.Errorf("DestroySandbox: %v", err)
		}
		if err := slotLifeCreate(ctx, svc, id, 3, 2048); err != nil {
			t.Errorf("same-id create: %v", err)
		}
	}
	if err := svc.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	row, err := svc.store.Get(ctx, id)
	if err != nil {
		t.Fatalf("the new sandbox's row: %v", err)
	}
	if row.CPU != 3 {
		t.Fatalf("row cpu = %v, want the new sandbox's 3", row.CPU)
	}
	assertSlot(t, admitter, 1, 3, 2048, "after the pass")
}
