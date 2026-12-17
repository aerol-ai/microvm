package service

import (
	"context"
	"errors"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// listHookRuntime runs onList once, right after it has taken its listing:
// the point where Reconcile already holds its row snapshot and the runtime
// listing, and has not reached the per-row loop yet.
type listHookRuntime struct {
	*fakeCapacityRuntime
	onList func()
}

func (r *listHookRuntime) ListManaged(ctx context.Context) (map[string]*models.SandboxRuntimeState, error) {
	out, err := r.fakeCapacityRuntime.ListManaged(ctx)
	if f := r.onList; f != nil {
		r.onList = nil
		f()
	}
	return out, err
}

// resizeHookRuntime runs onResize as the runtime's resize, after
// ResizeSandbox has read the row and admitted the new size.
type resizeHookRuntime struct {
	*fakeCapacityRuntime
	onResize func() error
}

func (r *resizeHookRuntime) Resize(context.Context, string, models.ResizeSandboxRequest) error {
	return r.onResize()
}

// A DELETE that finishes while a reconcile pass is between its row read and
// its per-row loop: the destroy releases the slot, then the pass reserved it
// again for a row that no longer exists, and no later pass lists the id. Live
// on EKS (2026-12-16) 6 of 54 slots stayed held this way after a mass delete.
func TestReconcileGivesBackTheSlotOfASandboxDestroyedDuringThePass(t *testing.T) {
	ctx := context.Background()
	const id = "sb-recon-destroy-race"
	managed := map[string]*models.SandboxRuntimeState{
		id: {SandboxID: id, ContainerID: "ctr-" + id, ContainerIP: "10.0.0.1", Status: models.SandboxStatusStarted},
	}
	svc, admitter, st := newCapacityHarness(t, managed, nil)
	seedSandbox(t, st, id, models.SandboxStatusStarted, 1, 1024)
	admitter.Reserve(id, capacity.Request{CPU: 1, MemoryMB: 1024})

	fake := svc.docker.(*fakeCapacityRuntime)
	svc.docker = &listHookRuntime{fakeCapacityRuntime: fake, onList: func() {
		if err := svc.DestroySandbox(ctx, id); err != nil {
			t.Fatalf("concurrent DestroySandbox: %v", err)
		}
		if snap := admitter.Snapshot(); snap.SandboxesActive != 0 {
			t.Fatalf("destroy did not release: active=%d", snap.SandboxesActive)
		}
	}}

	if err := svc.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if _, err := st.Get(ctx, id); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("row should be gone, got err=%v", err)
	}
	if snap := admitter.Snapshot(); snap.SandboxesActive != 0 || snap.ReservedCPU != 0 {
		t.Fatalf("reconcile kept a slot for a destroyed sandbox: active=%d cpu=%v mem=%d",
			snap.SandboxesActive, snap.ReservedCPU, snap.ReservedMemoryMB)
	}
}

// A resize holds only its own lock, so a destroy can end during it. Both of
// its put-backs used to leave a slot behind: the runtime's refusal restored
// the old size for a row that was gone, and when the destroy ended before
// the resize's Admit, the Admit's slot had no destroy left to release it.
func TestResizeGivesBackTheSlotOfASandboxDestroyedDuringIt(t *testing.T) {
	for _, tc := range []struct {
		name string
		// admitAfterRelease reserves after the destroy, standing for an
		// Admit that ran after the destroy's release.
		admitAfterRelease bool
		resizeErr         error
	}{
		{name: "the runtime refuses the gone container", resizeErr: errors.New("container gone")},
		{name: "the destroy ended before the resize's admit", admitAfterRelease: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			const id = "sb-resize-destroy-race"
			svc, admitter, st := newCapacityHarness(t, nil, nil)
			seedSandbox(t, st, id, models.SandboxStatusStarted, 1, 1024)
			admitter.Reserve(id, capacity.Request{CPU: 1, MemoryMB: 1024})
			fake := svc.docker.(*fakeCapacityRuntime)
			svc.docker = &resizeHookRuntime{fakeCapacityRuntime: fake, onResize: func() error {
				if err := svc.DestroySandbox(ctx, id); err != nil {
					t.Fatalf("concurrent DestroySandbox: %v", err)
				}
				if tc.admitAfterRelease {
					admitter.Reserve(id, capacity.Request{CPU: 2, MemoryMB: 1024})
				}
				return tc.resizeErr
			}}

			if _, err := svc.ResizeSandbox(ctx, id, models.ResizeSandboxRequest{CPU: 2}); err == nil {
				t.Fatal("resize of a destroyed sandbox succeeded")
			}
			if snap := admitter.Snapshot(); snap.SandboxesActive != 0 || snap.ReservedCPU != 0 {
				t.Fatalf("resize kept a slot for a destroyed sandbox: active=%d cpu=%v", snap.SandboxesActive, snap.ReservedCPU)
			}
		})
	}
}

// The slot follows the row: kept while it exists (a sandbox created again
// with the same id counts as existing), given back once it is gone, and kept
// when the row cannot be read, since giving back a live sandbox's slot would
// let the host overcommit.
func TestReserveWhileRowExists(t *testing.T) {
	for _, tc := range []struct {
		name     string
		row      bool
		closed   bool
		wantHeld bool
	}{
		{name: "row exists: held", row: true, wantHeld: true},
		{name: "row gone: given back"},
		{name: "row unreadable: held", row: true, closed: true, wantHeld: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, admitter, st := newCapacityHarness(t, nil, nil)
			sb := &models.Sandbox{ID: "sb-row", CPU: 1, MemoryMB: 512}
			if tc.row {
				sb = seedSandbox(t, st, "sb-row", models.SandboxStatusStarted, 1, 512)
			}
			if tc.closed {
				if err := st.Close(); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel() // a caller whose request ended still gets the read
			svc.reserveWhileRowExists(ctx, sb)
			if held := admitter.Snapshot().SandboxesActive == 1; held != tc.wantHeld {
				t.Fatalf("slot held = %v, want %v", held, tc.wantHeld)
			}
		})
	}
}

// A create of the same id (an Idempotency-Key retry, a failover recreate)
// holds its slot before its row exists. A reconcile pass that read the old
// row and reached it then must leave that slot alone: releasing it ran the
// new sandbox uncounted until the next pass (review of #1878).
func TestReserveWhileRowExistsKeepsASameIDCreatesSlot(t *testing.T) {
	ctx := context.Background()
	const id = "sb-same-id"
	svc, admitter, st := newCapacityHarness(t, nil, nil)
	old := seedSandbox(t, st, id, models.SandboxStatusStarted, 1, 512)
	if err := svc.DestroySandbox(ctx, id); err != nil {
		t.Fatal(err)
	}
	// The new create: its lease, then its own slot, and no row yet.
	release, ok := svc.createLeases.tryAcquire(id)
	if !ok {
		t.Fatal("lease taken")
	}
	if owned, err := admitter.AdmitOwned(id, capacity.Request{CPU: 1, MemoryMB: 512}); err != nil || !owned {
		t.Fatalf("create admit: owned=%v err=%v", owned, err)
	}
	svc.reserveWhileRowExists(ctx, old) // the pass's old read
	if snap := admitter.Snapshot(); snap.SandboxesActive != 1 {
		t.Fatalf("the create's slot was released: active=%d", snap.SandboxesActive)
	}
	release()
	// With no create left, the same pass releases a slot whose row is gone.
	svc.reserveWhileRowExists(ctx, old)
	if snap := admitter.Snapshot(); snap.SandboxesActive != 0 {
		t.Fatalf("slot kept with no row and no create: active=%d", snap.SandboxesActive)
	}
}

// finalizeStaleLocalSandbox deletes the row before it destroys the
// runtime. When the destroy failed it returned before its Release, and with
// the row gone nothing read the id again: the slot stayed until a restart
// (review of #1878).
func TestFinalizeStaleLocalSandboxReleasesTheSlotWhenTheDestroyFails(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{destroyErr: errors.New("the VM will not stop")}
	svc, st, admitter := newServiceRuntimeHarness(t, rt)
	svc.cfg.EnableCluster = true
	sb := wave30SeedSandbox(t, st, "sb-fin-slot", "inc-old")
	admitter.Reserve(sb.ID, capacityRequestFromSandbox(sb))
	err := svc.finalizeStaleLocalSandbox(ctx, sb, cluster.Placement{
		SandboxID: sb.ID, OwnerNodeID: "other", IncarnationID: "inc-new",
	}, false)
	if err == nil {
		t.Fatal("destroy failure was swallowed")
	}
	if _, err := st.Get(ctx, sb.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("row should be gone, got %v", err)
	}
	if snap := admitter.Snapshot(); snap.SandboxesActive != 0 {
		t.Fatalf("slot kept for a sandbox with no row: active=%d", snap.SandboxesActive)
	}
}
