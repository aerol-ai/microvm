package service

import (
	"context"
	"errors"
	"testing"
	"time"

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

// The slot follows the row: kept while it exists, given back once it is
// gone, and kept when the row cannot be read, since giving back a live
// sandbox's slot would let the host overcommit. A row of another lifetime is
// a new sandbox under the same id, and its slot is left as it is (#1881).
// The caller's sandbox is 1 CPU; prior is the slot before the call.
func TestReserveWhileRowExists(t *testing.T) {
	for _, tc := range []struct {
		name string
		row  bool
		// rowIncarnation names the row's lifetime: "" is the caller's, " "
		// none (a row written before audit_incarnation_id).
		rowIncarnation string
		closed         bool
		prior          *capacity.Request
		wantHeld       bool
		wantCPU        float64
	}{
		{name: "row exists: held", row: true, wantHeld: true, wantCPU: 1},
		{name: "row exists, slot at its size: kept", row: true, prior: &capacity.Request{CPU: 1, MemoryMB: 512}, wantHeld: true, wantCPU: 1},
		{name: "a resize's put-back: back to the caller's size", row: true, prior: &capacity.Request{CPU: 2, MemoryMB: 512}, wantHeld: true, wantCPU: 1},
		{name: "a row without a lifetime counts as the caller's", row: true, rowIncarnation: " ", wantHeld: true, wantCPU: 1},
		{name: "row gone: given back"},
		{name: "row gone, slot held: given back", prior: &capacity.Request{CPU: 2, MemoryMB: 512}},
		{name: "row unreadable: held", row: true, closed: true, wantHeld: true, wantCPU: 1},
		{name: "row of another lifetime: its slot kept as it is", row: true, rowIncarnation: "inc-new", prior: &capacity.Request{CPU: 2, MemoryMB: 512, Owner: "inc-new"}, wantHeld: true, wantCPU: 2},
		{name: "row of another lifetime, no slot: none made", row: true, rowIncarnation: "inc-new"},
		{name: "row of another lifetime, a slot of the caller's: given back", row: true, rowIncarnation: "inc-new", prior: &capacity.Request{CPU: 2, MemoryMB: 512, Owner: "inc-sb-row"}},
		{name: "row gone, a new create's slot: kept as it is", prior: &capacity.Request{CPU: 2, MemoryMB: 512, Owner: "create:9"}, wantHeld: true, wantCPU: 2},
		{name: "row exists, a new create's slot: kept as it is", row: true, prior: &capacity.Request{CPU: 2, MemoryMB: 512, Owner: "create:9"}, wantHeld: true, wantCPU: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, admitter, st := newCapacityHarness(t, nil, nil)
			sb := &models.Sandbox{ID: "sb-row", CPU: 1, MemoryMB: 512, AuditIncarnationID: "inc-sb-row"}
			if tc.row {
				row := *sb
				row.Image, row.Status, row.Runtime = "ubuntu:22.04", models.SandboxStatusStarted, models.RuntimeDocker
				row.CreatedAt, row.UpdatedAt, row.LastActiveAt = time.Now().UTC(), time.Now().UTC(), time.Now().UTC()
				if tc.rowIncarnation != "" {
					row.AuditIncarnationID = tc.rowIncarnation
				}
				if err := st.Create(context.Background(), &row); err != nil {
					t.Fatal(err)
				}
			}
			if tc.prior != nil {
				admitter.Reserve(sb.ID, *tc.prior)
			}
			if tc.closed {
				if err := st.Close(); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel() // a caller whose request ended still gets the read
			svc.reserveWhileRowExists(ctx, sb)
			snap := admitter.Snapshot()
			if held := snap.SandboxesActive == 1; held != tc.wantHeld {
				t.Fatalf("slot held = %v, want %v", held, tc.wantHeld)
			}
			if snap.ReservedCPU != tc.wantCPU {
				t.Fatalf("slot cpu = %v, want %v", snap.ReservedCPU, tc.wantCPU)
			}
		})
	}
}

// A create of the same id (an Idempotency-Key retry, a failover recreate)
// holds its slot before its row exists. A reconcile pass that read the old
// row and reached it then must leave that slot alone: releasing it ran the
// new sandbox uncounted until the next pass (review of #1878), and so must a
// resize of the old sandbox that finds its row gone. The create's own
// rollback gives it back.
func TestReserveWhileRowExistsKeepsASameIDCreatesSlot(t *testing.T) {
	ctx := context.Background()
	const id = "sb-same-id"
	svc, admitter, st := newCapacityHarness(t, nil, nil)
	old := seedSandbox(t, st, id, models.SandboxStatusStarted, 1, 512)
	old.AuditIncarnationID = "inc-old"
	if err := svc.DestroySandbox(ctx, id); err != nil {
		t.Fatal(err)
	}
	// The new create: its own slot, and no row yet.
	_, rollback, err := svc.admitCreate(withCreateIDFree(ctx, id), id, models.CreateSandboxRequest{Image: "ubuntu:22.04", CPU: 2, MemoryMB: 1024})
	if err != nil {
		t.Fatal(err)
	}
	svc.reserveWhileRowExists(ctx, old) // the pass's old read
	if snap := admitter.Snapshot(); snap.SandboxesActive != 1 || snap.ReservedCPU != 2 {
		t.Fatalf("the create's slot was changed: active=%d cpu=%v", snap.SandboxesActive, snap.ReservedCPU)
	}
	svc.releaseSlot(old) // a resize of the old sandbox finding its row gone
	if snap := admitter.Snapshot(); snap.SandboxesActive != 1 {
		t.Fatalf("the create's slot was released by a resize: active=%d", snap.SandboxesActive)
	}
	rollback()
	if snap := admitter.Snapshot(); snap.SandboxesActive != 0 {
		t.Fatalf("the create's rollback kept its slot: active=%d", snap.SandboxesActive)
	}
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

// #1881 item 3: what finalizeStaleLocalSandbox's comment promises after a
// failed destroy. Each reconcile pass's orphan sweep retries the destroy,
// and until one succeeds the runtime runs with no slot: no pass reserves one
// for an id with no row.
func TestFailedStaleFinalizeLeavesTheRuntimeToTheOrphanSweep(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{destroyErr: errors.New("the VM will not stop")}
	svc, _, admitter := newServiceRuntimeHarness(t, rt)
	svc.cfg.EnableCluster = true
	sb := wave30SeedSandbox(t, svc.store, "sb-fin-sweep", "inc-old")
	admitter.Reserve(sb.ID, capacityRequestFromSandbox(sb))
	if err := svc.finalizeStaleLocalSandbox(ctx, sb, cluster.Placement{
		SandboxID: sb.ID, OwnerNodeID: "other", IncarnationID: "inc-new",
	}, false); err == nil {
		t.Fatal("destroy failure was swallowed")
	}
	rt.managed = map[string]*models.SandboxRuntimeState{
		sb.ID: {SandboxID: sb.ID, ContainerID: "ctr-" + sb.ID, ContainerIP: "10.0.0.9", Status: models.SandboxStatusStarted},
	}
	for pass, tc := range []struct {
		destroyErr   error
		wantDestroys int
	}{
		{destroyErr: errors.New("the VM will not stop"), wantDestroys: 2},
		{destroyErr: errors.New("the VM will not stop"), wantDestroys: 3},
		{wantDestroys: 4},
	} {
		rt.destroyErr = tc.destroyErr
		if err := svc.Reconcile(ctx); err != nil {
			t.Fatalf("pass %d: Reconcile: %v", pass, err)
		}
		if len(rt.destroyIDs) != tc.wantDestroys {
			t.Fatalf("pass %d: runtime destroys = %v, want %d (the sweep retries each pass)", pass, rt.destroyIDs, tc.wantDestroys)
		}
		if snap := admitter.Snapshot(); snap.SandboxesActive != 0 {
			t.Fatalf("pass %d: slot held for a runtime with no row: active=%d", pass, snap.SandboxesActive)
		}
	}
}
