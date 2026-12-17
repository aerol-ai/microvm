package service

import (
	"context"
	"errors"
	"testing"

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
