package service

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// goneDuringResizeRuntime runs gone in its first resize, as a destroy that
// lands while the runtime resizes would. Later resizes fail as scripted: a
// destroyed sandbox's runtime cannot be resized.
type goneDuringResizeRuntime struct {
	*scriptedResizeRuntime
	gone func()
}

func (r *goneDuringResizeRuntime) Resize(ctx context.Context, ref string, req models.ResizeSandboxRequest) error {
	err := r.scriptedResizeRuntime.Resize(ctx, ref, req)
	if g := r.gone; g != nil {
		r.gone = nil
		g()
	}
	return err
}

func newGoneDuringResizeService(t *testing.T) (*Service, *store.Store, *goneDuringResizeRuntime) {
	t.Helper()
	rt := &goneDuringResizeRuntime{scriptedResizeRuntime: &scriptedResizeRuntime{
		recordingRuntime: &recordingRuntime{},
		fail:             map[int]error{2: errors.New("no such container")},
	}}
	svc, st, _ := newServiceRuntimeHarnessAtPath(t, filepath.Join(t.TempDir(), "state.db"), rt)
	return svc, st, rt
}

func createSizedRow(t *testing.T, st *store.Store, id, incarnation, owner string, cpu float64) {
	t.Helper()
	now := time.Now().UTC()
	if err := st.Create(context.Background(), &models.Sandbox{
		ID: id, Image: "alpine:3.20", Status: models.SandboxStatusStarted, ContainerID: "ctr-" + id, ContainerIP: "10.0.0.9",
		Runtime: models.RuntimeDocker, CPU: cpu, MemoryMB: 512, DiskGB: 5, OwnerRef: owner, AuditIncarnationID: incarnation,
		CreatedAt: now, UpdatedAt: now, LastActiveAt: now,
	}); err != nil {
		t.Fatal(err)
	}
}

// A resize whose row is removed while the runtime resizes stops there: it
// does not try to resize the removed sandbox's runtime back, and it gives
// its team-quota hold back. Before, it treated the missing row as any
// failed write: the resize back failed on the gone runtime, so the hold
// stayed at the larger size.
func TestResizeOfARemovedRowStopsAndGivesTheHoldBack(t *testing.T) {
	ctx := context.Background()
	svc, st, rt := newGoneDuringResizeService(t)
	createSizedRow(t, st, "sb-gone", "", "team:risk", 1)
	if _, err := svc.PutTeamQuota(ctx, "risk", models.TeamQuotaRequest{MaxCPU: 4}); err != nil {
		t.Fatal(err)
	}
	rt.gone = func() {
		if err := st.Delete(ctx, "sb-gone"); err != nil {
			t.Error(err)
		}
	}
	if _, err := svc.ResizeSandbox(ctx, "sb-gone", models.ResizeSandboxRequest{CPU: 3}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("resize of a removed row: %v, want not found", err)
	}
	if calls := rt.resizes(); len(calls) != 1 {
		t.Errorf("runtime resizes = %+v, want the resize only: a removed sandbox is not resized back", calls)
	}
	if _, usage, _, _ := svc.teamQuotas.status(ctx, st, "risk"); usage.CPU != 1 {
		t.Errorf("team usage = %+v, want CPU 1 (the size before the resize): the hold was kept", usage)
	}
}

// A sandbox destroyed and created again with the same ID while a resize of
// the old one runs keeps its own size: the resize's write is fenced to the
// sandbox it read.
func TestResizeKeepsTheSizeOfASandboxCreatedAgain(t *testing.T) {
	ctx := context.Background()
	svc, st, rt := newGoneDuringResizeService(t)
	createSizedRow(t, st, "sb-again", "inc-1", "", 1)
	rt.gone = func() {
		if err := st.Delete(ctx, "sb-again"); err != nil {
			t.Error(err)
		}
		createSizedRow(t, st, "sb-again", "inc-2", "", 2)
	}
	if _, err := svc.ResizeSandbox(ctx, "sb-again", models.ResizeSandboxRequest{CPU: 3}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("resize of a sandbox created again: %v, want not found", err)
	}
	got := rowStatus(t, svc, "sb-again")
	if got.AuditIncarnationID != "inc-2" || got.CPU != 2 {
		t.Fatalf("new sandbox %s has CPU %g, want its own 2", got.AuditIncarnationID, got.CPU)
	}
	if calls := rt.resizes(); len(calls) != 1 {
		t.Fatalf("runtime resizes = %+v, want the resize only", calls)
	}
}
