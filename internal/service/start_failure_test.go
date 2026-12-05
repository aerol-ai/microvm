package service

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	wasmruntime "github.com/aerol-ai/microvm/internal/runtime/wasm"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
)

// placementDeleteRecorder is a node's cluster view that records the
// placement deletes the node asks for.
type placementDeleteRecorder struct {
	*moveStubCluster
	deletes []string
}

func (c *placementDeleteRecorder) BeginDeletePlacementExact(_ context.Context, id, _, _ string) error {
	c.deletes = append(c.deletes, "begin "+id)
	return nil
}

func (c *placementDeleteRecorder) DeletePlacementExact(_ context.Context, id, _, _ string) error {
	c.deletes = append(c.deletes, "delete "+id)
	return nil
}

// recordDeletes attaches a recorder over svc's move view, owned by owner.
func recordDeletes(svc *Service, c *moveStubCluster, owner string) *placementDeleteRecorder {
	next := *c
	next.owner = owner
	rec := &placementDeleteRecorder{moveStubCluster: &next}
	svc.AttachCluster(rec)
	return rec
}

// A moved sandbox whose start fails after the swap is kept: the live moves
// run m2-mv-12041724 lost its only copy this way. The row stays stopped as
// moved in, on the target that owns it, with the error; the imported disk
// stays; reconcile neither destroys it nor deletes its placement; and the
// next start (the move-in check's) starts it.
func TestFailedStartAfterAMoveKeepsTheSandbox(t *testing.T) {
	ctx := context.Background()
	dst, dstRT, dstC := importedFirecracker(t, moveTimings{})
	rec := recordDeletes(dst, dstC, "worker-b") // the swap
	dstRT.startErr = errors.New("measured guest: a nonce for the release: refused")

	if err := dst.StartMoved(ctx, "sb-vm", "inc-1", nil); err == nil {
		t.Fatal("the failing start answered nil")
	}
	sb, err := dst.store.Get(ctx, "sb-vm")
	if err != nil || sb.Status != models.SandboxStatusStopped || sb.StatusReason != statusReasonMovedIn ||
		!strings.Contains(sb.LastError, "a nonce for the release") {
		t.Fatalf("the row after the failed start: %+v %v", sb, err)
	}
	if dstRT.imported == nil || dstRT.dropped != 0 {
		t.Fatalf("the imported disk: %d bytes, %d drops", len(dstRT.imported), dstRT.dropped)
	}

	if err := dst.Reconcile(ctx); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if _, err := dst.store.Get(ctx, "sb-vm"); err != nil {
		t.Fatalf("reconcile removed the row: %v", err)
	}
	if slices.Contains(dstRT.destroyedIDs, "sb-vm") || len(rec.deletes) != 0 {
		t.Fatalf("reconcile destroyed %v, placement deletes %v", dstRT.destroyedIDs, rec.deletes)
	}
	if !awaitingMovedStart(sb) {
		t.Fatal("the move-in check would not look at it again")
	}

	dstRT.startErr = nil
	if err := dst.checkMovedInOnce(ctx, &moveInCheck{id: "sb-vm"}); err != nil {
		t.Fatalf("the move-in check's start: %v", err)
	}
	if sb, _ := dst.store.Get(ctx, "sb-vm"); sb.Status != models.SandboxStatusStarted || sb.LastError != "" {
		t.Fatalf("after the next start: %s, last error %q", sb.Status, sb.LastError)
	}
}

// A failed start leaves a Firecracker sandbox stopped, so reconcile keeps
// it and a later start can run, moved here or not. Every other case is as
// before: a Docker sandbox's failed start is an error (its container is
// still listed), and a Firecracker row in error that no move made (a
// create that failed) is still reaped.
func TestFailedStartKeepsAFirecrackerSandbox(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		row  models.Sandbox
		// start: StartSandbox runs, and fails, before the reconcile.
		start bool
		// status the row has after the failed start, if start.
		status models.SandboxStatus
		// kept: reconcile keeps the row, its disk and its placement.
		kept bool
	}{
		{name: "a stopped Firecracker sandbox", start: true, status: models.SandboxStatusStopped, kept: true,
			row: models.Sandbox{Runtime: models.RuntimeFirecracker, Status: models.SandboxStatusStopped}},
		{name: "a stopped Nitro sandbox", start: true, status: models.SandboxStatusStopped, kept: true,
			row: models.Sandbox{Runtime: models.RuntimeFirecrackerNitro, Status: models.SandboxStatusStopped}},
		{name: "a Docker sandbox", start: true, status: models.SandboxStatusError, kept: true,
			row: models.Sandbox{Runtime: models.RuntimeDocker, Status: models.SandboxStatusStopped}},
		{name: "a moved-in import an older build left in error", kept: true,
			row: models.Sandbox{Runtime: models.RuntimeFirecracker, Status: models.SandboxStatusError, StatusReason: statusReasonMovedIn}},
		{name: "an import whose start was given up on, in error", kept: true,
			row: models.Sandbox{Runtime: models.RuntimeFirecracker, Status: models.SandboxStatusError, StatusReason: statusReasonMoveStartFailed}},
		{name: "a Firecracker create that failed",
			row: models.Sandbox{Runtime: models.RuntimeFirecracker, Status: models.SandboxStatusError}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, rt, c := moveWorker(t, "worker-a", nil)
			rec := recordDeletes(svc, c, "worker-a")
			svc.cfg.EnableCluster = true
			svc.admitter = capacity.New(capacity.HostInfo{CPUCores: 8, MemoryTotalMB: 16384,
				SupportedRuntimes: []string{models.RuntimeDocker, models.RuntimeFirecracker, models.RuntimeFirecrackerNitro}},
				capacity.Limits{CPUReservationRatio: 1, MemoryReservationRatio: 1}, nil)
			row := tc.row
			row.ID, row.Name, row.Image, row.AuditIncarnationID = "sb-1", "sb-1", "alpine", "inc-1"
			if err := svc.store.Create(ctx, &row); err != nil {
				t.Fatal(err)
			}
			if tc.start {
				rt.startErr = errors.New("the VM did not boot")
				// The Docker case: the same fake stands for the Docker driver,
				// which still lists the container that did not start.
				if row.Runtime == models.RuntimeDocker {
					svc.docker = rt.fakeCapacityRuntime
					rt.managed = map[string]*models.SandboxRuntimeState{"sb-1": {SandboxID: "sb-1", Status: models.SandboxStatusStopped}}
				}
				_, startErr := svc.StartSandbox(ctx, "sb-1")
				if startErr == nil {
					t.Fatal("the failing start answered nil")
				}
				sb, err := svc.store.Get(ctx, "sb-1")
				if err != nil || sb.Status != tc.status || sb.LastError != "the VM did not boot" {
					t.Fatalf("after the failed start (%v): status %s, last error %q, %v", startErr, sb.Status, sb.LastError, err)
				}
			}
			if err := svc.Reconcile(ctx); err != nil {
				t.Fatalf("reconcile: %v", err)
			}
			_, err := svc.store.Get(ctx, "sb-1")
			kept := err == nil && !slices.Contains(rt.destroyedIDs, "sb-1") && len(rec.deletes) == 0
			if kept != tc.kept {
				t.Fatalf("kept %v, want %v: row err %v, destroyed %v, placement deletes %v", kept, tc.kept, err, rt.destroyedIDs, rec.deletes)
			}
			if !tc.kept && !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("the reaped row: %v", err)
			}
			if tc.kept && tc.start && row.Runtime != models.RuntimeDocker {
				rt.startErr = nil
				if sb, err := svc.StartSandbox(ctx, "sb-1"); err != nil || sb.Status != models.SandboxStatusStarted {
					t.Fatalf("a later start: %+v %v", sb, err)
				}
				// A good start clears the error the failed one left: stopped
				// with last_error is how a failed start shows.
				if sb, err := svc.store.Get(ctx, "sb-1"); err != nil || sb.LastError != "" {
					t.Fatalf("the error after a good start: %q %v", sb.LastError, err)
				}
			}
		})
	}
}

// A move-in check whose start keeps failing gives up once the move's time
// is up, as it first read it. Each failed start moves the row's update
// time, and the check used to read its deadline from that time again at
// every step, so it never gave up: it tried a start every retry, for as
// long as the agent ran.
func TestMoveInCheckGivesUpOnAStartThatKeepsFailing(t *testing.T) {
	ctx := context.Background()
	// The check the import arms waits an hour, so only the one below runs.
	dst, dstRT, dstC := importedFirecracker(t, moveTimings{resumeRetry: time.Hour})
	rec := recordDeletes(dst, dstC, "worker-b") // the swap
	dstRT.startErr = errors.New("measured guest: a nonce for the release: refused")
	dst.moveTimings = moveTimings{inFenceTTL: 400 * time.Millisecond, resumeRetry: 10 * time.Millisecond}
	t0 := time.Now()
	dst.armMovedInCheck(ctx, "sb-vm", 0)

	var sb *models.Sandbox
	for {
		got, err := dst.store.Get(ctx, "sb-vm")
		if err != nil {
			t.Fatal(err)
		}
		if got.StatusReason == statusReasonMoveStartFailed {
			sb = got
			break
		}
		if time.Since(t0) > 5*time.Second {
			t.Fatalf("not given up after %s (the move's time is 400ms): status %s, reason %q", time.Since(t0), got.Status, got.StatusReason)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if sb.Status != models.SandboxStatusStopped || dstRT.imported == nil || len(rec.deletes) != 0 {
		t.Fatalf("the sandbox left behind: status %s, %d bytes staged, placement deletes %v", sb.Status, len(dstRT.imported), rec.deletes)
	}
}

// The periodic ownership replay settles a Firecracker row with no VM whose
// placement is deleted: here, the cluster deleted the sandbox, so the row
// and its disk go. The replay used to look only at stopped rows among those
// with no VM, so a move's import an older build left in error, which
// reconcile keeps, was never settled: its row and its disk stayed for good.
// A Firecracker row in error that no move made (a create that failed) is
// still reconcile's to reap, not the replay's.
func TestReplaySettlesAKeptFirecrackerRowWithNoPlacement(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		status  models.SandboxStatus
		reason  string
		settled bool
	}{
		{name: "a stopped sandbox", status: models.SandboxStatusStopped, settled: true},
		{name: "an import whose start was given up on, in error", status: models.SandboxStatusError,
			reason: statusReasonMoveStartFailed, settled: true},
		{name: "a moved-in import in error", status: models.SandboxStatusError,
			reason: statusReasonMovedIn, settled: true},
		{name: "a create that failed", status: models.SandboxStatusError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := &recordingRuntime{}
			svc, st, _ := newServiceRuntimeHarness(t, rt)
			svc.firecracker = rt
			svc.cfg.EnableCluster = true
			svc.cfg.AuditDeletedGrace = time.Hour
			// No placement, and the post-delete record of this lifetime.
			svc.AttachCluster(newDeletedLifecycleCluster(map[string]string{"sb-vm": "inc-1"}))
			now := time.Now().UTC()
			if err := st.Create(ctx, &models.Sandbox{
				ID: "sb-vm", Name: "sb-vm", Image: "alpine", Runtime: models.RuntimeFirecracker,
				Status: tc.status, StatusReason: tc.reason, LastError: "the VM did not boot",
				AuditIncarnationID: "inc-1", CreatedAt: now, UpdatedAt: now, LastActiveAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			rows, err := st.List(ctx)
			if err != nil {
				t.Fatal(err)
			}
			// The runtime lists no VM for it, as for every Firecracker
			// sandbox that is not running.
			svc.reconcileLocalClusterOwnership(ctx, rows, map[string]*models.SandboxRuntimeState{})

			_, err = st.Get(ctx, "sb-vm")
			settled := errors.Is(err, store.ErrNotFound) && slices.Contains(rt.destroyIDs, "sb-vm")
			if settled != tc.settled {
				t.Fatalf("settled %v, want %v: row err %v, destroyed %v", settled, tc.settled, err, rt.destroyIDs)
			}
			if !tc.settled && (err != nil || len(rt.destroyIDs) != 0) {
				t.Fatalf("the replay touched a row that is reconcile's: row err %v, destroyed %v", err, rt.destroyIDs)
			}
		})
	}
}

// The status a failed start leaves, by runtime and by the status the start
// began from: stopped where a stopped sandbox outlives a restart only by
// its row (Firecracker, WASM, isolate), error as before everywhere else,
// and error for a row that was already in error with no move behind it.
func TestFailedStartStatus(t *testing.T) {
	s := &Service{}
	for _, tc := range []struct {
		runtime string
		status  models.SandboxStatus
		reason  string
		want    models.SandboxStatus
	}{
		{models.RuntimeFirecracker, models.SandboxStatusStopped, "", models.SandboxStatusStopped},
		{models.RuntimeFirecrackerNitro, models.SandboxStatusError, statusReasonMovedIn, models.SandboxStatusStopped},
		{models.RuntimeFirecracker, models.SandboxStatusError, "", models.SandboxStatusError},
		{models.RuntimeWasm, models.SandboxStatusStopped, "", models.SandboxStatusStopped},
		{models.RuntimeWasm, models.SandboxStatusPassivated, "", models.SandboxStatusStopped},
		{models.RuntimeWasm, models.SandboxStatusError, "", models.SandboxStatusError},
		{models.RuntimeDocker, models.SandboxStatusStopped, "", models.SandboxStatusError},
		{models.RuntimeIsolate, models.SandboxStatusStopped, "", models.SandboxStatusStopped},
		{models.RuntimeIsolate, models.SandboxStatusError, "", models.SandboxStatusError},
	} {
		sb := &models.Sandbox{Runtime: tc.runtime, Status: tc.status, StatusReason: tc.reason}
		if got := s.failedStartStatus(sb); got != tc.want {
			t.Errorf("%s %s %q: %s, want %s", tc.runtime, tc.status, tc.reason, got, tc.want)
		}
	}
}

// wasmStartHost is a WASM driver that builds a sandbox from its row to
// start it (wasmruntime.StartHost), as the real one does for a sandbox it
// does not hold: after a restart, or when a start failed before the driver
// took the sandbox in. Like the real one then, it lists nothing.
type wasmStartHost struct {
	*fakeCapacityRuntime
	startErr error
}

var _ wasmruntime.StartHost = (*wasmStartHost)(nil)

func (w *wasmStartHost) StartSandbox(_ context.Context, sb *models.Sandbox, _ []mounts.ContainerBind) (*models.SandboxRuntimeState, error) {
	if w.startErr != nil {
		return nil, w.startErr
	}
	return &models.SandboxRuntimeState{SandboxID: sb.ID, ContainerID: sb.ID, Status: models.SandboxStatusStarted}, nil
}

// A WASM sandbox whose start fails is kept: it stays stopped with the
// error, and reconcile keeps its row, its durable state (wasm_state_kv) and
// its placement, and does not destroy it in the driver; a later start
// starts it. A WASM row in error that no start made (a create that failed)
// is still reaped, its state with it.
func TestFailedStartKeepsAWasmSandbox(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		status models.SandboxStatus
		// start: StartSandbox runs, and fails, before the reconcile.
		start bool
		// kept: reconcile keeps the row, its state and its placement.
		kept bool
	}{
		{name: "a stopped WASM sandbox", status: models.SandboxStatusStopped, start: true, kept: true},
		{name: "a WASM create that failed", status: models.SandboxStatusError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, _, c := moveWorker(t, "worker-a", nil)
			rec := recordDeletes(svc, c, "worker-a")
			svc.cfg.EnableCluster = true
			svc.cfg.EnableWasm = true
			rt := &wasmStartHost{fakeCapacityRuntime: &fakeCapacityRuntime{}}
			svc.wasm = rt
			svc.admitter = capacity.New(capacity.HostInfo{CPUCores: 8, MemoryTotalMB: 16384, SupportedRuntimes: []string{models.RuntimeWasm}},
				capacity.Limits{CPUReservationRatio: 1, MemoryReservationRatio: 1}, nil)
			if err := svc.store.Create(ctx, &models.Sandbox{ID: "sb-w", Name: "sb-w", Image: "mod.wasm", ModuleRef: "mod.wasm",
				Runtime: models.RuntimeWasm, Status: tc.status, AuditIncarnationID: "inc-1", CPU: 1, MemoryMB: 128, DiskGB: 1}); err != nil {
				t.Fatal(err)
			}
			if err := svc.store.PutWasmStateKV(ctx, "sb-w", "counter", []byte("41")); err != nil {
				t.Fatal(err)
			}
			if tc.start {
				rt.startErr = errors.New("module not resolvable: registry unreachable")
				if _, err := svc.StartSandbox(ctx, "sb-w"); err == nil {
					t.Fatal("the failing start answered nil")
				}
				sb, err := svc.store.Get(ctx, "sb-w")
				if err != nil || sb.Status != models.SandboxStatusStopped || !strings.Contains(sb.LastError, "registry unreachable") {
					t.Fatalf("after the failed start: status %s, last error %q, %v", sb.Status, sb.LastError, err)
				}
			}
			if err := svc.Reconcile(ctx); err != nil {
				t.Fatalf("reconcile: %v", err)
			}
			_, rowErr := svc.store.Get(ctx, "sb-w")
			_, kv, err := svc.store.GetWasmStateKV(ctx, "sb-w", "counter")
			if err != nil {
				t.Fatal(err)
			}
			kept := rowErr == nil && kv && len(rt.destroyedIDs) == 0 && len(rec.deletes) == 0
			if kept != tc.kept {
				t.Fatalf("kept %v, want %v: row %v, state kept %v, destroyed %v, placement deletes %v", kept, tc.kept, rowErr, kv, rt.destroyedIDs, rec.deletes)
			}
			if !tc.kept {
				return
			}
			rt.startErr = nil
			if sb, err := svc.StartSandbox(ctx, "sb-w"); err != nil || sb.Status != models.SandboxStatusStarted {
				t.Fatalf("a later start: %+v %v", sb, err)
			}
			if got, ok, err := svc.store.GetWasmStateKV(ctx, "sb-w", "counter"); err != nil || !ok || string(got) != "41" {
				t.Fatalf("its state after the start: %q %v %v", got, ok, err)
			}
			if sb, err := svc.store.Get(ctx, "sb-w"); err != nil || sb.LastError != "" {
				t.Fatalf("the error after a good start: %q %v", sb.LastError, err)
			}
		})
	}
}
