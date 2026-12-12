package service

import (
	"context"
	"database/sql"
	"errors"
	"expvar"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/runtime"
	storepkg "github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/caddy"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// flushRuntime is the Firecracker driver as the pre-step sees it: the
// recording runtime, plus the kept stop of each sandbox. A Stop makes a
// new stop, which flushed unless the guest cannot sync.
type flushRuntime struct {
	*recordingRuntime

	mu         sync.Mutex
	stops      map[string]flushStop
	cannotSync map[string]bool
	readErr    map[string]error
	tick       time.Time
	// onStart runs at each Start, before it answers; a test blocks in it
	// or moves the run's clock. onStop runs at each Stop, before it acts.
	onStart func(id string)
	onStop  func(id string)
	// stopFails is how many of the next Stops fail.
	stopFails int
	// up: the VMs a Start began and no Stop ended, as Inspect answers.
	// Inspect answers as the Firecracker driver does: started for one that
	// runs, nil for one it does not have; inspectNotFound answers that
	// with ErrInstanceNotFound instead, inspectErr fails it, and
	// inspectHides answers nil for one that runs.
	up              map[string]bool
	inspectNotFound bool
	inspectErr      error
	inspectHides    bool
}

type flushStop struct {
	unflushed bool
	at        time.Time
}

func newFlushRuntime() *flushRuntime {
	return &flushRuntime{
		recordingRuntime: &recordingRuntime{},
		stops:            map[string]flushStop{},
		cannotSync:       map[string]bool{},
		readErr:          map[string]error{},
		tick:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		up:               map[string]bool{},
	}
}

// keep records id's kept stop as made n minutes into the test.
func (f *flushRuntime) keep(id string, unflushed bool, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stops[id] = flushStop{unflushed: unflushed, at: f.tick.Add(time.Duration(n) * time.Minute)}
}

func (f *flushRuntime) StopUnflushed(id string) (bool, time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.readErr[id]; err != nil {
		return false, time.Time{}, err
	}
	s, ok := f.stops[id]
	return ok && s.unflushed, s.at, nil
}

func (f *flushRuntime) Start(ctx context.Context, ref string) (*models.SandboxRuntimeState, error) {
	f.mu.Lock()
	hook := f.onStart
	f.mu.Unlock()
	if hook != nil {
		hook(ref)
	}
	st, err := f.recordingRuntime.Start(ctx, ref)
	if err == nil {
		f.mu.Lock()
		f.up[ref] = true
		f.mu.Unlock()
	}
	return st, err
}

func (f *flushRuntime) Inspect(_ context.Context, ref string) (*models.SandboxRuntimeState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.inspectErr != nil:
		return nil, f.inspectErr
	case f.up[ref] && !f.inspectHides:
		return &models.SandboxRuntimeState{SandboxID: ref, Status: models.SandboxStatusStarted}, nil
	case f.inspectNotFound:
		return nil, fmt.Errorf("vm %s: %w", ref, runtime.ErrInstanceNotFound)
	}
	return nil, nil
}

// running reports whether ref's VM runs, by the fake's own account.
func (f *flushRuntime) running(ref string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.up[ref]
}

func (f *flushRuntime) Stop(ctx context.Context, ref string) error {
	f.mu.Lock()
	hook := f.onStop
	f.mu.Unlock()
	if hook != nil {
		hook(ref)
	}
	f.mu.Lock()
	if f.stopFails > 0 {
		f.stopFails--
		f.mu.Unlock()
		return errors.New("pause failed")
	}
	f.mu.Unlock()
	if err := f.recordingRuntime.Stop(ctx, ref); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tick = f.tick.Add(time.Hour)
	f.stops[ref] = flushStop{unflushed: f.cannotSync[ref], at: f.tick}
	delete(f.up, ref)
	return nil
}

func (f *flushRuntime) started() []string {
	f.recordingRuntime.mu.Lock()
	defer f.recordingRuntime.mu.Unlock()
	return append([]string(nil), f.startRefs...)
}

// newFlushHarness is a node with a Firecracker driver the pre-step can
// read, and no host admission (the start would need a real host budget).
func newFlushHarness(t *testing.T) (*Service, *storepkg.Store, *flushRuntime) {
	t.Helper()
	return newFlushHarnessAt(t, filepath.Join(t.TempDir(), "state.db"))
}

// newFlushHarnessAt is newFlushHarness on a store at dbPath, for a test
// that reaches the database underneath it.
func newFlushHarnessAt(t *testing.T, dbPath string) (*Service, *storepkg.Store, *flushRuntime) {
	t.Helper()
	svc, st, _ := newServiceRuntimeHarnessAtPath(t, dbPath, &recordingRuntime{})
	svc.cfg.EnableFirecracker = true
	svc.admitter = nil
	fire := newFlushRuntime()
	svc.SetFirecrackerRuntime(fire)
	t.Cleanup(func() { svc.StopUpgradePrepare(context.Background()) })
	return svc, st, fire
}

var flushOldActive = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// stoppedForFlush is a stopped KVM sandbox as a stop left it: a reason, an
// exit code, an older error, and activity long ago.
func stoppedForFlush(id string) *models.Sandbox {
	sb := firecrackerSandboxForTest(id)
	sb.Status = models.SandboxStatusStopped
	sb.ContainerID, sb.ContainerIP = "", ""
	sb.StatusReason = models.StatusReasonIdle
	code := 137
	sb.ExitCode = &code
	sb.LastError = "an earlier start failed"
	sb.LastActiveAt = flushOldActive
	return sb
}

func createFlushRow(t *testing.T, st *storepkg.Store, sb *models.Sandbox) {
	t.Helper()
	if err := st.Create(context.Background(), sb); err != nil {
		t.Fatalf("Create %s: %v", sb.ID, err)
	}
}

func startPrepare(t *testing.T, svc *Service, req upgradewire.UpgradePrepareRequest) (upgradewire.UpgradePrepareStatus, bool) {
	t.Helper()
	st, started, err := svc.StartUpgradePrepare(context.Background(), req)
	if err != nil {
		t.Fatalf("StartUpgradePrepare: %v", err)
	}
	return st, started
}

// waitPrepare waits for the latest run to end.
func waitPrepare(t *testing.T, svc *Service) upgradewire.UpgradePrepareStatus {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		st, ok := svc.UpgradePrepareStatus()
		if ok && st.State == upgradewire.PrepareDone {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("the run did not end: %+v", st)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// waitCurrent waits until the run has id in hand.
func waitCurrent(t *testing.T, svc *Service, id string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		if st, _ := svc.UpgradePrepareStatus(); st.Current == id {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the run never took %s", id)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// exitText is an exit code for a failure message.
func exitText(code *int) string {
	if code == nil {
		return "none"
	}
	return strconv.Itoa(*code)
}

func expvarInt(m *expvar.Map, key string) int64 {
	if v, ok := m.Get(key).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

// Which sandboxes it picks: this node's stopped KVM sandboxes whose kept
// stop did not flush, by the manifest. A stop that flushed, a running
// sandbox, a sandbox with no stop, a stop that cannot be read and a
// container sandbox are left alone. Each one picked is started and stopped
// once; the new stop flushed it, or did not, for a guest that cannot sync.
func TestUpgradePrepareFlushesOnlyUnflushedStops(t *testing.T) {
	svc, st, fire := newFlushHarness(t)
	for _, id := range []string{"sb-old", "sb-cannot-sync", "sb-flushed", "sb-no-stop", "sb-unreadable"} {
		createFlushRow(t, st, stoppedForFlush(id))
	}
	running := firecrackerSandboxForTest("sb-running")
	createFlushRow(t, st, running)
	docker := stoppedForFlush("sb-docker")
	docker.Runtime, docker.TemplateID, docker.OverlaySizeGB = models.RuntimeDocker, "", 0
	createFlushRow(t, st, docker)
	fire.keep("sb-old", true, 2)
	fire.keep("sb-cannot-sync", true, 1)
	fire.keep("sb-flushed", false, 3)
	fire.keep("sb-running", true, 4)
	fire.keep("sb-docker", true, 5)
	fire.readErr["sb-unreadable"] = errors.New("bad manifest")
	fire.cannotSync["sb-cannot-sync"] = true

	startsBefore := expvarInt(sandboxStartsTotal, startKindUpgradeFlush)
	first, started := startPrepare(t, svc, upgradewire.UpgradePrepareRequest{Op: "op-1"})
	if !started || first.Op != "op-1" || first.Budget != upgradewire.DefaultUpgradePrepareBudget.String() {
		t.Fatalf("first answer = %+v started=%v", first, started)
	}
	got := waitPrepare(t, svc)
	if got.Found != 2 || got.Flushed != 1 || got.Unflushed != 1 || got.Skipped != 0 || got.Failed != 0 || got.Left != 0 {
		t.Fatalf("run = %+v", got)
	}
	if got.FinishedAt == nil || got.Current != "" || got.BudgetEnded {
		t.Fatalf("run end = %+v", got)
	}
	// Oldest stop first, one each.
	if refs := fire.started(); len(refs) != 2 || refs[0] != "sb-cannot-sync" || refs[1] != "sb-old" {
		t.Fatalf("started %v, want the two unflushed stops, oldest first", refs)
	}
	if d := expvarInt(sandboxStartsTotal, startKindUpgradeFlush) - startsBefore; d != 2 {
		t.Fatalf("aerolvm_sandbox_starts_total{upgrade_flush} moved by %d, want 2", d)
	}
	for _, id := range []string{"sb-old", "sb-cannot-sync"} {
		row, err := st.Get(context.Background(), id)
		if err != nil || row.Status != models.SandboxStatusStopped {
			t.Fatalf("%s after the run = %+v %v", id, row, err)
		}
	}
}

// Not the tenant's work: the row comes back as its stop left it (reason,
// exit code, last error, LastActiveAt, wake setting), and a team over its
// quota is flushed all the same, where its own start is refused.
func TestUpgradePrepareKeepsTheRow(t *testing.T) {
	svc, st, fire := newFlushHarness(t)
	ctx := context.Background()
	sb := stoppedForFlush("sb-team")
	sb.OwnerRef = "team:risk"
	createFlushRow(t, st, sb)
	other := firecrackerSandboxForTest("sb-team-2")
	other.OwnerRef = "team:risk"
	createFlushRow(t, st, other)
	if _, err := svc.PutTeamQuota(ctx, "risk", models.TeamQuotaRequest{MaxSandboxes: 1}); err != nil {
		t.Fatalf("PutTeamQuota: %v", err)
	}
	// The control: the team's own start is refused, over its quota.
	if _, err := svc.StartSandbox(ctx, sb.ID); !errors.Is(err, models.ErrTeamQuotaExceeded) {
		t.Fatalf("the team's own start = %v, want ErrTeamQuotaExceeded", err)
	}
	fire.keep(sb.ID, true, 1)

	startPrepare(t, svc, upgradewire.UpgradePrepareRequest{})
	if got := waitPrepare(t, svc); got.Flushed != 1 {
		t.Fatalf("run = %+v", got)
	}
	row, err := st.Get(ctx, sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if row.Status != models.SandboxStatusStopped || row.StatusReason != models.StatusReasonIdle ||
		row.ExitCode == nil || *row.ExitCode != 137 || row.LastError != "an earlier start failed" {
		t.Fatalf("row = status %s reason %q exit %s error %q, want the stop it had", row.Status, row.StatusReason, exitText(row.ExitCode), row.LastError)
	}
	if !row.LastActiveAt.Equal(flushOldActive) {
		t.Fatalf("LastActiveAt = %s, want it kept at %s", row.LastActiveAt, flushOldActive)
	}
	if row.WakeArmed || row.ContainerIP != "" {
		t.Fatalf("row = wake %v ip %q", row.WakeArmed, row.ContainerIP)
	}
}

// A serverless sandbox armed for wake is armed again: the pre-step's stop
// is a lifecycle stop for it, which puts its wake back.
func TestUpgradePrepareKeepsTheWakeSetting(t *testing.T) {
	svc, st, fire := newFlushHarness(t)
	svc.cfg.EnableServerless = true
	ctx := context.Background()
	armed := stoppedForFlush("sb-armed")
	armed.AllowPublicTraffic = boolPtr(true)
	armed.Lifecycle.Serverless = true
	armed.WakeArmed = true
	createFlushRow(t, st, armed)
	plain := stoppedForFlush("sb-plain")
	plain.AllowPublicTraffic = boolPtr(true)
	plain.Lifecycle.Serverless = true
	createFlushRow(t, st, plain)
	fire.keep(armed.ID, true, 1)
	fire.keep(plain.ID, true, 2)

	startPrepare(t, svc, upgradewire.UpgradePrepareRequest{})
	if got := waitPrepare(t, svc); got.Flushed != 2 {
		t.Fatalf("run = %+v", got)
	}
	for id, want := range map[string]bool{armed.ID: true, plain.ID: false} {
		row, err := st.Get(ctx, id)
		if err != nil || row.WakeArmed != want {
			t.Fatalf("%s wake_armed = %v (%v), want %v", id, row.WakeArmed, err, want)
		}
	}
}

// One at a time, under the lock: a sandbox its user started while the run
// waited for its lock is skipped, and so is one whose own stop since
// flushed it.
func TestUpgradePrepareSkipsWhatChangedUnderTheLock(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, st *storepkg.Store, fire *flushRuntime, id string)
	}{
		{"started by its user", func(t *testing.T, st *storepkg.Store, _ *flushRuntime, id string) {
			if err := st.UpdateStatus(context.Background(), id, models.SandboxStatusStarted, ""); err != nil {
				t.Fatal(err)
			}
		}},
		{"stopped again with a flush", func(_ *testing.T, _ *storepkg.Store, fire *flushRuntime, id string) {
			fire.keep(id, false, 9)
		}},
		{"deleted", func(t *testing.T, st *storepkg.Store, _ *flushRuntime, id string) {
			if err := st.Delete(context.Background(), id); err != nil {
				t.Fatal(err)
			}
		}},
		{"suspended by the fleet", func(t *testing.T, st *storepkg.Store, _ *flushRuntime, id string) {
			if err := st.SetFleetSuspended(context.Background(), id, true); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, st, fire := newFlushHarness(t)
			id := "sb-busy"
			createFlushRow(t, st, stoppedForFlush(id))
			fire.keep(id, true, 1)
			unlock, err := svc.lifecycleLocks.lockCtx(context.Background(), id)
			if err != nil {
				t.Fatal(err)
			}
			startPrepare(t, svc, upgradewire.UpgradePrepareRequest{})
			waitCurrent(t, svc, id)
			tc.change(t, st, fire, id)
			unlock()
			got := waitPrepare(t, svc)
			if got.Found != 1 || got.Skipped != 1 || got.Flushed != 0 {
				t.Fatalf("run = %+v", got)
			}
			if refs := fire.started(); len(refs) != 0 {
				t.Fatalf("started %v", refs)
			}
		})
	}
}

// A start would change more than the disks of these: each is counted as
// skipped and never started.
func TestUpgradePrepareRefusals(t *testing.T) {
	svc, st, fire := newFlushHarness(t)
	ctx := context.Background()
	now := time.Now().UTC()
	// Each row is made as its own path leaves it in the store.
	rows := map[string]func(t *testing.T, id string){
		"sb-fenced": func(_ *testing.T, id string) {
			createFlushRow(t, st, stoppedForFlush(id))
			svc.FenceOwnershipForTest(id)
		},
		"sb-move-released": func(t *testing.T, id string) {
			sb := stoppedForFlush(id)
			sb.StatusReason, sb.UpdatedAt = statusReasonMoveReleasedStopped, now
			createFlushRow(t, st, sb)
		},
		"sb-moved-in": func(t *testing.T, id string) {
			sb := stoppedForFlush(id)
			sb.StatusReason = statusReasonMovedIn
			createFlushRow(t, st, sb)
		},
		"sb-restart": func(t *testing.T, id string) {
			sb := stoppedForFlush(id)
			sb.StatusReason = models.StatusReasonCrashed
			sb.Lifecycle.RestartOnFailure = true
			createFlushRow(t, st, sb)
			if err := st.ScheduleRestart(ctx, id, 1, now.Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
		},
		"sb-suspended": func(t *testing.T, id string) {
			createFlushRow(t, st, stoppedForFlush(id))
			if err := st.SetFleetSuspended(ctx, id, true); err != nil {
				t.Fatal(err)
			}
		},
		"sb-exited": func(t *testing.T, id string) {
			sb := firecrackerSandboxForTest(id)
			createFlushRow(t, st, sb)
			row, err := st.Get(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := st.RecordProgramExit(ctx, id, row.RunGeneration, now, 0); err != nil || !ok {
				t.Fatalf("RecordProgramExit = %v %v", ok, err)
			}
			if err := st.UpdateStatus(ctx, id, models.SandboxStatusStopped, ""); err != nil {
				t.Fatal(err)
			}
		},
	}
	n := 0
	for id, build := range rows {
		build(t, id)
		n++
		fire.keep(id, true, n)
		row, err := st.Get(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if why := svc.upgradeFlushRefusal(row); why == "" {
			t.Fatalf("%s as the store keeps it: no refusal", id)
		}
	}
	startPrepare(t, svc, upgradewire.UpgradePrepareRequest{})
	got := waitPrepare(t, svc)
	if got.Found != len(rows) || got.Skipped != len(rows) {
		t.Fatalf("run = %+v", got)
	}
	if refs := fire.started(); len(refs) != 0 {
		t.Fatalf("started %v", refs)
	}
}

// The refusal rules one by one, on rows as the store gives them.
func TestUpgradeFlushRefusal(t *testing.T) {
	svc, _, _ := newFlushHarness(t)
	now := time.Now().UTC()
	at := now.Add(time.Hour)
	svc.FenceOwnershipForTest("sb-fenced")
	for _, tc := range []struct {
		name string
		set  func(sb *models.Sandbox)
		want string
	}{
		{"may start", func(*models.Sandbox) {}, ""},
		{"running", func(sb *models.Sandbox) { sb.Status = models.SandboxStatusStarted }, "not stopped"},
		{"fenced", func(sb *models.Sandbox) { sb.ID = "sb-fenced" }, "ownership fenced"},
		{"released for a move", func(sb *models.Sandbox) {
			sb.StatusReason, sb.UpdatedAt = statusReasonMoveReleased, now
		}, "held by a move"},
		{"moved in", func(sb *models.Sandbox) { sb.StatusReason = statusReasonMovedIn }, "held by a move"},
		{"stopped by a format conversion", func(sb *models.Sandbox) {
			sb.StatusReason = models.StatusReasonFormatConversion
		}, "a snapshot format conversion is part way"},
		{"its stop state saved by a format conversion", func(sb *models.Sandbox) {
			sb.ConversionRestore = &models.ConversionRestore{Reason: models.StatusReasonIdle}
		}, "a snapshot format conversion is part way"},
		{"restart pending", func(sb *models.Sandbox) {
			sb.StatusReason, sb.RestartAt = models.StatusReasonCrashed, &at
			sb.Lifecycle.RestartOnFailure = true
		}, "waiting for its restart on failure"},
		{"fleet suspended", func(sb *models.Sandbox) { sb.FleetSuspended = true }, "suspended by the fleet"},
		{"program exited", func(sb *models.Sandbox) { sb.ProgramExitedAt = &now }, "its program exited"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sb := stoppedForFlush("sb-x")
			tc.set(sb)
			if got := svc.upgradeFlushRefusal(sb); got != tc.want {
				t.Fatalf("refusal = %q, want %q", got, tc.want)
			}
		})
	}
	// A confidential node refuses its sandboxes' starts and stops.
	conf := &confidentialFlushRuntime{flushRuntime: newFlushRuntime()}
	svc.SetFirecrackerRuntime(conf)
	if got := svc.upgradeFlushRefusal(stoppedForFlush("sb-c")); got != "confidential" {
		t.Fatalf("confidential refusal = %q", got)
	}
}

type confidentialFlushRuntime struct{ *flushRuntime }

func (confidentialFlushRuntime) Confidential() bool { return true }

// The budget stops the run before its next sandbox, never inside one: the
// sandbox in hand is stopped again, and the rest are left to D13.
func TestUpgradePrepareBudgetStopsCleanly(t *testing.T) {
	svc, st, fire := newFlushHarness(t)
	var clockMu sync.Mutex
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	svc.upgradePrep.clock = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	for i, id := range []string{"sb-a", "sb-b", "sb-c"} {
		createFlushRow(t, st, stoppedForFlush(id))
		fire.keep(id, true, i)
	}
	// The first start uses up the budget.
	fire.onStart = func(string) {
		clockMu.Lock()
		now = now.Add(time.Hour)
		clockMu.Unlock()
	}
	startPrepare(t, svc, upgradewire.UpgradePrepareRequest{Budget: "30s"})
	got := waitPrepare(t, svc)
	if got.Found != 3 || got.Flushed != 1 || got.Left != 2 || !got.BudgetEnded || got.Budget != "30s" {
		t.Fatalf("run = %+v", got)
	}
	if names := got.LeftSandboxes; len(names) != 2 || names[0] != "sb-b" || names[1] != "sb-c" {
		t.Fatalf("left named %v, want sb-b and sb-c", names)
	}
	if refs := fire.started(); len(refs) != 1 || refs[0] != "sb-a" {
		t.Fatalf("started %v, want only the first", refs)
	}
	row, err := st.Get(context.Background(), "sb-a")
	if err != nil || row.Status != models.SandboxStatusStopped {
		t.Fatalf("the sandbox in hand = %+v %v, want it stopped again", row, err)
	}
	// A run whose budget ends while it waits for a lock leaves that one.
	svc2, st2, fire2 := newFlushHarness(t)
	createFlushRow(t, st2, stoppedForFlush("sb-held"))
	createFlushRow(t, st2, stoppedForFlush("sb-next"))
	fire2.keep("sb-held", true, 1)
	fire2.keep("sb-next", true, 2)
	unlock, err := svc2.lifecycleLocks.lockCtx(context.Background(), "sb-held")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	startPrepare(t, svc2, upgradewire.UpgradePrepareRequest{Budget: "50ms"})
	got = waitPrepare(t, svc2)
	if got.Left != 2 || !got.BudgetEnded || len(fire2.started()) != 0 {
		t.Fatalf("run = %+v, started %v", got, fire2.started())
	}
	if names := got.LeftSandboxes; len(names) != 2 || names[0] != "sb-held" || names[1] != "sb-next" {
		t.Fatalf("left named %v, want the one whose lock it waited for, then the rest", names)
	}
}

// One run per node: a call while one runs gets its progress and starts
// nothing; a retried call with the op of the latest run gets that run; a
// second run finds nothing left to do.
func TestUpgradePrepareOneRunAndASecondDoesNothing(t *testing.T) {
	svc, st, fire := newFlushHarness(t)
	createFlushRow(t, st, stoppedForFlush("sb-1"))
	createFlushRow(t, st, stoppedForFlush("sb-stuck"))
	fire.keep("sb-1", true, 1)
	fire.keep("sb-stuck", true, 2)
	fire.cannotSync["sb-stuck"] = true
	release := make(chan struct{})
	var once sync.Once
	fire.onStart = func(string) { once.Do(func() { <-release }) }

	if _, ok := svc.UpgradePrepareStatus(); ok {
		t.Fatal("a status before any run")
	}
	if _, started := startPrepare(t, svc, upgradewire.UpgradePrepareRequest{Op: "op-a"}); !started {
		t.Fatal("the first call started nothing")
	}
	waitCurrent(t, svc, "sb-1")
	for _, req := range []upgradewire.UpgradePrepareRequest{{Op: "op-b", Budget: "1h"}, {Op: "op-a"}, {}} {
		st, started := startPrepare(t, svc, req)
		if started || st.Op != "op-a" || st.State != upgradewire.PrepareRunning || st.Current != "sb-1" {
			t.Fatalf("a call during the run (%+v) = %+v started=%v", req, st, started)
		}
	}
	close(release)
	first := waitPrepare(t, svc)
	if first.Flushed != 1 || first.Unflushed != 1 {
		t.Fatalf("first run = %+v", first)
	}
	// The same op again: the done run, nothing started.
	again, started := startPrepare(t, svc, upgradewire.UpgradePrepareRequest{Op: "op-a"})
	if started || again.State != upgradewire.PrepareDone || again.Flushed != 1 {
		t.Fatalf("retried op = %+v started=%v", again, started)
	}
	// A new op: a new run, which starts nothing.
	starts := len(fire.started())
	if _, started := startPrepare(t, svc, upgradewire.UpgradePrepareRequest{Op: "op-c"}); !started {
		t.Fatal("a new op started no run")
	}
	second := waitPrepare(t, svc)
	if second.Op != "op-c" || second.Found != 0 || second.AlreadyTried != 1 || len(fire.started()) != starts {
		t.Fatalf("second run = %+v, starts %d -> %d", second, starts, len(fire.started()))
	}
	// A new stop of the stuck one (its user started and stopped it) is a
	// new stop to try.
	fire.keep("sb-stuck", true, 99)
	startPrepare(t, svc, upgradewire.UpgradePrepareRequest{Op: "op-d"})
	if third := waitPrepare(t, svc); third.Found != 1 || third.Unflushed != 1 || third.AlreadyTried != 0 {
		t.Fatalf("third run = %+v", third)
	}
	// A run with no op is named for its start.
	startPrepare(t, svc, upgradewire.UpgradePrepareRequest{})
	if named := waitPrepare(t, svc); len(named.Op) < len("prepare-") || named.Op[:8] != "prepare-" {
		t.Fatalf("op = %q", named.Op)
	}
	if _, _, err := svc.StartUpgradePrepare(context.Background(), upgradewire.UpgradePrepareRequest{Budget: "soon"}); !errors.Is(err, upgradewire.ErrBadUpgradePrepareRequest) {
		t.Fatalf("bad budget = %v", err)
	}
}

// A start that fails leaves the sandbox stopped as it was, its last error
// included; a stop that fails is tried once more, and one that fails again
// is named as running. Neither ends the run.
func TestUpgradePrepareFailures(t *testing.T) {
	svc, st, fire := newFlushHarness(t)
	ctx := context.Background()
	for i, id := range []string{"sb-no-start", "sb-stop-twice", "sb-stop-once"} {
		createFlushRow(t, st, stoppedForFlush(id))
		fire.keep(id, true, i)
	}
	fire.onStart = func(id string) {
		fire.recordingRuntime.mu.Lock()
		defer fire.recordingRuntime.mu.Unlock()
		fire.recordingRuntime.startErr = nil
		if id == "sb-no-start" {
			fire.recordingRuntime.startErr = errors.New("no memory")
		}
		fire.mu.Lock()
		defer fire.mu.Unlock()
		switch id {
		case "sb-stop-twice":
			fire.stopFails = 2
		case "sb-stop-once":
			fire.stopFails = 1
		}
	}
	startPrepare(t, svc, upgradewire.UpgradePrepareRequest{})
	got := waitPrepare(t, svc)
	if got.Found != 3 || got.Failed != 2 || got.Flushed != 1 || len(got.Failures) != 2 {
		t.Fatalf("run = %+v", got)
	}
	byID := map[string]upgradewire.UpgradePrepareFailure{}
	for _, f := range got.Failures {
		byID[f.SandboxID] = f
	}
	if f := byID["sb-no-start"]; f.Running || f.Error == "" {
		t.Fatalf("failed start = %+v", f)
	}
	if f := byID["sb-stop-twice"]; !f.Running {
		t.Fatalf("failed stop = %+v, want it named running", f)
	}
	row, err := st.Get(ctx, "sb-no-start")
	if err != nil || row.Status != models.SandboxStatusStopped || row.LastError != "an earlier start failed" || row.StatusReason != models.StatusReasonIdle {
		t.Fatalf("after a failed start = %+v %v", row, err)
	}
	row, err = st.Get(ctx, "sb-stop-twice")
	if err != nil || row.Status != models.SandboxStatusStarted {
		t.Fatalf("after two failed stops = %+v %v", row, err)
	}
	// The failed start is not tried again by a second run, nor is the one
	// running (it is not stopped).
	startPrepare(t, svc, upgradewire.UpgradePrepareRequest{Op: "again"})
	if again := waitPrepare(t, svc); again.Found != 0 || again.AlreadyTried != 1 {
		t.Fatalf("second run = %+v", again)
	}
}

// The usage sweep bills a sandbox the pre-step holds as stopped, from a
// row read during the flush too; one its user started since is billed.
func TestUpgradeFlushOpensNoUsageWindow(t *testing.T) {
	r := &captureReporter{}
	s := newUsageService(r)
	end := time.Unix(1_700_000_000, 0).UTC()
	row := func(id string, status models.SandboxStatus, active time.Time) *models.Sandbox {
		return &models.Sandbox{ID: id, OwnerRef: "acme", Status: status, CPU: 1, MemoryMB: 512, DiskGB: 5,
			CreatedAt: end.Add(-time.Hour), LastActiveAt: active}
	}
	if s.upgradeFlushHidesUptime(row("sb-none", models.SandboxStatusStarted, end)) {
		t.Fatal("hidden with no mark")
	}
	for _, tc := range []struct {
		name     string
		ended    bool
		sb       *models.Sandbox
		billed   bool
		keepMark bool
	}{
		{"in the flush", false, row("sb-1", models.SandboxStatusStarted, end.Add(-time.Hour)), false, true},
		{"read during it, swept after", true, row("sb-2", models.SandboxStatusStarted, end.Add(-time.Hour)), false, true},
		{"read after it", true, row("sb-3", models.SandboxStatusStopped, end.Add(-time.Hour)), false, false},
		{"started by its user since", true, row("sb-4", models.SandboxStatusStarted, time.Now().Add(time.Hour)), true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s.hideUpgradeFlushUptime(tc.sb.ID)
			if tc.ended {
				s.endUpgradeFlushUptime(tc.sb.ID)
			}
			r.batches = nil
			s.emitReservedUsageAt(context.Background(), []*models.Sandbox{tc.sb}, end)
			_, billed := byKind(r.all())[usageKindUptime]
			if billed != tc.billed {
				t.Fatalf("uptime billed = %v, want %v", billed, tc.billed)
			}
			if _, disk := byKind(r.all())[usageKindDiskReserved]; !disk {
				t.Fatal("the disk is billed while stopped too")
			}
			s.upgradePrep.mu.Lock()
			_, kept := s.upgradePrep.hidden[tc.sb.ID]
			s.upgradePrep.mu.Unlock()
			if kept != tc.keepMark {
				t.Fatalf("mark kept = %v, want %v", kept, tc.keepMark)
			}
		})
	}
}

// End to end: the row the sweep reads during a real flush is billed as
// stopped.
func TestUpgradePrepareHidesTheFlushFromUsage(t *testing.T) {
	svc, st, fire := newFlushHarness(t)
	createFlushRow(t, st, stoppedForFlush("sb-billed"))
	fire.keep("sb-billed", true, 1)
	seen := make(chan bool, 1)
	fire.onStart = func(id string) {
		row, _ := st.Get(context.Background(), id)
		running := *row
		running.Status = models.SandboxStatusStarted
		seen <- svc.upgradeFlushHidesUptime(&running)
	}
	startPrepare(t, svc, upgradewire.UpgradePrepareRequest{})
	waitPrepare(t, svc)
	if !<-seen {
		t.Fatal("the sweep would bill the flush's run")
	}
}

// Shutdown: a running run stops before its next sandbox, after the one in
// hand is stopped again, and no new run starts.
func TestStopUpgradePrepare(t *testing.T) {
	svc, st, fire := newFlushHarness(t)
	svc.StopUpgradePrepare(context.Background()) // nothing running: returns
	svc.upgradePrep.stopping = false
	for i, id := range []string{"sb-1", "sb-2"} {
		createFlushRow(t, st, stoppedForFlush(id))
		fire.keep(id, true, i)
	}
	release := make(chan struct{})
	fire.onStart = func(string) { <-release }
	startPrepare(t, svc, upgradewire.UpgradePrepareRequest{})
	waitCurrent(t, svc, "sb-1")
	stopped := make(chan struct{})
	go func() {
		svc.StopUpgradePrepare(context.Background())
		close(stopped)
	}()
	select {
	case <-stopped:
		t.Fatal("the shutdown did not wait for the sandbox in hand")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	<-stopped
	got := waitPrepare(t, svc)
	if got.Flushed != 1 || got.Left != 1 || got.BudgetEnded {
		t.Fatalf("run = %+v", got)
	}
	if _, _, err := svc.StartUpgradePrepare(context.Background(), upgradewire.UpgradePrepareRequest{Op: "late"}); !errors.Is(err, ErrUpgradePrepareStopping) {
		t.Fatalf("a run during shutdown = %v", err)
	}
	// A shutdown whose time runs out does not wait.
	svc2, st2, fire2 := newFlushHarness(t)
	createFlushRow(t, st2, stoppedForFlush("sb-slow"))
	fire2.keep("sb-slow", true, 1)
	hold := make(chan struct{})
	defer close(hold)
	fire2.onStart = func(string) { <-hold }
	startPrepare(t, svc2, upgradewire.UpgradePrepareRequest{})
	waitCurrent(t, svc2, "sb-slow")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	svc2.StopUpgradePrepare(ctx)
}

// A node with no Firecracker driver, or one that cannot read stops, has
// nothing to do; a store that cannot list ends the run with its error.
func TestUpgradePrepareNothingToRead(t *testing.T) {
	svc, _, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	// Nothing to flush: the call that starts the run answers it done, so
	// the CLI and the operator do not poll (upgradePrepareFirstAnswer).
	if first, started := startPrepare(t, svc, upgradewire.UpgradePrepareRequest{}); !started || first.State != upgradewire.PrepareDone || first.FinishedAt == nil {
		t.Fatalf("first answer with nothing to flush = %+v", first)
	}
	if got := waitPrepare(t, svc); got.Found != 0 || got.RunError != "" {
		t.Fatalf("no driver = %+v", got)
	}

	svc, st, _ := newServiceRuntimeHarnessAllowStoreClose(t, &recordingRuntime{})
	svc.SetFirecrackerRuntime(newFlushRuntime())
	_ = st.Close()
	startPrepare(t, svc, upgradewire.UpgradePrepareRequest{})
	if got := waitPrepare(t, svc); got.RunError == "" {
		t.Fatalf("a closed store = %+v, want a run error", got)
	}
}

// flushPlacementCluster answers placements from a map.
type flushPlacementCluster struct {
	*cluster.Noop
	placements map[string]cluster.Placement
	err        error
	reads      int
}

func (c *flushPlacementCluster) AuthoritativePlacementsByIDs(_ context.Context, ids []string) (map[string]cluster.Placement, error) {
	c.reads++
	if c.err != nil {
		return nil, c.err
	}
	out := map[string]cluster.Placement{}
	for _, id := range ids {
		if p, ok := c.placements[id]; ok {
			out[id] = p
		}
	}
	return out, nil
}

// In a cluster the node acts only on sandboxes the placement names as its
// own: a row of another node's sandbox, an orphan or a row with no
// placement is not started. A placement read that fails starts none. In
// single-node mode nothing is read.
func TestUpgradePrepareOnlyThisNodesSandboxes(t *testing.T) {
	svc, _, _ := newFlushHarness(t)
	cands := []upgradeFlushCandidate{}
	for _, id := range []string{"sb-mine", "sb-theirs", "sb-orphan", "sb-unplaced"} {
		cands = append(cands, upgradeFlushCandidate{sb: stoppedForFlush(id)})
	}
	c := &flushPlacementCluster{Noop: cluster.NewNoop("node-a", "http://a", ""), placements: map[string]cluster.Placement{
		"sb-mine":   {SandboxID: "sb-mine", OwnerNodeID: "node-a"},
		"sb-theirs": {SandboxID: "sb-theirs", OwnerNodeID: "node-b"},
		"sb-orphan": {SandboxID: "sb-orphan", OwnerNodeID: "node-a", OwnerState: cluster.PlacementOwnerStateOrphaned},
	}}
	svc.cluster = c
	// Single-node mode: kept as they are, nothing read.
	if got, err := svc.ownedHere(context.Background(), cands); err != nil || len(got) != 4 || c.reads != 0 {
		t.Fatalf("single node = %d %v (%d reads)", len(got), err, c.reads)
	}
	svc.cfg.EnableCluster = true
	got, err := svc.ownedHere(context.Background(), cands)
	if err != nil || len(got) != 1 || got[0].sb.ID != "sb-mine" {
		t.Fatalf("cluster = %v %v", got, err)
	}
	c.err = errors.New("no leader")
	if _, err := svc.ownedHere(context.Background(), cands); err == nil {
		t.Fatal("a failed placement read kept candidates")
	}
	for _, none := range []cluster.Client{nil, &flushPlacementCluster{Noop: &cluster.Noop{}}} {
		svc.cluster = none
		if _, err := svc.ownedHere(context.Background(), cands); err == nil {
			t.Fatal("a node with no ID kept candidates")
		}
	}
	if got, err := svc.ownedHere(context.Background(), nil); err != nil || len(got) != 0 {
		t.Fatalf("no candidates = %v %v", got, err)
	}
}

// A run in a cluster starts only the sandboxes the placement names as this
// node's: the row of a sandbox that failed over to another node, an orphan
// and a row with no placement are not started, nor counted as found.
func TestUpgradePrepareClusterRunStartsOnlyItsOwn(t *testing.T) {
	svc, st, fire := newFlushHarness(t)
	for _, id := range []string{"sb-mine", "sb-theirs", "sb-orphan", "sb-unplaced"} {
		createFlushRow(t, st, stoppedForFlush(id))
		fire.keep(id, true, 1)
	}
	svc.cluster = &flushPlacementCluster{Noop: cluster.NewNoop("node-a", "http://a", ""), placements: map[string]cluster.Placement{
		"sb-mine":   {SandboxID: "sb-mine", OwnerNodeID: "node-a"},
		"sb-theirs": {SandboxID: "sb-theirs", OwnerNodeID: "node-b"},
		"sb-orphan": {SandboxID: "sb-orphan", OwnerNodeID: "node-a", OwnerState: cluster.PlacementOwnerStateOrphaned},
	}}
	svc.cfg.EnableCluster = true
	startPrepare(t, svc, upgradewire.UpgradePrepareRequest{})
	got := waitPrepare(t, svc)
	if started := fire.started(); got.Found != 1 || got.Flushed != 1 || len(started) != 1 || started[0] != "sb-mine" {
		t.Fatalf("run = %+v, started %v; want sb-mine alone", got, started)
	}
}

// A run in a cluster whose placement read fails starts nothing and says
// why; all it found are left.
func TestUpgradePrepareClusterReadFailure(t *testing.T) {
	svc, st, fire := newFlushHarness(t)
	createFlushRow(t, st, stoppedForFlush("sb-1"))
	fire.keep("sb-1", true, 1)
	svc.cluster = &flushPlacementCluster{Noop: cluster.NewNoop("node-a", "http://a", ""), err: errors.New("no leader")}
	svc.cfg.EnableCluster = true
	startPrepare(t, svc, upgradewire.UpgradePrepareRequest{})
	got := waitPrepare(t, svc)
	if got.RunError == "" || got.Found != 1 || got.Left != 1 || len(got.LeftSandboxes) != 1 || got.LeftSandboxes[0] != "sb-1" || len(fire.started()) != 0 {
		t.Fatalf("run = %+v, started %v", got, fire.started())
	}
}

// The failures list stays small however many fail.
func TestUpgradePrepareFailuresAreCapped(t *testing.T) {
	st := upgradewire.UpgradePrepareStatus{}
	for i := range upgradewire.MaxUpgradePrepareFailures + 5 {
		flushOutcome{kind: flushFailed, err: errors.New("x")}.count(&st, "sb-"+strconv.Itoa(i))
	}
	if st.Failed != upgradewire.MaxUpgradePrepareFailures+5 || len(st.Failures) != upgradewire.MaxUpgradePrepareFailures {
		t.Fatalf("failed %d, listed %d", st.Failed, len(st.Failures))
	}
}

// The sandboxes a run left are named, the first MaxUpgradePrepareLeft of
// them, so whoever reads the status knows which boot fresh after the swap.
func TestUpgradePrepareLeftAreNamedAndCapped(t *testing.T) {
	st := upgradewire.UpgradePrepareStatus{}
	flushOutcome{kind: flushLeft}.count(&st, "sb-in-hand")
	var rest []string
	for i := range upgradewire.MaxUpgradePrepareLeft + 5 {
		rest = append(rest, "sb-"+strconv.Itoa(i))
	}
	leave(&st, rest...)
	if st.Left != upgradewire.MaxUpgradePrepareLeft+6 || len(st.LeftSandboxes) != upgradewire.MaxUpgradePrepareLeft ||
		st.LeftSandboxes[0] != "sb-in-hand" || st.LeftSandboxes[1] != "sb-0" {
		t.Fatalf("left %d, named %v", st.Left, st.LeftSandboxes)
	}
}

// caddyAnswering500 makes svc's Caddy answer every call 500: a start's
// public route sync fails after the runtime started the VM.
func caddyAnswering500(t *testing.T, svc *Service) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)
	svc.cfg.EnableCaddy = true
	svc.cfg.CaddyAdminURL = server.URL
	svc.cfg.CaddyServerID = "srv0"
	svc.cfg.Domain = "sandbox.example.com"
	svc.cfg.HTTPClientTimeout = time.Second
	svc.caddy = caddy.New(svc.cfg)
}

// garbleRowOnceStarted makes the store unable to read id's row from the
// moment a write says it started: a trigger on that write leaves its tags
// unreadable, so the start's read-back after the run-state write fails.
// heal drops the trigger and gives the row its tags back, as a store that
// answers again.
func garbleRowOnceStarted(t *testing.T, dbPath, id string) (heal func()) {
	t.Helper()
	db, err := sql.Open("sqlite3", sqliteDSNForTest(dbPath))
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var tags string
	if err := db.QueryRow(`SELECT tags_json FROM sandboxes WHERE id = ?`, id).Scan(&tags); err != nil {
		t.Fatalf("read tags: %v", err)
	}
	if _, err := db.Exec(`CREATE TRIGGER garble_once_started AFTER UPDATE OF status ON sandboxes
		WHEN NEW.id = '` + id + `' AND NEW.status = 'started'
		BEGIN UPDATE sandboxes SET tags_json = '{' WHERE id = NEW.id; END;`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}
	return func() {
		if _, err := db.Exec(`DROP TRIGGER garble_once_started`); err != nil {
			t.Errorf("drop trigger: %v", err)
		}
		if _, err := db.Exec(`UPDATE sandboxes SET tags_json = ? WHERE id = ?`, tags, id); err != nil {
			t.Errorf("heal tags: %v", err)
		}
	}
}

// A start that fails is not taken as one that left the VM down. One that
// fails after the runtime started the VM and before its row says started
// (the public route sync) is rolled back by the start itself (undoStart):
// the VM is stopped and the row says stopped. One that fails after the row
// says started (the read-back after the run-state write) is committed: the
// VM runs. The row and the runtime say which; a VM that runs, or may (the
// runtime cannot say), is stopped, and the row gets its stop back. A VM
// the run reports as not running does not run.
func TestUpgradePrepareStartFailsAfterTheVMStarted(t *testing.T) {
	for _, tc := range []struct {
		name string
		// set up the failure: caddy500 fails the route sync after the
		// VM started; readBackFails fails the start's read of its row
		// after the run-state write, and the store answers again
		// before the flush reads it; startErr fails the runtime's own
		// start.
		caddy500, readBackFails, hides, notFound bool
		startErr, inspectErr                     error
		stopFails                                int
		wantStops                                int
		wantRunning                              bool
		wantErr                                  string
	}{
		{name: "the route sync fails: the start's rollback stops the VM", caddy500: true, wantStops: 1, wantErr: "start: "},
		// The row is all the flush has: a runtime that hides the VM would
		// leave it running if the flush asked it.
		{name: "the read-back fails: the row says started; the runtime does not show it", readBackFails: true, hides: true, wantStops: 1,
			wantErr: "start: decode sandbox tags"},
		{name: "the runtime cannot say: the stop is tried", startErr: errors.New("no memory"), inspectErr: errors.New("api socket: timeout"), wantStops: 1, wantErr: "start: no memory"},
		{name: "the runtime cannot say and the stop fails twice", startErr: errors.New("no memory"), inspectErr: errors.New("api socket: timeout"), stopFails: 2,
			wantRunning: true, wantErr: "start: no memory; then stop: pause failed"},
		{name: "the runtime does not have it", startErr: errors.New("no memory"), notFound: true, wantErr: "start: no memory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dbPath := filepath.Join(t.TempDir(), "state.db")
			svc, st, fire := newFlushHarnessAt(t, dbPath)
			ctx := context.Background()
			if tc.caddy500 {
				caddyAnswering500(t, svc)
			}
			sb := stoppedForFlush("sb-public")
			sb.AllowPublicTraffic = boolPtr(true)
			createFlushRow(t, st, sb)
			fire.keep(sb.ID, true, 1)
			fire.recordingRuntime.startErr = tc.startErr
			fire.inspectErr, fire.inspectHides, fire.inspectNotFound, fire.stopFails = tc.inspectErr, tc.hides, tc.notFound, tc.stopFails
			if tc.readBackFails {
				heal := garbleRowOnceStarted(t, dbPath, sb.ID)
				start := upgradeFlushStart
				upgradeFlushStart = func(s *Service, ctx context.Context, id string, cause startCause) (*models.Sandbox, error) {
					got, err := start(s, ctx, id, cause)
					heal()
					return got, err
				}
				t.Cleanup(func() { upgradeFlushStart = start })
			}

			startPrepare(t, svc, upgradewire.UpgradePrepareRequest{})
			got := waitPrepare(t, svc)
			if got.Found != 1 || got.Failed != 1 || len(got.Failures) != 1 {
				t.Fatalf("run = %+v", got)
			}
			f := got.Failures[0]
			if f.SandboxID != sb.ID || f.Running != tc.wantRunning || !strings.Contains(f.Error, tc.wantErr) {
				t.Fatalf("failure = %+v, want running=%v and %q", f, tc.wantRunning, tc.wantErr)
			}
			if fire.running(sb.ID) && !f.Running {
				t.Fatalf("the VM runs, and the run says it does not: %+v", f)
			}
			fire.recordingRuntime.mu.Lock()
			stops := len(fire.recordingRuntime.stopRefs)
			fire.recordingRuntime.mu.Unlock()
			if stops != tc.wantStops {
				t.Fatalf("runtime stops = %d, want %d", stops, tc.wantStops)
			}
			if tc.wantRunning {
				return
			}
			row, err := st.Get(ctx, sb.ID)
			if err != nil || row.Status != models.SandboxStatusStopped || row.StatusReason != models.StatusReasonIdle ||
				row.ExitCode == nil || *row.ExitCode != 137 || row.LastError != "an earlier start failed" {
				t.Fatalf("row = %+v %v, want the stop it had", row, err)
			}
		})
	}
}

// A fleet suspend that lands while the flush holds a sandbox its user had
// stopped would mark it (StopByOwner marks before it takes the lock, and
// the flush made it look started), and the owner's restore would then
// start it. The flush clears a mark set while it held the sandbox.
func TestUpgradePrepareClearsAFleetMarkItCaused(t *testing.T) {
	svc, st, fire := newFlushHarness(t)
	ctx := context.Background()
	sb := stoppedForFlush("sb-user-stopped")
	sb.OwnerRef = "acct-x"
	sb.StatusReason = models.StatusReasonUserStop
	sb.ExitCode = nil
	createFlushRow(t, st, sb)
	fire.keep(sb.ID, true, 1)

	errc := make(chan error, 1)
	var once sync.Once
	fire.onStop = func(id string) {
		once.Do(func() {
			// The row says started: the suspend marks it, then waits for
			// the lock the flush holds.
			go func() { errc <- svc.StopByOwner(ctx, "acct-x") }()
			deadline := time.Now().Add(10 * time.Second)
			for time.Now().Before(deadline) {
				if row, err := st.Get(ctx, id); err == nil && row.FleetSuspended {
					return
				}
				time.Sleep(time.Millisecond)
			}
			t.Errorf("the suspend never marked the row")
		})
	}
	startPrepare(t, svc, upgradewire.UpgradePrepareRequest{})
	if got := waitPrepare(t, svc); got.Flushed != 1 {
		t.Fatalf("run = %+v", got)
	}
	if err := <-errc; err != nil {
		t.Fatalf("StopByOwner: %v", err)
	}
	row, err := st.Get(ctx, sb.ID)
	if err != nil || row.FleetSuspended || row.Status != models.SandboxStatusStopped {
		t.Fatalf("after the flush and the suspend: %+v %v, want stopped with no fleet mark", row, err)
	}
	if err := svc.RestoreByOwner(ctx, "acct-x"); err != nil {
		t.Fatalf("RestoreByOwner: %v", err)
	}
	if row, _ := st.Get(ctx, sb.ID); row.Status != models.SandboxStatusStopped {
		t.Fatalf("the owner's restore started a sandbox its user had stopped: %s", row.Status)
	}
}

// A run that its budget cut short is not the end of its op: the same op
// again starts a run for what it left. What the first run did, or tried,
// is not done again, and once nothing is left the op answers its run.
func TestUpgradePrepareSameOpAfterBudgetTriesTheRest(t *testing.T) {
	svc, st, fire := newFlushHarness(t)
	var clockMu sync.Mutex
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	svc.upgradePrep.clock = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	for i, id := range []string{"sb-a", "sb-b", "sb-c"} {
		createFlushRow(t, st, stoppedForFlush(id))
		fire.keep(id, true, i)
	}
	fire.onStart = func(string) {
		clockMu.Lock()
		now = now.Add(time.Hour)
		clockMu.Unlock()
	}
	startPrepare(t, svc, upgradewire.UpgradePrepareRequest{Op: "swap-v0.7.3", Budget: "30s"})
	first := waitPrepare(t, svc)
	if first.Flushed != 1 || first.Left != 2 || !first.Unfinished() || !strings.Contains(first.Summary(), "left: sb-b, sb-c") {
		t.Fatalf("first run = %+v (%s)", first, first.Summary())
	}
	fire.mu.Lock()
	fire.onStart = nil
	fire.mu.Unlock()
	if _, started := startPrepare(t, svc, upgradewire.UpgradePrepareRequest{Op: "swap-v0.7.3", Budget: "1h"}); !started {
		t.Fatal("the same op after a run that left sandboxes started nothing")
	}
	second := waitPrepare(t, svc)
	if second.Op != "swap-v0.7.3" || second.Found != 2 || second.Flushed != 2 || second.Left != 0 || second.Unfinished() {
		t.Fatalf("second run = %+v", second)
	}
	if refs := fire.started(); len(refs) != 3 || refs[1] != "sb-b" || refs[2] != "sb-c" {
		t.Fatalf("started %v, want each sandbox once", refs)
	}
	// Nothing left: the op answers its run and starts nothing.
	if again, started := startPrepare(t, svc, upgradewire.UpgradePrepareRequest{Op: "swap-v0.7.3"}); started || again.Flushed != 2 {
		t.Fatalf("third call = %+v started=%v", again, started)
	}
}
