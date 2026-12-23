package service

import (
	"context"
	"errors"
	"expvar"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	storepkg "github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A late runtime event of a destroyed sandbox must not act on a new sandbox
// with the same ID (#1890). The ID lives again after a destroy: an
// Idempotency-Key retry, a failover recreate. The old container's die,
// stop, destroy or oom event can still be queued when the new row is
// written, and the handler read the row by ID alone: it stopped the new
// sandbox and gave back its admission slot, or deleted its row.
//
// Each runtime names its container its own way, so each is a case:
//
//   - Docker gives every container a new ID: the event names another
//     container than the new row.
//   - A cold containerd container is named after the sandbox ID, and a pod
//     after it too: the name repeats, and only the time tells the runs
//     apart (the create's own start, SandboxRuntimeState.StartedAt).
//   - A warm-pool container or pod has a name of its own, and a create
//     served from it may report no start time: the name tells.
//
// The steps are the service's own entry points only (create, destroy, the
// event handler), so the test runs unchanged against the code before the
// fix.

// lateEventRuntime is how one runtime names the two lifetimes' containers
// and stamps the old one's late event.
type lateEventRuntime struct {
	name string
	// oldRef and newRef are the container refs of the two lifetimes.
	oldRef, newRef string
	// newStart is whether the new lifetime's create reports a start time.
	newStart bool
	// why is the reason the late event is skipped for.
	why string
}

func lateEventRuntimes(id string) []lateEventRuntime {
	return []lateEventRuntime{
		{name: "docker", oldRef: "4f1c0aa1d2", newRef: "9b7e33c0e8", newStart: true, why: eventOfAnotherContainer},
		{name: "docker warm-pool container (no start time)", oldRef: "4f1c0aa1d2", newRef: "9b7e33c0e8", why: eventOfAnotherContainer},
		{name: "containerd", oldRef: id, newRef: id, newStart: true, why: eventOfAnEarlierRun},
		{name: "containerd warm-pool container", oldRef: id, newRef: "park-3c9a", why: eventOfAnotherContainer},
		{name: "kubepod", oldRef: id + "-sbx", newRef: id + "-sbx", newStart: true, why: eventOfAnEarlierRun},
		{name: "kubepod warm-pool pod", oldRef: id + "-sbx", newRef: "park-77d1", why: eventOfAnotherContainer},
	}
}

func staleEventCount(why string) int64 {
	if v, ok := sandboxStaleEventsTotal.Get(why).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

func TestLateEventOfAnEarlierLifetimeLeavesTheNewSandbox(t *testing.T) {
	const id = "sb-late-event"
	for _, rtc := range lateEventRuntimes(id) {
		for _, action := range []string{"die", "stop", "destroy", "oom"} {
			t.Run(rtc.name+"/"+action, func(t *testing.T) {
				ctx := context.Background()
				svc, rt, admitter := newSlotLifeHarness(t)

				// The old lifetime: created, started at oldStart, destroyed.
				oldStart := time.Now().UTC().Add(-time.Minute)
				rt.createState = &models.SandboxRuntimeState{SandboxID: id, ContainerID: rtc.oldRef,
					ContainerIP: "10.0.0.2", Status: models.SandboxStatusStarted, StartedAt: oldStart}
				if err := slotLifeCreate(ctx, svc, id, 1, 512); err != nil {
					t.Fatal(err)
				}
				if err := svc.DestroySandbox(ctx, id); err != nil {
					t.Fatalf("DestroySandbox: %v", err)
				}

				// The new lifetime of the same ID. Its container can only be
				// made once the old one is gone, so it starts after the old
				// one's last event.
				oldEventAt := oldStart.Add(30 * time.Second)
				newStart := oldStart.Add(40 * time.Second)
				rt.createState = &models.SandboxRuntimeState{SandboxID: id, ContainerID: rtc.newRef,
					ContainerIP: "10.0.0.3", Status: models.SandboxStatusStarted}
				if rtc.newStart {
					rt.createState.StartedAt = newStart
				}
				if err := slotLifeCreate(ctx, svc, id, 3, 2048); err != nil {
					t.Fatalf("same-id create: %v", err)
				}
				assertSlot(t, admitter, 1, 3, 2048, "after the new create")

				// The old container's event, queued before the destroy,
				// handled now.
				before := staleEventCount(rtc.why)
				late := docker.DockerEvent{SandboxID: id, ContainerID: rtc.oldRef, Action: action, ExitCode: 137, Time: oldEventAt}
				if err := svc.handleDockerEvent(ctx, late); err != nil {
					t.Fatalf("late %s: %v", action, err)
				}
				row, err := svc.store.Get(ctx, id)
				if err != nil {
					t.Fatalf("the new sandbox's row after the old %s: %v", action, err)
				}
				if row.Status != models.SandboxStatusStarted || row.StatusReason != "" || row.ContainerID != rtc.newRef {
					t.Fatalf("after the old %s: status %q reason %q container %q, want the new sandbox started on %q",
						action, row.Status, row.StatusReason, row.ContainerID, rtc.newRef)
				}
				assertSlot(t, admitter, 1, 3, 2048, "after the old lifetime's late "+action)
				if got := staleEventCount(rtc.why) - before; got != 1 {
					t.Fatalf("aerolvm_sandbox_stale_events_total{key=%s} moved by %d, want 1", rtc.why, got)
				}

				// The new sandbox's own exit still acts: a crash, not an OOM
				// kill the old container's oom would have named.
				own := docker.DockerEvent{SandboxID: id, ContainerID: rtc.newRef, Action: "die", ExitCode: 1, Time: newStart.Add(time.Second)}
				if err := svc.handleDockerEvent(ctx, own); err != nil {
					t.Fatalf("own die: %v", err)
				}
				row, err = svc.store.Get(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				wantReason(t, row, models.SandboxStatusStopped, models.StatusReasonCrashed, intPtr(1))
				assertSlot(t, admitter, 0, 0, 0, "after the new sandbox's own exit")

				// And its own removal deletes it.
				gone := docker.DockerEvent{SandboxID: id, ContainerID: rtc.newRef, Action: "destroy", Time: newStart.Add(2 * time.Second)}
				if err := svc.handleDockerEvent(ctx, gone); err != nil {
					t.Fatalf("own destroy: %v", err)
				}
				if _, err := svc.store.Get(ctx, id); !errors.Is(err, storepkg.ErrNotFound) {
					t.Fatalf("after its own destroy event: %v, want the row gone", err)
				}
			})
		}
	}
}

// eventOfAnotherRun is the check each event goes through. A side with no
// container ref or no time tells nothing, and the event is handled.
func TestEventOfAnotherRun(t *testing.T) {
	runStart := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		name     string
		rowRef   string
		eventRef string
		at       time.Time
		noStart  bool
		want     string
	}{
		{name: "same container, after the run's start", rowRef: "c1", eventRef: "c1", at: runStart.Add(time.Second)},
		{name: "same container, at the run's start", rowRef: "c1", eventRef: "c1", at: runStart},
		{name: "same container, before the run's start", rowRef: "c1", eventRef: "c1", at: runStart.Add(-time.Second), want: eventOfAnEarlierRun},
		{name: "another container", rowRef: "c1", eventRef: "c2", at: runStart.Add(time.Second), want: eventOfAnotherContainer},
		{name: "another container, refs padded", rowRef: " c1", eventRef: "c2 ", at: runStart.Add(time.Second), want: eventOfAnotherContainer},
		{name: "same container, padded", rowRef: " c1 ", eventRef: "c1", at: runStart.Add(time.Second)},
		{name: "event names no container", rowRef: "c1", at: runStart.Add(time.Second)},
		{name: "event names no container, before the start", rowRef: "c1", at: runStart.Add(-time.Second), want: eventOfAnEarlierRun},
		{name: "row names no container", eventRef: "c2", at: runStart.Add(time.Second)},
		{name: "event with no time", rowRef: "c1", eventRef: "c1"},
		{name: "no start recorded", rowRef: "c1", eventRef: "c1", at: runStart.Add(-time.Hour), noStart: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := &Service{}
			if !tc.noStart {
				svc.runStarts.note("sb", runStart)
			}
			row := &models.Sandbox{ID: "sb", ContainerID: tc.rowRef}
			ev := docker.DockerEvent{SandboxID: "sb", ContainerID: tc.eventRef, Action: "die", Time: tc.at}
			if got, _ := svc.eventOfAnotherRun(row, ev); got != tc.want {
				t.Fatalf("eventOfAnotherRun = %q, want %q", got, tc.want)
			}
			before := staleEventCount(tc.want)
			if got := svc.skipEventOfAnotherRun(row, ev); got != tc.want {
				t.Fatalf("skipEventOfAnotherRun = %q, want %q", got, tc.want)
			}
			if tc.want != "" {
				if got := staleEventCount(tc.want) - before; got != 1 {
					t.Fatalf("counter moved by %d, want 1", got)
				}
			}
		})
	}
}

// A create's rollback takes back the start it noted, and only that one: a
// start a later run wrote stays.
func TestRunStartsForgetIf(t *testing.T) {
	at := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	var r sandboxRunStarts
	r.forgetIf("sb", at) // nothing recorded: nothing to do
	r.forgetIf("sb", time.Time{})
	r.note("sb", at)
	r.forgetIf("sb", time.Time{})
	if _, old := r.predates("sb", at.Add(-time.Second)); !old {
		t.Fatal("a zero time took back a recorded start")
	}
	later := at.Add(time.Minute)
	r.note("sb", later)
	r.forgetIf("sb", at)
	if start, old := r.predates("sb", at); !old || !start.Equal(later) {
		t.Fatalf("the rollback of an earlier start took back the later one: %v %v", start, old)
	}
	r.forgetIf("sb", later)
	if _, old := r.predates("sb", at); old {
		t.Fatal("the start is still recorded after its own rollback")
	}
}

// A create that fails after its runtime made the container takes back the
// start it noted: no time is kept for an ID with no row.
func TestCreateRollbackForgetsItsRunStart(t *testing.T) {
	ctx := context.Background()
	const id = "sb-late-event-rollback"
	svc, rt, _ := newSlotLifeHarness(t)
	start := time.Now().UTC()
	rt.createState = &models.SandboxRuntimeState{SandboxID: id, ContainerID: id,
		ContainerIP: "10.0.0.2", Status: models.SandboxStatusStarted, StartedAt: start}
	// The row write fails: a row of the ID shows up while the runtime
	// creates (another create's), so the store refuses this one.
	rt.onCreate = func(string) {
		rt.onCreate = nil
		now := time.Now().UTC()
		if err := svc.store.Create(ctx, &models.Sandbox{ID: id, Image: "alpine:3.20", Status: models.SandboxStatusStarted,
			ContainerID: "other", AuditIncarnationID: "inc-other", CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	_, _ = svc.CreateSandboxWithID(ctx, models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 512}, id)
	if _, old := svc.runStarts.predates(id, start.Add(-time.Second)); old {
		t.Fatal("the failed create's run start is still recorded")
	}
}

// A create that rolls back after a later start was recorded for the ID
// takes back its own start only: the later one stays.
func TestCreateRollbackLeavesALaterRunStart(t *testing.T) {
	ctx := context.Background()
	const id = "sb-late-event-rollback-later"
	svc, rt, _ := newSlotLifeHarness(t)
	start := time.Now().UTC()
	later := start.Add(time.Minute)
	rt.createState = &models.SandboxRuntimeState{SandboxID: id, ContainerID: id,
		ContainerIP: "10.0.0.2", Status: models.SandboxStatusStarted, StartedAt: start}
	// The row is written, a later start is recorded, and then a step after
	// the row fails, so the create rolls back.
	svc.testAfterStoreCreate = func() { svc.noteRunStart(id, later) }
	svc.testForcePlatformAttachments = []models.VolumeAttachment{{VolumeID: "ghost", Tenant: "op", Target: "/data"}}
	svc.testVolumeMeta = &scriptedVolumeMeta{putAttachmentsErr: errors.New("put boom")}
	if _, err := svc.CreateSandboxWithID(ctx, models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 512}, id); err == nil {
		t.Fatal("the create did not fail")
	}
	if got := svc.runStarts.at(id); !got.Equal(later) {
		t.Fatalf("run start after the rollback = %v, want the later start %v", got, later)
	}
}

// rowDeletePath is one of the paths that delete a sandbox's row. between,
// when set, runs once the row is gone and before the path forgets the
// row's run start: the window a create of the same ID can land in. at is
// the time of a destroy event the path may need.
type rowDeletePath struct {
	name string
	run  func(t *testing.T, ctx context.Context, svc *Service, rt *slotLifeRuntime, id, ref string, at time.Time, between func())
}

// afterRowDelete runs between once, from the hook that runs right after
// the row delete.
func afterRowDelete(svc *Service, between func()) {
	if between == nil {
		return
	}
	svc.testAfterSandboxRowDelete = func(string) {
		svc.testAfterSandboxRowDelete = nil
		between()
	}
}

func rowDeletePaths() []rowDeletePath {
	finalize := func(destroyErr error) func(*testing.T, context.Context, *Service, *slotLifeRuntime, string, string, time.Time, func()) {
		return func(t *testing.T, ctx context.Context, svc *Service, rt *slotLifeRuntime, id, _ string, _ time.Time, between func()) {
			old, err := svc.store.Get(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			// The runtime destroy runs after the row delete and before the
			// forget, as the slot test has it.
			rt.onDestroy = func() {
				rt.onDestroy = nil
				if between != nil {
					between()
				}
				rt.destroyErr = destroyErr
			}
			finErr := svc.finalizeStaleLocalSandbox(ctx, old, cluster.Placement{
				SandboxID: id, OwnerNodeID: "other", IncarnationID: "inc-elsewhere",
			}, false)
			rt.destroyErr = nil
			if (finErr != nil) != (destroyErr != nil) {
				t.Fatalf("finalize = %v, want error %v", finErr, destroyErr != nil)
			}
		}
	}
	return []rowDeletePath{
		{name: "api destroy", run: func(t *testing.T, ctx context.Context, svc *Service, _ *slotLifeRuntime, id, _ string, _ time.Time, between func()) {
			// The hook #1881's slot test uses: after the row delete, before
			// the forget.
			if between != nil {
				svc.testAfterStoreDeleteOnDestroy = func() {
					svc.testAfterStoreDeleteOnDestroy = nil
					between()
				}
			}
			if err := svc.DestroySandbox(ctx, id); err != nil {
				t.Fatalf("DestroySandbox: %v", err)
			}
		}},
		{name: "destroy event", run: func(t *testing.T, ctx context.Context, svc *Service, _ *slotLifeRuntime, id, ref string, at time.Time, between func()) {
			afterRowDelete(svc, between)
			if err := svc.handleDockerEvent(ctx, docker.DockerEvent{SandboxID: id, ContainerID: ref, Action: "destroy", Time: at}); err != nil {
				t.Fatalf("destroy event: %v", err)
			}
		}},
		{name: "reconcile reaps it", run: func(t *testing.T, ctx context.Context, svc *Service, _ *slotLifeRuntime, _, _ string, _ time.Time, between func()) {
			afterRowDelete(svc, between)
			if err := svc.Reconcile(ctx); err != nil {
				t.Fatalf("Reconcile: %v", err)
			}
		}},
		{name: "stale local copy", run: finalize(nil)},
		{name: "stale local copy, runtime destroy fails", run: finalize(errors.New("the VM will not stop"))},
	}
}

// Every path that deletes a row forgets the row's run start: no time is
// kept for an ID with no row.
func TestRowDeleteForgetsItsRunStart(t *testing.T) {
	for _, p := range rowDeletePaths() {
		t.Run(p.name, func(t *testing.T) {
			ctx := context.Background()
			const id = "sb-row-delete-forget"
			svc, rt, _ := newSlotLifeHarness(t)
			start := time.Now().UTC().Add(-time.Minute)
			rt.createState = &models.SandboxRuntimeState{SandboxID: id, ContainerID: id,
				ContainerIP: "10.0.0.2", Status: models.SandboxStatusStarted, StartedAt: start}
			if err := slotLifeCreate(ctx, svc, id, 1, 512); err != nil {
				t.Fatal(err)
			}
			p.run(t, ctx, svc, rt, id, id, start.Add(20*time.Second), nil)
			if _, err := svc.store.Get(ctx, id); !errors.Is(err, storepkg.ErrNotFound) {
				t.Fatalf("row after the path: %v, want it gone", err)
			}
			if got := svc.runStarts.at(id); !got.IsZero() {
				t.Fatalf("run start %v outlived the row", got)
			}
		})
	}
}

// A path deletes the old lifetime's row, then forgets its run start. A
// create of the same ID that runs in between records its own start and
// writes its row; a forget by ID then took the new lifetime's start, and
// where the container name repeats (cold containerd, kubepod) the old
// container's late die or destroy acted on the new sandbox again (#1890,
// review of #1942). Each path takes back only the start its row had.
func TestRowDeleteKeepsALaterLifetimesRunStart(t *testing.T) {
	const id = "sb-row-delete-later"
	shapes := []struct {
		name           string
		oldRef, newRef string
	}{
		{name: "docker", oldRef: "4f1c0aa1d2", newRef: "9b7e33c0e8"},
		{name: "containerd", oldRef: id, newRef: id},
		{name: "kubepod", oldRef: id + "-sbx", newRef: id + "-sbx"},
	}
	for _, p := range rowDeletePaths() {
		for _, sh := range shapes {
			for _, action := range []string{"die", "destroy"} {
				t.Run(p.name+"/"+sh.name+"/"+action, func(t *testing.T) {
					ctx := context.Background()
					svc, rt, admitter := newSlotLifeHarness(t)
					oldStart := time.Now().UTC().Add(-time.Minute)
					rt.createState = &models.SandboxRuntimeState{SandboxID: id, ContainerID: sh.oldRef,
						ContainerIP: "10.0.0.2", Status: models.SandboxStatusStarted, StartedAt: oldStart}
					if err := slotLifeCreate(ctx, svc, id, 1, 512); err != nil {
						t.Fatal(err)
					}
					newStart := oldStart.Add(40 * time.Second)
					created := false
					var createErr error
					between := func() {
						created = true
						rt.createState = &models.SandboxRuntimeState{SandboxID: id, ContainerID: sh.newRef,
							ContainerIP: "10.0.0.3", Status: models.SandboxStatusStarted, StartedAt: newStart}
						createErr = slotLifeCreate(ctx, svc, id, 3, 2048)
					}
					p.run(t, ctx, svc, rt, id, sh.oldRef, oldStart.Add(20*time.Second), between)
					if !created {
						t.Fatal("the path never reached the window after its row delete")
					}
					if createErr != nil {
						t.Fatalf("same-id create after the row delete: %v", createErr)
					}
					if got := svc.runStarts.at(id); !got.Equal(newStart) {
						t.Fatalf("run start = %v, want the new lifetime's %v", got, newStart)
					}
					late := docker.DockerEvent{SandboxID: id, ContainerID: sh.oldRef, Action: action, ExitCode: 137, Time: oldStart.Add(30 * time.Second)}
					if err := svc.handleDockerEvent(ctx, late); err != nil {
						t.Fatalf("late %s: %v", action, err)
					}
					row, err := svc.store.Get(ctx, id)
					if err != nil {
						t.Fatalf("the new sandbox's row after the old %s: %v", action, err)
					}
					if row.Status != models.SandboxStatusStarted || row.StatusReason != "" || row.ContainerID != sh.newRef {
						t.Fatalf("after the old %s: status %q reason %q container %q, want the new sandbox started on %q",
							action, row.Status, row.StatusReason, row.ContainerID, sh.newRef)
					}
					assertSlot(t, admitter, 1, 3, 2048, "after the old lifetime's late "+action)
				})
			}
		}
	}
}

// An exit of another container leaves this run's OOM record: the record is
// this run's, so this run's own exit still reads as an OOM kill. (An exit
// of an earlier run of the same container drops it: that oom was the
// earlier run's.)
func TestExitOfAnotherContainerKeepsThisRunsOOM(t *testing.T) {
	for _, action := range []string{"die", "stop"} {
		t.Run(action, func(t *testing.T) {
			ctx := context.Background()
			const id = "sb-late-event-oom"
			svc, rt, _ := newSlotLifeHarness(t)
			start := time.Now().UTC().Add(-time.Minute)
			rt.createState = &models.SandboxRuntimeState{SandboxID: id, ContainerID: "9b7e33c0e8",
				ContainerIP: "10.0.0.3", Status: models.SandboxStatusStarted, StartedAt: start}
			if err := slotLifeCreate(ctx, svc, id, 1, 512); err != nil {
				t.Fatal(err)
			}
			if err := svc.handleDockerEvent(ctx, docker.DockerEvent{SandboxID: id, ContainerID: "9b7e33c0e8", Action: "oom", Time: start.Add(time.Second)}); err != nil {
				t.Fatal(err)
			}
			before := staleEventCount(eventOfAnotherContainer)
			if err := svc.handleDockerEvent(ctx, docker.DockerEvent{SandboxID: id, ContainerID: "4f1c0aa1d2", Action: action, ExitCode: 137, Time: start.Add(2 * time.Second)}); err != nil {
				t.Fatal(err)
			}
			if got := staleEventCount(eventOfAnotherContainer) - before; got != 1 {
				t.Fatalf("the other container's %s was not skipped (counter moved by %d)", action, got)
			}
			if err := svc.handleDockerEvent(ctx, docker.DockerEvent{SandboxID: id, ContainerID: "9b7e33c0e8", Action: "die", ExitCode: 137, Time: start.Add(3 * time.Second)}); err != nil {
				t.Fatal(err)
			}
			row, err := svc.store.Get(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			wantReason(t, row, models.SandboxStatusStopped, models.StatusReasonOutOfMemory, intPtr(137))
		})
	}
}

// A start event of another container is not this sandbox's new run: it
// leaves this run's OOM record (and its usage cursor) alone, and is
// counted. A start of the row's own container, or one that names no
// container, is a new run and drops the OOM record, as before.
func TestStartOfAnotherContainerLeavesThisRun(t *testing.T) {
	const own = "9b7e33c0e8"
	cases := []struct {
		name    string
		ref     string
		skipped bool
		reason  string
	}{
		{name: "the old lifetime's container", ref: "4f1c0aa1d2", skipped: true, reason: models.StatusReasonOutOfMemory},
		{name: "its own container", ref: own, reason: models.StatusReasonCrashed},
		{name: "no container named", reason: models.StatusReasonCrashed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			const id = "sb-late-event-start"
			svc, rt, _ := newSlotLifeHarness(t)
			start := time.Now().UTC().Add(-time.Minute)
			rt.createState = &models.SandboxRuntimeState{SandboxID: id, ContainerID: own,
				ContainerIP: "10.0.0.3", Status: models.SandboxStatusStarted, StartedAt: start}
			if err := slotLifeCreate(ctx, svc, id, 1, 512); err != nil {
				t.Fatal(err)
			}
			rt.setRunning(own, id, "10.0.0.3")
			if err := svc.handleDockerEvent(ctx, docker.DockerEvent{SandboxID: id, ContainerID: own, Action: "oom", Time: start.Add(time.Second)}); err != nil {
				t.Fatal(err)
			}
			before := staleEventCount(eventOfAnotherContainer)
			if err := svc.handleDockerEvent(ctx, docker.DockerEvent{SandboxID: id, ContainerID: tc.ref, Action: "start", Time: start.Add(2 * time.Second)}); err != nil {
				t.Fatal(err)
			}
			want := int64(0)
			if tc.skipped {
				want = 1
			}
			if got := staleEventCount(eventOfAnotherContainer) - before; got != want {
				t.Fatalf("aerolvm_sandbox_stale_events_total{key=%s} moved by %d, want %d", eventOfAnotherContainer, got, want)
			}
			if err := svc.handleDockerEvent(ctx, docker.DockerEvent{SandboxID: id, ContainerID: own, Action: "die", ExitCode: 137, Time: start.Add(3 * time.Second)}); err != nil {
				t.Fatal(err)
			}
			row, err := svc.store.Get(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			wantReason(t, row, models.SandboxStatusStopped, tc.reason, intPtr(137))
		})
	}
}
