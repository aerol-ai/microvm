package service

import (
	"context"
	"errors"
	"expvar"
	"testing"
	"time"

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
