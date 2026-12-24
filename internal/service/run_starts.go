package service

import (
	"context"
	"expvar"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// An exit event is handled only for the run it came from.
//
// A die or stop event waits for the sandbox's lifecycle boundary
// (lifecycle_boundary.go), and so does a start. A program crashes, its die is
// queued, and the user starts the sandbox again at once: the start can take
// the boundary first and start a new run, and the die of the old run is then
// handled against the new run's row. It marked the new run stopped, and with
// restart_on_failure scheduled a restart that killed the user's new program.
//
// What tells the runs apart is time, on the engine's clock: each start
// reports when its run began (SandboxRuntimeState.StartedAt), and an exit
// event stamped before that is of an earlier run. Other signals do not hold:
//
//   - run_generation moves only when the row goes to started, and a start of
//     a row that still says started (its die not yet handled) is a new run
//     that does not move it. Read when an event is queued, it also takes a
//     die of the new run, queued before the start wrote the row, for an old
//     one, and drops a real crash.
//   - the container id stays the same across a stop and a start on Docker
//     and containerd.
//   - sandboxd's own clock is not Docker's on a Mac, where Docker runs in a
//     VM whose clock drifts; a behind clock would drop real crashes.
//
// Both sides are the engine's: Docker's die and stop events carry timeNano
// and its inspect has State.StartedAt, taken before the new process starts.
// The previous run's die is stamped before that, since its start must wait
// for the exit to be recorded; only a start that reaches dockerd while it is
// still recording that exit (microseconds) can be stamped first, and that
// die is then handled as before. containerd's exit carries the shim's
// exited_at, and the driver takes its start time after deleting the old task
// and before making the new one, on the same host clock. gVisor runs under
// either engine and is covered by both. Firecracker, WASM and isolate send
// no exit events (restart_on_failure.go).
//
// The start times live in memory: events are only ever delivered live, and
// the queues do not outlive the daemon, so no event can be older than a
// start the daemon forgot. An event or a start without a time is handled as
// before.
//
// The same holds across lifetimes of an ID (#1890). A sandbox is destroyed
// and its container's die or destroy event is still queued; a create takes
// the ID again (an Idempotency-Key retry, a failover recreate); the old
// event then read the new row by ID and stopped it, gave back its admission
// slot, or deleted it. So a create records its run's start too
// (createSandbox), and an event is checked two ways before it acts:
//
//   - by the runtime object it names. Docker's container IDs are new for
//     each container, and a warm-pool container or pod has a name of its
//     own, so an event whose container differs from the row's is of another
//     container, and so of another lifetime or an older run.
//   - by time, as above. A cold containerd container is named after the
//     sandbox ID, and a pod after it too, so the name repeats across
//     lifetimes. A create's container can only be made once the old one of
//     its name is gone, so the old one's exit and removal are stamped before
//     the new run's start: Docker's State.StartedAt, the containerd driver's
//     clock read after its new container exists, the kubelet's start.
//     Kubernetes times are whole seconds, so an old pod's exit in the same
//     second as the new pod's start is not before it and is handled: the
//     old pod would have to be gone and the new one scheduled and started
//     within that second.
//
// A start record belongs to one lifetime too: a path that deletes a row
// takes back only the start that row's lifetime recorded
// (forgetRunStartOf), as the admission slot is released (releaseSlot).
//
// Each skipped event is logged and counted in
// aerolvm_sandbox_stale_events_total{key=other_container|earlier_run}.
type sandboxRunStarts struct {
	mu      sync.Mutex
	started map[string]time.Time
}

// note records that id's current run started at at. The latest start says
// which run is current, so it replaces any earlier one. A zero at records
// nothing.
func (r *sandboxRunStarts) note(id string, at time.Time) bool {
	if at.IsZero() {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.started == nil {
		r.started = make(map[string]time.Time)
	}
	r.started[id] = at
	return true
}

// predates returns id's current run start and whether an event stamped at
// happened before it. Unknown on either side is not before.
func (r *sandboxRunStarts) predates(id string, at time.Time) (time.Time, bool) {
	if at.IsZero() {
		return time.Time{}, false
	}
	r.mu.Lock()
	start, ok := r.started[id]
	r.mu.Unlock()
	return start, ok && at.Before(start)
}

// at returns id's recorded run start, zero when there is none.
func (r *sandboxRunStarts) at(id string) time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.started[id]
}

// forgetIf drops id's start time only while it is still at: a create's
// rollback takes back its own record and leaves one a later start wrote,
// and so does a path that deleted a row (forgetRunStartOf).
func (r *sandboxRunStarts) forgetIf(id string, at time.Time) {
	if at.IsZero() {
		return
	}
	r.mu.Lock()
	if cur, ok := r.started[id]; ok && cur.Equal(at) {
		delete(r.started, id)
	}
	r.mu.Unlock()
}

// Why an event is not the current run's, as the key of
// aerolvm_sandbox_stale_events_total.
const (
	eventOfAnotherContainer = "other_container"
	eventOfAnEarlierRun     = "earlier_run"
)

// sandboxStaleEventsTotal counts the runtime events skipped as another
// run's (a small fixed key set, no per-sandbox label).
var sandboxStaleEventsTotal = expvar.NewMap("aerolvm_sandbox_stale_events_total")

// eventOfAnotherRun says why event is not about sandbox's current run, or ""
// when it is. Two refs that are both set and differ name two containers. A
// side with no ref, or no time, tells nothing, and the event is handled as
// before.
func (s *Service) eventOfAnotherRun(sandbox *models.Sandbox, event docker.DockerEvent) (string, time.Time) {
	if namesAnotherContainer(sandbox, event) {
		return eventOfAnotherContainer, time.Time{}
	}
	if runStart, old := s.runStarts.predates(sandbox.ID, event.Time); old {
		return eventOfAnEarlierRun, runStart
	}
	return "", time.Time{}
}

// namesAnotherContainer reports whether event and sandbox's row name two
// different containers.
func namesAnotherContainer(sandbox *models.Sandbox, event docker.DockerEvent) bool {
	ref, row := strings.TrimSpace(event.ContainerID), strings.TrimSpace(sandbox.ContainerID)
	return ref != "" && row != "" && ref != row
}

// skipEventOfAnotherRun logs and counts an event of another run, and says
// why it is one; "" means the event is this run's, to handle.
func (s *Service) skipEventOfAnotherRun(sandbox *models.Sandbox, event docker.DockerEvent) string {
	why, runStart := s.eventOfAnotherRun(sandbox, event)
	s.noteSkippedEvent(sandbox, event, why, runStart)
	return why
}

// skipStartOfAnotherContainer is skipEventOfAnotherRun for a start event,
// by its container only. A start is not checked by time: its event is
// stamped after its run began, but on kubepod in whole seconds against the
// kubelet's start, so the time could drop a real one.
func (s *Service) skipStartOfAnotherContainer(sandbox *models.Sandbox, event docker.DockerEvent) bool {
	if !namesAnotherContainer(sandbox, event) {
		return false
	}
	s.noteSkippedEvent(sandbox, event, eventOfAnotherContainer, time.Time{})
	return true
}

// noteSkippedEvent logs and counts an event skipped for why; an empty why
// is an event that was handled, and notes nothing.
func (s *Service) noteSkippedEvent(sandbox *models.Sandbox, event docker.DockerEvent, why string, runStart time.Time) {
	if why == "" {
		return
	}
	sandboxStaleEventsTotal.Add(why, 1)
	if s.logger != nil {
		s.logger.Info("ignore runtime event of another run",
			"sandbox_id", sandbox.ID,
			"action", event.Action,
			"why", why,
			"event_container_id", event.ContainerID,
			"container_id", sandbox.ContainerID,
			"exit_code", event.ExitCode,
			"event_time", event.Time,
			"run_started_at", runStart,
		)
	}
}

// forgetRunStartOf drops id's run start after its row's delete, if it is
// still the one deleteRowOfLifetime read. A create of the id that ran once the
// row was gone has recorded its own start by now; dropping that by id
// would let the old container's late die or destroy act on the new
// sandbox, where the container name repeats (cold containerd, kubepod),
// which is #1890 again. The slot is kept by its lifetime the same way
// (releaseSlot).
func (s *Service) forgetRunStartOf(id string, runStart time.Time) {
	s.runStarts.forgetIf(id, runStart)
}

// deleteRowOfLifetime deletes sb's row if it is still sb's lifetime (same
// AuditIncarnationID), and says whether it did. Every row-delete path goes
// through it (#1954): an id lives again after a destroy, and a path that
// comes second to a row (another path deleted it first) or late (a create
// wrote the id's next lifetime since) must not delete by id. A false is
// logged; it is not an error.
//
// It also returns the run start recorded for the id, read just before the
// delete, for forgetRunStartOf once removed is true. A removed row was
// there until this delete, and a create of the id waits for its row to be
// gone (it replays the row while it exists), so the start read is this
// lifetime's. When removed is false the start may be a later lifetime's
// (its create noted it after another path removed this row), and the
// caller must not forget it: that is what the gate on removed is for.
func (s *Service) deleteRowOfLifetime(ctx context.Context, sb *models.Sandbox) (removed bool, runStart time.Time, err error) {
	if s.testBeforeSandboxRowDelete != nil {
		s.testBeforeSandboxRowDelete(sb.ID)
	}
	runStart = s.runStarts.at(sb.ID)
	removed, err = s.store.DeleteLifetime(ctx, sb.ID, sb.AuditIncarnationID)
	if err == nil && !removed && s.logger != nil {
		s.logger.Info("sandbox row already gone or of a later lifetime; its teardown is not this path's",
			"sandbox_id", sb.ID, "audit_incarnation_id", sb.AuditIncarnationID)
	}
	return removed, runStart, err
}

// afterSandboxRowDelete runs the test hook for the window after a row
// delete; nothing in production.
func (s *Service) afterSandboxRowDelete(id string) {
	if s.testAfterSandboxRowDelete != nil {
		s.testAfterSandboxRowDelete(id)
	}
}

// noteRunStart records the start of id's new run, from the runtime's report.
// A stop's expectation still pending belongs to the run before: the stop
// finished before this start could hold the boundary, and its die, if not
// yet handled, is now ignored as older than this run. Left in place, it
// would take the new run's crash for that stop. Only with a start time: with
// none the old run's die is still handled, and needs its expectation.
func (s *Service) noteRunStart(id string, startedAt time.Time) {
	if s.runStarts.note(id, startedAt) {
		s.consumeExpectedStop(id)
	}
}
