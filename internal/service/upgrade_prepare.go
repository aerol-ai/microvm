package service

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// The upgrade pre-step (plans/firecracker-v1.18-kvm.md §4.3, D5). A KVM
// stop from before Release A may not have its guest's writes on its kept
// disks; its memory snapshot holds them. Before an upgrade replaces
// anything, this node starts and stops each such stopped sandbox once,
// through the service's own start and stop, while the Firecracker that
// made the stop is still installed: the new stop syncs the disks (A3). A
// sandbox left over boots fresh after the swap, from disks that may lack
// its latest writes (D13).
//
// The rules:
//   - one run at a time per node; a call while one runs gets its progress,
//     and a call with the op of the latest run gets that run, unless that
//     run left sandboxes or could not run: then a new run does the rest;
//   - one sandbox at a time, each re-read under its lifecycle lock: one its
//     user started (or stopped again, flushed) meanwhile is skipped;
//   - the sandbox's stop reason, exit code, wake setting, last error and
//     LastActiveAt are what they were before; no team quota check (the
//     node's work, not the tenant's), and no usage while it runs (usage.go
//     upgradeFlushHidesUptime);
//   - the budget stops the run before its next sandbox, never inside one;
//   - a stop this node's pre-step made that still did not flush is not
//     tried again while this sandboxd runs, so a second run does nothing.

// upgradeFlushReason is the stop reason of the pre-step's stop, which its
// audit record and log carry. The row gets its own reason back right after.
const upgradeFlushReason = "upgrade-flush"

// upgradeFlushStartTimeout bounds one start, as for a restart on failure.
// The stop that follows has no deadline: A3's guest waits keep their caps
// then, and a stop cut by a deadline can leave the VM running.
const upgradeFlushStartTimeout = restartStartTimeout

// upgradeFlushInspectTimeout bounds the runtime's answer, after a failed
// start, to whether the VM runs (flushVMMayRun).
const upgradeFlushInspectTimeout = 10 * time.Second

// auditSubsystemUpgrade names the pre-step's audit records' caller.
const auditSubsystemUpgrade = "upgrade"

// systemActionUpgradeFlush is the audit record of one sandbox's start and
// stop by the pre-step.
const systemActionUpgradeFlush = "upgrade.flush"

// upgradePrepareFirstAnswer is how long a call that starts a run waits for
// it to end before it answers. A node with nothing to flush (every node
// without stopped KVM sandboxes) answers done in one call, so neither the
// upgrade CLI nor the operator polls it.
const upgradePrepareFirstAnswer = 250 * time.Millisecond

// ErrUpgradePrepareStopping refuses a new run while sandboxd shuts down.
var ErrUpgradePrepareStopping = errors.New("sandboxd is shutting down; the upgrade pre-step does not start now")

// stopFlushReader is what the pre-step needs of the Firecracker driver
// (internal/runtime/firecracker StopUnflushed): whether a sandbox's kept
// stop lacks a flush, and when that stop was made.
type stopFlushReader interface {
	StopUnflushed(sandboxID string) (unflushed bool, stoppedAt time.Time, err error)
}

// upgradePrepare is the node's pre-step state. The zero value is ready.
type upgradePrepare struct {
	mu sync.Mutex
	// latest is the latest run, running or done; nil until one runs.
	latest *upgradewire.UpgradePrepareStatus
	// tried: per sandbox, the stop (its manifest's created_at) a run here
	// already started and stopped, or failed to start, and which still
	// did not flush. Not tried again while it is the sandbox's stop.
	tried map[string]time.Time
	// hidden: sandboxes the usage sweep bills as stopped. Zero while a
	// flush holds the sandbox; the flush's end after (upgradeFlushHidesUptime).
	hidden  map[string]time.Time
	nHidden atomic.Int32
	// cancel ends the running run before its next sandbox; done closes
	// when it has returned.
	cancel   context.CancelFunc
	done     chan struct{}
	stopping bool
	// clock is the run's clock for its budget; nil is time.Now (a seam).
	clock func() time.Time
}

func (p *upgradePrepare) now() time.Time {
	if p.clock != nil {
		return p.clock()
	}
	return time.Now()
}

// snapshotLocked copies the latest run for a caller. p.mu is held.
func (p *upgradePrepare) snapshotLocked() upgradewire.UpgradePrepareStatus {
	return snapshotOf(p.latest)
}

// snapshotOf copies run for a caller. p.mu is held.
func snapshotOf(run *upgradewire.UpgradePrepareStatus) upgradewire.UpgradePrepareStatus {
	st := *run
	st.Failures = append([]upgradewire.UpgradePrepareFailure(nil), run.Failures...)
	st.LeftSandboxes = append([]string(nil), run.LeftSandboxes...)
	if st.FinishedAt != nil {
		at := *st.FinishedAt
		st.FinishedAt = &at
	}
	return st
}

// update changes the running run's status under the lock.
func (p *upgradePrepare) update(f func(st *upgradewire.UpgradePrepareStatus)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f(p.latest)
}

// StartUpgradePrepare starts a run with req's budget, or answers the run
// there is: the running one (whatever req says), or the latest one when
// req names its op and that run reached every sandbox. started reports a
// new run. A request it cannot take is upgradewire.ErrBadUpgradePrepareRequest.
func (s *Service) StartUpgradePrepare(ctx context.Context, req upgradewire.UpgradePrepareRequest) (st upgradewire.UpgradePrepareStatus, started bool, err error) {
	budget, err := req.Check()
	if err != nil {
		return upgradewire.UpgradePrepareStatus{}, false, err
	}
	p := &s.upgradePrep
	p.mu.Lock()
	// The latest run with req's op is answered only if it did its work: one
	// that left sandboxes (its budget ran out) or could not run gets a new
	// run for the rest. What it already tried is not tried again (tried).
	if p.latest != nil && (p.latest.State == upgradewire.PrepareRunning || (req.Op != "" && req.Op == p.latest.Op && !p.latest.Unfinished())) {
		defer p.mu.Unlock()
		return p.snapshotLocked(), false, nil
	}
	if p.stopping {
		p.mu.Unlock()
		return upgradewire.UpgradePrepareStatus{}, false, ErrUpgradePrepareStopping
	}
	op := req.Op
	if op == "" {
		op = "prepare-" + time.Now().UTC().Format("20060102T150405Z")
	}
	startedAt := p.now()
	p.latest = &upgradewire.UpgradePrepareStatus{Op: op, State: upgradewire.PrepareRunning, Budget: budget.String(), StartedAt: startedAt.UTC()}
	mine := p.latest
	// Not the request's context: the run outlives the call that started it,
	// and ends only with its budget or sandboxd's shutdown.
	runCtx, cancel := context.WithCancel(withAuditSubsystem(context.WithoutCancel(ctx), auditSubsystemUpgrade))
	p.cancel, p.done = cancel, make(chan struct{})
	done := p.done
	go func() {
		defer close(done)
		defer cancel()
		s.runUpgradePrepare(runCtx, startedAt.Add(budget))
	}()
	p.mu.Unlock()
	wait := time.NewTimer(upgradePrepareFirstAnswer)
	defer wait.Stop()
	select {
	case <-done:
	case <-wait.C:
	case <-ctx.Done():
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	// Its own run: one with another op may have started once it ended.
	return snapshotOf(mine), true, nil
}

// UpgradePrepareStatus is the latest run; ok is false when none has run
// since sandboxd started.
func (s *Service) UpgradePrepareStatus() (upgradewire.UpgradePrepareStatus, bool) {
	p := &s.upgradePrep
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.latest == nil {
		return upgradewire.UpgradePrepareStatus{}, false
	}
	return p.snapshotLocked(), true
}

// StopUpgradePrepare is sandboxd's shutdown: no new run starts, and a
// running one stops before its next sandbox. It waits, within ctx, for the
// sandbox in hand to be stopped again, so no sandbox is left running by a
// shutdown in the middle of its flush.
func (s *Service) StopUpgradePrepare(ctx context.Context) {
	p := &s.upgradePrep
	p.mu.Lock()
	p.stopping = true
	cancel, done := p.cancel, p.done
	p.mu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	select {
	case <-done:
	case <-ctx.Done():
		s.logger.Warn("upgrade pre-step: shutdown did not wait for the sandbox in hand", "error", ctx.Err())
	}
}

// upgradeFlushCandidate is a stopped sandbox whose stop did not flush.
type upgradeFlushCandidate struct {
	sb        *models.Sandbox
	stoppedAt time.Time
}

// runUpgradePrepare is one run, until deadline. It always ends the run's
// status as done.
func (s *Service) runUpgradePrepare(ctx context.Context, deadline time.Time) {
	p := &s.upgradePrep
	defer func() {
		p.update(func(st *upgradewire.UpgradePrepareStatus) {
			at := p.now().UTC()
			st.State, st.Current, st.FinishedAt = upgradewire.PrepareDone, "", &at
		})
		p.mu.Lock()
		st := p.snapshotLocked()
		p.mu.Unlock()
		s.logger.Info("upgrade pre-step done", "op", st.Op, "summary", st.Summary(), "error", st.RunError)
	}()
	queue, err := s.upgradeFlushQueue(ctx)
	if err != nil {
		p.update(func(st *upgradewire.UpgradePrepareStatus) { st.RunError = err.Error() })
		return
	}
	for i, c := range queue {
		if ctx.Err() != nil || !p.now().Before(deadline) {
			rest := candidateIDs(queue[i:])
			p.update(func(st *upgradewire.UpgradePrepareStatus) {
				leave(st, rest...)
				st.BudgetEnded = ctx.Err() == nil
			})
			return
		}
		p.update(func(st *upgradewire.UpgradePrepareStatus) { st.Current = c.sb.ID })
		out := s.flushOne(ctx, c, deadline)
		p.update(func(st *upgradewire.UpgradePrepareStatus) { out.count(st, c.sb.ID) })
		upgradeFlushTotal.Add(out.kind, 1)
		if out.kind == flushLeft {
			// The budget or the shutdown ended the wait for its lock: the
			// rest are left as well.
			rest := candidateIDs(queue[i+1:])
			p.update(func(st *upgradewire.UpgradePrepareStatus) {
				leave(st, rest...)
				st.BudgetEnded = ctx.Err() == nil
			})
			return
		}
	}
}

// leave counts ids as left by the run and names the first
// upgradewire.MaxUpgradePrepareLeft of them, so the operator who reads the
// status knows which sandboxes boot fresh after the swap (D13).
func leave(st *upgradewire.UpgradePrepareStatus, ids ...string) {
	st.Left += len(ids)
	for _, id := range ids {
		if len(st.LeftSandboxes) >= upgradewire.MaxUpgradePrepareLeft {
			return
		}
		st.LeftSandboxes = append(st.LeftSandboxes, id)
	}
}

func candidateIDs(cands []upgradeFlushCandidate) []string {
	ids := make([]string, len(cands))
	for i, c := range cands {
		ids[i] = c.sb.ID
	}
	return ids
}

// upgradeFlushQueue finds the run's sandboxes: this node's stopped KVM
// sandboxes whose kept stop did not flush. It counts them in the run's
// status: Found, AlreadyTried, and Skipped for those it may not start.
func (s *Service) upgradeFlushQueue(ctx context.Context) ([]upgradeFlushCandidate, error) {
	reader, ok := s.firecracker.(stopFlushReader)
	if !ok || reader == nil {
		return nil, nil
	}
	rows, err := s.store.ListByRuntime(ctx, models.RuntimeFirecracker)
	if err != nil {
		return nil, fmt.Errorf("list the Firecracker sandboxes: %w", err)
	}
	var cands []upgradeFlushCandidate
	for _, sb := range rows {
		if sb == nil || sb.Status != models.SandboxStatusStopped {
			continue
		}
		unflushed, stoppedAt, err := reader.StopUnflushed(sb.ID)
		if err != nil {
			// A stop this node cannot read is left to its next start,
			// which answers for it.
			s.logger.Warn("upgrade pre-step: stop not read", "sandbox_id", sb.ID, "error", err)
			continue
		}
		if unflushed {
			cands = append(cands, upgradeFlushCandidate{sb: sb, stoppedAt: stoppedAt})
		}
	}
	owned, err := s.ownedHere(ctx, cands)
	if err != nil {
		// None is started: which of them are this node's is not known.
		ids := candidateIDs(cands)
		s.upgradePrep.update(func(st *upgradewire.UpgradePrepareStatus) {
			st.Found = len(ids)
			leave(st, ids...)
		})
		return nil, err
	}
	cands = owned
	// Oldest stop first: the one most likely made by a Firecracker build
	// whose snapshots the next one cannot load.
	sort.SliceStable(cands, func(i, j int) bool { return cands[i].stoppedAt.Before(cands[j].stoppedAt) })

	p := &s.upgradePrep
	p.mu.Lock()
	defer p.mu.Unlock()
	tried := make(map[string]time.Time, len(p.tried))
	queue := cands[:0]
	for _, c := range cands {
		if at, ok := p.tried[c.sb.ID]; ok && at.Equal(c.stoppedAt) {
			// The same stop as last time: forget nothing, start nothing.
			tried[c.sb.ID] = at
			p.latest.AlreadyTried++
			continue
		}
		p.latest.Found++
		if why := s.upgradeFlushRefusal(c.sb); why != "" {
			s.logger.Info("upgrade pre-step: skipped", "sandbox_id", c.sb.ID, "why", why)
			p.latest.Skipped++
			continue
		}
		queue = append(queue, c)
	}
	// Entries for stops that are gone or changed go: the map never holds
	// more than the node's own unflushed stops.
	p.tried = tried
	return queue, nil
}

// ownedHere keeps the candidates the cluster places on this node. A row of
// another node's sandbox (a failover moved it while this node was away)
// is the stale-ownership sweep's, and a start here would run a second copy.
// Single-node mode keeps them all. Read before any lifecycle lock is taken
// (lifecycle_boundary.go: no ownership read under one).
func (s *Service) ownedHere(ctx context.Context, cands []upgradeFlushCandidate) ([]upgradeFlushCandidate, error) {
	if !s.ClusterEnabled() || len(cands) == 0 {
		return cands, nil
	}
	c := s.Cluster()
	self := ""
	if c != nil {
		self = strings.TrimSpace(c.SelfNodeID())
	}
	if self == "" {
		return nil, errors.New("cluster mode, but this node has no node ID yet: no sandbox is started")
	}
	ids := candidateIDs(cands)
	placements := make(map[string]cluster.Placement, len(ids))
	for start := 0; start < len(ids); start += cluster.MaxPlacementPageLimit {
		end := min(start+cluster.MaxPlacementPageLimit, len(ids))
		batch, err := c.AuthoritativePlacementsByIDs(ctx, ids[start:end])
		if err != nil {
			return nil, fmt.Errorf("read the placements: %w", err)
		}
		for id, pl := range batch {
			placements[id] = pl
		}
	}
	kept := make([]upgradeFlushCandidate, 0, len(cands))
	for _, cand := range cands {
		pl, ok := placements[cand.sb.ID]
		if ok && !pl.IsOrphaned() && strings.TrimSpace(pl.OwnerNodeID) == self {
			kept = append(kept, cand)
		}
	}
	return kept, nil
}

// upgradeFlushRefusal says why the pre-step may not start sb, or "" when
// it may. Each is a start that would change more than the disks: a running
// sandbox, a confidential one whose start this node refuses, one another
// node may own (fenced, or held by a move), one waiting for its restart on
// failure (the stop would cancel it), one the fleet suspended, and one
// whose program exited (a start clears program_exited_at, so its
// destroy_after_exit timer would never run).
func (s *Service) upgradeFlushRefusal(sb *models.Sandbox) string {
	switch {
	case sb.Status != models.SandboxStatusStopped:
		return "not stopped"
	case s.isConfidentialSandbox(sb):
		return "confidential"
	case s.OwnershipFenced(sb.ID):
		return "ownership fenced"
	case !s.movedRowFence(sb).IsZero() || awaitingMovedStart(sb):
		return "held by a move"
	case s.conversionPartWay(sb):
		// Its start would drop the saved stop state (startSandboxLocked)
		// and its stop would keep reason format_conversion, which the
		// conversion's finisher then reads as a running sandbox to boot
		// again. The conversion finishes it first (snapshot_convert.go).
		return "a snapshot format conversion is part way"
	case restartPending(sb):
		return "waiting for its restart on failure"
	case sb.FleetSuspended:
		return "suspended by the fleet"
	case sb.ProgramExitedAt != nil:
		return "its program exited"
	}
	return ""
}

// upgradeFlushTotal counts the pre-step's sandboxes by outcome:
// aerolvm_upgrade_flush_total{key=flushed|unflushed|skipped|failed|left}.
var upgradeFlushTotal = expvar.NewMap("aerolvm_upgrade_flush_total")

// Outcomes of one sandbox, the keys of aerolvm_upgrade_flush_total.
const (
	flushFlushed   = "flushed"
	flushUnflushed = "unflushed"
	flushSkipped   = "skipped"
	flushFailed    = "failed"
	flushLeft      = "left"
)

type flushOutcome struct {
	kind    string
	err     error
	running bool
}

// count adds the outcome to the run's status.
func (o flushOutcome) count(st *upgradewire.UpgradePrepareStatus, id string) {
	st.Current = ""
	switch o.kind {
	case flushFlushed:
		st.Flushed++
	case flushUnflushed:
		st.Unflushed++
	case flushSkipped:
		st.Skipped++
	case flushLeft:
		leave(st, id)
	case flushFailed:
		st.Failed++
		if len(st.Failures) < upgradewire.MaxUpgradePrepareFailures {
			st.Failures = append(st.Failures, upgradewire.UpgradePrepareFailure{SandboxID: id, Error: o.err.Error(), Running: o.running})
		}
	}
}

// flushOne starts and stops one sandbox under its lifecycle lock. The wait
// for the lock ends at the budget's deadline; nothing after it does, so a
// sandbox started is always stopped again.
func (s *Service) flushOne(ctx context.Context, c upgradeFlushCandidate, deadline time.Time) flushOutcome {
	id := c.sb.ID
	p := &s.upgradePrep
	reader, _ := s.firecracker.(stopFlushReader)
	waitCtx, cancelWait := context.WithTimeout(ctx, deadline.Sub(p.now()))
	unlock, err := s.lifecycleLocks.lockCtx(waitCtx, id)
	cancelWait()
	if err != nil {
		return flushOutcome{kind: flushLeft}
	}
	defer unlock()
	// From here on the shutdown does not cut it: StopUpgradePrepare waits.
	work := context.WithoutCancel(ctx)

	// Read again under the lock: its user may have started it, or started
	// and stopped it with a stop that flushed, since the run listed it.
	sb, err := s.store.Get(work, id)
	if errors.Is(err, store.ErrNotFound) {
		return flushOutcome{kind: flushSkipped}
	}
	if err != nil {
		return flushOutcome{kind: flushFailed, err: fmt.Errorf("read: %w", err)}
	}
	if why := s.upgradeFlushRefusal(sb); why != "" {
		s.logger.Info("upgrade pre-step: skipped", "sandbox_id", id, "why", why)
		return flushOutcome{kind: flushSkipped}
	}
	unflushed, _, err := reader.StopUnflushed(id)
	if err != nil {
		return flushOutcome{kind: flushFailed, err: fmt.Errorf("read its stop: %w", err)}
	}
	if !unflushed {
		return flushOutcome{kind: flushSkipped}
	}
	orig := *sb

	done := s.beginSystemActionReason(work, id, systemActionUpgradeFlush, upgradeFlushReason)
	s.hideUpgradeFlushUptime(id)
	out := s.startAndStopForFlush(work, &orig)
	s.endUpgradeFlushUptime(id)
	s.dropFleetMarkFromFlush(work, id)
	done(out.err)
	if out.kind == flushFailed {
		s.logger.Warn("upgrade pre-step: sandbox not flushed", "sandbox_id", id, "running", out.running, "error", out.err)
	}
	if out.kind == flushFlushed {
		return out
	}
	// Not tried again in this sandboxd's life while it is the same stop:
	// the stop the run made, or the one a failed start left.
	if still, at, err := reader.StopUnflushed(id); err == nil && still {
		p.mu.Lock()
		if p.tried == nil {
			p.tried = map[string]time.Time{}
		}
		p.tried[id] = at
		p.mu.Unlock()
	}
	return out
}

// upgradeFlushStart is the flush's start: startSandboxLocked. A test wraps
// it to act between the start's return and the flush's own read of the
// row, as a store that refused the start's read-back of its started row
// and then answered again does: the one way a failed start leaves the row
// started. Nothing else changes it.
var upgradeFlushStart = (*Service).startSandboxLocked

// startAndStopForFlush is the start and the stop. The caller holds the
// lifecycle lock; orig is the row as it was read under it.
func (s *Service) startAndStopForFlush(ctx context.Context, orig *models.Sandbox) flushOutcome {
	id := orig.ID
	startCtx, cancel := context.WithTimeout(ctx, upgradeFlushStartTimeout)
	_, startErr := upgradeFlushStart(s, startCtx, id, startForUpgradeFlush)
	cancel()
	if startErr != nil {
		// After a failed start the VM may still run, whatever the row
		// says. A start that fails after its row says started (the
		// policy read after the run-state write) is committed: the row
		// says started and the VM runs. One that fails after the
		// runtime started the VM but before that is rolled back
		// (undoStart in startSandboxLocked): the VM is stopped and the
		// row says stopped, but if the rollback's stop failed, the VM
		// may run behind that row. So the VM is stopped below, as after
		// a start that worked, unless the row says it is not started
		// and the runtime says it does not run.
		row, err := s.store.Get(ctx, id)
		rowStarted := err == nil && row.Status == models.SandboxStatusStarted
		if !rowStarted && !s.flushVMMayRun(ctx, orig) {
			s.putBackFlushStop(ctx, orig)
			return flushOutcome{kind: flushFailed, err: fmt.Errorf("start: %w", startErr)}
		}
	}
	// The stop's wake rule gives back the wake setting the row had: an
	// armed serverless sandbox is armed again with its wake routes, and
	// any other is stopped as by hand.
	mode := stopModeManual
	if orig.WakeArmed {
		mode = stopModeLifecycle
	}
	_, err := s.stopSandboxLocked(ctx, id, mode, upgradeFlushReason)
	if err != nil {
		// Once more: a stop that failed left the VM running, and nothing
		// else will stop it until its idle timer does.
		s.logger.Warn("upgrade pre-step: stop failed; trying once more", "sandbox_id", id, "error", err)
		if _, err = s.stopSandboxLocked(ctx, id, mode, upgradeFlushReason); err != nil {
			if startErr != nil {
				err = fmt.Errorf("start: %v; then stop: %w", startErr, err)
			} else {
				err = fmt.Errorf("stop: %w", err)
			}
			return flushOutcome{kind: flushFailed, err: err, running: true}
		}
	}
	// The row gets back the stop it had: its reason and exit code, and its
	// last error, which a failed start may have changed. LastActiveAt is
	// kept (the start did not move it).
	s.putBackFlushStop(ctx, orig)
	if startErr != nil {
		return flushOutcome{kind: flushFailed, err: fmt.Errorf("start: %w", startErr)}
	}
	reader, _ := s.firecracker.(stopFlushReader)
	if still, _, err := reader.StopUnflushed(id); err != nil || still {
		return flushOutcome{kind: flushUnflushed}
	}
	return flushOutcome{kind: flushFlushed}
}

// dropFleetMarkFromFlush clears a fleet-suspend mark set while the flush
// held id. The fleet's suspend (StopByOwner, managed build) marks each
// sandbox it lists as started before it takes the sandbox's lock, and the
// flush made this one look started. Its user had stopped it, and the run
// skips a sandbox marked before the flush, so the mark is the flush's
// doing: kept, the fleet's restore would start a sandbox its user stopped.
// The suspend's own stop, which waits for the lock, then finds it stopped.
// A suspend that listed the sandbox during the flush but marks it only
// after the lock is let go is not caught here: that is the same race the
// suspend has with a user's own stop.
func (s *Service) dropFleetMarkFromFlush(ctx context.Context, id string) {
	row, err := s.store.Get(ctx, id)
	if err != nil || !row.FleetSuspended {
		return
	}
	if err := s.store.SetFleetSuspended(ctx, id, false); err != nil {
		s.logger.Warn("upgrade pre-step: the fleet's suspend mark, set during the flush, not cleared", "sandbox_id", id, "error", err)
		return
	}
	s.logger.Info("upgrade pre-step: cleared the fleet's suspend mark set during the flush; its user had stopped it", "sandbox_id", id)
}

// flushVMMayRun reports whether sb's VM may run after a flush start that
// failed with the row not saying started. The runtime says: one it does not
// have, or has stopped, does not run. One it cannot answer for may run, so
// the caller tries the stop rather than leave a VM running unseen.
func (s *Service) flushVMMayRun(ctx context.Context, sb *models.Sandbox) bool {
	rt, err := s.runtimeForSandbox(sb)
	if err != nil {
		// The start failed on this too, before any VM.
		return false
	}
	inspectCtx, cancel := context.WithTimeout(ctx, upgradeFlushInspectTimeout)
	defer cancel()
	state, err := rt.Inspect(inspectCtx, s.runtimeRef(sb))
	switch {
	case errors.Is(err, runtime.ErrInstanceNotFound):
		return false
	case err != nil:
		s.logger.Warn("upgrade pre-step: after a failed start, the runtime did not say whether the VM runs; stopping it", "sandbox_id", sb.ID, "error", err)
		return true
	}
	return state != nil && state.Status == models.SandboxStatusStarted
}

// putBackFlushStop gives the row the stop it had before the flush: its
// reason, exit code and last error, which the flush's stop or a failed
// start changed. Only a row that is stopped is written. The caller holds
// the lifecycle lock.
func (s *Service) putBackFlushStop(ctx context.Context, orig *models.Sandbox) {
	id := orig.ID
	if _, err := s.store.SetStatusReasonIfStatus(ctx, id, models.SandboxStatusStopped, orig.StatusReason, orig.ExitCode); err != nil {
		s.logger.Warn("upgrade pre-step: stop reason not put back", "sandbox_id", id, "error", err)
	}
	row, err := s.store.Get(ctx, id)
	if err != nil || row.Status != models.SandboxStatusStopped || row.LastError == orig.LastError {
		return
	}
	if err := s.store.UpdateStatus(ctx, id, models.SandboxStatusStopped, orig.LastError); err != nil {
		s.logger.Warn("upgrade pre-step: last error not put back", "sandbox_id", id, "error", err)
	}
}

// hideUpgradeFlushUptime marks id as held by a flush: the usage sweep
// bills it as stopped (upgradeFlushHidesUptime).
func (s *Service) hideUpgradeFlushUptime(id string) {
	p := &s.upgradePrep
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.hidden == nil {
		p.hidden = map[string]time.Time{}
	}
	if _, ok := p.hidden[id]; !ok {
		p.nHidden.Add(1)
	}
	p.hidden[id] = time.Time{}
}

// endUpgradeFlushUptime records the end of id's flush. The mark stays
// until the sweep reads the row as it is after the flush.
func (s *Service) endUpgradeFlushUptime(id string) {
	p := &s.upgradePrep
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.hidden[id]; ok {
		p.hidden[id] = time.Now().UTC()
	}
}

// upgradeFlushHidesUptime reports whether the usage sweep bills sb as
// stopped: the pre-step opens no usage window. sb is the row as the sweep
// read it, which may be from during a flush while the sweep emits after
// it. So the mark holds until the sweep reads the row stopped, or started
// by its user since the flush (LastActiveAt moved past the flush's end;
// the flush keeps LastActiveAt). A sandbox the flush could not stop again
// stays hidden until its user acts on it: that run is not the tenant's.
func (s *Service) upgradeFlushHidesUptime(sb *models.Sandbox) bool {
	p := &s.upgradePrep
	if sb == nil || p.nHidden.Load() == 0 {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	end, ok := p.hidden[sb.ID]
	switch {
	case !ok:
		return false
	case end.IsZero():
		return true
	case sb.Status != models.SandboxStatusStarted || sb.LastActiveAt.After(end):
		delete(p.hidden, sb.ID)
		p.nHidden.Add(-1)
		return false
	}
	return true
}
