package service

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Snapshot format conversion, the worker's half (plans/firecracker-v1.18-
// kvm.md D10; the leader's half is cluster/snapshot_convert.go). A KVM
// sandbox whose memory snapshot no live worker loads cannot move. When the
// drain's leader asks (the convert action), this node boots it again from
// its disks in the node's own snapshot format, and the leader then moves
// it as usual. Its disks are kept; its running programs restart, as on a
// host reboot.
//
//   - A running sandbox is stopped (reason format_conversion) and started
//     again. The start cannot load the old snapshot, so it boots fresh
//     from the kept disks (fresh_boot.go).
//   - A stopped one is started the same way and stopped again. Its reason,
//     exit code and wake setting are saved first in the row's
//     conversion_restore column, and put back with the second stop, so it
//     ends stopped as it was. The column is cleared in the same write.
//
// Each step is the row's to tell, so a crash between steps is finished by
// the next convert, from this leader or a new one: a stopped row with
// reason format_conversion is started, a started row with the column set
// is stopped again with the saved state. On a node no drain moves sandboxes
// off, reconcile finishes it instead (finishStrandedConversions). A user's
// start or stop in between wins: it clears the column (startSandboxLocked,
// stopSandboxLocked), and the conversion then leaves the sandbox alone. A
// sandbox released for a move is the move's: no convert touches it.
//
// Not the tenant's activity: no team quota check, LastActiveAt and the
// last error stay, and a stopped sandbox's run is billed as stopped (the
// usage sweep reads the column). One conversion runs at a time on a node,
// under the sandbox's lifecycle lock for the whole run, in the background:
// the convert action answers at once.

// KindSnapshotFormatConversion is the audit record a sandbox's owner reads
// when a drain booted the sandbox again in its node's snapshot format, so
// it could move: the formats, and that its programs restarted.
const KindSnapshotFormatConversion = "node.snapshot_format_conversion"

// conversionRunTimeout bounds one conversion's run: a stop, a fresh boot,
// and for a stopped sandbox a second stop, each of which takes seconds.
const conversionRunTimeout = 5 * time.Minute

var (
	// conversionRetryAfter is how long a sandbox whose conversion failed
	// waits before the next try: the leader asks every few seconds, and a
	// start that fails tends to fail again at once.
	conversionRetryAfter = time.Minute
	// conversionNoEffectWait is how long a sandbox whose conversion worked
	// but left it in a format this node cannot load waits. Each try
	// restarts its programs, so a cause that persists (a binary changed
	// under the boot) must not restart them every minute.
	conversionNoEffectWait = 30 * time.Minute
)

// formatConversionsTotal counts finished conversions by what the sandbox
// was when its conversion began (running, stopped), and failed tries.
var formatConversionsTotal = expvar.NewMap("aerolvm_firecracker_format_conversions_total")

// formatConversions is this node's conversions: the one that runs, and
// each sandbox's last failure while it holds.
type formatConversions struct {
	mu     sync.Mutex
	active string
	failed map[string]conversionFailure
	// wg counts runs, for tests.
	wg sync.WaitGroup
}

type conversionFailure struct {
	why   string
	until time.Time
}

// runs reports whether id's conversion runs now.
func (f *formatConversions) runs(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.active == id
}

// begin claims the node's one conversion for id.
func (f *formatConversions) begin(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.active != "" {
		return false
	}
	f.active = id
	f.wg.Add(1)
	return true
}

// end ends id's run, and keeps its failure, if any, for the next tries.
func (f *formatConversions) end(id string, failure *conversionFailure) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.active == id {
		f.active = ""
	}
	if failure != nil {
		if f.failed == nil {
			f.failed = make(map[string]conversionFailure)
		}
		f.failed[id] = *failure
	} else {
		delete(f.failed, id)
	}
	f.wg.Done()
}

// failure is why id's last conversion failed, while that holds at now.
func (f *formatConversions) failure(id string, now time.Time) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fl, ok := f.failed[id]
	if !ok {
		return "", false
	}
	if !now.Before(fl.until) {
		delete(f.failed, id)
		return "", false
	}
	return fl.why, true
}

// forget drops id's kept failure: the sandbox is gone from this node.
func (f *formatConversions) forget(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.failed, id)
}

// wait waits for every run begun so far. Tests only.
func (f *formatConversions) wait() { f.wg.Wait() }

// conversionStep is what a conversion does next with a sandbox, read from
// its row and its snapshot's format.
type conversionStep int

const (
	// stepNone: its snapshot is in this node's format, nothing saved.
	stepNone conversionStep = iota
	// stepRunning: running in a format this node cannot load: stop it,
	// then start it.
	stepRunning
	// stepResume: stopped by a running sandbox's conversion: start it.
	stepResume
	// stepStopped: stopped in a format this node cannot load: save its
	// stop state, start it, stop it again with that state.
	stepStopped
	// stepRestart: stopped with its stop state saved, still in the old
	// format (the start failed, or never ran): start it, stop it again.
	stepRestart
	// stepFinish: started with its stop state saved: stop it again.
	stepFinish
	// stepPutBack: stopped again with its stop state still saved: put it
	// back.
	stepPutBack
)

// beganRunning reports whether a conversion at step began with the
// sandbox running, for its metric and audit record.
func (st conversionStep) beganRunning() bool { return st == stepRunning || st == stepResume }

// startsFromStopped reports whether step starts a stopped sandbox, which
// needs room on this node first.
func (st conversionStep) startsFromStopped() bool {
	return st == stepResume || st == stepStopped || st == stepRestart
}

// ConvertForMove implements cluster.SnapshotFormatConverter: the convert
// action of a drain's snapshot move. Checked under id's lifecycle lock: it
// is the lifetime the leader means, this node owns it, and it still needs
// converting. Then the conversion runs in the background, holding the lock
// until it ends, and the answer is cluster.MoveConverting. Safe to repeat:
// one that runs answers converting, one that is done converted, and a
// crash part way is finished from what the row says.
func (s *Service) ConvertForMove(ctx context.Context, id, lifetime string) string {
	return s.convert(ctx, id, lifetime, false)
}

// convert is ConvertForMove. finishOnly is a call from outside a drain
// (finishStrandedConversions): it finishes only a conversion the row shows
// part way, and puts back a stopped sandbox's saved state without booting
// it again, as no move waits for the new format.
func (s *Service) convert(ctx context.Context, id, lifetime string, finishOnly bool) string {
	id = strings.TrimSpace(id)
	if s.conversions.runs(id) {
		return cluster.MoveConverting
	}
	unlock, err := s.lifecycleLocks.lockCtx(ctx, id)
	if err != nil {
		return "error: " + err.Error()
	}
	handed := false
	defer func() {
		if !handed {
			unlock()
		}
	}()
	sb, err := s.store.Get(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return MoveGone
	}
	if err != nil {
		return "error: " + err.Error()
	}
	// A convert built from an older placement read stops nothing of a new
	// lifetime of the sandbox, and is told so before anything of this one.
	if !sameLifetime(sb, lifetime) {
		return MoveGone
	}
	// A released sandbox is the move's: a convert that lands after the
	// release (a deposed leader's late poll, or one built before it) saves
	// nothing on its row and starts nothing.
	if s.releasedForMove(sb, time.Now()) {
		return "error: released for a move"
	}
	if c := s.Cluster(); c != nil {
		if p, ok := c.PlacementOf(id); ok && strings.TrimSpace(p.OwnerNodeID) != c.SelfNodeID() {
			return "error: this node no longer owns it"
		}
	}
	// Read under the row's checks, before a call from outside a drain can
	// begin anything: a user's start or stop since the caller read the row
	// cleared what a conversion left, and wins.
	if finishOnly && !s.conversionPartWay(sb) {
		return cluster.MoveConverted
	}
	// Read under the lock: a run ends (and keeps its failure) before it
	// lets go of the lock, so a call that waited for it sees the failure.
	if why, ok := s.conversions.failure(id, time.Now()); ok {
		return cluster.MoveConvertWaitPrefix + why
	}
	step, own, node, err := s.conversionStepFor(ctx, sb)
	if finishOnly && err == nil && step == stepRestart {
		step = stepPutBack
	}
	switch {
	case err != nil:
		return "error: " + err.Error()
	case step == stepNone:
		return cluster.MoveConverted
	case step == stepPutBack:
		if _, err := s.store.FinishConversionRestore(ctx, id, *sb.ConversionRestore); err != nil {
			return "error: " + err.Error()
		}
		return cluster.MoveConverted
	}
	if !s.conversions.begin(id) {
		return cluster.MoveConvertWaitPrefix + "another sandbox's conversion runs on this node, and one runs at a time"
	}
	// Room first, so a node without it changes nothing: the leader asks
	// again on its next pass. Admit holds the room for the start below,
	// which admits again (Admit is per id) and owns it from its call on
	// (startSandboxLocked): one owner lets it go, never two.
	if step.startsFromStopped() && s.admitter != nil {
		if err := s.admitter.Admit(id, capacityRequestFromSandbox(sb)); err != nil {
			s.conversions.end(id, nil)
			return cluster.MoveConvertWaitPrefix + "no room on this node to boot it: " + err.Error()
		}
	}
	handed = true
	go s.runConversion(unlock, sb, step, own, node)
	return cluster.MoveConverting
}

// conversionStepFor is sb's next conversion step on this node, with its
// snapshot's format and the node's. Its row says first: a conversion part
// way through is finished whatever the formats now. Only a KVM sandbox's
// memory has a format, and the node must know its own: a conversion writes
// it.
func (s *Service) conversionStepFor(ctx context.Context, sb *models.Sandbox) (conversionStep, firecracker.SnapshotFormat, firecracker.SnapshotFormat, error) {
	unknown := firecracker.SnapshotFormatUnknown
	if !s.isFirecrackerSandbox(sb) || s.isConfidentialSandbox(sb) {
		return stepNone, unknown, unknown, errors.New("only a KVM Firecracker sandbox's memory snapshot has a format to convert")
	}
	node := firecracker.SnapshotFormat(s.FirecrackerSnapshotFormat())
	r, ok := s.firecracker.(sandboxSnapshotFormats)
	if !ok || node == unknown {
		return stepNone, unknown, node, errors.New("this node's Firecracker snapshot format is unknown, so a conversion here cannot be shown to help")
	}
	saved := sb.ConversionRestore != nil
	if saved && sb.Status == models.SandboxStatusStarted {
		return stepFinish, unknown, node, nil
	}
	// A read error means no VM runs: the driver answers for a running one
	// from memory, before it reads a stop.
	own, running, err := r.SandboxSnapshotFormat(ctx, sb.ID)
	if running && sb.Status == models.SandboxStatusStopped {
		// A start that failed after its VM booted (a route or a row
		// write), whose rollback did not stop it. No step reads right from
		// such a row: a start would boot it twice, a put back or a
		// converted answer would let a release fence a stopped row whose
		// VM still runs here. Reconcile's next pass makes the row say
		// started, and the convert after it finishes from there.
		return stepNone, own, node, errors.New("its row says stopped, but its VM runs: a start failed after the VM booted")
	}
	if !saved && sb.Status == models.SandboxStatusStopped && sb.StatusReason == models.StatusReasonFormatConversion {
		// Only that it does not run counts: a stop whose format cannot
		// be read is booted fresh all the same.
		if err != nil {
			own = unknown
		}
		return stepResume, own, node, nil
	}
	if err != nil {
		return stepNone, unknown, node, err
	}
	needs := snapshotNeedsConversion(node, own, running)
	switch {
	case saved && sb.Status == models.SandboxStatusStopped && needs:
		return stepRestart, own, node, nil
	case saved && sb.Status == models.SandboxStatusStopped:
		return stepPutBack, own, node, nil
	case saved:
		return stepNone, own, node, fmt.Errorf("it is %s with its stop state saved; only a running or a stopped sandbox is converted", sb.Status)
	case !needs:
		return stepNone, own, node, nil
	case running && sb.Status == models.SandboxStatusStarted:
		return stepRunning, own, node, nil
	case !running && sb.Status == models.SandboxStatusStopped:
		return stepStopped, own, node, nil
	}
	return stepNone, own, node, fmt.Errorf("it is %s; only a running or a stopped sandbox is converted", sb.Status)
}

// snapshotNeedsConversion reports whether a sandbox whose snapshot is in
// own needs booting again on a node that writes node. A running VM with no
// recorded format does not: its stop writes one, which the export
// describes and the import checks (moveFormatAnswer). A stopped one with
// none cannot be shown to load anywhere.
func snapshotNeedsConversion(node, own firecracker.SnapshotFormat, running bool) bool {
	if own == firecracker.SnapshotFormatUnknown {
		return !running
	}
	return !node.CanLoad(own)
}

// runConversion runs sb's conversion from step, holding sb's lifecycle
// lock (unlock releases it) until it ends, on a context of its own: the
// leader's call has answered by then. A failure is kept for the next tries
// (conversionRetryAfter); the row says how far it got.
func (s *Service) runConversion(unlock func(), sb *models.Sandbox, step conversionStep, own, node firecracker.SnapshotFormat) {
	var failure *conversionFailure
	// Ended before the lock is let go: the next caller to take the lock
	// then sees no run and this one's failure, never a run that is over.
	defer func() {
		s.conversions.end(sb.ID, failure)
		unlock()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), conversionRunTimeout)
	defer cancel()
	wait := conversionRetryAfter
	err := s.convertSteps(ctx, sb, step, own, node)
	if err == nil {
		err = s.conversionTookEffect(ctx, sb.ID, node)
		if err != nil {
			wait = conversionNoEffectWait
		}
	}
	if err != nil {
		formatConversionsTotal.Add("failed", 1)
		failure = &conversionFailure{why: "its last conversion failed: " + err.Error(), until: time.Now().Add(wait)}
		if s.logger != nil {
			s.logger.Warn("decommission: snapshot format conversion failed; the drain asks again later",
				"sandbox_id", sb.ID, "snapshot_format", own, "node_snapshot_format", node, "retry_in", wait, "error", err)
		}
		return
	}
	if step.beganRunning() {
		formatConversionsTotal.Add("running", 1)
	} else {
		formatConversionsTotal.Add("stopped", 1)
	}
	if s.logger != nil {
		s.logger.Info("decommission: booted a sandbox again in this node's snapshot format so it can move",
			"sandbox_id", sb.ID, "snapshot_format", own, "node_snapshot_format", node, "was_running", step.beganRunning())
	}
}

// convertSteps does step and the steps after it. The caller holds sb's
// lifecycle lock; for a start from stopped it admitted sb already, and
// that room is the start's from its call on: a failed start lets it go,
// or keeps it while the VM may still run (startSandboxLocked).
func (s *Service) convertSteps(ctx context.Context, sb *models.Sandbox, step conversionStep, own, node firecracker.SnapshotFormat) error {
	id := sb.ID
	start := func() error {
		if _, err := s.startSandboxLocked(ctx, id, startForFormatConversion); err != nil {
			return fmt.Errorf("boot it again: %w", err)
		}
		s.noteFormatConversion(ctx, sb, own, node, step.beganRunning())
		return nil
	}
	switch step {
	case stepRunning:
		if _, err := s.stopSandboxLocked(ctx, id, stopModeManual, models.StatusReasonFormatConversion); err != nil {
			return fmt.Errorf("stop it: %w", err)
		}
		return start()
	case stepResume:
		return start()
	case stepStopped:
		saved := models.ConversionRestore{Reason: sb.StatusReason, ExitCode: sb.ExitCode, WakeArmed: sb.WakeArmed, SavedAt: time.Now().UTC()}
		// Saved before the start: from here on, a crash leaves a row that
		// says what to put back.
		if err := s.store.SetConversionRestore(ctx, id, &saved); err != nil {
			if s.admitter != nil {
				s.admitter.Release(id)
			}
			return fmt.Errorf("save its stop state: %w", err)
		}
		if err := start(); err != nil {
			return err
		}
		return s.stopAfterConversion(ctx, id, saved)
	case stepRestart:
		saved := *sb.ConversionRestore
		if err := start(); err != nil {
			return err
		}
		return s.stopAfterConversion(ctx, id, saved)
	case stepFinish:
		return s.stopAfterConversion(ctx, id, *sb.ConversionRestore)
	}
	return nil
}

// stopAfterConversion stops id again, as saved says it was: a wake-armed
// stop is a lifecycle stop, which arms it again (with its wake routes);
// any other a manual one. Then one write puts back its reason and exit
// code and clears the column.
func (s *Service) stopAfterConversion(ctx context.Context, id string, saved models.ConversionRestore) error {
	mode := stopModeManual
	if saved.WakeArmed {
		mode = stopModeLifecycle
	}
	if _, err := s.stopSandboxLocked(ctx, id, mode, models.StatusReasonFormatConversion); err != nil {
		return fmt.Errorf("stop it again: %w", err)
	}
	if _, err := s.store.FinishConversionRestore(ctx, id, saved); err != nil {
		return fmt.Errorf("put back its stop state: %w", err)
	}
	return nil
}

// conversionTookEffect checks that id's snapshot is now in a format this
// node loads. A boot that recorded no format (the binary changed under
// it) would leave it needing a conversion again.
func (s *Service) conversionTookEffect(ctx context.Context, id string, node firecracker.SnapshotFormat) error {
	r, ok := s.firecracker.(sandboxSnapshotFormats)
	if !ok {
		return nil
	}
	own, running, err := r.SandboxSnapshotFormat(ctx, id)
	if err != nil {
		return fmt.Errorf("read its snapshot format after booting it again: %w", err)
	}
	if snapshotNeedsConversion(node, own, running) {
		return fmt.Errorf("booted again, it is still in snapshot format %q, which this node's format %s does not load", own, node)
	}
	return nil
}

// noteFormatConversion writes the D10 record to sb's own audit log, once a
// conversion's start worked.
func (s *Service) noteFormatConversion(ctx context.Context, sb *models.Sandbox, own, node firecracker.SnapshotFormat, wasRunning bool) {
	sink := s.secretAuditSink()
	if sink == nil {
		return
	}
	from := string(own)
	if own == firecracker.SnapshotFormatUnknown {
		from = "an unknown format"
	}
	after := "it was stopped, and is stopped again with its reason and wake setting kept"
	if wasRunning {
		after = "its running programs restarted"
	}
	actor := s.auditActor()
	incarnationID, _ := s.auditIdentityFor(sb.ID)
	ev := SecretAuditEvent{
		Time:      time.Now().UTC(),
		Actor:     actor,
		NodeID:    actor,
		SandboxID: sb.ID,
		Result:    secretAuditResultSuccess,
		Reason: fmt.Sprintf("its worker is being decommissioned, and no other worker loads its memory snapshot's format (%s); "+
			"it was booted again from its kept disks in this node's format (%s) so it can move; %s", from, node, after),
		Kind:          KindSnapshotFormatConversion,
		IncarnationID: incarnationID,
		OwnerRef:      sb.OwnerRef,
		Caller:        s.auditCaller(controlplane.ContextWithSystemCaller(ctx, auditSubsystemDecommission)),
	}
	ensureSecretAuditEventID(&ev)
	sink.Emit(ev)
}

// conversionPartWay reports whether sb's conversion is part way through
// on this node: running now, or a row a crash left between steps. Its
// release answers cluster.MoveConverting, so the leader finishes it first.
func (s *Service) conversionPartWay(sb *models.Sandbox) bool {
	return s.conversions.runs(sb.ID) || sb.ConversionRestore != nil ||
		(sb.Status == models.SandboxStatusStopped && sb.StatusReason == models.StatusReasonFormatConversion)
}

// releasedForMove reports whether sb is released for a move at now, from
// its row: a release stopped it, which only a start with the leader's
// proof that it did not move runs again (resumeLapsedMove), or its fence
// holds. The row is the whole answer: a release writes its reason and time
// with its fence, and drops the fence when that write fails, so this
// process's fence (moves) never holds without the row's. A stopped sandbox
// whose fence lapsed is not released: its user left it stopped, and a
// later pass may still need it converted.
func (s *Service) releasedForMove(sb *models.Sandbox, now time.Time) bool {
	if sb.Status == models.SandboxStatusStopped && sb.StatusReason == statusReasonMoveReleased {
		return true
	}
	return now.Before(s.movedRowFence(sb))
}

// finishStrandedConversions finishes, on a node no drain moves sandboxes
// off, the conversions rows show part way: a crash, a failed step or a
// drain that ended left them. Without it a running sandbox a conversion
// stopped stays stopped, and a stopped one it booted runs unbilled, until
// the next drain. rows is what reconcile already read, so it costs no read
// of its own, and nothing at all while no row is part way (the usual
// case); the drain check is one local FSM read, only then. Each sandbox
// is checked again under its lock (convert): a user's start or stop since
// rows was read wins. The node's one conversion slot keeps it to one run
// at a time; the rest wait for the next pass.
func (s *Service) finishStrandedConversions(ctx context.Context, rows []*models.Sandbox) {
	var ids []string
	for _, sb := range rows {
		if sb.ConversionRestore != nil || (sb.Status == models.SandboxStatusStopped && sb.StatusReason == models.StatusReasonFormatConversion) {
			ids = append(ids, sb.ID)
		}
	}
	if len(ids) == 0 {
		return
	}
	if c := s.Cluster(); c != nil && c.IsNodeDrained(c.SelfNodeID()) {
		// The drain's leader finishes them, and moves them after.
		return
	}
	for _, id := range ids {
		answer := s.convert(ctx, id, "", true)
		if s.logger == nil {
			continue
		}
		// A wait answer (another run, no room, a failure kept) is said
		// by the run or the next pass; only these are news.
		switch {
		case answer == cluster.MoveConverting:
			s.logger.Info("reconcile: finishing a snapshot format conversion left part way outside a drain", "sandbox_id", id)
		case strings.HasPrefix(answer, "error: "):
			s.logger.Warn("reconcile: a snapshot format conversion left part way was not finished; the next pass tries again", "sandbox_id", id, "answer", answer)
		}
	}
}

// dropConversionRestore clears id's saved stop state: a user's start or
// stop won over the conversion. Logged, not returned: the caller's own
// write is done, and a column left set costs one extra stop of a
// sandbox the user started, which the next drain pass does.
func (s *Service) dropConversionRestore(ctx context.Context, id string) {
	if err := s.store.SetConversionRestore(ctx, id, nil); err != nil && !errors.Is(err, store.ErrNotFound) && s.logger != nil {
		s.logger.Warn("decommission: could not clear a conversion's saved stop state", "sandbox_id", id, "error", err)
	}
}

// billedAs is sb as the usage sweep bills it: a stopped sandbox a
// conversion runs (its stop state saved) stays stopped, as nothing of it
// ran for its tenant.
func billedAs(sb *models.Sandbox) *models.Sandbox {
	if sb.ConversionRestore == nil || sb.Status != models.SandboxStatusStarted {
		return sb
	}
	c := *sb
	c.Status = models.SandboxStatusStopped
	return &c
}
