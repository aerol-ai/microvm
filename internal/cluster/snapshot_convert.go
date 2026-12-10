package cluster

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/pkg/firecracker"
)

// Convert on its own node (plans/firecracker-v1.18-kvm.md D10, §4.5). A
// KVM sandbox's memory snapshot loads only under a Firecracker whose format
// loads it. After an upgrade, a sandbox can be in a format no other node
// loads: a stop made before the upgrade, or a VM that still runs the
// Firecracker it started with. Moving it would fail at the import, and a
// drain would lose it with the machine. So when its source answers the
// release with needs_conversion, and no live worker loads its own format,
// the leader has the source boot it again from its disks in the node's own
// format first (the convert action), and then moves it as usual. Its disks
// are kept; its running programs are lost, as on a host reboot. A target
// never boots a moved sandbox fresh (D6).
//
// The leader sends convert only when the format is the one thing in the
// way (conversionRefusal): the source reports a format of its own, the
// target the move picked loads it and takes the sandbox otherwise (CPU
// type, build, KMS and env keys), and, before the deadline's pass, no live
// worker loads the sandbox's own format, room or not (one that may, waits:
// a conversion costs the sandbox its programs; on the deadline's pass a
// wait costs it everything). The source converts one sandbox at a time,
// under its lifecycle lock, detached from the leader's call, and answers
// converting at once; the leader asks again until it answers converted,
// within the pass's time (convertWaitBudget before the deadline, the whole
// pass on the deadline's), and then moves it in the same pass.
//
// Leader memory, not Raft state (decomMemory.conversions): a sandbox known
// to need converting, or converting, skips the move's handoff and release
// for conversionMemoTTL. Without it, each pass cost such a sandbox a Raft
// write (the handoff opens before the release) and a release on its
// source that holds the sandbox's lock. A new leader remembers nothing:
// its first pass releases once, and the source, which keeps what is under
// way in its own row, answers needs_conversion or converting again. No
// FSM, Raft or owner-watcher change.

const (
	// MoveConverting answers a convert, and a release-snapshot, for a
	// sandbox whose conversion runs on its source now or is part way
	// through there (its row says so). The leader sends convert again, which
	// finishes it, and moves the sandbox only after. A leader from before
	// reads it as an error and tries the release again later.
	MoveConverting = "converting"
	// MoveConverted answers a convert for a sandbox whose snapshot is in
	// its node's own format, with nothing left to put back: there is
	// nothing to do, and the leader moves it as usual.
	MoveConverted = "converted"
	// MoveConvertWaitPrefix starts the answer to a convert the source
	// cannot start now, followed by why: another conversion runs there (one
	// at a time), it has no room to boot the sandbox, or its last try failed
	// a moment ago. Nothing changed; the leader asks again while it waits.
	MoveConvertWaitPrefix = "waits: "

	// conversionMemoTTL is how long the leader trusts what a source said of
	// a sandbox's format before it releases again to ask. A user's start
	// or stop can change the format, so it is not kept for the whole
	// decommission; a stale entry costs at most a convert that answers
	// converted.
	conversionMemoTTL = MoveFenceTTL
)

var (
	// convertPollEvery is how often the leader asks a source about a
	// conversion it waits for. Vars for tests.
	convertPollEvery = 2 * time.Second
	// convertWaitBudget bounds the leader's wait for a conversion in a
	// pass before the deadline: a fresh boot and a stop take seconds, and a
	// pass's other moves wait for this one. A conversion still running then
	// is waited for by the next pass. The deadline's pass waits for the
	// whole of its own time.
	convertWaitBudget = 2 * time.Minute
)

// SnapshotFormatConverter is the source's half of a conversion. It is
// optional: a worker without it, or from before it, answers the convert
// action with an error, and the sandbox cannot move yet.
type SnapshotFormatConverter interface {
	// ConvertForMove checks, under id's lifecycle lock, that the sandbox
	// is the lifetime the leader means and still needs converting, then
	// starts the conversion on its own and answers MoveConverting. It
	// answers MoveConverted when there is nothing to do, a
	// MoveConvertWaitPrefix answer when it cannot start one now, and
	// "gone" or an error answer otherwise. Safe to repeat at any step.
	ConvertForMove(ctx context.Context, id, lifetime string) string
}

// moveConvertingError is a snapshot move that waits for its source to
// convert the sandbox: the conversion runs (or is queued, waiting) past
// the time this pass gives it. Before the deadline it is not a failed try:
// the next pass asks again, and moves it once it is done. On the
// deadline's pass cause is why the wait ended (the pass's time ran out),
// and it is the last try's failure, which stops the sandbox with the rest.
type moveConvertingError struct {
	source string
	// waits is the source's answer when it could not start one yet; ""
	// while one runs.
	waits string
	cause error
}

func (e *moveConvertingError) Error() string {
	if e.waits != "" {
		what := "it waits to be booted again on " + e.source + " in a snapshot format other workers load: " + strings.TrimPrefix(e.waits, MoveConvertWaitPrefix)
		if e.cause != nil {
			return e.cause.Error() + ": " + what
		}
		return what
	}
	if e.cause != nil {
		return e.cause.Error() + ": it was still being booted again on " + e.source + " in a snapshot format other workers load"
	}
	return "it is being booted again on " + e.source + " in a snapshot format other workers load; it moves once that ends"
}

func (e *moveConvertingError) Unwrap() error { return e.cause }

// conversionMark is what this leader knows of a sandbox that needs
// converting before it can move, for the lifetime it learned it on.
type conversionMark struct {
	incarnation string
	// format is the sandbox's own snapshot format its source named (a
	// version, or MoveSnapshotFormatUnknown).
	format string
	// underWay: its source said it converts it, or that a conversion is
	// part way through there. The leader then only asks the source to
	// finish: a half-done conversion must end where the sandbox began,
	// whatever the fleet now holds.
	underWay bool
	until    time.Time
}

// conversionNeeded is the mark a move's release error means, if any: the
// source answered needs_conversion with the sandbox's format, or
// converting.
func conversionNeeded(err error) (conversionMark, bool) {
	var needs *moveNeedsConversionError
	if errors.As(err, &needs) {
		return conversionMark{format: needs.format}, true
	}
	var converting *moveConvertingError
	if errors.As(err, &converting) {
		return conversionMark{underWay: true}, true
	}
	return conversionMark{}, false
}

// markConversion records that p on nodeID needs converting, for
// conversionMemoTTL from now.
func (c *Cluster) markConversion(nodeID string, p Placement, mark conversionMark) {
	mark.incarnation = strings.TrimSpace(p.IncarnationID)
	mark.until = time.Now().Add(conversionMemoTTL)
	c.moves.mu.Lock()
	defer c.moves.mu.Unlock()
	c.moves.decomLocked(nodeID).conversions[p.SandboxID] = mark
}

// conversionMarkFor is what this leader knows of p on nodeID's conversion
// at now, if anything. An entry of another lifetime, or one past its time,
// is forgotten.
func (c *Cluster) conversionMarkFor(nodeID string, p Placement, now time.Time) (conversionMark, bool) {
	c.moves.mu.Lock()
	defer c.moves.mu.Unlock()
	m := c.moves.decom[nodeID]
	if m == nil {
		return conversionMark{}, false
	}
	mark, ok := m.conversions[p.SandboxID]
	if !ok {
		return conversionMark{}, false
	}
	if mark.incarnation != strings.TrimSpace(p.IncarnationID) || !now.Before(mark.until) {
		delete(m.conversions, p.SandboxID)
		return conversionMark{}, false
	}
	return mark, true
}

// forgetConversion drops what this leader knows of p on nodeID's
// conversion.
func (c *Cluster) forgetConversion(nodeID string, p Placement) {
	c.moves.mu.Lock()
	defer c.moves.mu.Unlock()
	if m := c.moves.decom[nodeID]; m != nil {
		delete(m.conversions, p.SandboxID)
	}
}

// conversionRefusal is why the leader does not convert p on source before
// its move to tm, or "" to convert it. own is the sandbox's own snapshot
// format, as its source named it. A conversion boots the sandbox again,
// so its programs restart: it runs only when the format is the one thing
// in the way, and when it helps.
//
//   - The source must report a format of its own: a conversion writes it,
//     and a node whose probe failed cannot show that any worker loads the
//     result.
//   - tm, the target the move picked, must take the sandbox, its format
//     aside: the node's format, CPU type and build (snapshotTargetFits),
//     and its sealed env key. Otherwise a conversion would leave it as
//     stuck as before, on the next pass too.
//   - No live worker may load the sandbox's own format: one that does, room
//     or not, can take it with its programs once it has room
//     (ownFormatLoader). An unknown format cannot be shown to load
//     anywhere.
func (c *Cluster) conversionRefusal(p Placement, source, tm Member, own string) string {
	node := firecracker.SnapshotFormat(source.Capacity.FirecrackerSnapshotFormat)
	switch {
	case !movesFirecrackerMemory(p):
		return "only a KVM sandbox's memory has a snapshot format"
	case node == firecracker.SnapshotFormatUnknown:
		return source.NodeID + " reports no snapshot format of its own (an older build, or its probe of the binary failed), so a conversion there cannot be shown to help"
	}
	if why := snapshotTargetFits(p, source, tm); why != "" {
		return "a conversion would not let it move: " + why
	}
	if why := sealedEnvKeyRefusal(p, tm); why != "" {
		return "a conversion would not let it move: " + why
	}
	if own == "" || own == MoveSnapshotFormatUnknown {
		return ""
	}
	if loader := c.ownFormatLoader(p, source, own); loader != "" {
		return "worker " + loader + " loads its format and may take it later with its programs, which a conversion would restart"
	}
	return ""
}

// ownFormatTargetNow reports whether a worker that loads p's own format
// (mark's) has room for it now. The usual move then takes it there with
// its programs: the release answers needs_conversion again, and
// releaseSnapshot picks that worker for the format. Never for a
// conversion under way, which must end first, nor for an unknown format,
// which no worker can be shown to load. One read of the fleet, by the
// leader only.
func (c *Cluster) ownFormatTargetNow(p Placement, source Member, mark conversionMark) bool {
	if mark.underWay || mark.format == "" || mark.format == MoveSnapshotFormatUnknown {
		return false
	}
	older := source
	older.Capacity.FirecrackerSnapshotFormat = mark.format
	_, _, err := c.pickSnapshotTarget(p, older, nil)
	return err == nil
}

// ownFormatLoader is a live worker other than source that may load p's
// own snapshot format own and take it, room aside, or "". A worker whose
// heartbeat is late is judged by its last snapshot: its format changes
// only with its binary, and its room is set aside anyway. At fleet size a
// late heartbeat somewhere is the usual case, and must not hold back
// every conversion. Only a worker with no snapshot at all counts as one
// that may load it (a member that has not reported yet): its format is
// unknown, not another one, and a conversion cannot be undone.
func (c *Cluster) ownFormatLoader(p Placement, source Member, own string) string {
	older := source
	older.Capacity.FirecrackerSnapshotFormat = own
	drained, denied := c.fsm.drainedNodesSnapshot(), c.fsm.deniedNodeSet()
	for _, m := range c.membersWithCapacity() {
		if m.NodeID == source.NodeID || !m.Alive || !CanOwnSandboxRole(m.Role) || drained[m.NodeID] || denied[m.NodeID] {
			continue
		}
		if !hasCapacitySnapshot(m.Capacity) {
			return m.NodeID
		}
		if snapshotTargetFits(p, older, m) == "" && sealedEnvKeyRefusal(p, m) == "" {
			return m.NodeID
		}
	}
	return ""
}

// convertBeforeMove has source boot pk's sandbox again in source's own
// snapshot format (D10), waits for it, and returns nil once it is done:
// its snapshot is then one pk's target loads. mark is what the source
// said: a format, or that a conversion is under way there, which is only
// finished, never judged again. lastTry is the deadline's pass: it waits
// for the whole of ctx, the pass's moves' time, and judges only the
// target; any other pass waits convertWaitBudget at most. Any error leaves
// the sandbox where it is, running or stopped as it began, or part way
// through on its source, which finishes it on the next convert.
func (c *Cluster) convertBeforeMove(ctx context.Context, pk movePick, source Member, mark conversionMark, lastTry bool) error {
	p := pk.e.p
	if !mark.underWay {
		// On the deadline's pass no later move with its programs is left:
		// a sandbox not moved now is stopped and goes with the machine. A
		// worker that loads its own format but has no room, or has not
		// reported, cannot take it before then, so only the target is
		// judged. One with room takes it unconverted (ownFormatTargetNow).
		own := mark.format
		if lastTry {
			own = ""
		}
		if why := c.conversionRefusal(p, source, pk.tm, own); why != "" {
			return &moveNeedsConversionError{source: source.NodeID, format: mark.format, why: why}
		}
	}
	var until time.Time
	if !lastTry {
		until = time.Now().Add(convertWaitBudget)
	}
	c.logger.Info("cluster: snapshot move: no worker loads the sandbox's own snapshot format; its node boots it again in its own format first",
		"sandbox_id", p.SandboxID, "source", source.NodeID, "snapshot_format", mark.format, "under_way", mark.underWay)
	// waiting is the source's last answer that it converts, or waits to.
	var waiting *moveConvertingError
	// passEnded is the error when ctx, the pass's moves' time, ends. On the
	// deadline's pass, once the source answered, it says what the last try
	// waited for: the sandbox is stopped with the rest, and its why names
	// the conversion still under way.
	passEnded := func() error {
		if lastTry && waiting != nil {
			waiting.cause = context.Cause(ctx)
			return waiting
		}
		return context.Cause(ctx)
	}
	for {
		cctx, cancel := context.WithTimeout(ctx, moveStepTimeout)
		out, err := c.moveCall(cctx, source, MoveAction{Action: "convert", IDs: []string{p.SandboxID}, Incarnations: moveLifetime(p)})
		cancel()
		if err == nil && out.Error != "" {
			err = errors.New(out.Error)
		}
		answer := out.Results[p.SandboxID]
		switch {
		case err != nil:
			if ctx.Err() != nil {
				return passEnded()
			}
			return &moveNeedsConversionError{source: source.NodeID, format: mark.format, why: source.NodeID + " cannot convert it: " + err.Error()}
		case answer == MoveConverted:
			c.forgetConversion(source.NodeID, p)
			return nil
		case answer == MoveConverting:
			waiting = &moveConvertingError{source: source.NodeID}
			if !mark.underWay {
				mark.underWay = true
				c.markConversion(source.NodeID, p, mark)
			}
		case strings.HasPrefix(answer, MoveConvertWaitPrefix):
			waiting = &moveConvertingError{source: source.NodeID, waits: answer}
		default:
			return &moveNeedsConversionError{source: source.NodeID, format: mark.format, why: source.NodeID + " did not convert it: " + answer}
		}
		if !until.IsZero() && !time.Now().Add(convertPollEvery).Before(until) {
			return waiting
		}
		if !waitOrDone(ctx, convertPollEvery) {
			if lastTry {
				return passEnded()
			}
			return waiting
		}
	}
}
