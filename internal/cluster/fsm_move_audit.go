package cluster

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Move audit summaries: one small record per snapshot move that carried a
// sandbox's audit records (internal/service audit_move_carry.go), kept on
// the placement so the online audit read can tell when the node a move went
// to no longer holds what it took in.
//
// The leader writes it, never a worker. After a snapshot move's import, the
// leader asks the source what it handed off for that release (the
// "audit-handoff" move action) and compares it with what the target says it
// took in (the import's answer). A mismatch fails the import: the target's
// copy is dropped and the move tried again, as for any failed import. Only
// after the swap does the leader propose opRecordMoveAudit with the
// source's summary. So a summary in Raft names a move that happened, and
// what the source, not the target, says it carried.
//
// The apply reads only the command and the placement: the sandbox, its
// lifetime, and that the placement now names the summary's target (the
// swap landed). It never reads a clock: the summary's time (At) is the
// leader's, written into the command, so every replica applies the same. A summary already there (a leader
// that retried the proposal) is not added twice. The list keeps the newest
// maxPlacementAuditHandoffs, oldest dropped first; it goes with the
// placement, and into the post-delete AuditACL, which expires on its own.
// About 250 bytes each as JSON (TestAuditHandoffSize pins the bound), so
// 4 KB for a placement at the cap: at 100k sandboxes that each moved once,
// 25 MB of FSM state, and none for a sandbox that never moved. The online
// read skips a summary older than the audit log's retention, whose
// records retention has cut by then; the cap, not age, bounds the list.
//
// Rolling upgrade: an older server fails an op it does not know, splitting
// the replicas, so the leader proposes none until every Raft server applies
// it (moveAuditFSMOpsVersion), and refuses one forwarded early
// (admitMoveAudit). Until then a move works as it did before, with no
// summary. With cluster mode off there are no moves, so none is written.
const opRecordMoveAudit opCode = 56

// moveAuditFSMOpsVersion is the build that applies opRecordMoveAudit.
const moveAuditFSMOpsVersion = 27

// maxPlacementAuditHandoffs bounds one placement's summaries.
const maxPlacementAuditHandoffs = 16

// AuditHandoff is one move that carried a sandbox's audit records: from
// and to whom, the hash of the source's audit_handoff record, and how many
// records it listed. Complete is false when the source left records of the
// carried kinds behind (auditlog.Handoff.Complete). Index is the Raft index
// the leader recorded it at, and At the leader's clock then (both unset on
// a worker's own answer).
type AuditHandoff struct {
	From     string    `json:"from"`
	To       string    `json:"to"`
	Handoff  string    `json:"handoff"`
	Records  int       `json:"records"`
	Complete bool      `json:"complete,omitempty"`
	Index    uint64    `json:"index,omitempty"`
	At       time.Time `json:"at,omitzero"`
}

// same reports whether a and b name the same handoff.
func (a AuditHandoff) same(b AuditHandoff) bool {
	return a.From == b.From && a.To == b.To && a.Handoff == b.Handoff && a.Records == b.Records && a.Complete == b.Complete
}

// MoveAuditReporter is a worker's half of the leader's compare, for one
// release. Optional: a worker without it gives the leader nothing to
// compare, and no summary is written.
type MoveAuditReporter interface {
	// HandedOffAudit is what this node handed off at its export of
	// sandboxID to target, for the lifetime incarnationID: nil when that
	// export carried nothing. known is false when this node has no word on
	// that export: none since it started, or a later one replaced it.
	HandedOffAudit(sandboxID, target, incarnationID string) (handed *AuditHandoff, known bool)
	// ImportedAudit is what this node took in at its last import of
	// sandboxID from source: nil when it took in nothing.
	ImportedAudit(sandboxID, source string) (imported *AuditHandoff, known bool)
}

var (
	// moveAuditRecordedTotal counts summaries the leader wrote.
	moveAuditRecordedTotal = expvar.NewInt("aerolvm_cluster_move_audit_recorded_total")
	// moveAuditMismatchTotal counts imports failed because the target's
	// answer did not match the source's handoff.
	moveAuditMismatchTotal = expvar.NewInt("aerolvm_cluster_move_audit_mismatch_total")
	// moveAuditUnrecordedTotal counts moves that carried records but left
	// no summary: the source could not say what it handed off, or the
	// proposal failed after the swap.
	moveAuditUnrecordedTotal = expvar.NewInt("aerolvm_cluster_move_audit_unrecorded_total")

	// ErrMoveAuditMismatch is an import whose records the source did not
	// hand off.
	ErrMoveAuditMismatch = errors.New("cluster: the target's import does not match the source's audit handoff")
)

var auditHandoffHashRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

func validAuditHandoff(h AuditHandoff) error {
	switch {
	case strings.TrimSpace(h.From) == "" || strings.TrimSpace(h.To) == "" || h.From == h.To:
		return errors.New("a move audit summary needs two different nodes")
	case !auditHandoffHashRE.MatchString(h.Handoff):
		return errors.New("a move audit summary needs the handoff's hash")
	case h.Records < 0:
		return errors.New("a move audit summary cannot carry fewer than no records")
	}
	return nil
}

// applyRecordMoveAuditLocked adds one summary to the placement the swap
// moved to its target.
func (f *placementFSM) applyRecordMoveAuditLocked(cmd command, index uint64) error {
	h := cmd.MoveAudit
	if h == nil {
		return fmt.Errorf("%w: a move audit record carries no summary", ErrIncarnationConflict)
	}
	if err := validAuditHandoff(*h); err != nil {
		return fmt.Errorf("%w: %v", ErrIncarnationConflict, err)
	}
	id := strings.TrimSpace(cmd.SandboxID)
	p, ok := f.placements[id]
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownSandbox, id)
	}
	if inc := strings.TrimSpace(cmd.ExpectedIncarnationID); inc == "" || strings.TrimSpace(p.IncarnationID) != inc {
		return fmt.Errorf("%w: move audit want %q have %q", ErrIncarnationConflict, inc, p.IncarnationID)
	}
	if strings.TrimSpace(p.OwnerNodeID) != h.To {
		return fmt.Errorf("%w: %s is owned by %q, not the move's target %q", ErrMoveHandoffMoved, id, p.OwnerNodeID, h.To)
	}
	for _, have := range p.AuditHandoffs {
		if have.same(*h) {
			return nil
		}
	}
	add := *h
	add.Index = index
	list := append(append([]AuditHandoff(nil), p.AuditHandoffs...), add)
	if over := len(list) - maxPlacementAuditHandoffs; over > 0 {
		list = list[over:]
	}
	p.AuditHandoffs = list
	f.placements[id] = p
	return nil
}

// moveAuditReplicated reports whether every Raft server applies
// opRecordMoveAudit.
func (c *Cluster) moveAuditReplicated() bool {
	if c == nil || c.raft == nil || c.raft.raft == nil {
		return false
	}
	return c.raftServersSupport(moveAuditFSMOpsVersion, "move audit summaries") == nil
}

// admitMoveAudit is the leader's gate for the op, from this node or
// forwarded by a server.
func (c *Cluster) admitMoveAudit(cmd command) error {
	if cmd.Op == opRecordMoveAudit && !c.moveAuditReplicated() {
		return fmt.Errorf("%w: move audit summaries", ErrClusterVersion)
	}
	return nil
}

// checkMoveAudit is the leader's step after a snapshot move's import: it
// asks the source what it handed off and compares the target's answer. It
// returns the summary to record after the swap (nil when the move carried
// nothing, or the source could not say), or ErrMoveAuditMismatch, which
// fails the import.
func (c *Cluster) checkMoveAudit(ctx context.Context, source Member, target string, p Placement, imported *AuditHandoff) (*AuditHandoff, error) {
	if !c.moveAuditReplicated() {
		return nil, nil
	}
	// The release names the target and the lifetime, so the source answers
	// for this export, never an earlier one.
	out, err := c.moveCall(ctx, source, MoveAction{Action: "audit-handoff", IDs: []string{p.SandboxID}, Target: target,
		Incarnations: map[string]string{p.SandboxID: strings.TrimSpace(p.IncarnationID)}})
	if err == nil && out.Error != "" {
		err = errors.New(out.Error)
	}
	if err != nil {
		// No word from the source: nothing source-backed to record. The
		// move goes on, as without summaries.
		if imported != nil {
			moveAuditUnrecordedTotal.Add(1)
			c.logger.Warn("cluster: snapshot move: the source did not say what audit records it handed off; no summary is recorded",
				"sandbox_id", p.SandboxID, "source", source.NodeID, "err", err)
		}
		return nil, nil
	}
	handed := out.AuditHandoff
	switch {
	case handed == nil && imported == nil:
		return nil, nil
	case handed == nil || imported == nil || !handed.same(*imported):
		moveAuditMismatchTotal.Add(1)
		return nil, fmt.Errorf("%w (source %s, target answered %s)", ErrMoveAuditMismatch, describeAuditHandoff(handed), describeAuditHandoff(imported))
	}
	return handed, nil
}

func describeAuditHandoff(h *AuditHandoff) string {
	if h == nil {
		return "none"
	}
	return fmt.Sprintf("%s->%s %d records, handoff %.16s", h.From, h.To, h.Records, h.Handoff)
}

// recordMoveAudit writes the summary after the swap. Best effort: the move
// happened either way, and a summary that does not land only means the
// online read cannot check this move.
func (c *Cluster) recordMoveAudit(ctx context.Context, p Placement, h *AuditHandoff) {
	if h == nil {
		return
	}
	rec := *h
	rec.At = time.Now().UTC()
	err := c.applyCommand(ctx, command{
		Op:                    opRecordMoveAudit,
		SandboxID:             p.SandboxID,
		ExpectedIncarnationID: strings.TrimSpace(p.IncarnationID),
		MoveAudit:             &rec,
	})
	if err != nil {
		moveAuditUnrecordedTotal.Add(1)
		c.logger.Warn("cluster: snapshot move: the move's audit summary was not recorded", "sandbox_id", p.SandboxID, "err", err)
		return
	}
	moveAuditRecordedTotal.Add(1)
}
