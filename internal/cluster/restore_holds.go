package cluster

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"strings"
	"time"
)

// Restore holds, the cluster's part (plans/cell-generation-id.md, section
// 11). A node that confirms a reset holds every live local sandbox in the
// id's own transaction (the store writes the holds); the service's release
// pass then reads the restored cell and ends the holds it can prove, and
// for each row the cell still places on this node with the same
// incarnation, the owner proposes opConfirmRestoredPlacements. The op
// rewrites the row under the new history, so the leader may fail it over
// again (section 11.6).
//
//	reset confirm ─► holds + id (one tx) ─► release pass ─► AuthoritativePlacementsByIDs
//	    same node + incarnation ─► opConfirmRestoredPlacements (own rows, CAS) ─► release
//	    delete record ─► release;  anything else ─► held, with its reason

// CellGenerationResetWrite is what a reset's confirm stores with the id:
// the token carry base (nil for none) and, with Hold, the restore holds.
type CellGenerationResetWrite struct {
	CarryBase *CellGenerationCarryBase
	Hold      bool
}

// CellGenerationResetStore is a CellGenerationStore that writes the
// restore holds in the reset's own transaction (store migration 24). A
// store without it holds nothing, as before this build.
type CellGenerationResetStore interface {
	ConfirmCellGenerationReset(ctx context.Context, id, rootCut string, now time.Time, w CellGenerationResetWrite) (CellGenerationRecord, error)
}

const (
	// opConfirmRestoredPlacements is the owner's confirm of rows it proved
	// after a reset. 72 is a placeholder, the next free one after the
	// token uncarry's 71; it is set to the next free one when this lands.
	opConfirmRestoredPlacements opCode = 72

	// restoreHoldFSMOpsVersion is the build that applies
	// opConfirmRestoredPlacements. The leader refuses the op until every
	// Raft server reports it. A placeholder like the opcode.
	restoreHoldFSMOpsVersion = 44

	// MaxRestoredConfirmRows bounds one confirm (section 10): one worker
	// sends one at a time, so 100,000 held rows are 200 Raft writes.
	MaxRestoredConfirmRows = 500
)

// ErrRestoredConfirmInvalid is a confirm with a bad shape.
var ErrRestoredConfirmInvalid = errors.New("cluster: invalid restored placements confirm")

// RestoredPlacementsConfirm carries opConfirmRestoredPlacements: the rows
// NodeID proved under Generation.
type RestoredPlacementsConfirm struct {
	NodeID     string                 `json:"node_id"`
	Generation string                 `json:"generation"`
	Rows       []RestoredPlacementRow `json:"rows"`
}

// RestoredPlacementRow is one proved row: the placement as the owner read
// it, which the apply compares before it rewrites.
type RestoredPlacementRow struct {
	SandboxID     string `json:"sandbox_id"`
	IncarnationID string `json:"incarnation_id"`
	Version       uint64 `json:"version"`
}

// RestoredConfirmResult is the apply's answer.
type RestoredConfirmResult struct {
	Confirmed int `json:"confirmed"`
	Skipped   int `json:"skipped"`
}

// unchangedForActionLog: a confirm that rewrote no row changed nothing
// (actionLogUnchanged). The op carries no stamp today; the answer is fixed
// with the op, at restoreHoldFSMOpsVersion, so a stamp added later logs
// the same on every server.
func (r RestoredConfirmResult) unchangedForActionLog() bool { return r.Confirmed == 0 }

func (r *RestoredPlacementsConfirm) validate() error {
	if r == nil || strings.TrimSpace(r.NodeID) == "" || !validCellGenerationID(r.Generation) {
		return ErrRestoredConfirmInvalid
	}
	if len(r.Rows) == 0 || len(r.Rows) > MaxRestoredConfirmRows {
		return fmt.Errorf("%w: %d rows, want 1 to %d", ErrRestoredConfirmInvalid, len(r.Rows), MaxRestoredConfirmRows)
	}
	seen := make(map[string]struct{}, len(r.Rows))
	for _, row := range r.Rows {
		if strings.TrimSpace(row.SandboxID) == "" || strings.TrimSpace(row.IncarnationID) == "" || row.Version == 0 {
			return fmt.Errorf("%w: row %+v", ErrRestoredConfirmInvalid, row)
		}
		if _, dup := seen[row.SandboxID]; dup {
			return fmt.Errorf("%w: %s twice", ErrRestoredConfirmInvalid, row.SandboxID)
		}
		seen[row.SandboxID] = struct{}{}
	}
	return nil
}

// applyConfirmRestoredPlacementsLocked rewrites each row whose owner,
// incarnation and version still match what the owner proved: a
// compare-and-set, so a row that changed since is skipped. The rewrite
// moves the row's Version to this entry, above the restore's cut. The
// whole op is skipped when the cell's id is no longer the one the rows
// were proved under: a confirm proved under one history never ends a
// freeze in the next (P2-1). It reads only the command and the FSM.
//
// Only the hot row changes (Version and UpdatedUnix; the spec and secret
// handle in the recovery store do not), so it is edited in place, as
// applySetRunStatesLocked does: no recovery-store read or write per row,
// and no I/O that could fail half way through a batch.
func (f *placementFSM) applyConfirmRestoredPlacementsLocked(cmd command, now int64) any {
	rc := cmd.RestoredConfirm
	if err := rc.validate(); err != nil {
		return err
	}
	var out RestoredConfirmResult
	cur, ok := f.cellGenerationCurrentLocked()
	if !ok || cur.ID != rc.Generation {
		out.Skipped = len(rc.Rows)
		return out
	}
	for _, row := range rc.Rows {
		p, exists := f.placements[row.SandboxID]
		// A reservation or a delete in flight is not rewritten: each has
		// its own bookkeeping, and its own op ends it.
		if !exists || p.IsDeleting() || p.IsReserved() || p.OwnerNodeID != rc.NodeID ||
			p.IncarnationID != row.IncarnationID || p.Version != row.Version {
			out.Skipped++
			continue
		}
		p.Version = f.version
		p.UpdatedUnix = now
		f.placements[row.SandboxID] = p
		f.recordPlacementChangeLocked(row.SandboxID, false)
		out.Confirmed++
	}
	return out
}

// RestoreReleaseQuery marks a by-ids read as a release pass's (section 10,
// P3-7): the leader counts it in the slots its token page reads take, and
// answers 503 past them. An older leader ignores it and serves the read.
const RestoreReleaseQuery = "restore_release=true"

// restoreReleaseBusy counts the release reads a server refused at the
// bound.
var restoreReleaseBusy = expvar.NewInt("aerolvm_cluster_restore_release_busy_total")

// BeginRestoreReleaseRead takes one of the slots the token page reads use
// (apiTokenPageReadsMax): after a restore the walks and the release passes
// of every worker reach the leader together, and both cost it an encode.
func (c *Cluster) BeginRestoreReleaseRead() (done func(), ok bool) {
	return c.beginWalkRead(restoreReleaseBusy)
}

// RestoredConfirmSupported reports whether the confirm can commit: every
// live control-plane member and every Raft server runs a build that
// applies it. Until then the release pass waits, holding its rows.
func (c *Cluster) RestoredConfirmSupported() bool {
	if c == nil || c.raft == nil || c.raft.raft == nil {
		return false
	}
	return c.gossip.controlPlaneAtLeast(restoreHoldFSMOpsVersion) &&
		c.raftServersSupport(restoreHoldFSMOpsVersion, "the restored placements confirm") == nil
}

// RestoredConfirmSupported reports whether every live control-plane member
// runs a build that applies the confirm. The leader checks the Raft
// servers; a refusal there leaves the rows held, and the pass goes again.
func (a *Agent) RestoredConfirmSupported() bool {
	if a == nil {
		return false
	}
	return a.gossip.controlPlaneAtLeast(restoreHoldFSMOpsVersion)
}

// RestoreReleasePlacementsByIDs is the release pass's read: the leader's
// copy, as AuthoritativePlacementsByIDs, counted in the leader's slots.
func (c *Cluster) RestoreReleasePlacementsByIDs(ctx context.Context, ids []string) (map[string]Placement, error) {
	if c == nil || c.fsm == nil || (c.leaderTermHook == nil && (c.raft == nil || c.raft.raft == nil)) {
		return nil, errors.New("cluster: authoritative placement read unavailable")
	}
	if leading, _ := c.leaderTerm(); leading {
		return c.AuthoritativePlacementsByIDs(ctx, ids)
	}
	var out map[string]Placement
	path := PublicInternalPlacementsByIDsPath + "?" + LeaderReadQuery + "&" + RestoreReleaseQuery
	if err := c.askLeaderPlacementsByIDs(ctx, ids, path, "restore release read", &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = map[string]Placement{}
	}
	return out, nil
}

// RestoreReleasePlacementsByIDs is the release pass's read: the leader's
// copy, as AuthoritativePlacementsByIDs, counted in the leader's slots.
func (a *Agent) RestoreReleasePlacementsByIDs(ctx context.Context, ids []string) (map[string]Placement, error) {
	return a.fetchPlacementsByIDs(ctx, ids, placementReadRestoreRelease)
}

// RestoreReleaseAuditACL is the release pass's delete-record read of one
// row the cell has no placement for. A server that hosts sandboxes reads
// its own copy.
func (c *Cluster) RestoreReleaseAuditACL(ctx context.Context, sandboxID, incarnationID string) (AuditACL, bool, error) {
	return c.AuditACLForSandbox(ctx, sandboxID, incarnationID)
}

// RestoreReleaseAuditACL is the release pass's delete-record read, marked
// with RestoreReleaseQuery so the server counts it in the same slots as
// the by-ids read and answers 503 past them (C1 review, P3-2): after a
// restore, every row made after the backup costs one, on every worker at
// once. An older server ignores the mark and serves it.
func (a *Agent) RestoreReleaseAuditACL(ctx context.Context, sandboxID, incarnationID string) (AuditACL, bool, error) {
	return a.auditACL(ctx, sandboxID, incarnationID, RestoreReleaseQuery)
}

// admitRestoredConfirm refuses the confirm on the leader while a Raft
// server would not apply it the same way.
func (c *Cluster) admitRestoredConfirm(cmd command) error {
	if cmd.Op != opConfirmRestoredPlacements {
		return nil
	}
	return c.raftServersSupport(restoreHoldFSMOpsVersion, "the restored placements confirm")
}

func restoredConfirmCommand(nodeID, generation string, rows []RestoredPlacementRow) command {
	return command{
		Op:              opConfirmRestoredPlacements,
		RestoredConfirm: &RestoredPlacementsConfirm{NodeID: nodeID, Generation: generation, Rows: rows},
		StampUnixNano:   time.Now().UnixNano(),
	}
}

// ConfirmRestoredPlacements proposes the owner's confirm for rows this
// server proved (a server that hosts sandboxes).
func (c *Cluster) ConfirmRestoredPlacements(ctx context.Context, generation string, rows []RestoredPlacementRow) error {
	if c == nil || c.raft == nil || c.raft.raft == nil {
		return fmt.Errorf("cluster: node holds no placement state")
	}
	return c.applyCommand(ctx, restoredConfirmCommand(c.nodeID, generation, rows))
}

// ConfirmRestoredPlacements proposes the owner's confirm for rows this
// worker proved; the leader takes it only for this node's own rows
// (peerMayPropose).
func (a *Agent) ConfirmRestoredPlacements(ctx context.Context, generation string, rows []RestoredPlacementRow) error {
	if a == nil {
		return fmt.Errorf("cluster: agent is not configured")
	}
	return a.applyCommand(ctx, restoredConfirmCommand(a.nodeID, generation, rows))
}

// ConfirmRestoredPlacements has nothing to confirm with no cluster.
func (n *Noop) ConfirmRestoredPlacements(context.Context, string, []RestoredPlacementRow) error {
	return nil
}
