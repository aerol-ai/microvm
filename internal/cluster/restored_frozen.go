package cluster

import (
	"errors"
	"expvar"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Frozen rows after a restore (plans/cell-generation-id.md, section 11.6).
// A row whose last write is at or below the current cell generation's cut
// came back from the backup: the cell cannot prove its state. Its sandbox
// may have been deleted after the backup, or moved, so the leader never
// moves such a row on its own, and no owner watcher starts it. Any later
// write ends the freeze, because each is made by someone who acted on the
// row in the new history: the owner's confirm (opConfirmRestoredPlacements),
// the admin's keep, a user's own update, a delete.
//
//	leader path that moves a row ─► restoredFrozen? ─► skip, listed owner_gone or frozen
//	    raced proposal ─► Apply refuses (CheckRestoredFrozen, every server past the gate)
//	owner watcher ─► the owned-recovery answer leaves frozen rows out ─► never started

const (
	// restoredFrozenFSMOpsVersion is the build whose Apply refuses an
	// opReassign of a frozen row, and whose opOrphanOwner keeps a frozen
	// recreate-policy row, when the command carries CheckRestoredFrozen.
	// The leader sets that field only once every Raft server runs it, so
	// every server and every replay applies the entry the same way. The
	// next free version after the action log's origin, 46 (#2171); another
	// PR that takes 47 first moves this to the next free one.
	restoredFrozenFSMOpsVersion = 47

	restoredFrozenFeature = "the restored-row freeze"
)

// ErrRestoredRowFrozen refuses a move of a row the restored cell cannot
// prove. The admin keeps or deletes it (aerolvm unplaced keep|delete), or
// its owner confirms it; then it moves as any other row.
var ErrRestoredRowFrozen = errors.New("cluster: the sandbox's placement is from before the cell's restore and is frozen until its owner or an admin confirms it")

// Reasons a leader pass lists a frozen row under (section 11.6).
const (
	frozenReasonOwnerGone = "owner_gone"
	frozenReasonFrozen    = "frozen"
)

// clusterRestoredFrozenSkips counts each time a leader pass left a frozen
// row in place, by reason. The passes run every few seconds, so it is a
// rate, not a count of rows: it rises after a restore while owners confirm
// their rows, and one that keeps rising long after is rows nobody
// confirmed. The per-row list is the report's (section 11.4).
var clusterRestoredFrozenSkips = expvar.NewMap("aerolvm_cluster_restored_frozen_skips_total")

// clusterOwnedRecoveryFenced counts the owned-recovery reads this server
// answered not authoritative because the worker is on another cell id. A
// worker answered so starts nothing that tick, so one that keeps rising is
// a worker or a server stuck behind a restore.
var clusterOwnedRecoveryFenced = expvar.NewInt("aerolvm_cluster_owned_recovery_fenced_total")

// frozenSkipLogEvery spaces out the log of frozen rows a pass leaves: a
// dead node's rows are met on every dead-owner tick until someone
// decides them.
const frozenSkipLogEvery = time.Minute

// frozenSkipLog logs a pass's frozen rows at most once per
// frozenSkipLogEvery, with how many it left since the last line.
type frozenSkipLog struct {
	mu      sync.Mutex
	last    map[string]time.Time
	skipped map[string]int
}

// note records one skip on path and reports whether to log now, with the
// skips since the last line.
func (l *frozenSkipLog) note(path string, now time.Time) (int, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.last == nil {
		l.last = make(map[string]time.Time)
		l.skipped = make(map[string]int)
	}
	l.skipped[path]++
	if last, ok := l.last[path]; ok && now.Sub(last) < frozenSkipLogEvery {
		return 0, false
	}
	n := l.skipped[path]
	l.last[path] = now
	l.skipped[path] = 0
	return n, true
}

// restoredFrozenLocked reports whether p's last write is from the history
// a restore put back. It reads only the FSM, under f.mu, so the leader's
// check and every server's Apply decide alike. A first id cuts nothing,
// so no row is frozen until a restore.
func (f *placementFSM) restoredFrozenLocked(p Placement) bool {
	cur, ok := f.cellGenerationCurrentLocked()
	return ok && cur.cuts() && p.Version <= cur.CutIndex
}

// restoredFrozen is restoredFrozenLocked under the read lock, for the
// leader's passes. p is the caller's copy, read just before.
func (f *placementFSM) restoredFrozen(p Placement) bool {
	if f == nil {
		return false
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.restoredFrozenLocked(p)
}

// restoredFrozenRow is the proposer-side check every leader path that
// moves a row runs before it proposes: it saves the Raft round trip, and
// it is the only check while a server still runs an older build. reason
// is owner_gone when the row's owner is dead, deleted or no member, else
// frozen.
func (c *Cluster) restoredFrozenRow(p Placement) (frozen bool, reason string) {
	if !c.restoredFrozenNow(p) {
		return false, ""
	}
	return true, c.frozenReason(p)
}

// restoredFrozenNow is the proposer side's answer: the FSM's, and every row
// while this server holds a restore marker. A restored server leads with a
// marker until its restore's id commits, a barrier or more after it starts
// (cell_generation.go). Until then the FSM has no cut, so it calls no row
// frozen, yet every row it holds is from the backup: its own owner watcher
// would start them, and its failover would move them. Apply is unchanged:
// it reads only the FSM, so every server decides alike.
func (c *Cluster) restoredFrozenNow(p Placement) bool {
	if c == nil || c.fsm == nil {
		return false
	}
	return c.cellGenerationMarkerPending() || c.fsm.restoredFrozen(p)
}

// RefuseRestoredFrozen answers ErrRestoredRowFrozen for a sandbox whose
// row is frozen after a restore, and nil for any other (no row included).
// A move that does work before its reassign asks first: a WASM move
// checkpoints and copies the sandbox, and the reassign at the end would
// refuse it only after both (C2 review, P3-2).
func (c *Cluster) RefuseRestoredFrozen(sandboxID string) error {
	if c == nil || c.fsm == nil {
		return nil
	}
	sandboxID = strings.TrimSpace(sandboxID)
	if p, ok := c.fsm.get(sandboxID); ok && c.restoredFrozenNow(p) {
		return fmt.Errorf("%w: %s", ErrRestoredRowFrozen, sandboxID)
	}
	return nil
}

func (c *Cluster) frozenReason(p Placement) string {
	return c.frozenOwnerReason(p.OwnerNodeID)
}

// frozenOwnerReason is frozenReason for a row of this owner: the list and
// the gauge ask once per owner, not per row.
func (c *Cluster) frozenOwnerReason(owner string) string {
	owner = strings.TrimSpace(owner)
	if owner == "" || c.fsm.isNodeDenied(owner) {
		return frozenReasonOwnerGone
	}
	if owner == c.nodeID {
		return frozenReasonFrozen
	}
	if c.gossip == nil {
		return frozenReasonFrozen
	}
	if m, ok := c.gossip.lookupMember(owner); !ok || !m.Alive {
		return frozenReasonOwnerGone
	}
	return frozenReasonFrozen
}

// skipFrozen counts a frozen row a leader path leaves in place, and logs
// it, spaced out per path.
func (c *Cluster) skipFrozen(path string, p Placement, reason string) {
	clusterRestoredFrozenSkips.Add(reason, 1)
	n, log := c.frozenSkips.note(path, time.Now())
	if log && c.logger != nil {
		c.logger.Info("cluster: rows from before the restore stay where they are until their owner or an admin confirms them",
			"path", path, "skipped", n, "last_sandbox_id", p.SandboxID, "owner", p.OwnerNodeID, "reason", reason)
	}
}

// noteOwnedRecoveryFenced counts an owned-recovery read answered not
// authoritative for the cell id, and logs it, spaced out like the skips.
func (c *Cluster) noteOwnedRecoveryFenced(worker, theirs, ours string) {
	clusterOwnedRecoveryFenced.Add(1)
	n, log := c.frozenSkips.note("owned_recovery_fence", time.Now())
	if log && c.logger != nil {
		c.logger.Warn("cluster: owned recovery answered not authoritative: the worker and this server are on different cell ids, so the worker starts nothing until they agree",
			"fenced", n, "worker", worker, "worker_cell_id", theirs, "cell_id", ours)
	}
}

// markRestoredFrozenCheck sets CheckRestoredFrozen on the leader's copy of
// an opReassign or opOrphanOwner once every Raft server applies it, and
// clears it on every other command. The leader decides the field alone,
// as it does ReservedBy and the owner addresses: a sender's flag below the
// gate would be read by the newer servers and not by the older ones, and
// the replicas would then disagree on the row. It runs in stampProposal,
// so a local proposal, a follower's forward and a worker's proposal all
// carry the leader's value. changed reports whether cmd differs from the
// sender's.
func (c *Cluster) markRestoredFrozenCheck(cmd command) (command, bool) {
	want := (cmd.Op == opReassign || cmd.Op == opOrphanOwner) && c.restoredFrozenGateOn()
	if cmd.CheckRestoredFrozen == want {
		return cmd, false
	}
	cmd.CheckRestoredFrozen = want
	return cmd, true
}

// restoredFrozenGateOn reports whether every Raft server applies the
// freeze check (restoredFrozenFSMOpsVersion).
func (c *Cluster) restoredFrozenGateOn() bool {
	// With no active version the gate reads the Raft configuration; a
	// cluster value built without Raft (tests) has none to read.
	if c.fsm == nil || (c.fsm.activeFVValue() <= 0 && (c.raft == nil || c.raft.raft == nil)) {
		return false
	}
	return c.raftServersSupport(restoredFrozenFSMOpsVersion, restoredFrozenFeature) == nil
}

// orphanKeepsFrozenLocked reports whether opOrphanOwner leaves p with its
// owner: a frozen row with the recreate policy is not orphaned, as the
// orphan write would end its freeze and orphan recovery would then move it
// (section 11.6). A frozen row without the policy is orphaned as when its
// worker dies: it starts nothing anywhere.
func (f *placementFSM) orphanKeepsFrozenLocked(cmd command, p Placement) bool {
	return cmd.CheckRestoredFrozen && placementMovableOnFailover(p) && f.restoredFrozenLocked(p)
}

// orphanKeepsFrozen reports whether the leader's next opOrphanOwner will
// carry the freeze check, so its count of the rows it orphans leaves the
// kept ones out.
func (c *Cluster) orphanKeepsFrozen() bool {
	return c.restoredFrozenGateOn()
}

// lazyOrphanKeepsFrozen is orphanKeepsFrozen read once, on first use: a
// pass asks it for each node that is not alive, and most passes meet none.
// Before the rollout finalizes, a read is a Raft configuration read.
func (c *Cluster) lazyOrphanKeepsFrozen() func() bool {
	return sync.OnceValue(c.orphanKeepsFrozen)
}

// ownsFailoverWork reports whether nodeID owns a row the dead-owner loop
// still acts on when the node is dead: any row but a frozen
// recreate-policy one that the orphan write keeps (keepFrozen: the leader
// marks that write, orphanKeepsFrozen). A deleting row counts, as before
// the freeze: it waits on its delete fence. A dead node whose rows are
// all kept frozen is done with. Evicting it again would change nothing,
// and counting it dead would hold the brake for the whole cell while an
// admin decides its rows; the freeze is per row (section 11.6). A write
// that ends a freeze (the owner's confirm, the admin's keep) makes the
// node one to act on again.
//
// A cell never restored has no cut, so the first row answers: the walk
// is longer only for a dead node's frozen rows, and only those of nodes
// the caller found not alive.
func (f *placementFSM) ownsFailoverWork(nodeID string, keepFrozen bool) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	ids := f.ownerIndex[nodeID]
	if ids == nil || ids.Len() == 0 {
		return false
	}
	if !keepFrozen {
		return true
	}
	work := false
	ids.Ascend(func(id string) bool {
		if _, deleting := f.deletingIndex[id]; !deleting {
			// The hot row carries the failover policy and the version,
			// as in orphanableCount.
			if p := f.placements[id]; placementMovableOnFailover(p) && f.restoredFrozenLocked(p) {
				return true
			}
		}
		work = true
		return false
	})
	return work
}
