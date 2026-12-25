package cluster

import (
	"errors"
	"expvar"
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
	// every server and every replay applies the entry the same way. A
	// placeholder: the next free version after the restore hold's 43, set
	// when this lands.
	restoredFrozenFSMOpsVersion = 46

	restoredFrozenFeature = "the restored-row freeze"
)

// ErrRestoredRowFrozen refuses a move of a row the restored cell cannot
// prove. The admin keeps or deletes it (aerolvm unplaced keep|delete), or
// its owner confirms it; then it moves as any other row.
var ErrRestoredRowFrozen = errors.New("cluster: the sandbox's placement is from before the cell's restore and is frozen until its owner or an admin confirms it")

// frozenNotMovedReason is a decommission pass's word for a frozen row.
const frozenNotMovedReason = "from before the cell's restore and not yet confirmed; it is not moved until its owner or an admin confirms it (aerolvm unplaced keep|delete --node)"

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
	if c == nil || c.fsm == nil || !c.fsm.restoredFrozen(p) {
		return false, ""
	}
	return true, c.frozenReason(p)
}

func (c *Cluster) frozenReason(p Placement) string {
	owner := strings.TrimSpace(p.OwnerNodeID)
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

// markRestoredFrozenCheck sets CheckRestoredFrozen on the leader's copy of
// an opReassign or opOrphanOwner once every Raft server applies it. It
// runs in stampProposal, so a local proposal, a follower's forward and a
// worker's proposal all carry it.
func (c *Cluster) markRestoredFrozenCheck(cmd command) (command, bool) {
	if cmd.CheckRestoredFrozen || (cmd.Op != opReassign && cmd.Op != opOrphanOwner) {
		return cmd, false
	}
	// With no active version the gate reads the Raft configuration; a
	// cluster value built without Raft (tests) has none to read.
	if c.fsm == nil || (c.fsm.activeFVValue() <= 0 && (c.raft == nil || c.raft.raft == nil)) {
		return cmd, false
	}
	if c.raftServersSupport(restoredFrozenFSMOpsVersion, restoredFrozenFeature) != nil {
		return cmd, false
	}
	cmd.CheckRestoredFrozen = true
	return cmd, true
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
	_, marked := c.markRestoredFrozenCheck(command{Op: opOrphanOwner})
	return marked
}
