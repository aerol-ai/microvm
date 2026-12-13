package cluster

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"github.com/hashicorp/raft"

	"github.com/aerol-ai/microvm/internal/version"
)

// A server refuses to start when its build's FSM op set (fsmOpsVersion) is
// below the cluster's active version (issue #1795, after #1822). Such a
// build would join Raft and apply entries it cannot read: an unknown op
// fails with no change and a field it does not know is dropped. Its copy of
// the cluster state would then drift from the other servers', and a
// snapshot keeps that drift. The leader takes a server like this out of
// Raft once gossip shows its version (removeObsoleteServers), but by then
// it has applied entries; and lost-quorum recovery applies the whole local
// log with this build and saves the result as a new snapshot.
//
// So setupRaft asks before Raft can vote, apply or serve:
//
//   - Raft restores the newest snapshot inside NewRaft, before it starts
//     its goroutines (this repo never sets NoSnapshotRestoreOnStart).
//     Restore asks the guard right after it decodes the snapshot, before it
//     changes anything. Lost-quorum recovery restores the same way, into
//     its own FSM, which gets the same guard.
//   - Raft does not apply the log after the snapshot at start. It applies
//     those entries once it learns they are committed (from the leader, or
//     as leader), which can be moments later, after this check is gone. So
//     the guard reads them too: exactly the entries Raft applies next.
//   - With no snapshot, Restore never runs, and setupRaft reads the whole
//     log before recovery and NewRaft.
//
// Only an opSetActiveVersion or a finalize moves the active version
// (fsm_rollout.go). An op a newer build adds is written only once the
// active version is that new, so the first move past this build is always
// one of these two, and this build can read it. The cheap scan looks for
// one that names a version above this build. Most starts find none and
// read nothing more. When one is found, the guard replays the snapshot and
// the entries up to it in a throwaway FSM, with the real apply code, and
// refuses only if the active version really passes this build: an entry
// the FSM refused (a finalize that lost a race with a rollback) does not
// keep a server that was rolled back from starting.
//
// Nothing here runs on a worker or ingress node (no Raft), or with cluster
// mode off (no Cluster): setupRaft is a server's alone.

// ErrBelowActiveVersion is the refusal: this server's build is below the
// cluster's active version. cmd/sandboxd exits with a status of its own for
// it, so systemd does not start the same build again and again.
var ErrBelowActiveVersion = errors.New("cluster: this server's build is below the cluster's active version")

// BelowActiveVersionError says what the operator needs to fix it.
type BelowActiveVersionError struct {
	NodeID  string
	Build   string // this build's release
	BuildFV int    // this build's fsmOpsVersion
	// ActiveFV is the active version found; Release is the release it was
	// set for, "" when the record does not say.
	ActiveFV int
	Release  string
	// Where is where it was found: the snapshot, or a log entry.
	Where string
}

func (e *BelowActiveVersionError) Error() string {
	release, install := "", fmt.Sprintf("a release whose `sandboxd version` shows fsm ops version %d or more", e.ActiveFV)
	if e.Release != "" {
		release = ", set for release " + e.Release
		install = fmt.Sprintf("release %s or newer (`sandboxd version` shows fsm ops version %d or more)", e.Release, e.ActiveFV)
	}
	return fmt.Sprintf("refusing to start server %s: this sandboxd (%s) applies FSM ops version %d, "+
		"but the cluster's active version is %d%s (found in %s). "+
		"On this build the server would apply Raft entries it cannot read, and its copy of the cluster state would drift from the other servers'. "+
		"Its Raft state was not changed. Install %s on this node, then start sandboxd again. "+
		"To retire this server instead, remove it from another server with `aerolvm delete node %s`",
		e.NodeID, e.Build, e.BuildFV, e.ActiveFV, release, e.Where, install, e.NodeID)
}

func (e *BelowActiveVersionError) Unwrap() error { return ErrBelowActiveVersion }

// bootVersionGuard is one start's check. Its refusal sticks: once a
// snapshot is refused, Raft tries the older ones, and those are refused too,
// so Raft never falls back to an older state and replays the same entries.
type bootVersionGuard struct {
	nodeID  string
	buildFV int
	logs    raft.LogStore

	mu      sync.Mutex
	refused *BelowActiveVersionError
}

func newBootVersionGuard(nodeID string, buildFV int, logs raft.LogStore) *bootVersionGuard {
	return &bootVersionGuard{nodeID: nodeID, buildFV: buildFV, logs: logs}
}

func (g *bootVersionGuard) refuse(a ActiveVersion, where string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.refused == nil {
		g.refused = &BelowActiveVersionError{
			NodeID: g.nodeID, Build: version.Version, BuildFV: g.buildFV,
			ActiveFV: a.FV, Release: a.Release, Where: where,
		}
	}
	return g.refused
}

// refusal is the refusal, if there was one.
func (g *bootVersionGuard) refusal() *BelowActiveVersionError {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.refused
}

// refusedOr returns the refusal, logged with its fields, when there was
// one; else err. A refused restore reaches setupRaft as Raft's own error
// ("failed to load any existing snapshots"), which says nothing useful.
func (g *bootVersionGuard) refusedOr(err error, logger *slog.Logger) error {
	ref := g.refusal()
	if ref == nil {
		return err
	}
	if logger != nil {
		logger.Error("cluster: refusing to start: this server's build is below the cluster's active version",
			"node_id", ref.NodeID, "build", ref.Build, "build_fv", ref.BuildFV,
			"active_fv", ref.ActiveFV, "active_release", ref.Release, "found_in", ref.Where)
	}
	return ref
}

// checkRestore is Restore's question at start: raw is the snapshot, active
// and applied its active version and the last entry it holds.
func (g *bootVersionGuard) checkRestore(raw []byte, active *ActiveVersion, applied uint64) error {
	if ref := g.refusal(); ref != nil {
		return ref
	}
	if active != nil && active.FV > g.buildFV {
		return g.refuse(*active, "this server's Raft snapshot")
	}
	return g.checkTail(raw, applied+1)
}

// checkWithoutSnapshot reads the whole log when there is no snapshot, so
// Restore will not run. A store that cannot list is left to Raft, which
// lists it too and fails.
func (g *bootVersionGuard) checkWithoutSnapshot(snaps raft.SnapshotStore) error {
	list, err := snaps.List()
	if err != nil || len(list) > 0 {
		return nil
	}
	return g.checkTail(nil, 1)
}

// checkTail refuses when the log from index from on moves the active
// version above this build. raw is the snapshot those entries follow; nil
// for none.
func (g *bootVersionGuard) checkTail(raw []byte, from uint64) error {
	first, err := g.logs.FirstIndex()
	if err != nil {
		return fmt.Errorf("read the raft log's first index: %w", err)
	}
	last, err := g.logs.LastIndex()
	if err != nil {
		return fmt.Errorf("read the raft log's last index: %w", err)
	}
	// Entries below first were compacted after a snapshot that holds them.
	from = max(from, first, 1)
	var found uint64
	var entry raft.Log
	for i := from; i <= last; i++ {
		if err := g.logs.GetLog(i, &entry); err != nil {
			return fmt.Errorf("read raft log entry %d: %w", i, err)
		}
		if entry.Type == raft.LogCommand && raisesActiveAbove(entry.Data, g.buildFV) {
			found = i
		}
	}
	if found == 0 {
		return nil
	}
	return g.replay(raw, from, found)
}

// replay applies raw and the entries from..to to a throwaway FSM, as
// Raft (and lost-quorum recovery) will apply them to the real one, and
// refuses at the first entry that moves the active version above this
// build. The throwaway FSM keeps sandbox specs in memory, not on disk, so
// nothing on this node changes. It runs only when the scan found an entry
// that names a newer version. While it runs, the node holds the snapshot
// twice over: the real Restore's bytes and decoded copy, and the throwaway
// FSM built from the same bytes (not a second read of them).
func (g *bootVersionGuard) replay(raw []byte, from, to uint64) error {
	scratch := newPlacementFSM()
	if raw != nil {
		if err := scratch.restoreSnapshot(raw); err != nil {
			return fmt.Errorf("replay the raft snapshot: %w", err)
		}
	}
	var entry raft.Log
	for i := from; i <= to; i++ {
		if err := g.logs.GetLog(i, &entry); err != nil {
			return fmt.Errorf("read raft log entry %d: %w", i, err)
		}
		if entry.Type != raft.LogCommand {
			continue
		}
		// apply, not Apply: Apply also records the entry's apply wait in
		// this node's Raft metrics, and Raft records these entries itself
		// when it applies them for real.
		scratch.apply(&entry)
		if scratch.activeFVValue() > g.buildFV {
			a, _ := scratch.activeVersionView()
			return g.refuse(a, fmt.Sprintf("Raft log entry %d", i))
		}
	}
	return nil
}

// The JSON keys of the two fields that move the active version. Most
// entries have neither, so the scan decodes only the few that do.
var (
	activeVersionKey = []byte(`"active_version":`)
	rolloutCmdKey    = []byte(`"rollout_cmd":`)
)

// raisesActiveAbove reports whether data is an entry that may move the
// active version above fv: an opSetActiveVersion, or a finalize, to a
// higher version. It does not say the FSM accepts it; replay does.
func raisesActiveAbove(data []byte, fv int) bool {
	if !bytes.Contains(data, activeVersionKey) && !bytes.Contains(data, rolloutCmdKey) {
		return false
	}
	cmd, err := decodeCommand(data)
	if err != nil {
		return false
	}
	switch cmd.Op {
	case opSetActiveVersion:
		return cmd.ActiveVersion != nil && cmd.ActiveVersion.FV > fv
	case opRolloutCommand:
		rc := cmd.RolloutCmd
		return rc != nil && rc.Event == evFinalize && rc.Active != nil && rc.Active.FV > fv
	}
	return false
}
