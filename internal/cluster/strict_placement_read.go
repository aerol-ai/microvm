package cluster

import (
	"context"
	"errors"
	"expvar"
	"fmt"
)

// A strict placement read is the read a node takes just before it destroys
// a sandbox on the answer. It asks the leader, like an authoritative read,
// and the leader runs a barrier of the read's own before it answers:
// VerifyLeader, which proves it still leads, and a raft Barrier, which
// returns once its copy has applied every entry committed before the read
// arrived (awaitAuthoritativeFSM).
//
// An authoritative read is not enough here. After its term's first barrier
// (LeaderReadReady) a leader answers from its copy with no barrier, and two
// things can still make that copy old:
//
//   - R1, an apply stall inside one term. The leader commits an entry and
//     hands it to its FSM goroutine. If that goroutine stalls, the leader
//     answers from before the entry while a follower that heard of the
//     commit has applied it. A failover's move is such an entry: its new
//     owner can recreate the sandbox, and the old answer names the old
//     owner, so the new owner destroys its running copy.
//   - R2, a deposed leader after a pause. A process pause (GC, a VM steal)
//     stops the lease check that would step a cut-off leader down. Another
//     server wins and commits the move; the paused one wakes still sure it
//     leads and answers a read queued during the pause from its old copy.
//
// The barrier closes both: it cannot return while the FSM goroutine
// stalls, and VerifyLeader fails on a server another one has replaced. A
// barrier is a commit round, so only a destroy pays it: the stale-owner
// pass for the rows its first read would destroy, the unplaced destroy,
// and the destroy path's obsolete-copy check when its first read says
// obsolete. Every other read, the create path's included, is unchanged.

// ErrStrictReadNotReady refuses a strict read whose own barrier did not
// return: the server may not lead any more, or its copy may still lack an
// entry committed before the read. It is ErrNotLeader to every caller: a
// 503, asked again, never an answer.
var ErrStrictReadNotReady = fmt.Errorf("%w: the read's own barrier did not return", ErrNotLeader)

// errStrictReadNotStrict refuses an answer that does not say the leader ran
// the read's barrier: a server on an older build ignores the query and
// answers from its copy.
var errStrictReadNotStrict = errors.New("cluster: strict placement read was not strict")

// StrictLeaderReadQuery asks the leader to run the read's own barrier. A
// strict read carries LeaderReadQuery too, so a follower refuses it and
// the agent sends it to the leader first.
const StrictLeaderReadQuery = "strict=true"

// strictPlacementsByIDsPath is the strict read's path on the by-ids route.
const strictPlacementsByIDsPath = PublicInternalPlacementsByIDsPath + "?" + LeaderReadQuery + "&" + StrictLeaderReadQuery

// StrictPlacementsResponse is the leader's answer to a strict read. Strict
// says it ran the read's barrier. A server that ignores the query answers a
// bare placement map, which decodes here with Strict false, and the asker
// refuses it, so a mixed-version cluster delays a destroy and never takes
// one on an unproved answer.
type StrictPlacementsResponse struct {
	Placements map[string]Placement `json:"placements"`
	Strict     bool                 `json:"strict"`
}

// StrictPlacementReader is a Client that can take a strict placement read.
// Cluster and Agent implement it.
type StrictPlacementReader interface {
	StrictPlacementsByIDs(ctx context.Context, ids []string) (map[string]Placement, error)
}

// StrictLeaderReadGate is the leader side of a strict read: the by-ids
// route calls it before it answers one. Cluster implements it.
type StrictLeaderReadGate interface {
	StrictLeaderRead(ctx context.Context) error
}

var (
	_ StrictPlacementReader = (*Cluster)(nil)
	_ StrictPlacementReader = (*Agent)(nil)
	_ StrictLeaderReadGate  = (*Cluster)(nil)
)

// strictReadFailures counts the strict reads that failed. Every destroy
// decision that needs one waits while they fail, so this is what shows an
// operator that destroys are held back: a cell whose servers are not all
// upgraded (an older server answers without the strict mark), or a leader
// that cannot prove it leads. A few during a leader change are normal.
var strictReadFailures = expvar.NewInt("aerolvm_cluster_strict_placement_read_failures_total")

// StrictPlacementsByIDs is c's strict read. A client without one (Noop, a
// test stub) has no raft log to trail, so its authoritative read is the
// whole truth.
func StrictPlacementsByIDs(ctx context.Context, c Client, ids []string) (map[string]Placement, error) {
	var (
		out map[string]Placement
		err error
	)
	if r, ok := c.(StrictPlacementReader); ok {
		out, err = r.StrictPlacementsByIDs(ctx, ids)
	} else {
		out, err = c.AuthoritativePlacementsByIDs(ctx, ids)
	}
	if err != nil {
		strictReadFailures.Add(1)
	}
	return out, err
}

// StrictLeaderRead is c's StrictLeaderRead. A server that cannot run one
// refuses the read: its answer would only look strict.
func StrictLeaderRead(ctx context.Context, c Client) error {
	if g, ok := c.(StrictLeaderReadGate); ok {
		return g.StrictLeaderRead(ctx)
	}
	return ErrStrictReadNotReady
}

// StrictLeaderRead returns nil once this server's copy may answer a strict
// read: it leads, VerifyLeader says it still does, and its FSM has applied
// every entry committed before the call. The barrier is the shared one
// (awaitAuthoritativeFSM), which a caller joins only before it starts, so
// it always starts after the read arrived. A server with no raft holds the
// whole truth.
func (c *Cluster) StrictLeaderRead(ctx context.Context) error {
	if c == nil || (c.leaderTermHook == nil && (c.raft == nil || c.raft.raft == nil)) {
		return nil
	}
	if leading, _ := c.leaderTerm(); !leading {
		return ErrNotLeader
	}
	if err := c.awaitAuthoritativeFSM(ctx); err != nil {
		return fmt.Errorf("%w: %w", ErrStrictReadNotReady, err)
	}
	return nil
}

// StrictPlacementsByIDs is AuthoritativePlacementsByIDs with the read's own
// barrier (see the top of this file). On the leader it runs the barrier
// and reads its copy; elsewhere it asks the leader for a strict read and
// refuses an answer that does not say it is one.
func (c *Cluster) StrictPlacementsByIDs(ctx context.Context, ids []string) (map[string]Placement, error) {
	if c == nil || c.fsm == nil || (c.leaderTermHook == nil && (c.raft == nil || c.raft.raft == nil)) {
		return nil, errors.New("cluster: strict placement read unavailable")
	}
	if leading, _ := c.leaderTerm(); leading {
		if err := c.StrictLeaderRead(ctx); err != nil {
			return nil, err
		}
		return c.fsm.placementsByIDs(ids), nil
	}
	var out StrictPlacementsResponse
	if err := c.askLeaderPlacementsByIDs(ctx, ids, strictPlacementsByIDsPath, "strict placement read", &out); err != nil {
		return nil, err
	}
	return strictPlacements(out)
}

// strictPlacements is out's placements, or an error when the server did not
// run the read's barrier.
func strictPlacements(out StrictPlacementsResponse) (map[string]Placement, error) {
	if !out.Strict {
		return nil, errStrictReadNotStrict
	}
	if out.Placements == nil {
		return map[string]Placement{}, nil
	}
	return out.Placements, nil
}
