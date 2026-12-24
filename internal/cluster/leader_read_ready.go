package cluster

import (
	"context"
	"fmt"
)

// ErrLeaderReadNotReady refuses a leader read on a server that leads but
// has not yet proved its copy holds everything an earlier leader
// committed. It is ErrNotLeader to every caller: a 503, asked again.
var ErrLeaderReadNotReady = fmt.Errorf("%w: this leader term's first barrier has not returned", ErrNotLeader)

// LeaderReadGate is a Client whose leader reads wait for its term's
// barrier. Cluster implements it.
type LeaderReadGate interface {
	LeaderReadReady(ctx context.Context) error
}

var _ LeaderReadGate = (*Cluster)(nil)

// LeaderReadReady is c's LeaderReadReady. A client with no gate (Noop, a
// test stub) has no raft log to trail, so it is always ready.
func LeaderReadReady(ctx context.Context, c Client) error {
	if g, ok := c.(LeaderReadGate); ok {
		return g.LeaderReadReady(ctx)
	}
	return nil
}

// LeaderReadReady returns nil when this server's own copy may answer a
// leader read: an authoritative placement read, an owner lookup the
// router trusts over a follower's, a node or enrollment read. Every one of
// them answers "the leader's copy says", and a caller acts on that answer
// for good: the lifecycle reconciler destroys a local copy whose placement
// names another owner, the router answers 404 for a sandbox its copy does
// not hold, an operator takes a 404 on a node as done.
//
// Winning an election does not make that copy current. A follower applies
// an entry only once a leader tells it the entry committed, and raft
// tells it on the next append, not at once. A leader that dies in between
// leaves followers holding entries they have not applied, and the one
// that wins commits them only with its own first entry. Until then its
// copy can name the owner from before a failover the old leader committed
// and its new owner acted on.
//
// So the first leader read of each term waits for a barrier, an entry of
// this term, which commits only after every earlier entry has, and
// returns only once the copy has applied it. The term is latched once it
// returns, so every later read in the term costs three atomic loads. The
// barrier is the shared one authoritative reads use (awaitAuthoritativeFSM):
// the reads that arrive together wait for one barrier, not one each. A
// barrier that fails or outlives ctx refuses the read with
// ErrLeaderReadNotReady, and the next read tries again.
//
// A server with no raft holds the whole truth and is always ready. A
// server that does not lead is ErrNotLeader; its callers have already
// sent the read to the leader.
func (c *Cluster) LeaderReadReady(ctx context.Context) error {
	if c == nil || (c.leaderTermHook == nil && (c.raft == nil || c.raft.raft == nil)) {
		return nil
	}
	leading, term := c.leaderTerm()
	if !leading {
		return ErrNotLeader
	}
	if c.leaderReadTerm.Load() == term {
		return nil
	}
	if err := c.awaitAuthoritativeFSM(ctx); err != nil {
		return fmt.Errorf("%w: %w", ErrLeaderReadNotReady, err)
	}
	// A barrier proves the copy only for the term it ran in. One that
	// returned after another election may have run before it, and another
	// leader may have committed entries in between: the next read runs a
	// barrier of the new term.
	leading, now := c.leaderTerm()
	if !leading {
		return ErrNotLeader
	}
	if now != term {
		return fmt.Errorf("%w: the term changed during the barrier", ErrLeaderReadNotReady)
	}
	c.leaderReadTerm.Store(term)
	return nil
}
