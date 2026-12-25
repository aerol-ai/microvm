package cluster

import (
	"context"
	"errors"
)

// PlacementLookup is implemented by a Client whose PlacementOf can miss
// because a read failed, not because the row is gone. The Agent is one: it
// reads over the network, and its PlacementOf answers a timeout, a 5xx or a
// connection error with the same false as a 404. A Client that reads its
// own FSM copy (Cluster, Noop) leaves it out: its miss is an answer, once
// a restarted server has caught up (LookupPlacement checks CaughtUp).
//
// It is optional, like ShutdownPreparer, so the many test clients that embed
// Noop and override PlacementOf keep working: Noop must not answer for them.
type PlacementLookup interface {
	// LookupPlacement returns found=false with a nil error only when the
	// placement does not exist. A read that did not reach an answer is an
	// error.
	LookupPlacement(ctx context.Context, sandboxID string) (Placement, bool, error)
}

var _ PlacementLookup = (*Agent)(nil)

// errNoPlacementClient answers a lookup with no client to ask.
var errNoPlacementClient = errors.New("cluster: no placement client")

// LookupPlacement reads sandboxID's placement through c and keeps a failed
// read apart from a missing row. A caller that acts on "no placement", or
// remembers it, uses this instead of PlacementOf (#2054: an egress audit
// check leased a failed read as "not owned" and dropped every record for the
// lease's life).
func LookupPlacement(ctx context.Context, c Client, sandboxID string) (Placement, bool, error) {
	if c == nil {
		return Placement{}, false, errNoPlacementClient
	}
	if l, ok := c.(PlacementLookup); ok {
		return l.LookupPlacement(ctx, sandboxID)
	}
	p, ok := c.PlacementOf(sandboxID)
	// A server that restarted and has not caught up may not have the row
	// yet: its miss is not an answer either (catch_up.go, CaughtUp).
	if !ok && !CaughtUp(c) {
		return Placement{}, false, ErrNotCaughtUp
	}
	return p, ok, nil
}
