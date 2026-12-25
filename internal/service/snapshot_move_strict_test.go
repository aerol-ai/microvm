package service

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
)

// strictMoveCluster is a move's cluster whose per-term read answers first
// and whose strict read answers strict, or strictErr.
type strictMoveCluster struct {
	*moveStubCluster
	first     map[string]cluster.Placement
	strict    map[string]cluster.Placement
	strictErr error
	asked     [][]string
}

func (c *strictMoveCluster) AuthoritativePlacementsByIDs(_ context.Context, ids []string) (map[string]cluster.Placement, error) {
	return pick(c.first, ids), nil
}

func (c *strictMoveCluster) StrictPlacementsByIDs(_ context.Context, ids []string) (map[string]cluster.Placement, error) {
	c.asked = append(c.asked, slices.Clone(ids))
	if c.strictErr != nil {
		return nil, c.strictErr
	}
	return pick(c.strict, ids), nil
}

// A move's import is dropped when the leader says the move did not happen,
// or that the id is this node's under another lifetime. A leader replaced
// while paused (R2) still answers from before the swap, so each drop is
// confirmed with a strict read, and a strict read that fails or disagrees
// drops nothing.
func TestMoveInDropsOnlyOnAStrictRead(t *testing.T) {
	ctx := context.Background()
	const id = "sb-vm"
	on := func(owner, inc string) map[string]cluster.Placement {
		return map[string]cluster.Placement{id: {SandboxID: id, OwnerNodeID: owner, IncarnationID: inc}}
	}
	for _, tc := range []struct {
		name      string
		check     bool // through the move-in check's "another lifetime here" branch, else DropMove
		first     map[string]cluster.Placement
		strict    map[string]cluster.Placement
		strictErr error
		wantDrop  bool
	}{
		{name: "drop: R2, the strict read refused", first: on("worker-a", "inc-1"), strictErr: errR2Deposed},
		{name: "drop: the strict read has the swap", first: on("worker-a", "inc-1"), strict: on("worker-b", "inc-1")},
		{name: "drop: the strict read agrees", first: on("worker-a", "inc-1"), strict: on("worker-a", "inc-1"), wantDrop: true},
		{name: "check: R2, the strict read refused", check: true, first: on("worker-b", "inc-0"), strictErr: errR2Deposed},
		{name: "check: the strict read has this lifetime here", check: true, first: on("worker-b", "inc-0"), strict: on("worker-b", "inc-1")},
		{name: "check: the strict read has it elsewhere", check: true, first: on("worker-b", "inc-0"), strict: on("worker-a", "inc-0")},
		{name: "check: the strict read agrees", check: true, first: on("worker-b", "inc-0"), strict: on("worker-b", "inc-0"), wantDrop: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst, rt, c := importedFirecracker(t, moveTimings{})
			sc := &strictMoveCluster{moveStubCluster: c, first: tc.first, strict: tc.strict, strictErr: tc.strictErr}
			dst.AttachCluster(sc)
			var err error
			if tc.check {
				err = dst.checkMovedInOnce(ctx, &moveInCheck{id: id})
			} else {
				err = dst.DropMove(ctx, id, "inc-1")
			}
			_, getErr := dst.store.Get(ctx, id)
			dropped := errors.Is(getErr, store.ErrNotFound) && rt.dropped == 1
			if dropped != tc.wantDrop || (err == nil) != tc.wantDrop || len(sc.asked) != 1 {
				t.Fatalf("dropped = %v (row %v, %d runtime drops), err %v, strict reads %v; want drop %v",
					dropped, getErr, rt.dropped, err, sc.asked, tc.wantDrop)
			}
		})
	}
}
