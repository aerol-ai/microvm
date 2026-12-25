package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
)

// strictReadCluster is node-n's cluster with two answers for one id: what a
// leader read says (first), and what a strict read says (strict), the read
// with a barrier of its own. A leader whose apply loop stalls (R1), or that
// another server replaced during a pause (R2), answers the first from
// before a failover's move, and refuses the second. The cluster half of
// both is pinned with a real raft in internal/cluster
// (TestStrictReadRefusesWhileTheLeaderApplyLoopStalls,
// TestStrictReadRefusesOnALeaderReplacedDuringAPause).
type strictReadCluster struct {
	*cluster.Noop
	first, strict       map[string]cluster.Placement
	firstErr, strictErr error
	// strictErrOnce: only the first strict read fails with strictErr.
	strictErrOnce bool
	firstAsked    int
	strictAsked   [][]string
}

func newStrictReadCluster() *strictReadCluster {
	return &strictReadCluster{Noop: cluster.NewNoop("node-n", "http://node-n", "")}
}

func (c *strictReadCluster) AuthoritativePlacementsByIDs(_ context.Context, ids []string) (map[string]cluster.Placement, error) {
	c.firstAsked++
	return pick(c.first, ids), c.firstErr
}

func (c *strictReadCluster) StrictPlacementsByIDs(_ context.Context, ids []string) (map[string]cluster.Placement, error) {
	c.strictAsked = append(c.strictAsked, slices.Clone(ids))
	if c.strictErr != nil && (!c.strictErrOnce || len(c.strictAsked) == 1) {
		return nil, c.strictErr
	}
	return pick(c.strict, ids), nil
}

func pick(all map[string]cluster.Placement, ids []string) map[string]cluster.Placement {
	out := map[string]cluster.Placement{}
	for _, id := range ids {
		if p, ok := all[id]; ok {
			out[id] = p
		}
	}
	return out
}

const (
	strictID  = "sb-window"
	strictInc = "inc-sb-window"
)

func ownedBy(node, inc string) map[string]cluster.Placement {
	return map[string]cluster.Placement{strictID: {SandboxID: strictID, OwnerNodeID: node, OwnerAPIURL: "http://" + node, IncarnationID: inc}}
}

// What R1 and R2 make a strict read answer on the real cluster: the read's
// own barrier did not return in time, or the server no longer leads.
var (
	errR1ApplyStall = fmt.Errorf("%w: %w", cluster.ErrStrictReadNotReady, context.DeadlineExceeded)
	errR2Deposed    = fmt.Errorf("%w: %w", cluster.ErrStrictReadNotReady, cluster.ErrNotLeader)
)

// The stale-ownership pass destroys node-n's copy when a read names another
// owner. Its first read is a leader read with no barrier of its own, so
// that "other owner" can be the one from before a failover's move, and
// the copy the new owner's running sandbox. The pass destroys only on a
// strict read that agrees, and a failed strict read destroys nothing.
func TestReconcileStaleOwnershipDestroysOnlyWhenAStrictReadAgrees(t *testing.T) {
	orphaned := ownedBy("node-x", strictInc)
	p := orphaned[strictID]
	p.OwnerState = cluster.PlacementOwnerStateOrphaned
	orphaned[strictID] = p
	cases := []struct {
		name       string
		first      map[string]cluster.Placement
		strict     map[string]cluster.Placement
		strictErr  error
		wantStrict bool
		destroyed  bool
	}{
		{name: "R1: the leader's apply loop stalls", first: ownedBy("node-x", strictInc), strictErr: errR1ApplyStall, wantStrict: true},
		{name: "R2: a leader replaced during a pause", first: ownedBy("node-x", strictInc), strictErr: errR2Deposed, wantStrict: true},
		{name: "the strict read names this node", first: ownedBy("node-x", strictInc), strict: ownedBy("node-n", strictInc), wantStrict: true},
		{name: "the strict read finds it orphaned", first: ownedBy("node-x", strictInc), strict: orphaned, wantStrict: true},
		{name: "the strict read finds no placement", first: ownedBy("node-x", strictInc), strict: nil, wantStrict: true},
		{name: "the strict read names no lifetime", first: ownedBy("node-x", strictInc), strict: ownedBy("node-x", ""), wantStrict: true},
		{name: "the strict read agrees", first: ownedBy("node-x", strictInc), strict: ownedBy("node-x", strictInc), wantStrict: true, destroyed: true},
		{name: "the first read names this node", first: ownedBy("node-n", strictInc), strict: ownedBy("node-x", strictInc)},
		{name: "the first read finds no placement", first: nil, strict: ownedBy("node-x", strictInc)},
		{name: "the first read names no lifetime", first: ownedBy("node-x", ""), strict: ownedBy("node-x", strictInc)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			rt := &recordingRuntime{}
			svc, st, _ := newServiceRuntimeHarness(t, rt)
			svc.cfg.EnableCluster = true
			c := newStrictReadCluster()
			c.first, c.strict, c.strictErr = tc.first, tc.strict, tc.strictErr
			svc.AttachCluster(c)
			seedReplayRow(t, st, strictID, strictInc, time.Now().UTC().Add(-3*time.Hour))

			svc.reconcileStaleOwnership(ctx)

			if c.firstAsked != 1 {
				t.Fatalf("first reads = %d, want 1", c.firstAsked)
			}
			if got := len(c.strictAsked) > 0; got != tc.wantStrict {
				t.Fatalf("strict reads = %v, want one: %v", c.strictAsked, tc.wantStrict)
			}
			_, getErr := st.Get(ctx, strictID)
			if tc.destroyed {
				if len(rt.destroyIDs) != 1 || rt.destroyIDs[0] != strictID || !errors.Is(getErr, store.ErrNotFound) {
					t.Fatalf("a copy a strict read proves stale survived: destroys %v, row %v", rt.destroyIDs, getErr)
				}
				return
			}
			if len(rt.destroyIDs) != 0 || getErr != nil {
				t.Fatalf("destroyed node-n's copy: destroys %v, row %v", rt.destroyIDs, getErr)
			}
		})
	}
}

// The pass takes one strict read for all its candidates, not one per row,
// and asks it only about the candidates.
func TestReconcileStaleOwnershipStrictReadsAllCandidatesAtOnce(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	svc.cfg.EnableCluster = true
	c := newStrictReadCluster()
	c.first, c.strict = map[string]cluster.Placement{}, map[string]cluster.Placement{}
	for _, id := range []string{"sb-a", "sb-b", "sb-c", "sb-mine"} {
		seedReplayRow(t, st, id, "inc-"+id, time.Now().UTC().Add(-3*time.Hour))
		first := "node-x"
		if id == "sb-mine" {
			first = "node-n"
		}
		c.first[id] = cluster.Placement{SandboxID: id, OwnerNodeID: first, IncarnationID: "inc-" + id}
		// The strict read gives every row to this node: nothing goes.
		c.strict[id] = cluster.Placement{SandboxID: id, OwnerNodeID: "node-n", IncarnationID: "inc-" + id}
	}
	svc.AttachCluster(c)

	svc.reconcileStaleOwnership(ctx)

	if len(c.strictAsked) != 1 {
		t.Fatalf("strict reads = %v, want one for all candidates", c.strictAsked)
	}
	asked := slices.Sorted(slices.Values(c.strictAsked[0]))
	if !slices.Equal(asked, []string{"sb-a", "sb-b", "sb-c"}) {
		t.Fatalf("the strict read asked about %v, want the three candidates", asked)
	}
	if len(rt.destroyIDs) != 0 {
		t.Fatalf("destroyed %v, rows a strict read gives to this node", rt.destroyIDs)
	}
}

// The destroy path's obsolete check tears down only this node's copy and
// keeps the placement, so a wrong "obsolete" ends a running copy the
// cluster still places here, and the placement brings it back. "Obsolete"
// stands only once a strict read agrees; any other first answer costs no
// second read.
func TestObsoleteLocalPlacementConfirmsObsoleteWithAStrictRead(t *testing.T) {
	cases := []struct {
		name         string
		first        map[string]cluster.Placement
		strict       map[string]cluster.Placement
		strictErr    error
		wantStrict   bool
		wantObsolete bool
		wantErr      bool
	}{
		{name: "this node owns it", first: ownedBy("node-n", strictInc)},
		{name: "no placement", first: nil},
		{name: "R1: the leader's apply loop stalls", first: ownedBy("node-x", strictInc), strictErr: errR1ApplyStall, wantStrict: true, wantErr: true},
		{name: "R2: a leader replaced during a pause", first: ownedBy("node-x", strictInc), strictErr: errR2Deposed, wantStrict: true, wantErr: true},
		{name: "the strict read names this node", first: ownedBy("node-x", strictInc), strict: ownedBy("node-n", strictInc), wantStrict: true},
		{name: "the strict read finds no placement", first: ownedBy("node-x", strictInc), wantStrict: true},
		{name: "the strict read names no lifetime", first: ownedBy("node-x", strictInc), strict: ownedBy("node-x", ""), wantStrict: true, wantErr: true},
		{name: "the strict read agrees", first: ownedBy("node-x", strictInc), strict: ownedBy("node-x", strictInc), wantStrict: true, wantObsolete: true},
		{name: "a later lifetime", first: ownedBy("node-n", "inc-later"), strict: ownedBy("node-n", "inc-later"), wantStrict: true, wantObsolete: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt := &recordingRuntime{}
			svc, st, _ := newServiceRuntimeHarness(t, rt)
			svc.cfg.EnableCluster = true
			c := newStrictReadCluster()
			c.first, c.strict, c.strictErr = tc.first, tc.strict, tc.strictErr
			svc.AttachCluster(c)
			seedReplayRow(t, st, strictID, strictInc, time.Now().UTC())
			sb, err := st.Get(context.Background(), strictID)
			if err != nil {
				t.Fatal(err)
			}

			_, obsolete, err := svc.obsoleteLocalPlacement(context.Background(), sb)

			if (err != nil) != tc.wantErr || (err != nil && !errors.Is(err, ErrClusterFinalizationUnavailable)) {
				t.Fatalf("err = %v, want one: %v", err, tc.wantErr)
			}
			if obsolete != tc.wantObsolete {
				t.Fatalf("obsolete = %v, want %v", obsolete, tc.wantObsolete)
			}
			if got := len(c.strictAsked) > 0; got != tc.wantStrict {
				t.Fatalf("strict reads = %v, want one: %v", c.strictAsked, tc.wantStrict)
			}
		})
	}
}

// An API destroy on node-n while the leader answers from before the move
// that gave node-n the sandbox: the first read says node-x owns it. Before
// the strict read, the destroy tore down node-n's running copy as an old
// one and kept the placement, which brings the sandbox back. Now the
// destroy fails with nothing torn down, and the caller retries.
func TestDestroySandboxOnAStaleLeaderReadTearsNothingDown(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	svc.cfg.EnableCluster = true
	c := newStrictReadCluster()
	c.first, c.strict = ownedBy("node-x", strictInc), ownedBy("node-n", strictInc)
	svc.AttachCluster(c)
	seedReplayRow(t, st, strictID, strictInc, time.Now().UTC())

	err := svc.DestroySandbox(ctx, strictID)

	if !errors.Is(err, ErrClusterFinalizationUnavailable) {
		t.Fatalf("destroy = %v, want a retryable refusal", err)
	}
	if len(c.strictAsked) == 0 {
		t.Fatal("the destroy took the first read's \"obsolete\" without a strict read")
	}
	if len(rt.destroyIDs) != 0 {
		t.Fatalf("runtime destroyed on a stale read: %v", rt.destroyIDs)
	}
	if _, err := st.Get(ctx, strictID); err != nil {
		t.Fatalf("row removed on a stale read: %v", err)
	}
}

// The delete fence is a raft write that checks owner and lifetime when it
// applies, so a first answer that names a placement needs no second read.
// "No placement" skips the fence, so it stands only once a strict read
// agrees.
func TestBeginDeleteFenceConfirmsNoPlacementWithAStrictRead(t *testing.T) {
	cases := []struct {
		name       string
		first      map[string]cluster.Placement
		strict     map[string]cluster.Placement
		strictErr  error
		wantStrict bool
		wantErr    bool
	}{
		{name: "this node owns it", first: ownedBy("node-n", strictInc)},
		{name: "another node owns it", first: ownedBy("node-x", strictInc), wantErr: true},
		{name: "no placement, and a strict read agrees", wantStrict: true},
		{name: "no placement, but a strict read finds this node's", strict: ownedBy("node-n", strictInc), wantStrict: true},
		{name: "no placement, but a strict read finds another node's", strict: ownedBy("node-x", strictInc), wantStrict: true, wantErr: true},
		{name: "R2: no placement on a leader replaced during a pause", strictErr: errR2Deposed, wantStrict: true, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
			svc.cfg.EnableCluster = true
			c := newStrictReadCluster()
			c.first, c.strict, c.strictErr = tc.first, tc.strict, tc.strictErr
			svc.AttachCluster(c)
			seedReplayRow(t, st, strictID, strictInc, time.Now().UTC())
			sb, err := st.Get(context.Background(), strictID)
			if err != nil {
				t.Fatal(err)
			}

			err = svc.beginSelfOwnedClusterPlacementDeleteStrict(context.Background(), sb)

			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want one: %v", err, tc.wantErr)
			}
			if got := len(c.strictAsked) > 0; got != tc.wantStrict {
				t.Fatalf("strict reads = %v, want one: %v", c.strictAsked, tc.wantStrict)
			}
		})
	}
}

// The unplaced destroy runs the full delete of a row the cluster has no
// placement for. "No placement" is the answer it destroys on, so it asks
// with a strict read only: a leader read can say it from before the
// placement.
func TestDestroyUnplacedLocalSandboxAsksWithAStrictRead(t *testing.T) {
	cases := []struct {
		name      string
		first     map[string]cluster.Placement
		strict    map[string]cluster.Placement
		strictErr error
		once      bool
		destroyed bool
	}{
		{name: "R1: the leader's apply loop stalls", strictErr: errR1ApplyStall},
		{name: "R2: a leader replaced during a pause", strictErr: errR2Deposed},
		// Only its own strict read fails; every later read finds the row
		// placed here. Going on after that error would run the full delete
		// of a placed sandbox, whose own checks then pass.
		{name: "its strict read fails, later reads find it placed here", first: ownedBy("node-n", strictInc), strict: ownedBy("node-n", strictInc), strictErr: errR2Deposed, once: true},
		{name: "the strict read finds a placement", strict: ownedBy("node-n", strictInc)},
		{name: "the strict read finds none", destroyed: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			rt := &recordingRuntime{}
			svc, st, _ := newServiceRuntimeHarness(t, rt)
			svc.cfg.EnableCluster = true
			c := newStrictReadCluster()
			// The leader read says "no placement" unless a row sets
			// first: the unplaced destroy decides on the strict read.
			c.first, c.strict, c.strictErr, c.strictErrOnce = tc.first, tc.strict, tc.strictErr, tc.once
			svc.AttachCluster(c)
			seedReplayRow(t, st, strictID, strictInc, time.Now().UTC().Add(-3*time.Hour))

			err := svc.destroyUnplacedLocalSandbox(ctx, strictID, strictInc, unplacedDestroyedUnproven)

			if (err != nil) != (tc.strictErr != nil) {
				t.Fatalf("err = %v, want the strict read's: %v", err, tc.strictErr)
			}
			if len(c.strictAsked) == 0 {
				t.Fatal("the unplaced destroy never took a strict read")
			}
			_, getErr := st.Get(ctx, strictID)
			if tc.destroyed {
				if len(rt.destroyIDs) != 1 || !errors.Is(getErr, store.ErrNotFound) {
					t.Fatalf("an unplaced row survived: destroys %v, row %v", rt.destroyIDs, getErr)
				}
				return
			}
			if len(rt.destroyIDs) != 0 || getErr != nil {
				t.Fatalf("destroyed a placed row: destroys %v, row %v", rt.destroyIDs, getErr)
			}
		})
	}
}

// placementPages reads in pages of the most one by-ids call takes, merges
// them, and stops at the first failed page.
func TestPlacementPages(t *testing.T) {
	ids := make([]string, cluster.MaxPlacementPageLimit+1)
	for i := range ids {
		ids[i] = fmt.Sprintf("sb-%d", i)
	}
	boom := errors.New("page failed")
	for _, tc := range []struct {
		name      string
		err       error
		wantPages []int
	}{
		{name: "two pages", wantPages: []int{cluster.MaxPlacementPageLimit, 1}},
		{name: "the first page fails", err: boom, wantPages: []int{cluster.MaxPlacementPageLimit}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var pages []int
			got, err := placementPages(context.Background(), ids, func(_ context.Context, page []string) (map[string]cluster.Placement, error) {
				pages = append(pages, len(page))
				if tc.err != nil {
					return nil, tc.err
				}
				return pick(map[string]cluster.Placement{page[0]: {SandboxID: page[0]}, page[len(page)-1]: {SandboxID: page[len(page)-1]}}, page), nil
			})
			if !errors.Is(err, tc.err) || !slices.Equal(pages, tc.wantPages) {
				t.Fatalf("placementPages = %v after pages %v", err, pages)
			}
			if tc.err != nil {
				if got != nil {
					t.Fatalf("a failed read answered %d rows", len(got))
				}
				return
			}
			// Each page answered its first and last id; the last page has one.
			if want := 2*len(tc.wantPages) - 1; len(got) != want {
				t.Fatalf("merged %d rows, want %d", len(got), want)
			}
		})
	}
}
