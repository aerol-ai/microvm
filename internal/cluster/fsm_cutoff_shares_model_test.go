package cluster

import (
	"fmt"
	"io"
	"math/rand/v2"
	"reflect"
	"testing"

	"github.com/hashicorp/raft"
)

// csModelGateway is one gateway pod in the model: its holder id, the share
// it holds (seq 0: none), and what it spent from it. A pod stops spending
// from a share once it returned it (ack) or its life ran out (expiry).
type csModelGateway struct {
	holder int
	share  CutoffShare
	spent  []CutoffShareRecord
	dead   bool // the share was returned or expired: no more spend
}

// TestCutoffShareModel drives one ledger with random event orders: issues
// at the leader's target (and above it), creates made from a share, acks
// (a return, on shutdown or when asked), pods replaced with and without a
// return (a crash), expiries, stale and re-sent acks, grant changes and
// pauses, and window changes. After every step: U is the sum of its
// entries; an issue never leaves U above the grant; an ack or an expiry
// never raises U; and everything any gateway ever spent is at most U, since
// nothing settles before registration. A second FSM fed the same log, and
// one restored from a snapshot partway, end in the same state.
func TestCutoffShareModel(t *testing.T) {
	seen := map[string]int{}
	for seed := uint64(1); seed <= 40; seed++ {
		t.Run(fmt.Sprint(seed), func(t *testing.T) { csRunModel(t, seed, seen) })
	}
	// The event orders reach every outcome the invariants are about.
	for _, key := range []string{"issued", "no_room", "holder_has_share", "stale_grant", "paused", "no_grant", "acked_with_records",
		"acked_empty", "expired", "no_share", "window_closed", "window_close_refused", "snapshot"} {
		if seen[key] == 0 {
			t.Errorf("no event order reached %q (%v)", key, seen)
		}
	}
}

func csRunModel(t *testing.T, seed uint64, seen map[string]int) {
	rng := rand.New(rand.NewPCG(seed, seed*7919))
	h := newCSFSM(t)
	var logs []*raft.Log
	apply := func(cmd command) any {
		t.Helper()
		payload, err := encodeCommand(cmd)
		if err != nil {
			t.Fatal(err)
		}
		logs = append(logs, &raft.Log{Index: h.index + 1, Data: payload})
		return h.apply(cmd)
	}
	grant := func(n int, paused bool) {
		reason := ""
		if paused {
			reason = "maintenance"
		}
		var g *CutoffGrant
		if n > 0 {
			g = ccGrant(n)
		}
		apply(ccCmd(h.f.createControlRecord().Version, paused, reason, g))
	}
	grant(8+rng.IntN(30), false)

	const pods = 5
	gws := make([]*csModelGateway, pods)
	nextHolder := 1
	for i := range gws {
		gws[i] = &csModelGateway{holder: nextHolder}
		nextHolder++
	}
	var spentEver CutoffAmount
	recordSeq := 0
	snapAt := 100 + rng.IntN(200)
	var snapshot *placementFSM
	snapLogs := -1

	for step := 0; step < 400; step++ {
		before := h.ledger().outstanding
		g := gws[rng.IntN(pods)]
		var cmd command
		kind := rng.IntN(100)
		switch {
		case kind < 25: // issue at the target, sometimes more
			cc := h.f.createControlRecord()
			target := csAmount(1+rng.Int64N(10), 500+rng.Int64N(8000), 256+rng.Int64N(16000))
			if cc.Grant != nil && rng.IntN(2) == 0 {
				gr := grantAmount(*cc.Grant)
				target = CutoffAmount{Sandboxes: max(1, gr.Sandboxes/pods), MilliCPU: max(1, gr.MilliCPU/pods), MemoryMB: max(1, gr.MemoryMB/pods)}
			}
			gid := cc.GrantID
			if gid == 0 || rng.IntN(10) == 0 {
				gid++ // a stale or missing grant id
			}
			cmd = command{Op: opIssueCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(g.holder),
				GatewayID: fmt.Sprintf("gw-%d", g.holder%pods), GrantID: gid, Amount: target}}
		case kind < 50: // a create from the share, on the gateway only
			if g.share.ShareSeq == 0 || g.dead {
				continue
			}
			var left CutoffAmount = g.share.Amount
			for _, r := range g.spent {
				left = left.sub(r.Amount)
			}
			rec := csRecord(fmt.Sprintf("sb-%d", recordSeq), 1+rng.Int64N(2000), 1+rng.Int64N(4096))
			recordSeq++
			if !rec.Amount.within(left) {
				continue
			}
			g.spent = append(g.spent, rec)
			spentEver = spentEver.add(rec.Amount)
			continue
		case kind < 65: // a return: asked, or on shutdown
			if g.share.ShareSeq == 0 {
				continue
			}
			g.dead = true // "returned" is on disk before the ack is sent
			cmd = command{Op: opAckCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(g.holder), ShareSeq: g.share.ShareSeq,
				Records: append([]CutoffShareRecord(nil), g.spent...)}}
		case kind < 72: // the pod is replaced; a crash returns nothing
			gws[rng.IntN(pods)] = &csModelGateway{holder: nextHolder}
			nextHolder++
			continue
		case kind < 80: // the share's life surely ran out
			if g.share.ShareSeq == 0 {
				continue
			}
			g.dead = true
			cmd = command{Op: opExpireCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(g.holder), ShareSeq: g.share.ShareSeq}}
		case kind < 84: // a stale or re-sent ack: never the share the pod holds
			seq := uint64(1 + rng.IntN(int(h.index)+1))
			if seq == g.share.ShareSeq && !g.dead {
				seq++
			}
			cmd = command{Op: opAckCutoffShare, CutoffShare: &CutoffShareCommand{HolderID: csHolder(g.holder), ShareSeq: seq}}
		case kind < 92: // the fleet manager or an admin
			switch rng.IntN(4) {
			case 0:
				grant(1+rng.IntN(40), false)
			case 1:
				grant(0, false)
			case 2:
				if cc := h.f.createControlRecord(); cc.Grant != nil {
					grant(cc.Grant.Sandboxes, true)
				}
			default:
				if cc := h.f.createControlRecord(); cc.Grant != nil {
					grant(cc.Grant.Sandboxes, false)
				}
			}
		default:
			actions := []CutoffWindowCommand{{Action: cutoffWindowOpen, Reason: cutoffOpenTermStart}, {Action: cutoffWindowOpen, Reason: cutoffOpenMissedSync},
				{Action: cutoffWindowMarkCut}, {Action: cutoffWindowClose}}
			wc := actions[rng.IntN(len(actions))]
			cmd = command{Op: opCutoffWindow, CutoffWindow: &wc}
		}
		var res any
		if cmd.Op != 0 {
			res = apply(cmd)
		}
		h.checkLedger()
		after := h.ledger()
		switch r := res.(type) {
		case cutoffShareApplyResult:
			switch {
			case !r.Changed:
				seen[r.Refused]++
			case cmd.Op == opIssueCutoffShare:
				seen["issued"]++
			case cmd.Op == opExpireCutoffShare:
				seen["expired"]++
			case len(cmd.CutoffShare.Records) > 0:
				seen["acked_with_records"]++
			default:
				seen["acked_empty"]++
			}
		case cutoffWindowApplyResult:
			if cmd.CutoffWindow.Action == cutoffWindowClose && r.Changed {
				seen["window_closed"]++
			} else if r.Refused != "" {
				seen["window_close_refused"]++
			}
		}
		if r, ok := res.(cutoffShareApplyResult); ok {
			switch {
			case cmd.Op == opIssueCutoffShare && r.Changed:
				if cc := h.f.createControlRecord(); cc.Grant == nil || !after.outstanding.within(grantAmount(*cc.Grant)) {
					t.Fatalf("step %d: an issue left U %+v above the grant %+v", step, after.outstanding, cc.Grant)
				}
				if r.Share.ShareSeq != h.index || !r.Share.Amount.within(cmd.CutoffShare.Amount) {
					t.Fatalf("step %d: issued %+v for %+v", step, r.Share, cmd.CutoffShare.Amount)
				}
				g.share, g.spent, g.dead = r.Share, nil, false
			case cmd.Op != opIssueCutoffShare && !after.outstanding.within(before):
				t.Fatalf("step %d: op %d raised U from %+v to %+v", step, cmd.Op, before, after.outstanding)
			}
		} else if err, isErr := res.(error); isErr {
			t.Fatalf("step %d: op %d failed: %v", step, cmd.Op, err)
		} else if cmd.Op == opCutoffWindow && after.outstanding != before {
			t.Fatalf("step %d: a window op moved U from %+v to %+v", step, before, after.outstanding)
		}
		if !spentEver.within(after.outstanding) {
			t.Fatalf("step %d: spent %+v is more than U %+v", step, spentEver, after.outstanding)
		}
		if step == snapAt {
			snapshot = newPlacementFSM()
			if err := snapshot.Restore(io.NopCloser(persistFSM(t, h.f))); err != nil {
				t.Fatal(err)
			}
			snapLogs = len(logs)
			seen["snapshot"]++
		}
	}

	replayed := newPlacementFSM()
	for _, lg := range logs {
		replayed.Apply(lg)
	}
	want := h.ledger()
	check := func(name string, f *placementFSM) {
		f.mu.RLock()
		got := f.cutoff
		f.mu.RUnlock()
		if !reflect.DeepEqual(got.issued, want.issued) || !reflect.DeepEqual(got.unknown, want.unknown) ||
			!reflect.DeepEqual(got.unsettled, want.unsettled) || got.outstanding != want.outstanding ||
			got.issuedSandboxes != want.issuedSandboxes || got.unknownSandboxes != want.unknownSandboxes ||
			got.window.open != want.window.open || got.window.sawCut != want.window.sawCut || got.window.openedIndex != want.window.openedIndex {
			t.Fatalf("%s ended at %+v, want %+v", name, got, want)
		}
	}
	check("replay", replayed)
	if snapshot != nil {
		for _, lg := range logs[snapLogs:] {
			snapshot.Apply(lg)
		}
		check("snapshot and the rest of the log", snapshot)
	}
}
