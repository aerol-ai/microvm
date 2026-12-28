package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/raft"
)

// clRig is a leader's share driver on an FSM the test applies to, and the
// gateways' holders, with no network: a sync is the holder's report, the
// leader's answer, and the holder taking it.
type clRig struct {
	t       *testing.T
	cs      *csFSM
	l       *cutoffLinkLeader
	mu      sync.Mutex // guards cs: proposals apply from goroutines
	now     time.Time
	lead    bool
	term    uint64
	members []Member
	fail    error // the next proposals fail with it
}

func newCLRig(t *testing.T) *clRig {
	t.Helper()
	r := &clRig{t: t, cs: newCSFSM(t), now: time.Unix(1_000_000, 0), lead: true, term: 1}
	r.cs.apply(genChangeCmd(genBoot(genID('a'))))
	r.members = []Member{
		{NodeID: "gw-1", Role: "ingress", FSMOpsVersion: fsmOpsVersion},
		{NodeID: "gw-2", Role: "ingress", FSMOpsVersion: fsmOpsVersion},
		{NodeID: "w1", Role: "worker", FSMOpsVersion: fsmOpsVersion},
	}
	r.l = &cutoffLinkLeader{
		now:     func() time.Time { return r.now },
		leading: func() (bool, uint64) { return r.lead, r.term },
		fsm:     r.cs.f,
		dataPlane: func() []Member {
			r.mu.Lock()
			defer r.mu.Unlock()
			return append([]Member(nil), r.members...)
		},
		propose: r.propose,
	}
	return r
}

func (r *clRig) propose(_ context.Context, op opCode, sc CutoffShareCommand) (cutoffShareApplyResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail != nil {
		return cutoffShareApplyResult{}, r.fail
	}
	payload, err := encodeCommand(command{Op: op, CutoffShare: &sc})
	if err != nil {
		return cutoffShareApplyResult{}, err
	}
	r.cs.index++
	res, ok := r.cs.f.Apply(&raft.Log{Index: r.cs.index, Data: payload}).(cutoffShareApplyResult)
	if !ok {
		return cutoffShareApplyResult{}, errors.New("not a share result")
	}
	return res, nil
}

// grant sets a grant of n sandboxes (40 vCPU, 80 GiB, one hour).
func (r *clRig) grant(n int) uint64 {
	r.t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cs.grant(n)
}

func (r *clRig) apply(cmd command) any {
	r.t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cs.apply(cmd)
}

// answer runs one leader answer and waits for what it proposed.
func (r *clRig) answer(gw string, rep LinkCutoffReport) *LinkCutoffAnswer {
	r.t.Helper()
	a := r.l.answer(gw, rep)
	r.l.wg.Wait()
	return a
}

// sync is one exchange: h reports, the leader answers, h takes it as a
// leader's answer on its own session.
func (r *clRig) sync(gw string, h *cutoffHolder) *LinkCutoffAnswer {
	r.t.Helper()
	a := r.answer(gw, *h.report(true))
	h.take("orch-1", linkSessionAnswer{LinkInfo: LinkInfo{NodeID: "orch-1", LeaderID: "orch-1"}, Cutoff: a})
	return a
}

func (r *clRig) issued(holder string) (CutoffShare, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.cs.ledger().issued[holder]
	return s, ok
}

func (r *clRig) checkLedger() {
	r.t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cs.checkLedger()
}

func newHolder(t *testing.T, gen string) *cutoffHolder {
	t.Helper()
	h, err := openCutoffHolder(t.TempDir(), false, func() string { return gen }, nil)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *cutoffHolder) state() cutoffShareState {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.st
}

func cutoffRefusedCount(key string) int64 {
	if v, ok := cutoffShareRefusals.Get(key).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

func cutoffProposalCount(key string) int64 {
	if v, ok := cutoffLinkProposals.Get(key).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

// TestCutoffLinkIssueAndReturn walks one holder through its share's life:
// issued at the target on its first sync, taken from the leader's answer,
// asked back when the grant changes, returned, acked, and a new share
// issued under the new grant (Q29: a return works across a grant change).
func TestCutoffLinkIssueAndReturn(t *testing.T) {
	r := newCLRig(t)
	gen := genID('a')
	h := newHolder(t, gen)
	if a := r.sync("gw-1", h); a != nil {
		t.Fatalf("no grant, answer %+v", a)
	}
	g1 := r.grant(100)
	r.sync("gw-1", h) // issues
	s, ok := r.issued(h.id)
	if !ok || s.GatewayID != "gw-1" || s.GrantID != g1 || s.Amount != csAmount(50, 20000, 40960) {
		t.Fatalf("issued %+v %v; want half the grant for one of two gateways", s, ok)
	}
	a := r.sync("gw-1", h) // answers the share
	if a == nil || a.Share == nil || a.Share.Generation != gen || a.Share.LifeSeconds != 3600 || a.Return != nil {
		t.Fatalf("answer %+v", a)
	}
	st := h.state()
	if st.Share == nil || st.Share.ShareSeq != s.ShareSeq || st.Returned || st.Last.ShareSeq != s.ShareSeq {
		t.Fatalf("holder %+v", st)
	}
	// The grant changes: the holder is asked to return, returns, is
	// acked, and gets a share of the new grant.
	g2 := r.grant(60)
	if a := r.sync("gw-1", h); a == nil || a.Return == nil || a.Return.ShareSeq != s.ShareSeq || !h.state().Returned {
		t.Fatalf("after a grant change: answer %+v, holder %+v", a, h.state())
	}
	r.sync("gw-1", h) // the ack is proposed: the share was issued under g1
	if _, ok := r.issued(h.id); ok {
		t.Fatal("the return across a grant change was not acked")
	}
	if a := r.sync("gw-1", h); a == nil || a.Acked == nil || h.state().Share != nil {
		t.Fatalf("acked answer %+v, holder %+v", a, h.state())
	}
	r.sync("gw-1", h)
	if s2, ok := r.issued(h.id); !ok || s2.GrantID != g2 || s2.ShareSeq <= s.ShareSeq {
		t.Fatalf("no share of the new grant: %+v %v", s2, ok)
	}
	r.sync("gw-1", h)
	if st := h.state(); st.Share == nil || st.Share.GrantID != g2 {
		t.Fatalf("holder did not take the new share: %+v", st)
	}
	r.checkLedger()
}

// TestCutoffLinkHolderStops: a holder that opts out while it holds a
// share is asked for it back; one that ran its shutdown return gets no new
// share after the ack, though its sync loop runs on through the drain;
// and a holder id whose share is another gateway's gets nothing on this
// gateway's session, so it can neither take nor return that share.
func TestCutoffLinkHolderStops(t *testing.T) {
	gen := genID('a')
	t.Run("an opt-out while holding a share", func(t *testing.T) {
		r := newCLRig(t)
		h := newHolder(t, gen)
		r.grant(100)
		r.sync("gw-1", h)
		r.sync("gw-1", h)
		s, ok := r.issued(h.id)
		if !ok || h.state().Share == nil {
			t.Fatalf("no share to start: %+v %v", s, ok)
		}
		h.optedOut = true
		if a := r.sync("gw-1", h); a == nil || a.Return == nil || a.Return.ShareSeq != s.ShareSeq || !h.state().Returned {
			t.Fatalf("an opted-out holder was not asked back: answer %+v, holder %+v", a, h.state())
		}
		r.sync("gw-1", h) // the ack is proposed
		r.sync("gw-1", h) // and answered
		for i := 0; i < 3; i++ {
			r.sync("gw-1", h)
		}
		if _, ok := r.issued(h.id); ok || h.state().Share != nil {
			t.Fatalf("an opted-out holder holds a share: %+v", h.state())
		}
		r.checkLedger()
	})
	t.Run("no share after the shutdown return", func(t *testing.T) {
		r := newCLRig(t)
		h := newHolder(t, gen)
		r.grant(100)
		r.sync("gw-1", h)
		r.sync("gw-1", h)
		if out := h.shutdownReturn(context.Background(), func(context.Context) bool { r.sync("gw-1", h); return true }); out != "acked" {
			t.Fatalf("shutdown return = %q", out)
		}
		// The sync loop runs on through the drain.
		for i := 0; i < 4; i++ {
			r.sync("gw-1", h)
		}
		if s, ok := r.issued(h.id); ok || h.state().Share != nil {
			t.Fatalf("a share was issued after the shutdown return: %+v, holder %+v", s, h.state())
		}
		r.checkLedger()
	})
	t.Run("a holder id under another gateway", func(t *testing.T) {
		r := newCLRig(t)
		h := newHolder(t, gen)
		r.grant(100)
		r.sync("gw-1", h)
		r.sync("gw-1", h)
		s, ok := r.issued(h.id)
		if !ok {
			t.Fatal("no share to start")
		}
		before := cutoffProposalCount("gateway_mismatch")
		// The same holder id on gw-2's session, holding nothing, and then
		// claiming to return the share with no records.
		if a := r.answer("gw-2", LinkCutoffReport{HolderID: h.id, Build: fsmOpsVersion}); a != nil {
			t.Fatalf("gw-2 got gw-1's share: %+v", a)
		}
		ret := LinkCutoffReport{HolderID: h.id, Build: fsmOpsVersion, Held: &LinkCutoffHeld{Generation: gen,
			GrantID: s.GrantID, ShareSeq: s.ShareSeq, Returned: true}}
		if a := r.answer("gw-2", ret); a != nil {
			t.Fatalf("gw-2's return was answered: %+v", a)
		}
		if got, ok := r.issued(h.id); !ok || got != s {
			t.Fatalf("gw-2's return moved gw-1's share: %+v %v", got, ok)
		}
		if got := cutoffProposalCount("gateway_mismatch") - before; got != 2 {
			t.Fatalf("gateway_mismatch counted %d, want 2", got)
		}
		// gw-1's own session still gets its share.
		if a := r.sync("gw-1", h); a == nil || a.Share == nil || a.Share.ShareSeq != s.ShareSeq {
			t.Fatalf("gw-1 lost its share: %+v", a)
		}
	})
}

// TestCutoffLinkIssueRules: no share without each of 2.2's conditions.
func TestCutoffLinkIssueRules(t *testing.T) {
	cases := []struct {
		name  string
		setup func(r *clRig, rep *LinkCutoffReport)
		want  bool
	}{
		{"all hold", func(*clRig, *LinkCutoffReport) {}, true},
		{"opted out", func(_ *clRig, rep *LinkCutoffReport) { rep.OptedOut = true }, false},
		{"paused", func(r *clRig, _ *LinkCutoffReport) {
			cc := r.cs.f.createControlRecord()
			r.apply(ccCmd(cc.Version, true, "maintenance", cc.Grant))
		}, false},
		{"gateway below the floor", func(_ *clRig, rep *LinkCutoffReport) { rep.Build = cutoffSharesFSMOpsVersion - 1 }, false},
		{"a worker below the floor", func(r *clRig, _ *LinkCutoffReport) { r.members[2].FSMOpsVersion = cutoffSharesFSMOpsVersion - 1 }, false},
		{"a node with no build", func(r *clRig, _ *LinkCutoffReport) { r.members[1].FSMOpsVersion = 0 }, false},
		{"a dead node below the floor still counts", func(r *clRig, _ *LinkCutoffReport) {
			r.members = append(r.members, Member{NodeID: "w9", Role: "worker", FSMOpsVersion: 1, Alive: false})
		}, false},
		{"orchestrator nodes do not count", func(r *clRig, _ *LinkCutoffReport) {
			r.members = append(r.members, Member{NodeID: "s9", Role: "server", FSMOpsVersion: 1})
		}, true},
		{"no room", func(r *clRig, _ *LinkCutoffReport) {
			r.answer("gw-2", LinkCutoffReport{HolderID: csHolder(77), Build: fsmOpsVersion})
			r.answer("gw-3", LinkCutoffReport{HolderID: csHolder(78), Build: fsmOpsVersion})
		}, false},
		{"held but not returned", func(_ *clRig, rep *LinkCutoffReport) {
			rep.Held = &LinkCutoffHeld{Generation: genID('a'), GrantID: 1, ShareSeq: 1}
		}, false},
		{"held under another generation", func(_ *clRig, rep *LinkCutoffReport) {
			rep.Held = &LinkCutoffHeld{Generation: genID('b'), GrantID: 1, ShareSeq: 1, Returned: true}
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newCLRig(t)
			r.grant(100)
			rep := LinkCutoffReport{HolderID: csHolder(1), Build: fsmOpsVersion}
			tc.setup(r, &rep)
			r.answer("gw-1", rep)
			if _, ok := r.issued(rep.HolderID); ok != tc.want {
				t.Fatalf("issued = %v, want %v", ok, tc.want)
			}
			r.checkLedger()
		})
	}
	t.Run("no generation id", func(t *testing.T) {
		r := newCLRig(t)
		r.cs = newCSFSM(t)
		r.l.fsm = r.cs.f
		r.grant(100)
		r.answer("gw-1", LinkCutoffReport{HolderID: csHolder(1), Build: fsmOpsVersion})
		if _, ok := r.issued(csHolder(1)); ok {
			t.Fatal("a share was issued with no cell generation id")
		}
	})
	t.Run("not the leader", func(t *testing.T) {
		r := newCLRig(t)
		r.grant(100)
		r.lead = false
		if a := r.answer("gw-1", LinkCutoffReport{HolderID: csHolder(1), Build: fsmOpsVersion}); a != nil {
			t.Fatalf("a follower answered %+v", a)
		}
		if _, ok := r.issued(csHolder(1)); ok {
			t.Fatal("a follower issued")
		}
	})
	t.Run("a malformed report", func(t *testing.T) {
		r := newCLRig(t)
		r.grant(100)
		before := cutoffProposalCount("report_refused")
		for _, rep := range []LinkCutoffReport{
			{HolderID: "short"},
			{HolderID: csHolder(1), Build: -1},
			{HolderID: csHolder(1), Held: &LinkCutoffHeld{GrantID: 1}},
			{HolderID: csHolder(1), Held: &LinkCutoffHeld{GrantID: 1, ShareSeq: 1, Generation: "x"}},
			{HolderID: csHolder(1), Held: &LinkCutoffHeld{GrantID: 1, ShareSeq: 1, Records: csRecords(t, csRecord("a", 1, 1))}},
			{HolderID: csHolder(1), Held: &LinkCutoffHeld{GrantID: 1, ShareSeq: 1, Made: -1}},
			{HolderID: csHolder(1), Held: &LinkCutoffHeld{GrantID: 1, ShareSeq: 1, Returned: true,
				Records: csRecords(t, CutoffShareRecord{SandboxID: "a/b", IncarnationID: "i", WorkerID: "w1", Amount: csAmount(1, 1, 1)})}},
		} {
			if a := r.answer("gw-1", rep); a != nil {
				t.Fatalf("report %+v answered %+v", rep, a)
			}
		}
		if got := cutoffProposalCount("report_refused") - before; got != 7 {
			t.Fatalf("report_refused counted %d, want 7", got)
		}
		if _, ok := r.issued(csHolder(1)); ok {
			t.Fatal("a malformed report got a share")
		}
	})
}

// TestCutoffLinkTarget: the grant split over every gateway the witness
// holds, alive or not, capped at maxCutoffLinkShareSandboxes with vCPU and
// memory lowered by the same ratio; a share over a new, lower target is
// asked back.
func TestCutoffLinkTarget(t *testing.T) {
	r := newCLRig(t)
	g := CutoffGrant{Sandboxes: 100, VCPU: 40, MemoryMB: 81920}
	if got := r.l.targetLocked(g, r.now); got != csAmount(50, 20000, 40960) {
		t.Fatalf("two gateways: %+v", got)
	}
	// The read is reused for cutoffPlaneCache: a change shows after it.
	r.members = append(r.members, Member{NodeID: "gw-3", Role: "worker,ingress", FSMOpsVersion: fsmOpsVersion, Alive: false})
	if got := r.l.targetLocked(g, r.now.Add(cutoffPlaneCache-time.Second)); got.Sandboxes != 50 {
		t.Fatalf("the read was not reused: %+v", got)
	}
	r.now = r.now.Add(cutoffPlaneCache)
	if got := r.l.targetLocked(g, r.now); got != csAmount(33, 13333, 27306) {
		t.Fatalf("three gateways, one down: %+v", got)
	}
	r.members = nil
	if got := r.l.targetLocked(g, r.now.Add(-time.Second)); got != grantAmount(g) {
		t.Fatalf("a clock that went back did not read again; no gateway known: %+v", got)
	}
	big := CutoffGrant{Sandboxes: 100_000, VCPU: 1000, MemoryMB: 1 << 20}
	if got := r.l.targetLocked(big, r.now.Add(-time.Second)); got != csAmount(maxCutoffLinkShareSandboxes, 40000, 41943) {
		t.Fatalf("capped: %+v", got)
	}

	// A gateway is admitted: the share above the new target comes back.
	r = newCLRig(t)
	r.grant(100)
	h := newHolder(t, genID('a'))
	r.sync("gw-1", h)
	r.sync("gw-1", h)
	r.members = append(r.members, Member{NodeID: "gw-3", Role: "ingress", FSMOpsVersion: fsmOpsVersion})
	r.now = r.now.Add(cutoffPlaneCache)
	if a := r.sync("gw-1", h); a == nil || a.Return == nil {
		t.Fatalf("a share above the target was not asked back: %+v", a)
	}
}

// TestCutoffLinkTwoHoldersOneGateway: a new pod under a gateway id holds
// the id; the older pod's share is asked back by name and acked, and the
// older pod gets no new share while the newer one syncs (round 4, P3-5).
// A return named for the other holder, even with the same share_seq, is
// ignored (P3-4).
func TestCutoffLinkTwoHoldersOneGateway(t *testing.T) {
	r := newCLRig(t)
	r.grant(100)
	old := newHolder(t, genID('a'))
	r.sync("gw-1", old)
	r.sync("gw-1", old)
	oldShare, _ := r.issued(old.id)
	r.now = r.now.Add(time.Second)
	fresh := newHolder(t, genID('a'))
	r.sync("gw-1", fresh) // the newer pod: a share of what is left
	a := r.sync("gw-1", old)
	if a == nil || a.Return == nil || a.Return.HolderID != old.id || !old.state().Returned {
		t.Fatalf("the older holder was not asked back: %+v", a)
	}
	r.sync("gw-1", old) // ack
	r.sync("gw-1", old) // acked
	if old.state().Share != nil {
		t.Fatalf("the older holder kept its share: %+v", old.state())
	}
	r.sync("gw-1", old)
	if _, ok := r.issued(old.id); ok {
		t.Fatal("the older holder got a new share while the newer one syncs")
	}
	if s, ok := r.issued(fresh.id); !ok || s.ShareSeq <= oldShare.ShareSeq {
		t.Fatalf("the newer holder has no share: %+v", s)
	}

	// A return for another holder with the same share_seq changes nothing.
	r.sync("gw-1", fresh)
	st := fresh.state()
	fresh.mu.Lock()
	fresh.returnLocked(CutoffShareRef{HolderID: old.id, ShareSeq: st.Share.ShareSeq}, false)
	fresh.mu.Unlock()
	fresh.take("orch-1", linkSessionAnswer{LinkInfo: LinkInfo{NodeID: "orch-1", LeaderID: "orch-1"},
		Cutoff: &LinkCutoffAnswer{Return: &CutoffShareRef{HolderID: old.id, ShareSeq: st.Share.ShareSeq}}})
	if fresh.state().Returned {
		t.Fatal("a return named for another holder was taken")
	}
}

// TestCutoffLinkRefusedReturn: a return the FSM refuses leaves the share
// counted; it is proposed once per term, not once per sync; and the
// holder never takes back the share it returned, though the leader still
// names it (the round-1 review note on #2105).
func TestCutoffLinkRefusedReturn(t *testing.T) {
	r := newCLRig(t)
	r.grant(100)
	h := newHolder(t, genID('a'))
	r.sync("gw-1", h)
	r.sync("gw-1", h)
	s, _ := r.issued(h.id)
	// The holder returns with more records than its share allows.
	h.mu.Lock()
	h.returnLocked(CutoffShareRef{HolderID: h.id, ShareSeq: s.ShareSeq}, false)
	st := h.st
	var recs []CutoffShareRecord
	for i := range 51 {
		recs = append(recs, csRecord(fmt.Sprintf("sb-%d", i), 1, 1))
	}
	st.Records = csRecords(t, recs...)
	if err := h.saveLocked(st); err != nil {
		t.Fatal(err)
	}
	h.mu.Unlock()
	before := cutoffProposalCount("ack_refused")
	for range 3 {
		r.sync("gw-1", h)
	}
	if got := cutoffProposalCount("ack_refused") - before; got != 1 {
		t.Fatalf("the refused return was proposed %d times, want 1", got)
	}
	if _, ok := r.issued(h.id); !ok {
		t.Fatal("a refused return took the share out of issued")
	}
	// The leader names the share again (as an issue answers
	// holder_has_share): the holder does not take it back.
	h.take("orch-1", linkSessionAnswer{LinkInfo: LinkInfo{NodeID: "orch-1", LeaderID: "orch-1"},
		Cutoff: &LinkCutoffAnswer{Share: &LinkCutoffShare{CutoffShare: s, Generation: genID('a'), LifeSeconds: 3600}}})
	if st := h.state(); !st.Returned || st.Share.ShareSeq != s.ShareSeq {
		t.Fatalf("the holder took back a returned share: %+v", st)
	}
	r.checkLedger()
}

// TestCutoffLinkAckNeedsEveryRecord: a returned share is acked only from
// a report that carries all its records. A gateway whose view names
// another leader sends its report with none; acking that would drop its
// creates from U.
func TestCutoffLinkAckNeedsEveryRecord(t *testing.T) {
	r := newCLRig(t)
	r.grant(100)
	h := newHolder(t, genID('a'))
	r.sync("gw-1", h)
	r.sync("gw-1", h)
	s, _ := r.issued(h.id)
	h.mu.Lock()
	h.returnLocked(CutoffShareRef{HolderID: h.id, ShareSeq: s.ShareSeq}, false)
	st := h.st
	st.Records = csRecords(t, csRecord("sb-1", 100, 100), csRecord("sb-2", 100, 100))
	if err := h.saveLocked(st); err != nil {
		t.Fatal(err)
	}
	h.mu.Unlock()
	before := cutoffProposalCount("ack")
	if a := r.answer("gw-1", *h.report(false)); a != nil {
		t.Fatalf("a report without its records answered %+v", a)
	}
	if _, ok := r.issued(h.id); !ok || cutoffProposalCount("ack") != before {
		t.Fatal("a return was acked without its records")
	}
	r.sync("gw-1", h)
	if _, ok := r.issued(h.id); ok || cutoffProposalCount("ack")-before != 1 {
		t.Fatal("the return with its records was not acked")
	}
	if l := r.cs.ledger(); len(l.unsettled) != 2 {
		t.Fatalf("unsettled %d, want the 2 records", len(l.unsettled))
	}
	r.checkLedger()
}

// TestCutoffLinkExpiry: a share whose holder got no share answer for its
// life and the slack expires; the clock starts no earlier than the term,
// so a new leader waits a whole life again; a holder that syncs keeps
// its share; issued_silent counts holders silent for a minute.
func TestCutoffLinkExpiry(t *testing.T) {
	r := newCLRig(t)
	r.grant(100)
	h1, h2 := newHolder(t, genID('a')), newHolder(t, genID('a'))
	r.sync("gw-1", h1)
	r.sync("gw-2", h2)
	r.sync("gw-1", h1)
	r.sync("gw-2", h2)
	life := time.Hour + cutoffExpireSlack // 67 min
	r.l.tick()
	if cutoffSharesSilent.Value() != 0 {
		t.Fatalf("issued_silent = %d with both holders syncing", cutoffSharesSilent.Value())
	}
	// h1 goes silent; h2 keeps syncing, for 66 minutes.
	for range 6 {
		r.now = r.now.Add(11 * time.Minute)
		r.sync("gw-2", h2)
		r.l.tick()
		r.l.wg.Wait()
	}
	if cutoffSharesSilent.Value() != 50 {
		t.Fatalf("issued_silent = %d, want h1's 50", cutoffSharesSilent.Value())
	}
	if _, ok := r.issued(h1.id); !ok {
		t.Fatal("expired before life + slack")
	}
	r.now = r.now.Add(2 * time.Minute)
	r.l.tick()
	r.l.wg.Wait()
	if _, ok := r.issued(h1.id); ok {
		t.Fatal("the silent holder's share did not expire")
	}
	if _, ok := r.issued(h2.id); !ok {
		t.Fatal("the holder that synced lost its share")
	}
	// The expired share is asked back, then acked, then a new one comes.
	// Both refs name the share's generation, as every ref does: after a
	// restore a share_seq can repeat across generations.
	if a := r.sync("gw-1", h1); a == nil || a.Return == nil || a.Return.Generation != genID('a') || !h1.state().Returned {
		t.Fatalf("an expired share was not asked back by its generation: %+v", a)
	}
	if a := r.sync("gw-1", h1); a == nil || a.Acked == nil || a.Acked.Generation != genID('a') {
		t.Fatalf("an expired share was not acked by its generation: %+v", a)
	}
	r.checkLedger()

	// A new term starts its clocks at its first look: h2, silent from
	// here, waits a whole life again.
	r.term++
	r.l.tick()
	r.now = r.now.Add(life - time.Minute)
	r.l.tick()
	r.l.wg.Wait()
	if _, ok := r.issued(h2.id); !ok {
		t.Fatal("a new leader expired a share before a whole life in its own term")
	}
	r.now = r.now.Add(2 * time.Minute)
	r.l.tick()
	r.l.wg.Wait()
	if _, ok := r.issued(h2.id); ok {
		t.Fatal("a new leader never expired the silent share")
	}
	r.lead = false
	r.l.tick()
	if cutoffSharesSilent.Value() != 0 {
		t.Fatal("a follower reports issued_silent")
	}
}

// TestCutoffShareLifeBound: the leader expires by the longest life the
// holder may have been told: its grant's while that grant is current, the
// longest a grant may have once it changed. A holder only lowers a share's
// life.
func TestCutoffShareLifeBound(t *testing.T) {
	v := cutoffLinkView{grant: &CutoffGrant{LifeSeconds: 600}, grantID: 5}
	if got := cutoffShareLife(CutoffShare{GrantID: 5}, v); got != 10*time.Minute {
		t.Fatalf("current grant: %v", got)
	}
	if got := cutoffShareLife(CutoffShare{GrantID: 4}, v); got != maxCutoffGrantLife {
		t.Fatalf("older grant: %v", got)
	}
	if got := cutoffShareLife(CutoffShare{GrantID: 5}, cutoffLinkView{}); got != maxCutoffGrantLife {
		t.Fatalf("no grant: %v", got)
	}
	h := newHolder(t, genID('a'))
	share := LinkCutoffShare{CutoffShare: CutoffShare{HolderID: h.id, GrantID: 5, ShareSeq: 9}, Generation: genID('a'), LifeSeconds: 600}
	leader := LinkInfo{NodeID: "orch-1", LeaderID: "orch-1"}
	h.take("orch-1", linkSessionAnswer{LinkInfo: leader, Cutoff: &LinkCutoffAnswer{Share: &share}})
	longer, paused := share, share
	longer.LifeSeconds = 7200
	h.take("orch-1", linkSessionAnswer{LinkInfo: leader, Cutoff: &LinkCutoffAnswer{Share: &longer}})
	if got := h.state().Share.LifeSeconds; got != 600 {
		t.Fatalf("a share's life went up to %d", got)
	}
	paused.Paused, paused.LifeSeconds = true, 300
	h.take("orch-1", linkSessionAnswer{LinkInfo: leader, Cutoff: &LinkCutoffAnswer{Share: &paused}})
	if st := h.state().Share; !st.Paused || st.LifeSeconds != 300 {
		t.Fatalf("pause and a shorter life were not taken: %+v", st)
	}
}

// TestCutoffHolderS1 is invariant S1's table (2.2): a share is taken only
// from the leader's answer on this gateway's own session, issued under the
// generation this node confirmed, and higher than any it took before.
func TestCutoffHolderS1(t *testing.T) {
	gen := genID('a')
	share := func(h *cutoffHolder, seq uint64) *LinkCutoffShare {
		return &LinkCutoffShare{CutoffShare: CutoffShare{HolderID: h.id, GatewayID: "gw-1", GrantID: 3, ShareSeq: seq,
			Amount: csAmount(5, 5000, 5000)}, Generation: gen, LifeSeconds: 3600}
	}
	cases := []struct {
		name   string
		peer   string
		info   LinkInfo
		gen    string
		mutate func(h *cutoffHolder, s *LinkCutoffShare)
		taken  bool
		reason string
	}{
		{name: "the leader's session", peer: "orch-1", info: LinkInfo{NodeID: "orch-1", LeaderID: "orch-1"}, gen: gen, taken: true},
		{name: "a follower's session", peer: "orch-2", info: LinkInfo{NodeID: "orch-2", LeaderID: "orch-1"}, gen: gen, reason: "not_leader"},
		{name: "a node with no leader", peer: "orch-2", info: LinkInfo{NodeID: "orch-2"}, gen: gen, reason: "not_leader"},
		{name: "an answer from another node", peer: "orch-1", info: LinkInfo{NodeID: "orch-3", LeaderID: "orch-3"}, gen: gen, reason: "peer_mismatch"},
		{name: "an unconfirmed generation", peer: "orch-1", info: LinkInfo{NodeID: "orch-1", LeaderID: "orch-1"}, gen: "", reason: "generation"},
		{name: "another generation", peer: "orch-1", info: LinkInfo{NodeID: "orch-1", LeaderID: "orch-1"}, gen: genID('b'), reason: "generation"},
		{name: "another holder's share", peer: "orch-1", info: LinkInfo{NodeID: "orch-1", LeaderID: "orch-1"}, gen: gen,
			mutate: func(_ *cutoffHolder, s *LinkCutoffShare) { s.HolderID = csHolder(9) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHolder(t, tc.gen)
			s := share(h, 10)
			if tc.mutate != nil {
				tc.mutate(h, s)
			}
			before := cutoffRefusedCount(tc.reason)
			h.take(tc.peer, linkSessionAnswer{LinkInfo: tc.info, Cutoff: &LinkCutoffAnswer{Share: s}})
			if got := h.state().Share != nil; got != tc.taken {
				t.Fatalf("taken = %v, want %v", got, tc.taken)
			}
			if tc.reason != "" && cutoffRefusedCount(tc.reason)-before != 1 {
				t.Fatalf("%s not counted", tc.reason)
			}
		})
	}
	t.Run("a share through a worker's entry", func(t *testing.T) {
		before := cutoffRefusedCount("not_session")
		var buf bytes.Buffer
		h := newHolder(t, gen)
		if err := writeLinkJSON(&buf, linkSessionAnswer{LinkInfo: LinkInfo{NodeID: "orch-1", LeaderID: "orch-1",
			Servers: []LinkMember{{NodeID: "orch-1"}}}, Cutoff: &LinkCutoffAnswer{Share: share(h, 10)}}); err != nil {
			t.Fatal(err)
		}
		info, err := readEntryInfo(&buf)
		if err != nil || len(info.Servers) != 1 {
			t.Fatalf("entry info: %+v %v", info, err)
		}
		if cutoffRefusedCount("not_session")-before != 1 {
			t.Fatal("a share through the entry was not refused as not_session")
		}
		if _, err := readEntryInfo(strings.NewReader("{")); err == nil {
			t.Fatal("a cut answer was read")
		}
	})
	t.Run("order", func(t *testing.T) {
		h := newHolder(t, gen)
		leader := LinkInfo{NodeID: "orch-1", LeaderID: "orch-1"}
		take := func(seq uint64) {
			h.take("orch-1", linkSessionAnswer{LinkInfo: leader, Cutoff: &LinkCutoffAnswer{Share: share(h, seq)}})
		}
		take(10)
		h.mu.Lock()
		h.returnLocked(CutoffShareRef{HolderID: h.id, ShareSeq: 10}, false)
		h.ackedLocked(CutoffShareRef{HolderID: h.id, ShareSeq: 10})
		h.mu.Unlock()
		take(10)
		take(9)
		if h.state().Share != nil {
			t.Fatalf("a share at or below the last was taken: %+v", h.state())
		}
		take(11)
		if st := h.state(); st.Share == nil || st.Share.ShareSeq != 11 {
			t.Fatalf("a higher share was not taken: %+v", st)
		}
		// A higher grant_id wins over share_seq.
		if cutoffShareAbove(cutoffShareMark{Generation: gen, GrantID: 2, ShareSeq: 99}, &cutoffShareMark{Generation: gen, GrantID: 3, ShareSeq: 1}) {
			t.Fatal("an older grant's share is above a newer grant's")
		}
		// A newly confirmed generation replaces a share whatever its numbers.
		if !cutoffShareAbove(cutoffShareMark{Generation: genID('b'), GrantID: 1, ShareSeq: 1}, &cutoffShareMark{Generation: gen, GrantID: 3, ShareSeq: 99}) {
			t.Fatal("a confirmed new generation's share is not taken")
		}
	})
}

// TestCutoffShareNeverInLinkInfo is S1's copy test: the share, a return
// and an ack ride only in linkSessionAnswer. LinkInfo has no field for
// them, so no copy of link state (the gateway's info book, the agent's
// view, a worker's entry answer) can pass one on, and a field added later
// fails here.
func TestCutoffShareNeverInLinkInfo(t *testing.T) {
	for _, typ := range []reflect.Type{reflect.TypeOf(LinkInfo{}), reflect.TypeOf(LinkMember{})} {
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			name := strings.ToLower(f.Name + " " + f.Tag.Get("json"))
			for _, bad := range []string{"cutoff", "share", "return", "acked"} {
				if strings.Contains(name, bad) {
					t.Fatalf("%s has field %s: a share could ride in every copy of link state", typ.Name(), f.Name)
				}
			}
		}
	}
	gen := genID('a')
	ans := linkSessionAnswer{LinkInfo: LinkInfo{NodeID: "orch-1", LeaderID: "orch-1", Servers: []LinkMember{{NodeID: "orch-1"}}},
		Cutoff: &LinkCutoffAnswer{Share: &LinkCutoffShare{CutoffShare: CutoffShare{HolderID: csHolder(1), ShareSeq: 4},
			Generation: gen}, Return: &CutoffShareRef{HolderID: csHolder(1), ShareSeq: 4}}}
	b, err := json.Marshal(ans)
	if err != nil {
		t.Fatal(err)
	}
	// An old gateway reads the answer as LinkInfo.
	var old LinkInfo
	if err := json.Unmarshal(b, &old); err != nil || old.NodeID != "orch-1" || old.LeaderID != "orch-1" {
		t.Fatalf("an old gateway reads %+v %v", old, err)
	}
	// Copy it the ways a gateway and a worker keep link state.
	book := newLinkInfoBook()
	book.put(ans.LinkInfo, time.Now())
	al := &agentLink{}
	view := book.view()
	al.info.Store(&view)
	for name, v := range map[string]any{"book": book.view(), "agent view": al.view(), "entry answer": old} {
		out, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if s := string(out); strings.Contains(s, "cutoff") || strings.Contains(s, "share") || strings.Contains(s, csHolder(1)) {
			t.Fatalf("%s carries the share: %s", name, s)
		}
	}
	// A new gateway reads an old node's answer: no cut-off part.
	plain, _ := json.Marshal(LinkInfo{NodeID: "orch-1"})
	var got linkSessionAnswer
	if err := json.Unmarshal(plain, &got); err != nil || got.Cutoff != nil || got.NodeID != "orch-1" {
		t.Fatalf("an old answer reads %+v %v", got, err)
	}
}

// TestCutoffLinkReturnFitsTheSync: the largest return a gateway can send
// (a share of maxCutoffLinkShareSandboxes, every record at the longest ids
// the cluster makes and the largest amounts) fits in half of a sync
// message, so the member list keeps the other half. A field added to the
// report or the record that pushes it over fails here.
func TestCutoffLinkReturnFitsTheSync(t *testing.T) {
	rep := LinkReport{Hash: strings.Repeat("f", 32), Cutoff: &LinkCutoffReport{HolderID: csHolder(1), Build: 1 << 30,
		Held: &LinkCutoffHeld{Generation: genID('a'), GrantID: 1 << 62, ShareSeq: 1 << 62, Returned: true, Final: true,
			Made: maxCutoffLinkShareSandboxes}}}
	var recs []CutoffShareRecord
	for i := range maxCutoffLinkShareSandboxes {
		id := fmt.Sprintf("%0128d", i)
		rec := CutoffShareRecord{SandboxID: id, IncarnationID: id[:maxCutoffIncarnationIDLen], WorkerID: "w" + id[1:],
			Amount: CutoffAmount{Sandboxes: 1, MilliCPU: maxCutoffRecordMilliCPU, MemoryMB: maxCutoffGrantMemoryMB}}
		if err := validCutoffLinkRecord(rec); err != nil {
			t.Fatalf("the worst-case record is not one the link takes: %v", err)
		}
		recs = append(recs, rec)
	}
	rep.Cutoff.Held.Records = csRecords(t, recs...)
	if err := rep.Cutoff.validate(); err != nil {
		t.Fatalf("the worst-case return is refused: %v", err)
	}
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > linkMaxSyncBytes/2 {
		t.Fatalf("the worst-case return is %d bytes, over half the %d byte sync cap", len(b), linkMaxSyncBytes)
	}
	// One more record than a share holds is refused, so no report grows
	// past this one.
	rep.Cutoff.Held.Records = csRecords(t, append(recs, recs[0])...)
	if rep.Cutoff.validate() == nil {
		t.Fatal("a return with more records than any share was taken")
	}
	if maxCutoffLinkShareSandboxes > maxCutoffShareSandboxes {
		t.Fatal("the link's share cap is above the FSM's")
	}
}

// TestCutoffHolderOnDisk: the key is made once, mode 0600, and its holder
// id is stable across restarts; the share survives a restart; an
// unreadable key or share file starts fresh, never fails the gateway.
func TestCutoffHolderOnDisk(t *testing.T) {
	dir := t.TempDir()
	gen := genID('a')
	h, err := openCutoffHolder(dir, true, func() string { return gen }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(h.id) != cutoffHolderIDLen || !validCutoffHolderID(h.id) {
		t.Fatalf("holder id %q", h.id)
	}
	for _, name := range []string{cutoffHolderKeyFile} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", name, fi, err)
		}
	}
	if rep := h.report(true); !rep.OptedOut || rep.Build != fsmOpsVersion || rep.Held != nil {
		t.Fatalf("report %+v", rep)
	}
	h.take("orch-1", linkSessionAnswer{LinkInfo: LinkInfo{NodeID: "orch-1", LeaderID: "orch-1"},
		Cutoff: &LinkCutoffAnswer{Share: &LinkCutoffShare{CutoffShare: CutoffShare{HolderID: h.id, GrantID: 2, ShareSeq: 7}, Generation: gen}}})
	again, err := openCutoffHolder(dir, false, func() string { return gen }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if again.id != h.id || again.state().Share == nil || again.state().Share.ShareSeq != 7 {
		t.Fatalf("after a restart: id %q, state %+v", again.id, again.state())
	}
	fi, err := os.Stat(filepath.Join(dir, cutoffShareFileName))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("share file: %v %v", fi, err)
	}
	// A share file of another key is no share.
	other := t.TempDir()
	b, _ := json.Marshal(cutoffShareState{HolderID: csHolder(5), Share: &LinkCutoffShare{CutoffShare: CutoffShare{ShareSeq: 1}}})
	if err := os.WriteFile(filepath.Join(other, cutoffShareFileName), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if h2, err := openCutoffHolder(other, false, nil, nil); err != nil || h2.state().Share != nil {
		t.Fatalf("a share file of another key: %+v %v", h2, err)
	}
	// An unreadable key is replaced: a new holder id, no share.
	if err := os.WriteFile(filepath.Join(dir, cutoffHolderKeyFile), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	h3, err := openCutoffHolder(dir, false, nil, nil)
	if err != nil || h3.id == h.id || h3.state().Share != nil {
		t.Fatalf("after a bad key: %+v %v", h3, err)
	}
	// An unreadable share file is no share.
	if err := os.WriteFile(filepath.Join(dir, cutoffShareFileName), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if h4, err := openCutoffHolder(dir, false, nil, nil); err != nil || h4.state().Share != nil {
		t.Fatalf("after a bad share file: %v", err)
	}
	// A data dir that cannot be made fails the start.
	file := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openCutoffHolder(filepath.Join(file, "x"), false, nil, nil); err == nil {
		t.Fatal("a data dir under a file was taken")
	}
}

// TestCutoffHolderWriteFails: a write that fails leaves memory as it was,
// so the holder never acts on a state the disk does not hold: no new
// share, no return reported, no ack forgotten. A key or share file that
// cannot be read for another reason than "not there" fails the start.
func TestCutoffHolderWriteFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes through a read-only dir")
	}
	dir := t.TempDir()
	gen := genID('a')
	h, err := openCutoffHolder(dir, false, func() string { return gen }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	share := func(seq uint64) linkSessionAnswer {
		return linkSessionAnswer{LinkInfo: LinkInfo{NodeID: "orch-1", LeaderID: "orch-1"},
			Cutoff: &LinkCutoffAnswer{Share: &LinkCutoffShare{CutoffShare: CutoffShare{HolderID: h.id, GrantID: 2, ShareSeq: seq}, Generation: gen, LifeSeconds: 600}}}
	}
	h.take("orch-1", share(7))
	readOnly := func(ro bool) {
		t.Helper()
		mode := os.FileMode(0o700)
		if ro {
			mode = 0o500
		}
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	ref := CutoffShareRef{HolderID: h.id, ShareSeq: 7}

	readOnly(true)
	h.take("orch-1", share(8)) // a new share
	if st := h.state(); st.Share == nil || st.Share.ShareSeq != 7 {
		t.Fatalf("a share taken with no write: %+v", st)
	}
	h.take("orch-1", func() linkSessionAnswer { a := share(7); a.Cutoff.Share.LifeSeconds = 60; return a }()) // a lower life
	if st := h.state(); st.Share.LifeSeconds != 600 {
		t.Fatalf("a life lowered with no write: %+v", st.Share)
	}
	h.mu.Lock()
	ok := h.returnLocked(ref, false)
	h.mu.Unlock()
	if ok || h.state().Returned {
		t.Fatalf("a return reported with no write: %v %+v", ok, h.state())
	}

	readOnly(false)
	h.mu.Lock()
	ok = h.returnLocked(ref, false)
	h.mu.Unlock()
	if !ok || !h.state().Returned {
		t.Fatalf("return = %v %+v", ok, h.state())
	}
	readOnly(true)
	h.mu.Lock()
	h.ackedLocked(ref)
	h.mu.Unlock()
	if st := h.state(); st.Share == nil || !st.Returned {
		t.Fatalf("an ack forgot the share with no write: %+v", st)
	}
	readOnly(false)

	// A key or a share file the node may not read fails the start.
	for _, name := range []string{cutoffShareFileName, cutoffHolderKeyFile} {
		p := filepath.Join(dir, name)
		if err := os.Chmod(p, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := openCutoffHolder(dir, false, nil, nil); err == nil {
			t.Fatalf("an unreadable %s was taken", name)
		}
		if err := os.Chmod(p, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A first key that cannot be written fails the start.
	ro := t.TempDir()
	if err := os.Chmod(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ro, 0o700) })
	if _, err := openCutoffHolder(ro, false, nil, nil); err == nil {
		t.Fatal("a key that could not be written was taken")
	}
}

// TestCutoffShutdownReturn: on SIGTERM the share is written returned
// first, then synced to the leader until its ack (acked), until the wait
// ends (timeout), or with no leader to reach (no_link). Nothing to return
// does nothing.
func TestCutoffShutdownReturn(t *testing.T) {
	gen := genID('a')
	hold := func(t *testing.T) *cutoffHolder {
		h := newHolder(t, gen)
		h.take("orch-1", linkSessionAnswer{LinkInfo: LinkInfo{NodeID: "orch-1", LeaderID: "orch-1"},
			Cutoff: &LinkCutoffAnswer{Share: &LinkCutoffShare{CutoffShare: CutoffShare{HolderID: h.id, GrantID: 2, ShareSeq: 7}, Generation: gen}}})
		return h
	}
	count := func(key string) int64 {
		if v, ok := cutoffShutdownReturns.Get(key).(*expvar.Int); ok {
			return v.Value()
		}
		return 0
	}
	offer := func(h *cutoffHolder, seq uint64) {
		h.take("orch-1", linkSessionAnswer{LinkInfo: LinkInfo{NodeID: "orch-1", LeaderID: "orch-1"},
			Cutoff: &LinkCutoffAnswer{Share: &LinkCutoffShare{CutoffShare: CutoffShare{HolderID: h.id, GrantID: 2, ShareSeq: seq}, Generation: gen}}})
	}
	ack := func(h *cutoffHolder, seq uint64) {
		h.take("orch-1", linkSessionAnswer{LinkInfo: LinkInfo{NodeID: "orch-1", LeaderID: "orch-1"},
			Cutoff: &LinkCutoffAnswer{Acked: &CutoffShareRef{HolderID: h.id, ShareSeq: seq}}})
	}
	// stopped: the holder asks for no share, and one that still comes is
	// taken only to be handed back.
	stopped := func(t *testing.T, h *cutoffHolder, seq uint64) {
		t.Helper()
		if rep := h.report(true); !rep.OptedOut {
			t.Fatalf("a stopping holder asked for a share: %+v", rep)
		}
		offer(h, seq)
		if st := h.state(); st.Share == nil || st.Share.ShareSeq != seq || !st.Returned || !st.Final {
			t.Fatalf("a share offered after the stop is spendable: %+v", st)
		}
	}
	t.Run("nothing held", func(t *testing.T) {
		h := newHolder(t, gen)
		calls := 0
		out := h.shutdownReturn(context.Background(), func(context.Context) bool {
			calls++
			if rep := h.report(true); !rep.OptedOut {
				t.Errorf("the stop was not reported: %+v", rep)
			}
			return true
		})
		if out != "" || calls != 1 {
			t.Fatalf("outcome %q after %d syncs, want \"\" after 1", out, calls)
		}
		stopped(t, h, 9)
	})
	t.Run("an issue in flight", func(t *testing.T) {
		h := newHolder(t, gen)
		before := count("acked")
		calls := 0
		out := h.shutdownReturn(context.Background(), func(context.Context) bool {
			calls++
			switch calls {
			case 1:
				offer(h, 7) // the issue lands after the stop
			case 2:
				if rep := h.report(true); rep.Held == nil || !rep.Held.Returned || rep.Held.ShareSeq != 7 {
					t.Errorf("the share that came was not returned: %+v", rep.Held)
				}
				ack(h, 7)
			}
			return true
		})
		if out != "acked" || count("acked")-before != 1 || h.state().Share != nil {
			t.Fatalf("outcome %q, state %+v", out, h.state())
		}
	})
	t.Run("acked", func(t *testing.T) {
		h := hold(t)
		before := count("acked")
		calls := 0
		out := h.shutdownReturn(context.Background(), func(context.Context) bool {
			calls++
			rep := h.report(true)
			if !rep.Held.Returned || !rep.Held.Final {
				t.Errorf("synced before the return was written: %+v", rep.Held)
			}
			if calls == 2 {
				ack(h, 7)
			}
			return true
		})
		if out != "acked" || count("acked")-before != 1 || h.state().Share != nil {
			t.Fatalf("outcome %q, state %+v", out, h.state())
		}
		// The sync loop runs on through the drain: after the ack the
		// holder takes no share it could exit holding.
		stopped(t, h, 8)
	})
	t.Run("timeout", func(t *testing.T) {
		h := hold(t)
		before := count("timeout")
		ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
		defer cancel()
		if out := h.shutdownReturn(ctx, func(context.Context) bool { return true }); out != "timeout" || count("timeout")-before != 1 {
			t.Fatalf("outcome %q", out)
		}
		if st := h.state(); !st.Returned || !st.Final {
			t.Fatalf("not returned: %+v", st)
		}
	})
	t.Run("no link", func(t *testing.T) {
		h := hold(t)
		before := count("no_link")
		ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
		defer cancel()
		if out := h.shutdownReturn(ctx, func(context.Context) bool { return false }); out != "no_link" || count("no_link")-before != 1 {
			t.Fatalf("outcome %q", out)
		}
	})
	t.Run("a return that cannot be written", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root writes through a read-only dir")
		}
		h := hold(t)
		if err := os.Chmod(h.dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(h.dir, 0o700) })
		// Nothing to send: the leader would read the share as held still.
		if out := h.shutdownReturn(context.Background(), func(context.Context) bool { t.Error("synced"); return true }); out != "" {
			t.Fatalf("outcome %q", out)
		}
		if st := h.state(); st.Share == nil || st.Returned {
			t.Fatalf("memory moved past a failed write: %+v", st)
		}
		if rep := h.report(true); !rep.OptedOut {
			t.Fatalf("the holder did not stop: %+v", rep)
		}
	})
}

// TestCutoffShutdownReturnWaitsForAnIssueInFlight (R5b, #2157): the
// leader proposed this holder's share before SIGTERM, and the issue
// applies only after the shutdown return's first exchange. The leader's
// answer says the issue is in flight, so the return syncs on, takes the
// share already returned, and waits for its ack: the cell does not count
// the share once the pod is gone. Before, the return ended after the
// first exchange with nothing held, and the share stayed counted until it
// expired (life + 7 min) unless the drain ran 3 more syncs.
func TestCutoffShutdownReturnWaitsForAnIssueInFlight(t *testing.T) {
	gen := genID('a')
	for _, tc := range []struct {
		name string
		// refuse makes the FSM refuse the issue when it applies: the leader
		// then stops saying it is in flight, and the return ends with
		// nothing held.
		refuse bool
		want   string
	}{
		{name: "the issue applies", want: "acked"},
		{name: "the issue is refused", refuse: true, want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newCLRig(t)
			h := newHolder(t, gen)
			r.grant(100)
			release := make(chan struct{})
			r.l.propose = func(ctx context.Context, op opCode, sc CutoffShareCommand) (cutoffShareApplyResult, error) {
				if op == opIssueCutoffShare {
					<-release
					if tc.refuse {
						r.mu.Lock()
						version := r.cs.f.createControlRecord().Version
						r.mu.Unlock()
						if res, ok := r.apply(ccCmd(version, true, "paused mid-issue", ccGrant(100))).(createControlApplyResult); !ok || !res.Changed {
							t.Errorf("pause = %+v", res)
						}
					}
				}
				return r.propose(ctx, op, sc)
			}
			// The last sync before SIGTERM: the leader proposes the share,
			// which has not applied yet.
			if a := r.l.answer("gw-1", *h.report(true)); a == nil || !a.IssuePending || a.Share != nil {
				t.Errorf("answer with the issue in flight = %+v, want issue_pending alone", a)
			}
			calls := 0
			out := h.shutdownReturn(context.Background(), func(context.Context) bool {
				calls++
				a := r.l.answer("gw-1", *h.report(true))
				h.take("orch-1", linkSessionAnswer{LinkInfo: LinkInfo{NodeID: "orch-1", LeaderID: "orch-1"}, Cutoff: a})
				if calls == 1 {
					if a == nil || !a.IssuePending {
						t.Errorf("first exchange of the return: answer %+v, want issue_pending", a)
					}
					close(release) // the issue applies just after the first exchange
				}
				r.l.wg.Wait()
				return true
			})
			if out != tc.want {
				t.Fatalf("shutdown return = %q after %d syncs, want %q", out, calls, tc.want)
			}
			if s, ok := r.issued(h.id); ok || h.state().Share != nil {
				t.Fatalf("the pod exits with its share counted: issued %+v, holder %+v", s, h.state())
			}
			r.checkLedger()
		})
	}
}

// TestCutoffHolderIssuePendingIsTheLeadersWord: only an answer from the
// leader on its own session sets or clears issue_pending; an answer that
// carries no cut-off part clears it.
func TestCutoffHolderIssuePendingIsTheLeadersWord(t *testing.T) {
	h := newHolder(t, genID('a'))
	pending := func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.issuePending
	}
	leader := LinkInfo{NodeID: "orch-1", LeaderID: "orch-1"}
	yes := &LinkCutoffAnswer{IssuePending: true}
	for _, step := range []struct {
		name string
		peer string
		ans  linkSessionAnswer
		want bool
	}{
		{"the leader says an issue is in flight", "orch-1", linkSessionAnswer{LinkInfo: leader, Cutoff: yes}, true},
		{"a follower's answer changes nothing", "orch-2", linkSessionAnswer{LinkInfo: LinkInfo{NodeID: "orch-2", LeaderID: "orch-1"}}, true},
		{"an answer from another node on this session changes nothing", "orch-2", linkSessionAnswer{LinkInfo: leader}, true},
		{"the leader's answer with no cut-off part clears it", "orch-1", linkSessionAnswer{LinkInfo: leader}, false},
		{"a node that names another leader cannot set it", "orch-2", linkSessionAnswer{LinkInfo: LinkInfo{NodeID: "orch-2", LeaderID: "orch-1"}, Cutoff: yes}, false},
		{"set again", "orch-1", linkSessionAnswer{LinkInfo: leader, Cutoff: yes}, true},
		{"the leader's answer without the key clears it", "orch-1", linkSessionAnswer{LinkInfo: leader, Cutoff: &LinkCutoffAnswer{}}, false},
	} {
		h.take(step.peer, step.ans)
		if got := pending(); got != step.want {
			t.Fatalf("%s: issue pending = %v, want %v", step.name, got, step.want)
		}
	}
}

// TestCutoffHolderShareRules: the holder's rules the S1 table does not
// reach. A return only ever moves forward; an ack forgets only the
// returned share it names; and a share with records stays until its ack,
// whatever share is offered next.
func TestCutoffHolderShareRules(t *testing.T) {
	gen := genID('a')
	leader := func(cut *LinkCutoffAnswer) linkSessionAnswer {
		return linkSessionAnswer{LinkInfo: LinkInfo{NodeID: "orch-1", LeaderID: "orch-1"}, Cutoff: cut}
	}
	offer := func(h *cutoffHolder, seq uint64) {
		h.take("orch-1", leader(&LinkCutoffAnswer{Share: &LinkCutoffShare{
			CutoffShare: CutoffShare{HolderID: h.id, GrantID: 2, ShareSeq: seq}, Generation: gen, LifeSeconds: 600}}))
	}
	t.Run("a returned share stays returned", func(t *testing.T) {
		h := newHolder(t, gen)
		offer(h, 7)
		ref := CutoffShareRef{HolderID: h.id, ShareSeq: 7}
		h.take("orch-1", leader(&LinkCutoffAnswer{Return: &ref}))
		if st := h.state(); !st.Returned || st.Final {
			t.Fatalf("asked back: %+v", st)
		}
		h.mu.Lock()
		ok := h.returnLocked(ref, true) // the shutdown return makes it final
		h.mu.Unlock()
		if st := h.state(); !ok || !st.Returned || !st.Final {
			t.Fatalf("made final: %v %+v", ok, st)
		}
		h.take("orch-1", leader(&LinkCutoffAnswer{Return: &ref})) // asked back again
		offer(h, 7)                                               // and offered again
		if st := h.state(); st.Share == nil || st.Share.ShareSeq != 7 || !st.Returned || !st.Final {
			t.Fatalf("a returned share moved back: %+v", st)
		}
	})
	t.Run("an ack of a share not held, or not returned", func(t *testing.T) {
		h := newHolder(t, gen)
		ack := func(holder string, seq uint64) {
			h.take("orch-1", leader(&LinkCutoffAnswer{Acked: &CutoffShareRef{HolderID: holder, ShareSeq: seq}}))
		}
		ack(h.id, 7) // nothing held
		offer(h, 7)
		ack(h.id, 7)    // held and spendable
		ack(h.id, 8)    // another share
		ack("other", 7) // another holder
		if st := h.state(); st.Share == nil || st.Share.ShareSeq != 7 || st.Returned {
			t.Fatalf("an ack took a spendable share: %+v", st)
		}
	})
	t.Run("records hold the share until its ack", func(t *testing.T) {
		h := newHolder(t, gen)
		offer(h, 7)
		h.mu.Lock()
		st := h.st
		st.Returned = true
		st.Records = csRecords(t, CutoffShareRecord{SandboxID: "sb-1", IncarnationID: "inc-1", WorkerID: "w1", Amount: csAmount(1, 1000, 1024)})
		err := h.saveLocked(st)
		h.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		offer(h, 9)
		if st := h.state(); st.Share == nil || st.Share.ShareSeq != 7 || st.Records.Len() != 1 {
			t.Fatalf("a new share replaced one with records: %+v", st)
		}
	})
}

// TestCutoffLinkLeaderRules: the leader's rules the other tests do not
// reach. A holder that made creates from its share is asked for it back,
// and the leader forgets a holder long silent unless it holds a share.
func TestCutoffLinkLeaderRules(t *testing.T) {
	gen := genID('a')
	t.Run("creates made from a share", func(t *testing.T) {
		r := newCLRig(t)
		h := newHolder(t, gen)
		r.grant(100)
		r.sync("gw-1", h)
		r.sync("gw-1", h)
		s, ok := r.issued(h.id)
		if !ok {
			t.Fatal("no share to start")
		}
		rep := LinkCutoffReport{HolderID: h.id, Build: fsmOpsVersion, Held: &LinkCutoffHeld{Generation: gen,
			GrantID: s.GrantID, ShareSeq: s.ShareSeq}}
		if a := r.answer("gw-1", rep); a == nil || a.Share == nil || a.Return != nil {
			t.Fatalf("no creates: answer %+v", a)
		}
		rep.Held.Made = 1
		if a := r.answer("gw-1", rep); a == nil || a.Return == nil || a.Return.ShareSeq != s.ShareSeq {
			t.Fatalf("a share with creates was not asked back: %+v", a)
		}
	})
	// A new generation's leader (after a restore) never acks an old
	// generation's share that has records: the holder would drop records
	// the new cell never saw, and the cell cannot account for them yet
	// (oldShareLocked, cutoffheld.Accounting).
	t.Run("an ack only in the share's own generation", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			gen   string
			acked bool
		}{
			{"another generation", genID('b'), false},
			{"the leader's generation", gen, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r := newCLRig(t)
				h := newHolder(t, tc.gen)
				h.take("orch-1", linkSessionAnswer{LinkInfo: LinkInfo{NodeID: "orch-1", LeaderID: "orch-1"},
					Cutoff: &LinkCutoffAnswer{Share: &LinkCutoffShare{CutoffShare: CutoffShare{HolderID: h.id, GrantID: 2, ShareSeq: 99}, Generation: tc.gen, LifeSeconds: 600}}})
				h.mu.Lock()
				st := h.st
				st.Returned = true
				st.Records = csRecords(t, CutoffShareRecord{SandboxID: "sb-1", IncarnationID: "inc-1", WorkerID: "w1", Amount: csAmount(1, 1000, 1024)})
				err := h.saveLocked(st)
				h.mu.Unlock()
				if err != nil {
					t.Fatal(err)
				}
				// The cell holds no share for this holder: the leader reads
				// the return as done, in its own generation only.
				a := r.sync("gw-1", h)
				if got := a != nil && a.Acked != nil && a.Acked.ShareSeq == 99; got != tc.acked {
					t.Fatalf("acked %v, want %v: %+v", got, tc.acked, a)
				}
				st = h.state()
				if kept := st.Share != nil && st.Records.Len() == 1; kept == tc.acked {
					t.Fatalf("the holder kept its share and record: %v, want %v: %+v", kept, !tc.acked, st)
				}
			})
		}
	})
	t.Run("a holder long silent", func(t *testing.T) {
		r := newCLRig(t)
		r.grant(100)
		held, idle := newHolder(t, gen), newHolder(t, gen)
		r.sync("gw-1", held)
		r.sync("gw-1", held)
		idle.optedOut = true
		r.sync("gw-2", idle)
		r.now = r.now.Add(cutoffHolderForget + time.Minute)
		r.l.tick()
		r.l.wg.Wait()
		r.l.mu.Lock()
		_, keptHeld := r.l.holders[held.id]
		_, keptIdle := r.l.holders[idle.id]
		r.l.mu.Unlock()
		if !keptHeld || keptIdle {
			t.Fatalf("after %v silent: the holder with a share kept %v, the one without kept %v", cutoffHolderForget, keptHeld, keptIdle)
		}
	})
}
