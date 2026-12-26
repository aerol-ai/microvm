package cluster

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// newRestoredCLRig is a leader's rig whose cell was restored: generation
// b, put back from a backup of generation a, with a grant of 100.
func newRestoredCLRig(t *testing.T) *clRig {
	t.Helper()
	r := newCLRig(t)
	r.grant(100)
	r.apply(genChangeCmd(genRestore(genID('b'), genID('a'), r.cs.index)))
	return r
}

// index is the rig's last Raft index: it moves only when an op applies.
func (r *clRig) index() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cs.index
}

// TestCutoffLinkOldGenerationShare: after a restore, a share of the old
// generation is answered with no FSM op (10.1, Option A). One with no
// creates is asked back and then acked; one with creates is left with its
// gateway and counted once. Every ref names the old generation.
func TestCutoffLinkOldGenerationShare(t *testing.T) {
	a := genID('a')
	holder := csHolder(9)
	for _, tc := range []struct {
		name    string
		held    LinkCutoffHeld
		return_ bool
		acked   bool
		key     string
	}{
		{"held, no creates", LinkCutoffHeld{}, true, false, "old_generation_return"},
		{"returned, no creates", LinkCutoffHeld{Returned: true}, false, true, "old_generation_ack"},
		{"held, with creates", LinkCutoffHeld{Made: 1}, false, false, "old_generation_kept"},
		{"returned, with its records", LinkCutoffHeld{Returned: true, Made: 1, Records: csRecords(t,
			CutoffShareRecord{SandboxID: "sb-1", IncarnationID: "inc-1", WorkerID: "w1", Amount: csAmount(1, 1000, 1024)})}, false, false, "old_generation_kept"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRestoredCLRig(t)
			var logs bytes.Buffer
			r.l.logger = slog.New(slog.NewTextHandler(&logs, nil))
			held := tc.held
			held.Generation, held.GrantID, held.ShareSeq = a, 1, 40
			rep := LinkCutoffReport{HolderID: holder, Build: fsmOpsVersion, Held: &held}
			before, idx := cutoffProposalCount(tc.key), r.index()
			want := &CutoffShareRef{HolderID: holder, ShareSeq: 40, Generation: a}
			ans := r.answer("gw-1", rep)
			switch {
			case tc.return_:
				if ans == nil || ans.Return == nil || *ans.Return != *want || ans.Acked != nil || ans.Share != nil {
					t.Fatalf("answer %+v, want a return of %+v", ans, want)
				}
			case tc.acked:
				if ans == nil || ans.Acked == nil || *ans.Acked != *want || ans.Return != nil || ans.Share != nil {
					t.Fatalf("answer %+v, want an ack of %+v", ans, want)
				}
			default:
				if ans != nil {
					t.Fatalf("a share with creates got %+v: it stays with its gateway", ans)
				}
			}
			r.answer("gw-1", rep)
			if got := r.index(); got != idx {
				t.Fatalf("an old-generation share moved the log from %d to %d: no op may touch it", idx, got)
			}
			if _, ok := r.issued(holder); ok {
				t.Fatal("a holder with an old share was issued one")
			}
			wantCount := int64(2)
			if tc.key == "old_generation_kept" {
				wantCount = 1 // once per holder and term
			}
			if got := cutoffProposalCount(tc.key) - before; got != wantCount {
				t.Fatalf("%s counted %d over two answers, want %d", tc.key, got, wantCount)
			}
			if got, want := strings.Count(logs.String(), "has creates"), int(2-wantCount); got != want {
				t.Fatalf("logged a kept share %d times, want %d: %s", got, want, logs.String())
			}
			r.checkLedger()
		})
	}
}

// TestCutoffLinkRestoreReusesShareSeq walks a restore whose new history
// reaches the share_seq a share of the old history had: one holder, the
// same number, two shares. The old one is asked back and acked with no op,
// the new one is issued and taken, and neither side lets a ref for one
// touch the other.
func TestCutoffLinkRestoreReusesShareSeq(t *testing.T) {
	a, b := genID('a'), genID('b')
	gen := a
	h, err := openCutoffHolder(t.TempDir(), false, func() string { return gen }, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Before the restore: the old cell issues h a share, after its backup.
	old := newCLRig(t)
	old.grant(100)
	old.mu.Lock()
	old.cs.index += 10
	old.mu.Unlock()
	old.sync("gw-1", h)
	old.sync("gw-1", h)
	s1, ok := old.issued(h.id)
	if st := h.state(); !ok || st.Share == nil || st.Share.ShareSeq != s1.ShareSeq || st.Share.Generation != a {
		t.Fatalf("no old share to start: %+v %v, holder %+v", s1, ok, st)
	}

	// The restore: the cell goes back to a backup from before that issue,
	// names generation b, and its log goes on below s1's share_seq. The
	// gateway confirms b.
	r := newRestoredCLRig(t)
	if r.index() >= s1.ShareSeq {
		t.Fatalf("the restored log is at %d, not below %d", r.index(), s1.ShareSeq)
	}
	gen = b
	start := r.now
	idx := r.index()
	if ans := r.sync("gw-1", h); ans == nil || ans.Return == nil || ans.Return.Generation != a || !h.state().Returned {
		t.Fatalf("the old share was not asked back: %+v, holder %+v", ans, h.state())
	}
	staleReturn := *h.report(true) // kept: a delayed copy is sent below
	if ans := r.sync("gw-1", h); ans == nil || ans.Acked == nil || ans.Acked.Generation != a || h.state().Share != nil {
		t.Fatalf("the old share was not acked: %+v, holder %+v", ans, h.state())
	}
	if r.index() != idx {
		t.Fatalf("the old share's return and ack moved the log from %d to %d", idx, r.index())
	}

	// The issue wait: gw-2 is not heard yet. Then a holder on gw-2 that
	// takes no share is heard, and h is issued a share at s1's share_seq.
	r.now = start.Add(linkReportAlive)
	r.sync("gw-1", h)
	if _, ok := r.issued(h.id); ok {
		t.Fatal("issued before every gateway was heard")
	}
	quiet := newHolder(t, b)
	quiet.optedOut = true
	r.sync("gw-2", quiet)
	r.mu.Lock()
	r.cs.index = s1.ShareSeq - 1
	r.mu.Unlock()
	r.sync("gw-1", h)
	s2, ok := r.issued(h.id)
	if !ok || s2.ShareSeq != s1.ShareSeq {
		t.Fatalf("the new share %+v %v does not reuse share_seq %d", s2, ok, s1.ShareSeq)
	}
	r.sync("gw-1", h)
	if st := h.state(); st.Share == nil || st.Share.ShareSeq != s2.ShareSeq || st.Share.Generation != b || st.Returned {
		t.Fatalf("the holder did not take the new share: %+v", st)
	}

	// A delayed copy of the old return reaches the leader. It names the
	// FSM's share's number, but not its generation: no ack op.
	acks := cutoffProposalCount("ack")
	ans := r.answer("gw-1", staleReturn)
	if ans == nil || ans.Acked == nil || ans.Acked.Generation != a {
		t.Fatalf("the stale return got %+v, want an ack in generation a", ans)
	}
	if got, ok := r.issued(h.id); !ok || got != s2 || cutoffProposalCount("ack") != acks {
		t.Fatalf("the stale return acked the new share: issued %+v %v", got, ok)
	}

	// The holder returns the new share. The stale ack, carried by that
	// late answer, must not drop it: the cell still counts it.
	h.optedOut = true
	if ans := r.sync("gw-1", h); ans == nil || ans.Return == nil || ans.Return.Generation != b || !h.state().Returned {
		t.Fatalf("the new share was not asked back: %+v, holder %+v", ans, h.state())
	}
	holderTake(h, ans)
	if st := h.state(); st.Share == nil || st.Share.Generation != b {
		t.Fatalf("the old generation's ack dropped the new share: %+v", st)
	}
	r.sync("gw-1", h) // the ack op
	if _, ok := r.issued(h.id); ok {
		t.Fatal("the new share's return was not acked")
	}
	if ans := r.sync("gw-1", h); ans == nil || ans.Acked == nil || ans.Acked.Generation != b || h.state().Share != nil {
		t.Fatalf("the new share's ack: %+v, holder %+v", ans, h.state())
	}
	r.checkLedger()
}

// TestCutoffLinkRestoreIssueWait: under a generation that put a history
// back, no share is issued until every gateway was heard with no old
// share, from linkReportAlive into the term, or until the grant's life and
// the slack have run. Each term waits again. Under a first generation
// nothing waits.
func TestCutoffLinkRestoreIssueWait(t *testing.T) {
	a, b := genID('a'), genID('b')
	life := time.Hour + cutoffExpireSlack // the rig's grant: one hour
	oldWithCreates := func(r *clRig, holder string) {
		r.answer("gw-2", LinkCutoffReport{HolderID: holder, Build: fsmOpsVersion,
			Held: &LinkCutoffHeld{Generation: a, GrantID: 1, ShareSeq: 40, Made: 1}})
	}
	quietOn := func(t *testing.T, r *clRig, gw string) {
		q := newHolder(t, b)
		q.optedOut = true
		r.sync(gw, q)
	}
	for _, tc := range []struct {
		name string
		// steps runs the case; it answers whether h was issued a share.
		steps func(t *testing.T, r *clRig, h *cutoffHolder) bool
	}{
		{"a first generation does not wait", func(t *testing.T, _ *clRig, h *cutoffHolder) bool {
			r := newCLRig(t)
			r.grant(100)
			hb := newHolder(t, a)
			r.sync("gw-1", hb)
			_, ok := r.issued(hb.id)
			return ok
		}},
		{"every gateway heard, from linkReportAlive in", func(t *testing.T, r *clRig, h *cutoffHolder) bool {
			start := r.now
			quietOn(t, r, "gw-2")
			r.sync("gw-1", h)
			if _, ok := r.issued(h.id); ok {
				t.Fatal("issued before linkReportAlive")
			}
			r.now = start.Add(linkReportAlive)
			r.sync("gw-1", h)
			_, ok := r.issued(h.id)
			return ok
		}},
		{"a gateway not heard: the life and slack", func(t *testing.T, r *clRig, h *cutoffHolder) bool {
			start := r.now
			for _, d := range []time.Duration{0, linkReportAlive, 10 * time.Minute, life - time.Second} {
				r.now = start.Add(d)
				r.sync("gw-1", h)
				if _, ok := r.issued(h.id); ok {
					t.Fatalf("issued %v into the term with gw-2 not heard", d)
				}
			}
			r.now = start.Add(life)
			r.sync("gw-1", h)
			_, ok := r.issued(h.id)
			return ok
		}},
		{"an old share with creates: the life and slack", func(t *testing.T, r *clRig, h *cutoffHolder) bool {
			start := r.now
			oldWithCreates(r, csHolder(9))
			// gw-2 also runs a holder with no share, as a gateway rebuilt
			// with a new holder id would. So gw-2 is heard, and only the
			// old share holds the wait.
			fresh := newHolder(t, b)
			fresh.optedOut = true
			r.now = start.Add(linkReportAlive)
			r.sync("gw-2", fresh)
			r.sync("gw-1", h)
			if _, ok := r.issued(h.id); ok {
				t.Fatal("issued while a holder holds an old share")
			}
			// Silent past cutoffHolderForget, it is still remembered.
			r.now = start.Add(cutoffHolderForget + time.Minute)
			r.sync("gw-2", fresh)
			r.l.tick()
			r.l.wg.Wait()
			r.sync("gw-1", h)
			if _, ok := r.issued(h.id); ok {
				t.Fatal("issued once the holder with the old share went silent")
			}
			r.now = start.Add(life)
			r.sync("gw-1", h)
			_, ok := r.issued(h.id)
			return ok
		}},
		{"a new term waits again", func(t *testing.T, r *clRig, h *cutoffHolder) bool {
			quietOn(t, r, "gw-2")
			r.now = r.now.Add(linkReportAlive)
			first := newHolder(t, b)
			r.sync("gw-1", first)
			if _, ok := r.issued(first.id); !ok {
				t.Fatal("no share in the first term")
			}
			r.term++
			start := r.now.Add(time.Second)
			r.now = start
			quietOn(t, r, "gw-2")
			r.sync("gw-1", h)
			if _, ok := r.issued(h.id); ok {
				t.Fatal("the new term issued before its own wait")
			}
			r.now = start.Add(linkReportAlive)
			r.sync("gw-1", h)
			_, ok := r.issued(h.id)
			return ok
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRestoredCLRig(t)
			if !tc.steps(t, r, newHolder(t, b)) {
				t.Fatal("no share once the wait was over")
			}
			r.checkLedger()
		})
	}
}
