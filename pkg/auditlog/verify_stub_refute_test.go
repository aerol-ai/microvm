package auditlog

import (
	"strings"
	"testing"
	"time"
)

const refutedLate = "(" + refutedLateBefore + ")"

// TestVerifyRefutesTheIssuesAttacks: #2666's two attacks, with heads
// witnessed on every tenth record. In the batch that holds a record, two
// forged records and a retention stub that rejoins them to the chain:
// after that record (insert), or in its place (replace). Where the heads
// before the stub were stored after the retention cutoff, the witness
// refutes the stub and the node FAILs; the forged records stay marked
// unchecked, never vouched for. Among records older than the cutoff no
// witness time refutes it: the node is INCOMPLETE, never a PASS.
func TestVerifyRefutesTheIssuesAttacks(t *testing.T) {
	insert := func(ev Event) []Event {
		return append([]Event{ev}, forgedThrough(ev.EventHash, ev.EventHash, ev.Time.Add(time.Minute))...)
	}
	replace := func(ev Event) []Event { return forgedThrough(ev.PrevHash, ev.EventHash, ev.Time) }
	for _, tc := range []struct {
		name    string
		k       int
		with    func(Event) []Event
		want    Result
		refuted string
		// forged are the places of the forged records.
		forged []int64
	}{
		{name: "insert", k: 213, with: insert, want: ResultFail, refuted: "stub at place 217 " + refutedLate, forged: []int64{215, 216}},
		{name: "replace", k: 213, with: replace, want: ResultFail, refuted: "stub at place 216 " + refutedLate, forged: []int64{214, 215}},
		{name: "insert among records older than the cutoff", k: 103, with: insert, want: ResultIncomplete, forged: []int64{105, 106}},
		{name: "replace among records older than the cutoff", k: 103, with: replace, want: ResultIncomplete, forged: []int64{104, 105}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHistory(300, 7)
			id := h.evs[tc.k].EventID
			rewriteBatch(h, tc.k, replaceAt(id, tc.with))
			in := h.input()
			in.Retention = stubProofRetention
			rep := verify(t, in)
			if rep.Result != tc.want || (rep.RefutedStubs == 1) != (tc.refuted != "") {
				t.Fatalf("result %s, %d refuted %+v, want %s; problems %q warnings %q", rep.Result, rep.RefutedStubs, rep.RefutedStubList, tc.want, rep.Problems, rep.Warnings)
			}
			if tc.refuted != "" && !strings.Contains(strings.Join(rep.Problems, "\n"), tc.refuted) {
				t.Fatalf("the problems do not name %q: %q", tc.refuted, rep.Problems)
			}
			if rep.UnprovenStubs != 1 || rep.StubsAfterUnnamed != 1 {
				t.Fatalf("%d unproven, %d after an unnamed record, want 1 and 1", rep.UnprovenStubs, rep.StubsAfterUnnamed)
			}
			for _, place := range tc.forged {
				if !rep.Unchecked(place) || rep.Witnessed(place) {
					t.Errorf("forged record at place %d: unchecked %v, witnessed %v", place, rep.Unchecked(place), rep.Witnessed(place))
				}
			}
		})
	}
}

// TestVerifyJudgesStubsByTheWitnessClock: when the witness stored a head
// decides, never a record's own time, which the stub's writer chose. A
// head stored within pendingSkew after the cutoff refutes nothing: a node
// clock that far behind dates a record after it before the cutoff.
func TestVerifyJudgesStubsByTheWitnessClock(t *testing.T) {
	cutoff := func(in NodeInput) time.Time { return in.Now.Add(-in.Retention) }
	for _, tc := range []struct {
		name string
		k    int
		edit func(h *history) func([]Event) []Event
		mod  func(h *history, in *NodeInput)
		want Result
		// refuted: the stub is refuted.
		refuted bool
	}{
		{
			name: "records dated after the cutoff, a stub the witness stored before",
			k:    100,
			edit: func(h *history) func([]Event) []Event {
				return replaceAt("r-100", func(ev Event) []Event {
					s := RedactForRetention(ev)
					s.Time = h.evs[len(h.evs)-1].Time
					return []Event{s}
				})
			},
			want: ResultPass,
		},
		{
			name: "records dated before the cutoff, after a head stored after it",
			k:    220,
			edit: func(*history) func([]Event) []Event {
				return replaceAt("r-220", func(ev Event) []Event {
					forged := forgedThrough(ev.EventHash, ev.EventHash, t0)
					return append([]Event{ev}, forged...)
				})
			},
			want: ResultFail, refuted: true,
		},
		{
			name: "a head stored a minute after the cutoff, then a stub",
			k:    140, edit: func(*history) func([]Event) []Event { return replaceAt("r-140", stubWithLinks) },
			mod:  func(h *history, in *NodeInput) { lastHeadAt(h, in, 139, cutoff(*in).Add(time.Minute)) },
			want: ResultIncomplete,
		},
		{
			name: "a head stored three minutes after the cutoff, then a stub",
			k:    140, edit: func(*history) func([]Event) []Event { return replaceAt("r-140", stubWithLinks) },
			mod:  func(h *history, in *NodeInput) { lastHeadAt(h, in, 139, cutoff(*in).Add(3*time.Minute)) },
			want: ResultFail, refuted: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHistory(300, 7)
			rewriteBatch(h, tc.k, tc.edit(h))
			in := h.input()
			in.Retention = stubProofRetention
			if tc.mod != nil {
				tc.mod(h, &in)
			}
			rep := verify(t, in)
			if rep.Result != tc.want || (rep.RefutedStubs > 0) != tc.refuted {
				t.Fatalf("result %s, %d refuted %+v, want %s (refuted %v); problems %q warnings %q",
					rep.Result, rep.RefutedStubs, rep.RefutedStubList, tc.want, tc.refuted, rep.Problems, rep.Warnings)
			}
		})
	}
}

// lastHeadAt keeps the heads on records up to i, and stores the head on i
// (both versions) at at.
func lastHeadAt(h *history, in *NodeInput, i int, at time.Time) {
	var kept []WitnessedHead
	for _, w := range in.Heads {
		switch {
		case w.HeadHex == h.evs[i].EventHash:
			w.At = at
		case w.At.After(h.evs[i].Time):
			continue
		}
		kept = append(kept, w)
	}
	in.Heads = kept
}

// withCheckpoint puts a retention checkpoint dated at in front of a batch,
// as a prune that re-exports the file does: it names the record before
// the batch as dropped, and its hash is its own, or a wrong one.
func withCheckpoint(at time.Time, wrongHash bool) func([]Event) []Event {
	return func(evs []Event) []Event {
		cp := Event{Time: at, EventID: "checkpoint", Result: "success", Reason: "prune", Kind: KindRetentionCheckpoint}
		LinkEvent(evs[0].PrevHash, &cp)
		if wrongHash {
			cp.EventHash = strings.Repeat("0", 64)
		}
		return append([]Event{cp}, evs...)
	}
}

// TestVerifyRetentionCheckpointOnlyTightens: the node's retention
// checkpoint is its writer's word, so it never loosens the cutoff: one
// dated now, in front of the issue's attack, changes nothing, and the FAIL
// says which --retention would match it. One dated more than a day before
// the cutoff says the node keeps records longer than --retention: with
// stubs met, never a PASS. The report shows the cutoff and the checkpoint.
func TestVerifyRetentionCheckpointOnlyTightens(t *testing.T) {
	for _, tc := range []struct {
		name string
		// cp is the checkpoint's time from the cutoff; unset for none.
		cp      *time.Duration
		wrong   bool
		attack  bool
		stub    bool
		want    Result
		earlier bool
		say     string
	}{
		{name: "no checkpoint, an honest stub", stub: true, want: ResultPass},
		{name: "a checkpoint dated now, the issue's attack", cp: dur(stubProofRetention), attack: true, want: ResultFail,
			say: "says it keeps records back to"},
		{name: "a checkpoint a day before the cutoff, an honest stub", cp: dur(-23 * time.Hour), stub: true, want: ResultPass},
		{name: "a checkpoint three days before the cutoff, an honest stub", cp: dur(-72 * time.Hour), stub: true, want: ResultIncomplete, earlier: true,
			say: "Run again with --retention 4d"},
		{name: "a checkpoint three days before the cutoff, no stub", cp: dur(-72 * time.Hour), want: ResultPass},
		{name: "a checkpoint with a wrong hash", cp: dur(stubProofRetention), wrong: true, want: ResultFail, say: "has a wrong event_hash"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHistory(300, 7)
			in := h.input()
			in.Retention = stubProofRetention
			cut := in.Now.Add(-in.Retention)
			if tc.cp != nil {
				rewriteBatch(h, 140, withCheckpoint(cut.Add(*tc.cp), tc.wrong))
			}
			if tc.stub {
				rewriteBatch(h, 100, replaceAt("r-100", stubWithLinks))
			}
			if tc.attack {
				rewriteBatch(h, 213, replaceAt("r-213", func(ev Event) []Event {
					return append([]Event{ev}, forgedThrough(ev.EventHash, ev.EventHash, ev.Time.Add(time.Minute))...)
				}))
			}
			rep := verify(t, in)
			all := strings.Join(append(rep.Problems, rep.Warnings...), "\n")
			if rep.Result != tc.want || rep.CheckpointEarlier != tc.earlier || (tc.say != "" && !strings.Contains(all, tc.say)) {
				t.Fatalf("result %s, checkpoint earlier %v, want %s (%v) saying %q; problems %q warnings %q",
					rep.Result, rep.CheckpointEarlier, tc.want, tc.earlier, tc.say, rep.Problems, rep.Warnings)
			}
			if rep.RetentionCutoff == nil || !rep.RetentionCutoff.Equal(cut) {
				t.Fatalf("the cutoff is %v, want %s: from --retention, whatever the checkpoint says", rep.RetentionCutoff, cut)
			}
			if wantCP := tc.cp != nil && !tc.wrong; (rep.CheckpointCutoff != nil) != wantCP ||
				(wantCP && !rep.CheckpointCutoff.Equal(cut.Add(*tc.cp))) {
				t.Fatalf("checkpoint cutoff %v, want one at %v", rep.CheckpointCutoff, tc.cp)
			}
			if tc.attack && (rep.RefutedStubs != 1 || rep.RefutedStubList[0].Refuted != refutedLateBefore) {
				t.Fatalf("a checkpoint dated now loosened the cutoff: %d refuted %+v", rep.RefutedStubs, rep.RefutedStubList)
			}
		})
	}
}

func dur(d time.Duration) *time.Duration { return &d }

// TestRetentionSinceRoundsDown: the --retention a FAIL or a warning
// suggests is whole days back to the checkpoint, at least one, so its
// cutoff is never before the checkpoint's.
func TestRetentionSinceRoundsDown(t *testing.T) {
	now := t0.Add(100 * 24 * time.Hour)
	for cp, want := range map[time.Time]string{
		now.Add(-30*24*time.Hour - 5*time.Hour): "30d",
		now.Add(-30 * 24 * time.Hour):           "30d",
		now.Add(-5 * time.Hour):                 "1d",
	} {
		if got := retentionSince(now, cp); got != want {
			t.Errorf("retentionSince(%s) = %s, want %s", now.Sub(cp), got, want)
		}
	}
}

// TestRefutedNamesShowsFiveWithWhy: the FAIL lists the first five refuted
// stubs, each with why, then "...".
func TestRefutedNamesShowsFiveWithWhy(t *testing.T) {
	var sts []RetentionStub
	for i := range 7 {
		sts = append(sts, RetentionStub{EventID: "s", Place: int64(i + 1), Refuted: refutedAnchor})
	}
	got := refutedNames(sts)
	if strings.Count(got, refutedAnchor) != 5 || !strings.HasSuffix(got, "; ...") || !strings.HasPrefix(got, "s at place 1 (") {
		t.Fatalf("refutedNames = %q", got)
	}
}

// TestVerifyCountsEveryRefutedStub: the report counts every refuted stub
// and lists the first maxProblems by place, so a long forged stretch keeps
// a readable report.
func TestVerifyCountsEveryRefutedStub(t *testing.T) {
	h := newHistory(300, 7)
	for k := 210; k < 280; k += 7 {
		rewriteBatch(h, k, func(evs []Event) []Event {
			for i := range evs {
				evs[i] = RedactForRetention(evs[i])
			}
			return evs
		})
	}
	in := h.input()
	in.Retention = stubProofRetention
	rep := verify(t, in)
	list := rep.RefutedStubList
	if rep.Result != ResultFail || rep.RefutedStubs != 70 || len(list) != maxProblems {
		t.Fatalf("result %s, %d refuted, %d listed", rep.Result, rep.RefutedStubs, len(list))
	}
	if list[0].Place != 211 || list[len(list)-1].Place != 260 {
		t.Fatalf("listed places %d to %d, want 211 to 260", list[0].Place, list[len(list)-1].Place)
	}
}
