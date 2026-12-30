package auditlog

import (
	"strings"
	"testing"
	"time"
)

// stubProofCutoff is the history's retention cutoff with stubProofRetention:
// Now is 74h50m after t0, so the cutoff is t0+34h50m. The heads on records 9
// to 139 were stored before it; the one on 149 after it.
const stubProofRetention = 40 * time.Hour

// oldHeadsOnly drops the heads stored before the cutoff, as History does
// for a window that starts after them: only the anchor can prove a stub.
func oldHeadsOnly(in *NodeInput) {
	cutoff := in.Now.Add(-in.Retention)
	var kept []WitnessedHead
	for _, h := range in.Heads {
		if !h.At.Before(cutoff) {
			kept = append(kept, h)
		}
	}
	in.Heads = kept
}

// anchorOf is the anchor the CLI reads for in: the newest head key on or
// before AnchorDayFor(cutoff). Here that is t0's day, whose last head is
// record 89's re-ship.
func anchorOf(h *history) *RetentionAnchor {
	return &RetentionAnchor{Day: t0, Head: headAt(h.evs, 89, 50*time.Second, "day=2026-10-08/head.json")}
}

// replaceAt returns an edit that puts with(ev) where record id stands.
func replaceAt(id string, with func(ev Event) []Event) func([]Event) []Event {
	return func(evs []Event) []Event {
		var out []Event
		for _, ev := range evs {
			if ev.EventID == id {
				out = append(out, with(ev)...)
				continue
			}
			out = append(out, ev)
		}
		return out
	}
}

func stubWithLinks(ev Event) []Event { return []Event{RedactForRetention(ev)} }

// TestVerifyProvesEachStub: a retention stub is proven only when a head the
// witness stored before the retention cutoff comes after it in the chain,
// one of the window's heads or the anchor (#2666). Its own time never
// proves it: its writer chose that. Every stub that cannot be proven makes
// the verdict INCOMPLETE and is named, and none is ever a PASS: probes D
// and D2 (forged records rejoined by a stub), E1 (two stubs), E2 and E2b
// (forged records at the start), and E3 (a stub hides a real record).
func TestVerifyProvesEachStub(t *testing.T) {
	forged := func(rejoin string, at time.Time, prev string) []Event { return forgedThrough(prev, rejoin, at) }
	for _, tc := range []struct {
		name      string
		k         int
		edit      func(h *history) func([]Event) []Event
		retention time.Duration
		mod       func(h *history, in *NodeInput)
		want      Result
		unproven  []string
		note      string
	}{
		{
			name: "an honest stub before a head stored before the cutoff",
			k:    100, edit: func(*history) func([]Event) []Event { return replaceAt("r-100", stubWithLinks) },
			want: ResultPass,
		},
		{
			name: "an honest stub that only the anchor proves",
			k:    60, edit: func(*history) func([]Event) []Event { return replaceAt("r-60", stubWithLinks) },
			mod:  func(h *history, in *NodeInput) { oldHeadsOnly(in); in.Anchor = anchorOf(h) },
			want: ResultPass,
		},
		{
			// A clock that stepped back: the anchor's own record is old
			// enough to be cut. A stub keeps its record's hash.
			name: "the anchor names the stub itself",
			k:    89, edit: func(*history) func([]Event) []Event { return replaceAt("r-89", stubWithLinks) },
			mod:  func(h *history, in *NodeInput) { oldHeadsOnly(in); in.Anchor = anchorOf(h) },
			want: ResultPass,
		},
		{
			name: "the anchor was stored two days after its day",
			k:    60, edit: func(*history) func([]Event) []Event { return replaceAt("r-60", stubWithLinks) },
			mod: func(h *history, in *NodeInput) {
				oldHeadsOnly(in)
				in.Anchor = anchorOf(h)
				in.Anchor.Head.At = t0.Add(72 * time.Hour)
			},
			want: ResultIncomplete, unproven: []string{"r-60 at place 61"}, note: "after that day ended",
		},
		{
			// A clock a little ahead wrote the next day's key, then went
			// quiet (review P3): stored before its day, never trusted.
			name: "the anchor was stored a second before its day",
			k:    60, edit: func(*history) func([]Event) []Event { return replaceAt("r-60", stubWithLinks) },
			mod: func(h *history, in *NodeInput) {
				oldHeadsOnly(in)
				in.Anchor = anchorOf(h)
				in.Anchor.Head.At = in.Anchor.Day.Add(-time.Second)
			},
			want: ResultIncomplete, unproven: []string{"r-60 at place 61"}, note: "outside its day: before that day began",
		},
		{
			// The verifier never reads a key this new, but an anchor must be
			// stored before the cutoff to prove anything.
			name: "an anchor stored within its day, but after the cutoff",
			k:    60, edit: func(*history) func([]Event) []Event { return replaceAt("r-60", stubWithLinks) },
			mod: func(h *history, in *NodeInput) {
				oldHeadsOnly(in)
				in.Anchor = &RetentionAnchor{Day: t0.Add(24 * time.Hour), Head: headAt(h.evs, 149, 50*time.Second, "day=2026-10-09/head.json")}
			},
			want: ResultIncomplete, unproven: []string{"r-60 at place 61"}, note: "not proven to be retention's",
		},
		{
			name: "no anchor and no old head",
			k:    60, edit: func(*history) func([]Event) []Event { return replaceAt("r-60", stubWithLinks) },
			mod:  func(_ *history, in *NodeInput) { oldHeadsOnly(in) },
			want: ResultIncomplete, unproven: []string{"r-60 at place 61"}, note: "not proven to be retention's",
		},
		{
			// A head fixes the hash of the stub nearest before it, not of the
			// one before that: a stub's prev_hash is its writer's choice.
			name: "two stubs in a row before a head stored before the cutoff",
			k:    100, edit: func(*history) func([]Event) []Event {
				return func(evs []Event) []Event {
					for i, ev := range evs {
						if ev.EventID == "r-100" || ev.EventID == "r-101" {
							evs[i] = RedactForRetention(ev)
						}
					}
					return evs
				}
			},
			want: ResultIncomplete, unproven: []string{"r-100 at place 101"},
		},
		{
			// Probe E1 where the old heads are: the stub that rejoins the
			// real chain is proven, the one whose hash its writer made up is
			// not.
			name: "probe E1 before a head stored before the cutoff",
			k:    100, edit: func(*history) func([]Event) []Event {
				return replaceAt("r-100", func(ev Event) []Event {
					first := Event{Time: ev.Time, EventID: "stub-1", Result: "success", Reason: "prune", Kind: KindRetentionRedacted,
						PrevHash: ev.EventHash, EventHash: strings.Repeat("ef", 32)}
					return append([]Event{ev, first}, forged(ev.EventHash, ev.Time.Add(time.Minute), first.EventHash)...)
				})
			},
			want: ResultIncomplete, unproven: []string{"stub-1 at place 102"},
		},
		{
			name: "the old heads come before the stub, not after",
			k:    145, edit: func(*history) func([]Event) []Event { return replaceAt("r-145", stubWithLinks) },
			want: ResultIncomplete, unproven: []string{"r-145 at place 146"},
		},
		{
			name: "probe E3: a recent record cut to a stub with its own links",
			k:    250, edit: func(*history) func([]Event) []Event { return replaceAt("r-250", stubWithLinks) },
			want: ResultIncomplete, unproven: []string{"r-250 at place 251"},
		},
		{
			name: "a recent stub dated before the cutoff",
			k:    250, edit: func(*history) func([]Event) []Event {
				return replaceAt("r-250", func(ev Event) []Event { s := RedactForRetention(ev); s.Time = t0; return []Event{s} })
			},
			want: ResultIncomplete, unproven: []string{"r-250 at place 251"},
		},
		{
			name: "probe D: forged records rejoined after a real record",
			k:    250, edit: func(*history) func([]Event) []Event {
				return replaceAt("r-250", func(ev Event) []Event {
					return append([]Event{ev}, forged(ev.EventHash, ev.Time.Add(time.Minute), ev.EventHash)...)
				})
			},
			want: ResultIncomplete, unproven: []string{"stub at place 254"},
		},
		{
			name: "probe D2: forged records in place of a real record",
			k:    250, edit: func(*history) func([]Event) []Event {
				return replaceAt("r-250", func(ev Event) []Event { return forged(ev.EventHash, ev.Time, ev.PrevHash) })
			},
			want: ResultIncomplete, unproven: []string{"stub at place 253"},
		},
		{
			// E1: a first stub with a hash of its writer's choosing, forged
			// records linked from it, then a second stub that rejoins the
			// real chain.
			name: "probe E1: two stubs",
			k:    250, edit: func(*history) func([]Event) []Event {
				return replaceAt("r-250", func(ev Event) []Event {
					first := Event{Time: ev.Time, EventID: "stub-1", Result: "success", Reason: "prune", Kind: KindRetentionRedacted,
						PrevHash: ev.EventHash, EventHash: strings.Repeat("ab", 32)}
					return append([]Event{ev, first}, forged(ev.EventHash, ev.Time.Add(time.Minute), first.EventHash)...)
				})
			},
			want: ResultIncomplete, unproven: []string{"stub-1 at place 252", "stub at place 255"},
		},
		{
			// E2 and E2b: nothing is old enough for retention to cut, so a
			// stub at the very start is proven by nothing either.
			name: "probe E2: forged records first, then a stub in place of the first record",
			k:    0, retention: 30 * 24 * time.Hour,
			edit: func(*history) func([]Event) []Event {
				return replaceAt("r-0", func(ev Event) []Event { return forged(ev.EventHash, ev.Time, GenesisPrevHash) })
			},
			want: ResultIncomplete, unproven: []string{"stub at place 3"},
		},
		{
			name: "probe E2b: a stub at place 1, forged records, a stub that rejoins",
			k:    0, retention: 30 * 24 * time.Hour,
			edit: func(*history) func([]Event) []Event {
				return replaceAt("r-0", func(ev Event) []Event {
					first := Event{Time: ev.Time, EventID: "stub-1", Result: "success", Reason: "prune", Kind: KindRetentionRedacted,
						PrevHash: GenesisPrevHash, EventHash: strings.Repeat("cd", 32)}
					return append([]Event{first}, forged(ev.EventHash, ev.Time.Add(time.Minute), first.EventHash)...)
				})
			},
			want: ResultIncomplete, unproven: []string{"stub-1 at place 1", "stub at place 4"},
		},
		{
			name: "no witness",
			k:    100, edit: func(*history) func([]Event) []Event { return replaceAt("r-100", stubWithLinks) },
			mod:  func(_ *history, in *NodeInput) { in.Heads, in.NoWitness = nil, true },
			want: ResultIncomplete, unproven: []string{"r-100 at place 101"}, note: "not checked (no witness)",
		},
		{
			name: "no retention given",
			k:    100, edit: func(*history) func([]Event) []Event { return replaceAt("r-100", stubWithLinks) },
			retention: -1,
			want:      ResultIncomplete, unproven: []string{"r-100 at place 101"}, note: "not checked (no retention given)",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHistory(300, 7)
			rewriteBatch(h, tc.k, tc.edit(h))
			in := h.input()
			switch in.Retention = tc.retention; tc.retention {
			case 0:
				in.Retention = stubProofRetention
			case -1:
				in.Retention = 0
			}
			if tc.mod != nil {
				tc.mod(h, &in)
			}
			rep := verify(t, in)
			if rep.Result != tc.want || rep.UnprovenStubs != int64(len(tc.unproven)) {
				t.Fatalf("result %s with %d unproven stubs %+v, want %s with %d; problems %q warnings %q",
					rep.Result, rep.UnprovenStubs, rep.UnprovenStubList, tc.want, len(tc.unproven), rep.Problems, rep.Warnings)
			}
			warnings := strings.Join(rep.Warnings, "\n")
			for _, name := range tc.unproven {
				if !strings.Contains(warnings, name) {
					t.Fatalf("the warnings do not name %q: %q", name, rep.Warnings)
				}
			}
			if tc.note != "" && !strings.Contains(warnings, tc.note) {
				t.Fatalf("the warnings do not say %q: %q", tc.note, rep.Warnings)
			}
			if rewritten := strings.Contains(tc.note, "after that day") || strings.Contains(tc.note, "before that day"); rep.AnchorRewritten != rewritten {
				t.Fatalf("anchor rewritten = %v, want %v", rep.AnchorRewritten, rewritten)
			}
		})
	}
}

// TestVerifyStubBeforeAGap: a head after a gap in the export fixes nothing
// before the gap, so it proves no stub there. The gap is before the window,
// where the walk resumes past it without a word.
func TestVerifyStubBeforeAGap(t *testing.T) {
	h := newHistory(300, 7)
	rewriteBatch(h, 20, replaceAt("r-20", stubWithLinks))
	dropped := h.batchOf[28]
	h.export.drop(dropped[0], dropped[1])
	in := h.input()
	in.Retention = stubProofRetention
	rep := verify(t, in)
	if rep.Result == ResultPass || rep.UnprovenStubs != 1 || rep.UnprovenStubList[0].EventID != "r-20" {
		t.Fatalf("result %s with %d unproven stubs %+v; problems %q warnings %q", rep.Result, rep.UnprovenStubs, rep.UnprovenStubList, rep.Problems, rep.Warnings)
	}
}

// TestVerifyRewrittenAnchorWithoutStubs (review K9): an anchor stored
// outside its day makes the verdict INCOMPLETE even when the window holds
// no stub. Someone wrote the witness's key, and that is reason enough to
// look.
func TestVerifyRewrittenAnchorWithoutStubs(t *testing.T) {
	h := newHistory(300, 7)
	in := h.input()
	in.Retention = stubProofRetention
	in.Anchor = anchorOf(h)
	if rep := verify(t, in); rep.Result != ResultPass {
		t.Fatalf("an anchor stored in its day: %s; warnings %q", rep.Result, rep.Warnings)
	}
	in.Anchor.Head.At = t0.Add(72 * time.Hour)
	rep := verify(t, in)
	if rep.Result != ResultIncomplete || !rep.AnchorRewritten || rep.UnprovenStubs != 0 || !strings.Contains(strings.Join(rep.Warnings, "\n"), "outside its day") {
		t.Fatalf("result %s, rewritten %v, %d unproven; warnings %q", rep.Result, rep.AnchorRewritten, rep.UnprovenStubs, rep.Warnings)
	}
}

// TestRetentionAnchorDay pins the anchor's day and the window its witness
// time must fall in: its own day, plus RetentionAnchorMargin.
func TestRetentionAnchorDay(t *testing.T) {
	for _, tc := range []struct {
		cutoff time.Time
		want   time.Time
	}{
		// A version stored by the end of the day, plus the margin, is
		// before the cutoff.
		{t0.Add(49 * time.Hour), t0.Add(24 * time.Hour)},
		{t0.Add(49*time.Hour - time.Second), t0},
		{t0.Add(25 * time.Hour), t0},
	} {
		if got := AnchorDayFor(tc.cutoff); !got.Equal(tc.want) {
			t.Errorf("AnchorDayFor(%s) = %s, want %s", tc.cutoff, got, tc.want)
		}
		if end := tc.want.Add(24*time.Hour + RetentionAnchorMargin); end.After(tc.cutoff) {
			t.Errorf("a version stored on %s at %s is after the cutoff %s", tc.want, end, tc.cutoff)
		}
	}
	for _, tc := range []struct {
		at   time.Time
		want bool
	}{
		{t0, true},
		{t0.Add(-time.Second), false},
		{t0.Add(24*time.Hour + RetentionAnchorMargin), true},
		{t0.Add(24*time.Hour + RetentionAnchorMargin + time.Second), false},
	} {
		a := RetentionAnchor{Day: t0, Head: WitnessedHead{At: tc.at}}
		if got := a.StoredInItsDay(); got != tc.want {
			t.Errorf("stored at %s: in its day = %v, want %v", tc.at, got, tc.want)
		}
	}
}

// TestVerifyWarnsOfBadDayFolders: witness folders that name no day, or a
// day after tomorrow, were skipped by the reader. The verifier names each
// one, and the verdict stands: they do not make a live node silent.
func TestVerifyWarnsOfBadDayFolders(t *testing.T) {
	h := newHistory(300, 7)
	in := h.input()
	in.BadDayKeys = []string{"witness/node=node-a/day=9999/", "witness/node=node-a/day=2026-13-01/"}
	in.FutureDayKeys = []string{"witness/node=node-a/day=2099-01-01/", "witness/node=node-a/day=9999-12-31/"}
	rep := verify(t, in)
	w := strings.Join(rep.Warnings, "\n")
	for _, k := range in.BadDayKeys {
		if !strings.Contains(w, k+" is not a day=YYYY-MM-DD folder") {
			t.Errorf("no warning names %s", k)
		}
	}
	for _, k := range in.FutureDayKeys {
		if !strings.Contains(w, k+" names a day after tomorrow") {
			t.Errorf("no warning names %s", k)
		}
	}
	if rep.Result != ResultPass || rep.Silent {
		t.Fatalf("result %s, silent %v; warnings %q", rep.Result, rep.Silent, rep.Warnings)
	}
}

// TestVerifyNamesTheFirstFiveUnprovenStubs: seven stubs in a row (r-112 to
// r-118) before a head stored before the cutoff (on r-119). The head proves only the last; the warning
// names the first five of the other six.
func TestVerifyNamesTheFirstFiveUnprovenStubs(t *testing.T) {
	h := newHistory(300, 7)
	rewriteBatch(h, 115, func(evs []Event) []Event {
		for i := range evs {
			evs[i] = RedactForRetention(evs[i])
		}
		return evs
	})
	in := h.input()
	in.Retention = stubProofRetention
	rep := verify(t, in)
	w := strings.Join(rep.Warnings, "\n")
	if rep.Result != ResultIncomplete || rep.UnprovenStubs != 6 || !strings.Contains(w, "r-112 at place 113, ") ||
		!strings.Contains(w, "r-116 at place 117, ...") || strings.Contains(w, "r-117 at place 118") {
		t.Fatalf("result %s with %d unproven stubs; warnings %q", rep.Result, rep.UnprovenStubs, rep.Warnings)
	}
}

// TestVerifyPriorHeadProvesAStub: the prior head, the newest one before the
// window, is a head like any other: stored before the cutoff, it proves the
// stub nearest before the record it names.
func TestVerifyPriorHeadProvesAStub(t *testing.T) {
	h := newHistory(300, 7)
	rewriteBatch(h, 40, replaceAt("r-40", stubWithLinks))
	for _, prior := range []bool{false, true} {
		in := h.input()
		in.Retention = stubProofRetention
		oldHeadsOnly(&in)
		want, n := ResultIncomplete, int64(1)
		if prior {
			p := headAt(h.evs, 45, 20*time.Second, "prior")
			in.Prior, want, n = &p, ResultPass, 0
		}
		if rep := verify(t, in); rep.Result != want || rep.UnprovenStubs != n {
			t.Fatalf("prior %v: result %s with %d unproven stubs; warnings %q", prior, rep.Result, rep.UnprovenStubs, rep.Warnings)
		}
	}
}
