package auditlog

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"
)

// walkPlaces runs SearchNodeAt over every record and returns the report
// and each record's place, by event id.
func walkPlaces(t *testing.T, in NodeInput) (NodeReport, map[string]int64) {
	t.Helper()
	places := map[string]int64{}
	var last int64
	rep, err := SearchNodeAt(context.Background(), in, SearchFilter{}, func(ev Event, place int64) {
		if place != last+1 {
			t.Fatalf("record %s at place %d, after place %d", ev.EventID, place, last)
		}
		last = place
		places[ev.EventID] = place
	})
	if err != nil {
		t.Fatalf("SearchNodeAt: %v", err)
	}
	if last != rep.RecordsChecked {
		t.Fatalf("last place %d, records checked %d", last, rep.RecordsChecked)
	}
	return rep, places
}

// withTail is an honest history whose last record is a witnessed head,
// with n more records after it in one more batch: a running node's newest
// records before its next head, or records someone added after the node
// stopped. The two look the same; only the witness's clock tells them
// apart.
func withTail(n int) (*history, []Event) {
	h := newHistory(300, 7)
	tip := h.evs[len(h.evs)-1]
	tail := chainFrom(tip.EventHash, n, tip.Time.Add(10*time.Second), 10*time.Second, "tail")
	h.export.put(tail[0].Time.UTC().Format("2006-01-02"), "node-a_tail.jsonl", tail)
	return h, tail
}

// TestVerifyRecordsAfterNewestHead: a head vouches for its record and
// every one before it. The records after a node's newest head are
// counted. A running node's next head covers them, so the verdict stays
// PASS while its newest head is younger than MaxLag. Past that the node
// stopped writing, and records after its last head could have been added
// by anyone who can write the export: INCOMPLETE, never PASS. The witness's
// clock decides, never the records' own times.
func TestVerifyRecordsAfterNewestHead(t *testing.T) {
	newest := func(h *history) time.Time { return h.heads[len(h.heads)-1].At }
	for _, tc := range []struct {
		name  string
		input func() (NodeInput, int)
		want  Result
		tail  int64
		stale bool
	}{
		{name: "the newest record is a head", want: ResultPass, input: func() (NodeInput, int) {
			return newHistory(300, 7).input(), 0
		}},
		{name: "a running node, before its next head", want: ResultPass, tail: 3, input: func() (NodeInput, int) {
			h, _ := withTail(3)
			in := h.input()
			in.Now = newest(h).Add(time.Minute)
			return in, 3
		}},
		{name: "a node whose newest head is MaxLag old", want: ResultPass, tail: 3, input: func() (NodeInput, int) {
			h, _ := withTail(3)
			in := h.input()
			in.Now = newest(h).Add(in.MaxLag)
			return in, 3
		}},
		{name: "a node that stopped writing", want: ResultIncomplete, tail: 3, stale: true, input: func() (NodeInput, int) {
			h, _ := withTail(3)
			in := h.input()
			in.Now = newest(h).Add(in.MaxLag + time.Second)
			return in, 3
		}},
		{name: "records dated now after a dead node's last head", want: ResultIncomplete, tail: 2, stale: true, input: func() (NodeInput, int) {
			h := newHistory(300, 7)
			tip := h.evs[len(h.evs)-1]
			now := newest(h).Add(6 * time.Hour)
			// Whoever added them chose their times: dated a second ago,
			// they still are not vouched for.
			tail := chainFrom(tip.EventHash, 2, now.Add(-2*time.Second), time.Second, "forged")
			h.export.put(tail[0].Time.UTC().Format("2006-01-02"), "node-a_forged.jsonl", tail)
			in := h.input()
			in.Now = now
			return in, 2
		}},
		{name: "only the prior head", want: ResultPass, tail: 3, input: func() (NodeInput, int) {
			h, _ := withTail(3)
			in := h.input()
			prior := h.heads[len(h.heads)-1]
			in.Prior, in.Heads, in.Now = &prior, nil, prior.At.Add(time.Minute)
			return in, 3
		}},
		{name: "a witness with no head for the node", want: ResultIncomplete, tail: 303, stale: true, input: func() (NodeInput, int) {
			h, _ := withTail(3)
			in := h.input()
			in.Heads, in.NewestWitnessDay = nil, ""
			return in, 303
		}},
		{name: "no witness", want: ResultPass, input: func() (NodeInput, int) {
			h, _ := withTail(3)
			in := h.input()
			in.Heads, in.NoWitness = nil, true
			return in, -1
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, after := tc.input()
			rep, _ := walkPlaces(t, in)
			if rep.Result != tc.want || rep.RecordsAfterNewestHead != tc.tail || rep.AfterNewestHeadStale != tc.stale {
				t.Fatalf("result %s, %d after the newest head (stale %v); want %s, %d (stale %v); problems %q", rep.Result,
					rep.RecordsAfterNewestHead, rep.AfterNewestHeadStale, tc.want, tc.tail, tc.stale, rep.Problems)
			}
			if after < 0 {
				// No witness: nothing is vouched for.
				for p := int64(1); p <= rep.RecordsChecked; p++ {
					if rep.Witnessed(p) {
						t.Fatalf("place %d witnessed with no witness", p)
					}
				}
				return
			}
			cut := rep.RecordsChecked - int64(after)
			for _, c := range []struct {
				place           int64
				witnessed, tail bool
			}{
				{0, false, false},
				{1, cut >= 1, cut < 1},
				{cut, cut >= 1, false},
				{cut + 1, false, true},
				{rep.RecordsChecked, after == 0, after > 0},
			} {
				if got := rep.Witnessed(c.place); got != c.witnessed {
					t.Errorf("Witnessed(%d) = %v, want %v (cut at %d of %d)", c.place, got, c.witnessed, cut, rep.RecordsChecked)
				}
				if c.place > 0 {
					if got := rep.AfterNewestHead(c.place); got != c.tail {
						t.Errorf("AfterNewestHead(%d) = %v, want %v (cut at %d of %d)", c.place, got, c.tail, cut, rep.RecordsChecked)
					}
				}
			}
		})
	}
}

// TestVerifyNoHeadVouchesAcrossAGap: a head names the records the walk
// followed to it with no gap. Records before a gap in the export are not
// vouched for by a head after it, even though that head comes later on
// the walk, and they are not after the newest head either. (The node
// fails: the export lost the records between two heads.)
func TestVerifyNoHeadVouchesAcrossAGap(t *testing.T) {
	h := newHistory(300, 7)
	// The batch of records 147-153 is lost: 140-146 come after head 139
	// and before the gap; the walk resumes at record 154.
	dropped := h.batchOf[147]
	h.export.drop(dropped[0], dropped[1])
	rep, places := walkPlaces(t, h.input())
	if rep.Result != ResultFail || rep.RecordsAfterNewestHead != 0 {
		t.Fatalf("result %s, %d after the newest head; problems %q", rep.Result, rep.RecordsAfterNewestHead, rep.Problems)
	}
	for _, c := range []struct {
		id              string
		witnessed, tail bool
	}{
		{"r-139", true, false},
		{"r-140", false, false},
		{"r-146", false, false},
		{"r-154", true, false},
		{"r-299", true, false},
	} {
		p, ok := places[c.id]
		if !ok {
			t.Fatalf("record %s was not walked", c.id)
		}
		if rep.Witnessed(p) != c.witnessed || rep.AfterNewestHead(p) != c.tail {
			t.Errorf("%s at place %d: witnessed %v, after the newest head %v; want %v, %v", c.id, p, rep.Witnessed(p), rep.AfterNewestHead(p), c.witnessed, c.tail)
		}
	}
	if _, ok := places["r-147"]; ok {
		t.Fatal("a dropped record was walked")
	}
}

// placesOf is walkPlaces for a chain with retention stubs: SearchNodeAt
// counts a stub's place but never hands the stub on, so places skip it.
func placesOf(t *testing.T, in NodeInput) (NodeReport, map[string]int64) {
	t.Helper()
	places := map[string]int64{}
	rep, err := SearchNodeAt(context.Background(), in, SearchFilter{}, func(ev Event, place int64) {
		if ev.Kind == KindRetentionRedacted {
			t.Fatalf("search handed on the stub %s", ev.EventID)
		}
		places[ev.EventID] = place
	})
	if err != nil {
		t.Fatalf("SearchNodeAt: %v", err)
	}
	return rep, places
}

// rewriteBatch rewrites the batch that holds record k: edit gets its
// records and returns the new ones.
func rewriteBatch(h *history, k int, edit func([]Event) []Event) {
	var evs []Event
	for i := range h.evs {
		if h.batchOf[i] == h.batchOf[k] {
			evs = append(evs, h.evs[i])
		}
	}
	h.export.put(h.batchOf[k][0], h.batchOf[k][1], edit(evs))
}

// forgedThrough is two forged records linked from prev, and the retention
// stub that rejoins them to the chain: its prev_hash is the forged tip,
// and its event_hash is the one the next real record names. Its writer
// chose that hash: a stub's hash cannot be recomputed.
func forgedThrough(prev, rejoin string, at time.Time) []Event {
	evs := chainFrom(prev, 2, at, time.Second, "forged")
	return append(evs, Event{Time: at.Add(3 * time.Second), EventID: "stub", Result: "success", Reason: "prune",
		Kind: KindRetentionRedacted, PrevHash: evs[1].EventHash, EventHash: rejoin})
}

// TestVerifyNoHeadVouchesAcrossAStub: a retention stub ends a stretch, as
// a gap does. A head after it vouches for nothing before it, and a head
// that names it vouches for nothing: whoever wrote the stub chose its
// hash, so it can rejoin forged records to the real chain (#2649 review,
// probes D and D2). Records before a stub are not after the newest head
// either, so reapply lists them as before a gap or a stub.
func TestVerifyNoHeadVouchesAcrossAStub(t *testing.T) {
	type want struct {
		id              string
		witnessed, tail bool
	}
	for _, tc := range []struct {
		name string
		// edit rewrites the batch of records 140-146 (heads are on 139
		// and 149).
		edit func(h *history) func([]Event) []Event
		want []want
	}{
		{
			name: "retention redacted record 145",
			edit: func(*history) func([]Event) []Event {
				return func(evs []Event) []Event {
					for i, ev := range evs {
						if ev.EventID == "r-145" {
							evs[i] = RedactForRetention(ev)
						}
					}
					return evs
				}
			},
			want: []want{{"r-139", true, false}, {"r-140", false, false}, {"r-144", false, false},
				{"r-146", true, false}, {"r-149", true, false}},
		},
		{
			// Probe D: forged records after record 143, rejoined by a stub
			// that carries 143's hash, so record 144 links to it.
			name: "forged records rejoined after record 143",
			edit: func(h *history) func([]Event) []Event {
				return func(evs []Event) []Event {
					var out []Event
					for _, ev := range evs {
						out = append(out, ev)
						if ev.EventID == "r-143" {
							out = append(out, forgedThrough(ev.EventHash, ev.EventHash, ev.Time.Add(time.Minute))...)
						}
					}
					return out
				}
			},
			want: []want{{"r-143", false, false}, {"forged-0", false, false}, {"forged-1", false, false},
				{"r-144", true, false}, {"r-149", true, false}},
		},
		{
			// Probe D2: the stub stands where record 143 stood, so no hash
			// shows twice and a real record is gone without a trace.
			name: "forged records in place of record 143",
			edit: func(h *history) func([]Event) []Event {
				return func(evs []Event) []Event {
					var out []Event
					for _, ev := range evs {
						if ev.EventID == "r-143" {
							out = append(out, forgedThrough(ev.PrevHash, ev.EventHash, ev.Time)...)
							continue
						}
						out = append(out, ev)
					}
					return out
				}
			},
			want: []want{{"r-142", false, false}, {"forged-0", false, false}, {"forged-1", false, false},
				{"r-144", true, false}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHistory(300, 7)
			rewriteBatch(h, 143, tc.edit(h))
			rep, places := placesOf(t, h.input())
			if rep.Result == ResultFail || rep.RecordsAfterNewestHead != 0 {
				t.Fatalf("result %s, %d after the newest head; problems %q", rep.Result, rep.RecordsAfterNewestHead, rep.Problems)
			}
			for _, c := range tc.want {
				p, ok := places[c.id]
				if !ok {
					t.Fatalf("record %s was not walked", c.id)
				}
				if rep.Witnessed(p) != c.witnessed || rep.AfterNewestHead(p) != c.tail {
					t.Errorf("%s at place %d: witnessed %v, after the newest head %v; want %v, %v", c.id, p, rep.Witnessed(p), rep.AfterNewestHead(p), c.witnessed, c.tail)
				}
			}
		})
	}
	// A head that names a stub vouches for nothing: the stub's hash is its
	// writer's choice. The next head vouches only for what follows it.
	h := newHistory(300, 7)
	rewriteBatch(h, 149, func(evs []Event) []Event {
		for i, ev := range evs {
			if ev.EventID == "r-149" {
				evs[i] = RedactForRetention(ev)
			}
		}
		return evs
	})
	rep, places := placesOf(t, h.input())
	if _, ok := places["r-149"]; ok || rep.Witnessed(places["r-148"]+1) {
		t.Fatal("the stub was handed on, or a head vouches for it")
	}
	for id, witnessed := range map[string]bool{"r-139": true, "r-140": false, "r-148": false, "r-150": true, "r-159": true} {
		if p := places[id]; rep.Witnessed(p) != witnessed || rep.AfterNewestHead(p) {
			t.Errorf("head on a stub: %s at place %d: witnessed %v, after the newest head %v; want %v, false", id, p, rep.Witnessed(p), rep.AfterNewestHead(p), witnessed)
		}
	}
}

// TestVerifyCountsStubsInTheWindow: a stub that stands where a real record
// stood, with that record's own links, still links and every head still
// matches, so only StubsInWindow shows the record is gone (#2649 review,
// probe E3). A stub's time is its writer's choice: one dated before the
// window still counts when a record of the window comes before it, or when
// the first head after it was witnessed in the window. Only a head the
// witness stored before Since puts it out. With no witness, times decide.
func TestVerifyCountsStubsInTheWindow(t *testing.T) {
	// The window opens at record 48 (Since is t0+12h, records are 15
	// minutes apart); heads are on 9, 19, 29, ...
	stubAt := func(k int, dated time.Time) func([]Event) []Event {
		return func(evs []Event) []Event {
			for i, ev := range evs {
				if ev.EventID == fmt.Sprintf("r-%d", k) {
					evs[i] = RedactForRetention(ev)
					if !dated.IsZero() {
						evs[i].Time = dated
					}
				}
			}
			return evs
		}
	}
	for _, tc := range []struct {
		name      string
		n, k      int
		dated     time.Time
		noWitness bool
		// reship is a record whose head the witness stores again five
		// minutes into the window, as a node that was down across its
		// start re-ships its last head; 0 for none.
		reship int
		want   int64
	}{
		{name: "probe E3: a record of the window cut to a stub with its own links", n: 300, k: 143, want: 1},
		{name: "dated before the window, after a record of it", n: 300, k: 143, dated: t0, want: 1},
		{name: "dated before the window, before a head witnessed in it", n: 300, k: 47, dated: t0, want: 1},
		{name: "before a head witnessed before the window", n: 300, k: 35, want: 0},
		// The witness first stored r-39's head before the window: the stub
		// before it was written before then, however late the head is
		// stored again (#2649 review, S6).
		{name: "before a head witnessed before the window and again in it", n: 300, k: 37, reship: 39, want: 0},
		{name: "after the newest head", n: 295, k: 292, want: 1},
		// No head comes after it, so nothing puts it before the window.
		{name: "dated before the window, after the newest head", n: 48, k: 45, want: 1},
		{name: "no witness: in the window by its time", n: 300, k: 143, noWitness: true, want: 1},
		{name: "no witness: dated before the window, after a record of it", n: 300, k: 143, dated: t0, noWitness: true, want: 1},
		{name: "no witness: dated before the window, before any record of it", n: 300, k: 47, dated: t0, noWitness: true, want: 0},
		// The window's first record, cut to a stub: in by its own time, with
		// no record of the window before it and no head to decide (#2649
		// review, S1).
		{name: "no witness: the window's first record", n: 300, k: 48, noWitness: true, want: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHistory(tc.n, 7)
			rewriteBatch(h, tc.k, stubAt(tc.k, tc.dated))
			in := h.input()
			if tc.reship > 0 {
				again := WitnessedHead{HeadHex: h.evs[tc.reship].EventHash, At: in.Since.Add(5 * time.Minute), Ref: "again in the window"}
				i := sort.Search(len(in.Heads), func(i int) bool { return in.Heads[i].At.After(again.At) })
				if i == 0 || in.Heads[i-1].HeadHex != again.HeadHex {
					t.Fatalf("the head before %s is not r-%d's", again.At, tc.reship)
				}
				in.Heads = append(in.Heads[:i:i], append([]WitnessedHead{again}, in.Heads[i:]...)...)
			}
			if tc.noWitness {
				in.Heads, in.NoWitness = nil, true
			}
			rep := verify(t, in)
			if rep.Result == ResultFail || rep.StubsInWindow != tc.want || int64(len(rep.Stubs)) != tc.want {
				t.Fatalf("result %s, %d stubs in the window %+v, want %d; problems %q", rep.Result, rep.StubsInWindow, rep.Stubs, tc.want, rep.Problems)
			}
			note := fmt.Sprintf("1 record(s) in the window were cut to retention stubs (the first is r-%d at place %d)", tc.k, tc.k+1)
			if found := strings.Contains(strings.Join(rep.Warnings, "\n"), note); found != (tc.want == 1) {
				t.Fatalf("warnings %q, want the note %v", rep.Warnings, tc.want == 1)
			}
			if tc.want == 1 && (rep.Stubs[0].EventID != fmt.Sprintf("r-%d", tc.k) || rep.Stubs[0].Place != int64(tc.k+1)) {
				t.Fatalf("stub %+v", rep.Stubs[0])
			}
		})
	}
}
