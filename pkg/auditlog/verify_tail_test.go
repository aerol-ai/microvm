package auditlog

import (
	"context"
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
