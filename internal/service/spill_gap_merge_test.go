package service

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
)

// spillGapRun on its own: which lines join a run, what the run's gap
// carries, and where its last line ends.
func TestSpillGapRun(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	gap := func(id string, dropped int64, at int) SecretAuditEvent {
		return SecretAuditEvent{EventID: id, Kind: secretAuditKindGap, Result: secretAuditResultGap, Reason: secretAuditReasonOverflow, Dropped: dropped, Time: t0.Add(time.Duration(at) * time.Second)}
	}
	egress := SecretAuditEvent{EventID: "e", Kind: secretAuditKindEgress}
	type line struct {
		ev    SecretAuditEvent
		class spillGapClass
	}
	type out struct {
		id      string
		dropped int64
		at      int
		end     int64
	}
	for _, tc := range []struct {
		name   string
		lines  []line
		want   []out
		merged int64
	}{
		{"one gap is its own", []line{{gap("a", 7, 1), spillGapMarker}}, []out{{"a", 7, 1, 1}}, 0},
		{"a run sums, keeps the first", []line{{gap("a", 1, 1), spillGapMalformed}, {gap("b", 1, 2), spillGapMalformed}, {gap("c", 1, 3), spillGapMalformed}}, []out{{"a", 3, 1, 3}}, 2},
		{"classes stay apart", []line{{gap("a", 1, 1), spillGapMalformed}, {gap("b", 1, 2), spillGapCapability}, {gap("c", 2, 3), spillGapMarker}, {gap("d", 3, 4), spillGapMarker}}, []out{{"a", 1, 1, 1}, {"b", 1, 2, 2}, {"c", 5, 3, 4}}, 1},
		{"an egress record ends a run", []line{{gap("a", 1, 1), spillGapMalformed}, {egress, spillGapNone}, {gap("b", 1, 3), spillGapMalformed}}, []out{{"a", 1, 1, 1}, {"e", 0, -1, 2}, {"b", 1, 3, 3}}, 0},
		{"the sum stops at the top", []line{{gap("a", math.MaxInt64-1, 1), spillGapMarker}, {gap("b", 5, 2), spillGapMarker}}, []out{{"a", math.MaxInt64, 1, 2}}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			merged := auditSpillGapsMergedTotal.Value()
			var run spillGapRun
			var got []out
			keep := func(ev SecretAuditEvent, end int64) {
				at := -1
				if !ev.Time.IsZero() {
					at = int(ev.Time.Sub(t0) / time.Second)
				}
				got = append(got, out{ev.EventID, ev.Dropped, at, end})
			}
			for i, l := range tc.lines {
				end := int64(i + 1)
				if run.extend(l.ev, l.class, end) {
					continue
				}
				if ev, e, ok := run.close(); ok {
					keep(ev, e)
				}
				if !run.open(l.ev, l.class, end) {
					keep(l.ev, end)
				}
			}
			if ev, e, ok := run.close(); ok {
				keep(ev, e)
			}
			if _, _, ok := run.close(); ok {
				t.Fatal("a closed run closed again")
			}
			if len(got) != len(tc.want) {
				t.Fatalf("chained %+v, want %+v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("record %d = %+v, want %+v", i, got[i], tc.want[i])
				}
			}
			if d := auditSpillGapsMergedTotal.Value() - merged; d != tc.merged {
				t.Fatalf("merged counted %d, want %d", d, tc.merged)
			}
		})
	}
	for c, want := range map[spillGapClass]string{spillGapNone: "none", spillGapMalformed: "malformed", spillGapCapability: "bad_capability", spillGapMarker: "gap_marker"} {
		if c.String() != want {
			t.Fatalf("class %d = %q, want %q", c, c.String(), want)
		}
	}
}

// mergeSink is a worker spill sink whose verifier accepts a capability
// naming its sandbox ("alpha") and nothing else.
func mergeSink(t *testing.T) (*fileAuditSink, string) {
	t.Helper()
	s, root := workerSpillSink(t)
	s.spillVerify = func(capability string, _ time.Time) (string, string, error) {
		if capability != "alpha" {
			return "", "", os.ErrPermission
		}
		return "alpha", "inc-alpha", nil
	}
	dir := filepath.Join(root, "sb-alpha")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cov96aWrite(t, filepath.Join(dir, auditlog.LockFileName), nil)
	return s, filepath.Join(dir, auditlog.SpillFileName)
}

func mergeEgress(t *testing.T, dest, capability string) []byte {
	t.Helper()
	return mergeEgressID(t, "e-"+dest, dest, capability)
}

// mergeEgressID is mergeEgress with its own event id: the drain keeps one
// record per sandbox and id (#2290), so records meant to be counted apart
// need ids apart.
func mergeEgressID(t *testing.T, id, dest, capability string) []byte {
	t.Helper()
	return spillLines(t, auditlog.SpillRecord{Event: SecretAuditEvent{EventID: id, Kind: secretAuditKindEgress, Destination: dest, Result: secretAuditResultSuccess}, Capability: capability})
}

// chained drains every segment and returns the records it chained, with
// the hash fields cleared.
func chained(t *testing.T, s *fileAuditSink) []SecretAuditEvent {
	t.Helper()
	s.workerScanAt = time.Time{}
	for s.drainSpill() {
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatal(err)
	}
	var out []SecretAuditEvent
	for _, line := range nonEmptyLines(string(raw)) {
		var ev SecretAuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatal(err)
		}
		ev.PrevHash, ev.EventHash = "", ""
		out = append(out, ev)
	}
	return out
}

func kinds(evs []SecretAuditEvent) (egress, gaps []SecretAuditEvent) {
	for _, ev := range evs {
		switch ev.Kind {
		case secretAuditKindEgress:
			egress = append(egress, ev)
		case secretAuditKindGap:
			gaps = append(gaps, ev)
		}
	}
	return egress, gaps
}

// #2276: back-to-back gap lines of one class from a spill segment are
// chained as one gap. A worker's own single gap comes out as it did before.
func TestDrainMergesBackToBackSpillGaps(t *testing.T) {
	t.Run("a truthful worker's single gap is unchanged", func(t *testing.T) {
		s, spill := mergeSink(t)
		marker := auditlog.SpillRecord{Event: auditlog.GapMarker("n-worker", 7, time.Date(2020, 1, 2, 9, 0, 0, 0, time.UTC))}
		marker.EventID = "ae-worker-gap-1"
		payload := append(mergeEgress(t, "before.example:443", "alpha"), spillLines(t, marker)...)
		payload = append(payload, mergeEgress(t, "after.example:443", "alpha")...)
		cov96aWrite(t, spill, payload)
		_, gaps := kinds(chained(t, s))
		if len(gaps) != 1 {
			t.Fatalf("gaps = %+v", gaps)
		}
		want, err := json.Marshal(s.sanitizeSpillRecordFrom(marker, time.Now().UTC(), "alpha"))
		if err != nil {
			t.Fatal(err)
		}
		got, err := json.Marshal(gaps[0])
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Fatalf("worker gap chained as\n%s\nwant, as before the merge,\n%s", got, want)
		}
	})

	t.Run("a run of garbage is one gap", func(t *testing.T) {
		s, spill := mergeSink(t)
		cov96aWrite(t, spill, []byte(strings.Repeat("x\n", 10000)))
		merged := auditSpillGapsMergedTotal.Value()
		_, gaps := kinds(chained(t, s))
		if len(gaps) != 1 || gaps[0].Dropped != 10000 {
			t.Fatalf("10000 garbage lines chained as %+v", gaps)
		}
		if d := auditSpillGapsMergedTotal.Value() - merged; d != 9999 {
			t.Fatalf("merged counted %d, want 9999", d)
		}
	})

	t.Run("different causes stay apart", func(t *testing.T) {
		s, spill := mergeSink(t)
		var payload []byte
		payload = append(payload, strings.Repeat("x\n", 3)...)
		for i := range 3 {
			payload = append(payload, mergeEgress(t, "forged.example:"+string(rune('0'+i)), "beta")...)
		}
		for range 3 {
			payload = append(payload, spillLines(t, auditlog.SpillRecord{Event: auditlog.GapMarker("n", 2, time.Now().UTC())})...)
		}
		payload = append(payload, strings.Repeat("x\n", 3)...)
		cov96aWrite(t, spill, payload)
		_, gaps := kinds(chained(t, s))
		var dropped []int64
		for _, g := range gaps {
			dropped = append(dropped, g.Dropped)
		}
		if len(dropped) != 4 || dropped[0] != 3 || dropped[1] != 3 || dropped[2] != 6 || dropped[3] != 3 {
			t.Fatalf("gaps dropped = %v, want [3 3 6 3]", dropped)
		}
	})

	// With no verifier, every egress record is a bad-capability gap: it
	// stays apart from the garbage on either side.
	t.Run("no verifier: an unverified record next to garbage stays apart", func(t *testing.T) {
		s, spill := mergeSink(t)
		s.spillVerify = nil
		var payload []byte
		payload = append(payload, strings.Repeat("x\n", 2)...)
		payload = append(payload, mergeEgress(t, "a.example:443", "alpha")...)
		payload = append(payload, mergeEgress(t, "b.example:443", "alpha")...)
		payload = append(payload, strings.Repeat("x\n", 2)...)
		cov96aWrite(t, spill, payload)
		egress, gaps := kinds(chained(t, s))
		var dropped []int64
		for _, g := range gaps {
			dropped = append(dropped, g.Dropped)
		}
		if len(egress) != 0 || len(dropped) != 3 || dropped[0] != 2 || dropped[1] != 2 || dropped[2] != 2 {
			t.Fatalf("egress %d, gaps dropped = %v, want none and [2 2 2]", len(egress), dropped)
		}
	})

	// A worker's loss markers say why it lost records (#2290): node gaps of
	// two reasons stay two gaps, and a loss its capability files under its
	// sandbox is that sandbox's record, not a gap, and ends the run.
	t.Run("loss reasons stay apart", func(t *testing.T) {
		s, spill := mergeSink(t)
		at := time.Now().UTC()
		loss := func(reason string, n int64, capability string) []byte {
			return spillLines(t, auditlog.SpillRecord{Event: auditlog.LossMarker("n", "", reason, n, at), Capability: capability})
		}
		var payload []byte
		for range 2 {
			payload = append(payload, loss(auditlog.LossOverflow, 2, "")...)
		}
		for range 2 {
			payload = append(payload, loss(auditlog.LossSpillWriteFailed, 3, "")...)
		}
		payload = append(payload, loss(auditlog.LossSpillWriteFailed, 5, "alpha")...)
		payload = append(payload, loss(auditlog.LossSpillWriteFailed, 7, "")...)
		payload = append(payload, loss(auditlog.LossOverflow, 1, "")...)
		cov96aWrite(t, spill, payload)
		egress, gaps := kinds(chained(t, s))
		var got []string
		for _, g := range gaps {
			got = append(got, fmt.Sprintf("%s:%d", g.Reason, g.Dropped))
		}
		if want := []string{"overflow:4", "spill_write_failed:6", "spill_write_failed:7", "overflow:1"}; fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("gaps = %v, want %v", got, want)
		}
		if len(egress) != 1 || egress[0].SandboxID != "alpha" || egress[0].Reason != auditlog.LossSpillWriteFailed || egress[0].Dropped != 5 {
			t.Fatalf("the verified loss chained as %+v", egress)
		}
	})

	t.Run("garbage between records: one gap each, under the budget", func(t *testing.T) {
		s, spill := mergeSink(t)
		const pairs, burst = 50, 5
		s.egressQuota = newEgressAuditQuota(0.001, burst, time.Hour)
		var payload []byte
		for i := range pairs {
			payload = append(payload, mergeEgressID(t, fmt.Sprintf("e-%d", i), "d"+strings.Repeat("x", i%3)+".example:443", "alpha")...)
			payload = append(payload, "x\n"...)
		}
		cov96aWrite(t, spill, payload)
		limited := auditEgressRateLimitedTotal.Value()
		egress, gaps := kinds(chained(t, s))
		if len(gaps) > pairs {
			t.Fatalf("%d gaps for %d egress records", len(gaps), pairs)
		}
		var kept int
		for _, ev := range egress {
			if ev.Reason != secretAuditReasonRateLimited {
				kept++
			}
		}
		if kept != burst {
			t.Fatalf("egress records kept = %d, want the burst %d", kept, burst)
		}
		if d := auditEgressRateLimitedTotal.Value() - limited; d != pairs-burst {
			t.Fatalf("rate limited = %d, want %d", d, pairs-burst)
		}
	})
}

// A flush keeps as its offset the end of the last line its batch holds, not
// what has been read: the lines of an open run are read but not chained
// yet, and a drain that stops there must read them again.
func TestDrainOffsetNeverPassesAnOpenRun(t *testing.T) {
	s, spill := mergeSink(t)
	var payload []byte
	for i := range 255 {
		payload = append(payload, mergeEgress(t, "a"+strings.Repeat("a", i%5)+".example:443", "alpha")...)
	}
	payload = append(payload, "x\nx\n"...)
	runEnd := int64(len(payload))
	for range 10 {
		payload = append(payload, mergeEgress(t, "b.example:443", "alpha")...)
	}
	cov96aWrite(t, spill, payload)
	var offsets []int64
	s.writeHook = func() { offsets = append(offsets, loadSpillOffset(s.spillWorkingPath+".off")) }
	chained(t, s)
	// The first batch (255 records and the run's gap) ends where the run
	// does; the second batch's first write sees that offset.
	var after []int64
	for _, o := range offsets {
		if o > 0 {
			after = append(after, o)
		}
	}
	if len(after) == 0 || after[0] != runEnd {
		t.Fatalf("offset kept after the first batch = %v, want %d (the run's end)", after, runEnd)
	}
}

// The drain keeps the key of an egress record whose post got no answer
// (#2290), by the line's posted mark, which must stay lined up with the
// batch: a run of gaps goes into the batch when it closes, after the lines
// it holds were read. Each record here keeps its own mark, with closed runs
// of gaps between them, and across a full batch.
func TestDrainKeepsPostedMarksPastGapRuns(t *testing.T) {
	ids := func(n int) string { return fmt.Sprintf("ae-%032x", n) }
	egress := func(capability, id string, posted bool) auditlog.SpillRecord {
		return auditlog.SpillRecord{
			Event:      SecretAuditEvent{EventID: id, Kind: secretAuditKindEgress, Destination: "1.1.1.1:443", Network: "tcp"},
			Capability: capability,
			Posted:     posted,
		}
	}
	type kept struct {
		id   string
		want bool
	}
	for _, tc := range []struct {
		name      string
		lines     func(capability string) []byte
		egress    int
		gaps      []int64
		keys      []kept
		checkGaps bool
	}{
		{
			name: "runs of gaps between records",
			lines: func(capability string) []byte {
				var b []byte
				b = append(b, spillLines(t, egress(capability, ids(1), true))...)
				b = append(b, strings.Repeat("x\n", 3)...)
				b = append(b, spillLines(t, egress(capability, ids(2), false))...)
				b = append(b, spillLines(t, egress("forged", ids(3), true))...)
				b = append(b, strings.Repeat("x\n", 2)...)
				b = append(b, spillLines(t, egress(capability, ids(4), true))...)
				return append(b, "x\n"...)
			},
			egress: 3, gaps: []int64{3, 1, 2, 1}, checkGaps: true,
			keys: []kept{{ids(1), true}, {ids(2), false}, {ids(3), false}, {ids(4), true}},
		},
		{
			// 255 records and the closed run fill one batch; the posted
			// record after the run is the next batch's first.
			name: "a closed run that fills the batch",
			lines: func(capability string) []byte {
				var b []byte
				for n := range 255 {
					b = append(b, spillLines(t, egress(capability, ids(100+n), false))...)
				}
				b = append(b, strings.Repeat("x\n", 2)...)
				return append(b, spillLines(t, egress(capability, ids(1), true))...)
			},
			egress: 256,
			keys:   []kept{{ids(1), true}, {ids(100), false}, {ids(354), false}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := newDrainTestSink(t)
			capability := mintDrainTestCapability(t, "sb-a", "inc-a", time.Now().Add(time.Hour))
			if err := os.WriteFile(sink.spillPath, tc.lines(capability), 0o600); err != nil {
				t.Fatal(err)
			}
			egress, gaps := kinds(chained(t, sink))
			if len(egress) != tc.egress {
				t.Fatalf("egress records = %d, want %d", len(egress), tc.egress)
			}
			if tc.checkGaps {
				var dropped []int64
				for _, g := range gaps {
					dropped = append(dropped, g.Dropped)
				}
				if fmt.Sprint(dropped) != fmt.Sprint(tc.gaps) {
					t.Fatalf("gaps dropped = %v, want %v", dropped, tc.gaps)
				}
			}
			for _, k := range tc.keys {
				if got := sink.egressSeen.has(egressSeenKey("sb-a", k.id), time.Now()); got != k.want {
					t.Errorf("key of %s kept = %v, want %v", k.id, got, k.want)
				}
			}
		})
	}
}
