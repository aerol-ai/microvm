package main

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditexport"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/auditwitness"
	"github.com/aerol-ai/microvm/pkg/auditwitness/s3fake"
)

// audit verify proves each retention stub against the witness (#2666): a
// head stored before the retention cutoff after it proves it, and nothing
// else outside a pinned move does. It reads the retention anchor too, and
// never trusts one stored after its day. A stub after a head the witness
// stored after the cutoff is refuted: a FAIL.
func TestAuditVerifyProvesStubs(t *testing.T) {
	start := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Minute)
	since := start.Add(6 * time.Hour)
	// With a retention of 12h the cutoff is now-12h: records 0 to about 215
	// are older, and so are the heads on them.
	const retention = "12h"
	for _, tc := range []struct {
		name   string
		stub   int // the record cut to a stub; 0 for none
		setup  func(fake *s3fake.Server, n *auditNode)
		code   int
		result auditlog.Result
		want   string
	}{
		{name: "an honest stub that an old head proves", stub: 100, code: exitOK, result: auditlog.ResultPass},
		{name: "a stub after a head stored after the cutoff", stub: 250, code: exitError, result: auditlog.ResultFail,
			want: "refuted by the witness: node-a-250 at place 251 (a head on a record before it was stored after the cutoff)"},
		{
			name: "the anchor's key was written again after its day",
			setup: func(fake *s3fake.Server, n *auditNode) {
				// The verifier's anchor day, and the next one in case the
				// clock crosses midnight before the run reads it.
				day := auditlog.AnchorDayFor(time.Now().UTC().Add(-12 * time.Hour))
				for _, d := range []time.Time{day, day.AddDate(0, 0, 1)} {
					late := time.Now().UTC().Add(-time.Hour)
					fake.SetClock(func() time.Time { return late })
					body, _ := json.Marshal(auditwitness.HeadRecord{NodeID: n.id, HeadHex: n.evs[9].EventHash, Observed: late})
					fake.Put("witness", auditwitness.HeadKey("witness/", n.id, d), body)
					fake.SetClock(nil)
				}
			},
			want: "after that day ended",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := auditFake(t)
			n := newAuditNode("node-a", start, 270)
			if tc.stub > 0 {
				// The batches hold slices of evs, so they export the stub.
				n.evs[tc.stub] = auditlog.RedactForRetention(n.evs[tc.stub])
			}
			n.publish(fake, 0)
			if tc.setup != nil {
				tc.setup(fake, n)
			}
			h := newHarness(t)
			code := h.run(verifyArgs(fake, since, "--export", "s3://audit/audit", "--retention", retention, "--json")...)
			var rep auditReport
			h.jsonOut(&rep)
			if tc.result != "" && (code != tc.code || rep.Result != tc.result) {
				t.Fatalf("exit %d result %s, want %d %s\nstdout: %s\nstderr: %s", code, rep.Result, tc.code, tc.result, h.stdout.String(), h.stderr.String())
			}
			if tc.result == "" && (rep.Result == auditlog.ResultPass || len(rep.Nodes) != 1 || !rep.Nodes[0].AnchorRewritten) {
				t.Fatalf("a rewritten anchor: exit %d result %s\nstdout: %s", code, rep.Result, h.stdout.String())
			}
			if tc.want != "" && !strings.Contains(h.stdout.String(), tc.want) {
				t.Fatalf("report does not say %q: %s", tc.want, h.stdout.String())
			}
		})
	}
}

// The CLI reads the anchor for the cutoff now minus --retention (review
// K20): with a retention of 72h at 06:00 on 12-20, the cutoff is 06:00 on
// 12-17, so the anchor is the key of 12-16. Now alone would give 12-19.
// The window starts on 12-19, so the prior head is the key of 12-17.
// A folder that names no day, or a day after tomorrow, is skipped, and
// passed on to be warned about.
func TestAuditNodeInputReadsTheAnchorOfTheCutoff(t *testing.T) {
	ctx := context.Background()
	fake := auditFake(t)
	now := time.Date(2026, 12, 20, 6, 0, 0, 0, time.UTC)
	for d := 15; d <= 20; d++ {
		day := time.Date(2026, 12, d, 0, 0, 0, 0, time.UTC)
		at := day.Add(12 * time.Hour)
		fake.SetClock(func() time.Time { return at })
		body, _ := json.Marshal(auditwitness.HeadRecord{NodeID: "node-a", HeadHex: fmt.Sprintf("%064x", d), Observed: at})
		fake.Put("witness", auditwitness.HeadKey("witness/", "node-a", day), body)
	}
	fake.SetClock(nil)
	// A folder that names no day sorts between 12-16 and 12-17: it must not
	// become the anchor, and the verifier hears of it.
	bad := auditwitness.NodePrefix("witness/", "node-a") + "day=2026-12-16x/"
	body, _ := json.Marshal(auditwitness.HeadRecord{NodeID: "node-a", HeadHex: strings.Repeat("e", 64)})
	fake.Put("witness", bad+"head.json", body)
	// A well-formed day far ahead must not become the newest day, which
	// would hide a silent node: it is skipped and passed on too.
	future := auditwitness.NodePrefix("witness/", "node-a") + "day=9999-12-31/"
	fake.Put("witness", future+"head.json", body)
	future2 := auditwitness.NodePrefix("witness/", "node-a") + "day=2099-01-01/"
	fake.Put("witness", future2+"head.json", body)
	reader, err := auditwitness.NewReader(ctx, auditexport.S3Config{Bucket: "witness", Prefix: "witness/", Endpoint: fake.URL, Region: "us-east-1", PathStyle: true})
	if err != nil {
		t.Fatal(err)
	}
	export := func() (auditlog.ExportSource, func(), error) {
		return dirExport{root: t.TempDir(), now: now}, func() {}, nil
	}
	opts := auditVerifyOptions{since: now.Add(-24 * time.Hour), maxLag: time.Minute, retention: 72 * time.Hour}
	in, done, err := auditNodeInput(ctx, reader, nil, export, opts, "node-a", now)
	if err != nil {
		t.Fatal(err)
	}
	done()
	want := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	if in.Anchor == nil || !in.Anchor.Day.Equal(want) || in.Anchor.Head.HeadHex != fmt.Sprintf("%064x", 16) || !in.Anchor.Head.At.Equal(want.Add(12*time.Hour)) {
		t.Fatalf("anchor %+v, want the key of %s", in.Anchor, want)
	}
	if len(in.BadDayKeys) != 1 || in.BadDayKeys[0] != bad {
		t.Fatalf("bad day keys %q, want %q", in.BadDayKeys, bad)
	}
	if !slices.Equal(in.FutureDayKeys, []string{future2, future}) || in.NewestWitnessDay != "2026-12-20" {
		t.Fatalf("future day keys %q (want %q and %q), newest day %q", in.FutureDayKeys, future2, future, in.NewestWitnessDay)
	}
	// An anchor that cannot be read stops the check: the prior head and the
	// window read fine, so only the anchor's read fails here.
	body, _ = json.Marshal(auditwitness.HeadRecord{NodeID: "node-b", HeadHex: strings.Repeat("f", 64)})
	fake.Put("witness", auditwitness.HeadKey("witness/", "node-a", want), body)
	if _, _, err := auditNodeInput(ctx, reader, nil, export, opts, "node-a", now); err == nil {
		t.Fatal("an anchor that names another node must stop the check")
	}
}

// A node whose only witness folder is one after tomorrow has no newest
// day, so it reads as silent, and the CLI must not paper over that. Its
// heads are still read: honest ones link (PASS, with the silent warning),
// and a forged one fails the check. Before #2703 none were read, and the
// result was INCOMPLETE either way.
func TestAuditVerifyOnlyAFutureFolder(t *testing.T) {
	start := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Minute)
	since := start.Add(6 * time.Hour)
	future := auditwitness.NodePrefix("witness/", "node-a") + "day=9999-12-31/"
	for _, tc := range []struct {
		name   string
		forged bool
		code   int
		want   auditlog.Result
	}{
		{name: "honest heads", code: 0, want: auditlog.ResultPass},
		{name: "one forged head", forged: true, code: 1, want: auditlog.ResultFail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := auditFake(t)
			n := newAuditNode("node-a", start, 270)
			for _, b := range n.batches {
				fake.Put("audit", b.key, batchBody(b.evs))
			}
			put := func(head string, at time.Time) {
				fake.SetClock(func() time.Time { return at })
				body, _ := json.Marshal(auditwitness.HeadRecord{NodeID: "node-a", HeadHex: head, Observed: at})
				fake.Put("witness", future+"head.json", body)
				fake.SetClock(nil)
			}
			for i := 9; i < len(n.evs); i += 10 {
				put(n.evs[i].EventHash, n.evs[i].Time.Add(20*time.Second))
				if tc.forged && i == 199 {
					put(strings.Repeat("e", 64), n.evs[i].Time.Add(40*time.Second))
				}
			}
			h := newHarness(t)
			code := h.run(verifyArgs(fake, since, "--export", "s3://audit/audit", "--retention", "12h", "--json")...)
			var rep auditReport
			h.jsonOut(&rep)
			if code != tc.code || rep.Result != tc.want || len(rep.Nodes) != 1 {
				t.Fatalf("exit %d, result %s, want %d and %s:\n%s", code, rep.Result, tc.code, tc.want, h.stdout.String())
			}
			node := rep.Nodes[0]
			if !node.Silent || node.HeadsInWindow == 0 || !strings.Contains(strings.Join(node.Warnings, "\n"), future+" names a day after tomorrow") {
				t.Fatalf("silent %v, heads in the window %d; warnings %q", node.Silent, node.HeadsInWindow, node.Warnings)
			}
		})
	}
}

// audit search marks the records that sit before a stub that follows a
// record no witnessed head names: forged records rejoined to the chain by
// a stub, here between records 13 and 14. The head on record 9 vouches for
// what came before. Records 10 to 13 and the two forged ones are marked;
// record 20, after the stub, is not.
func TestAuditSearchMarksRecordsBeforeAnUnprovenStub(t *testing.T) {
	start := time.Now().UTC().Add(-6 * time.Hour).Truncate(time.Minute)
	recs := make([]auditlog.Event, 11)
	for i := range recs {
		recs[i] = auditlog.Event{SandboxID: "sb", Result: "success"}
		if i < 4 || i == 10 {
			recs[i] = apiRecord(start, "GET", "/v1/sandboxes", "", 200, revokeCaller)
		}
	}
	fake := auditFake(t)
	node := newAuditNodeWith("node-a", start, 30, recs)
	node.publish(fake, 0)
	// Batch 2 holds records 12-17; heads are on 9, 19 and 29.
	b, at := node.batches[2], node.evs[13]
	prev := at.EventHash
	evil := []auditlog.Event{
		apiRecord(at.Time.Add(time.Minute), "GET", "/v1/sandboxes", "", 200, revokeCaller),
		apiRecord(at.Time.Add(2*time.Minute), "GET", "/v1/sandboxes", "", 200, revokeCaller),
	}
	for i := range evil {
		evil[i].NodeID, evil[i].EventID = "node-a", fmt.Sprintf("node-a-evil-%d", i)
		auditlog.LinkEvent(prev, &evil[i])
		prev = evil[i].EventHash
	}
	stub := auditlog.Event{Time: at.Time.Add(3 * time.Minute), EventID: "node-a-stub", Result: "success", Reason: "prune",
		Kind: auditlog.KindRetentionRedacted, PrevHash: prev, EventHash: at.EventHash}
	var evs []auditlog.Event
	for _, ev := range b.evs {
		evs = append(evs, ev)
		if ev.EventHash == at.EventHash {
			evs = append(append(evs, evil...), stub)
		}
	}
	fake.Put("audit", b.key, batchBody(evs))

	args := []string{"audit", "search", "--witness", "s3://witness/witness/", "--export", "s3://audit/audit", "--endpoint", fake.URL,
		"--region", "us-east-1", "--path-style", "--since", start.Format(time.RFC3339), "--node", "node-a", "--caller", revokeCaller}
	h := newHarness(t)
	code := h.run(append(args, "--json")...)
	var rep auditSearchReport
	h.jsonOut(&rep)
	var marked []string
	for _, m := range rep.Matches {
		if m.Unchecked {
			marked = append(marked, m.Record.EventID)
		}
	}
	want := []string{"node-a-10", "node-a-11", "node-a-12", "node-a-13", "node-a-evil-0", "node-a-evil-1"}
	// The issue's insert attack (#2666): heads on 9, 19 and 29 were all
	// stored after the cutoff, so the stub is refuted, a FAIL. The forged
	// records stay marked, never shown as checked.
	if code != exitError || rep.Matched != 7 || rep.Unchecked != 6 || strings.Join(marked, " ") != strings.Join(want, " ") ||
		len(rep.Nodes) != 1 || rep.Nodes[0].StubsAfterUnnamed != 1 || rep.Nodes[0].RefutedStubs != 1 || rep.Result != auditlog.ResultFail {
		t.Fatalf("exit %d, %d matched, %d unchecked %v\n%s", code, rep.Matched, rep.Unchecked, marked, h.stdout.String())
	}

	h = newHarness(t)
	if code := h.run(args...); code != exitError {
		t.Fatalf("text: exit %d\n%s", code, h.stdout.String())
	}
	out := h.stdout.String()
	for _, line := range []string{
		"node-a: 6 of the records above sit before a retention stub that follows a record no witnessed head names. No head checks them, so they may have been written in place of the real ones: node-a-10 (place 11), node-a-11 (place 12), node-a-12 (place 13), node-a-13 (place 14), node-a-evil-0 (place 15), ...",
		"1 of these stub(s) follow a whole record no witnessed head names: node-a-stub at place 17",
		"FAIL: 1 retention stub(s) are refuted by the witness: node-a-stub at place 17 (a head on a record before it was stored after the cutoff)",
		"retention: stubs judged against the cutoff ",
	} {
		if !strings.Contains(out, line) {
			t.Fatalf("output is missing\n  %s\nin:\n%s", line, out)
		}
	}
}

// The text report says which cutoff judged the stubs, that it came from
// --retention, and where the node's own last prune cut (#2666).
func TestPrintAuditReportNamesTheCutoff(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	cut, cp := now.Add(-30*24*time.Hour), now.Add(-30*24*time.Hour-2*time.Hour)
	var b strings.Builder
	printAuditReport(&b, auditReport{Result: auditlog.ResultPass, WindowStart: now, CheckedAt: now, Nodes: []auditlog.NodeReport{
		{NodeID: "node-a", Result: auditlog.ResultPass, RetentionCutoff: &cut, CheckpointCutoff: &cp},
		{NodeID: "node-b", Result: auditlog.ResultPass},
	}})
	want := "  retention: stubs judged against the cutoff 2026-11-30T12:00:00Z, from --retention 30d; the node's last prune cut at 2026-11-30T10:00:00Z\n"
	if out := b.String(); !strings.Contains(out, want) || strings.Count(out, "retention:") != 1 {
		t.Fatalf("report:\n%s\nwant once:\n%s", out, want)
	}
	for d, want := range map[time.Duration]string{30 * 24 * time.Hour: "30d", 36 * time.Hour: "36h0m0s"} {
		if got := retentionLabel(d); got != want {
			t.Errorf("retentionLabel(%s) = %q, want %q", d, got, want)
		}
	}
}
