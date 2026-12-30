package main

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditexport"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/auditwitness/s3fake"
)

// The revokes a tail adds after node-a's newest witnessed head.
const (
	tailToken = "tok_AdminAdmin01"
	tailNode  = "wkr-live"
)

// tailCell is node-a's export and witness: 30 records with revokes of
// revokedTokA and revokedNode at the tenth and eleventh, a head every tenth
// record (the last record is one), and two records after the newest head
// that revoke the admin's token and a live worker. The newest head was
// witnessed headAge before now. It returns the time to give as --since and
// the tail.
func tailCell(t *testing.T, fake *s3fake.Server, headAge time.Duration) (time.Time, []auditlog.Event) {
	t.Helper()
	// Record 29 sits 290 minutes after the first; its head is witnessed 20 s
	// after it.
	start := time.Now().UTC().Add(-headAge - 20*time.Second - 290*time.Minute).Truncate(time.Second)
	node := newAuditNodeWith("node-a", start, 30, []auditlog.Event{
		apiRecord(time.Time{}, http.MethodDelete, "/v1/tokens/{id}", revokedTokA, 204, revokeCaller),
		apiRecord(time.Time{}, http.MethodDelete, "/v1/cluster/nodes/{id}", revokedNode, 200, revokeCaller),
	})
	node.publish(fake, 0)
	tip := node.evs[len(node.evs)-1]
	tail := []auditlog.Event{
		apiRecord(tip.Time.Add(10*time.Second), http.MethodDelete, "/v1/tokens/{id}", tailToken, 204, revokeCaller),
		apiRecord(tip.Time.Add(20*time.Second), http.MethodDelete, "/v1/cluster/nodes/{id}", tailNode, 200, revokeCaller),
	}
	prev := tip.EventHash
	for i := range tail {
		tail[i].NodeID, tail[i].EventID = "node-a", fmt.Sprintf("node-a-tail-%d", i)
		auditlog.LinkEvent(prev, &tail[i])
		prev = tail[i].EventHash
	}
	last := tail[1].Time.Add(time.Second)
	fake.Put("audit", auditexport.ObjectKey("audit", "node-a", "node-a:99:99", last), batchBody(tail))
	return start, tail
}

func tailArgs(fake *s3fake.Server, since time.Time, extra ...string) []string {
	return append([]string{"reapply-revocations", "--export", "s3://audit/audit", "--endpoint", fake.URL, "--region", "us-east-1",
		"--path-style", "--since", since.Format(time.RFC3339)}, extra...)
}

// TestReapplyRevocationsSkipsTheUnwitnessedTail is the review's probe C:
// records appended after a node's newest witnessed head link to it, and no
// head contradicts them. With --witness and --yes they were made. Now a
// run never acts on a record after its node's newest witnessed head,
// whatever its time: it lists it as skipped. The node stopped shipping
// heads long ago, so audit verify says INCOMPLETE, and the run exits 3.
// --include-unwitnessed-tail makes them, at a terminal only: never with
// --yes or --no-witness, never from a pipe.
func TestReapplyRevocationsSkipsTheUnwitnessedTail(t *testing.T) {
	fake := auditFake(t)
	since, _ := tailCell(t, fake, 6*time.Hour)
	witness := tailArgs(fake, since, "--witness", "s3://witness/witness/")
	h := newHarness(t)
	f := newFakeRevokes(t, h)

	code := h.run(append(witness, "--yes")...)
	covered := []string{"/v1/tokens/" + revokedTokA, "/v1/cluster/nodes/" + revokedNode + "?force=true"}
	if got := f.made(); code != exitIncomplete || strings.Join(got, " ") != strings.Join(covered, " ") {
		t.Fatalf("calls %v, want only the witnessed %v\n%s", got, covered, h.transcript(code))
	}
	out := h.stdout.String()
	if !strings.Contains(out, "Skipped ("+tailDetail+"):") ||
		!strings.Contains(collapseSpaces(out), collapseSpaces("token  "+tailToken+"  skipped  "+tailDetail)) ||
		!strings.Contains(collapseSpaces(out), collapseSpaces("node  "+tailNode+"  skipped  "+tailDetail)) ||
		!strings.Contains(out, "INCOMPLETE  node node-a") ||
		!strings.Contains(out, "after the newest witnessed head: 2 records, no new head for longer than --max-lag") ||
		!strings.Contains(h.stderr.String(), "2 revoke(s) no witnessed head vouches for are skipped") {
		t.Fatal(h.transcript(code))
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if last := lines[len(lines)-1]; !strings.HasPrefix(last, "The export is INCOMPLETE: 2 revoke(s) were skipped, as no witnessed head vouches for them.") {
		t.Fatalf("last line %q", last)
	}

	// audit verify on the same export: the count, and INCOMPLETE.
	if code := h.run(verifyArgs(fake, since, "--export", "s3://audit/audit")...); code != exitIncomplete ||
		!strings.Contains(h.stdout.String(), "after the newest witnessed head: 2 records") {
		t.Fatal(h.transcript(code))
	}

	// --json says why each was skipped.
	if code := h.run(append(witness, "--dry-run", "--json")...); code != exitIncomplete {
		t.Fatal(h.transcript(code))
	}
	var rep reapplyReport
	h.jsonOut(&rep)
	skipped := 0
	for _, rev := range rep.Revocations {
		if rev.Outcome == revocationSkipped {
			skipped++
			if rev.Error != tailDetail || (rev.ID != tailToken && rev.ID != tailNode) || rev.NodeID != "node-a" {
				t.Fatalf("skipped %+v", rev)
			}
		}
	}
	if skipped != 2 {
		t.Fatalf("%d skipped in %+v", skipped, rep.Revocations)
	}

	// The opt-in is refused where no person reads the list.
	for _, tc := range []struct {
		args []string
		want string
	}{
		{append(append([]string(nil), witness...), "--include-unwitnessed-tail", "--yes"), "--include-unwitnessed-tail does not go with --yes"},
		{tailArgs(fake, since, "--include-unwitnessed-tail", "--no-witness"), "--include-unwitnessed-tail does not go with --no-witness"},
		{tailArgs(fake, since, "--include-unwitnessed-tail", "--dry-run"), "--include-unwitnessed-tail needs --witness"},
	} {
		if code := h.run(tc.args...); code != exitUsage || !strings.Contains(h.stderr.String(), tc.want) {
			t.Fatalf("%v: %s", tc.args, h.transcript(code))
		}
	}
	h.app.stdinIsTTY = false
	if code := h.run(append(witness, "--include-unwitnessed-tail")...); code != exitUsage ||
		!strings.Contains(h.stderr.String(), "--include-unwitnessed-tail needs a terminal") {
		t.Fatal(h.transcript(code))
	}
	if got := f.made(); len(got) != len(covered) {
		t.Fatalf("calls on refused runs: %v", got)
	}

	// --dry-run lists them as ones it would make.
	h.app.stdinIsTTY = true
	if code := h.run(append(witness, "--include-unwitnessed-tail", "--dry-run")...); code != exitIncomplete ||
		strings.Contains(h.stdout.String(), "Skipped (") || !strings.Contains(h.stdout.String(), tailToken) || len(f.made()) != len(covered) {
		t.Fatal(h.transcript(code))
	}

	// At a terminal a person reads the list, is warned, and answers.
	h.app.stdin = strings.NewReader("y\n")
	if code := h.run(append(witness, "--include-unwitnessed-tail")...); code != exitIncomplete ||
		!strings.Contains(h.stderr.String(), "--include-unwitnessed-tail: the revokes after a node's newest witnessed head are in this list") ||
		!strings.Contains(h.stderr.String(), "Revoke these 4 again") {
		t.Fatal(h.transcript(code))
	}
	made := strings.Join(f.made()[len(covered):], " ")
	if !strings.Contains(made, "/v1/tokens/"+tailToken) || !strings.Contains(made, "/v1/cluster/nodes/"+tailNode+"?force=true") {
		t.Fatalf("calls after a yes: %v", f.made())
	}
}

// TestReapplyRevocationsWaitsForARunningNodesNextHead: a running node's
// newest records come before its next head. They are skipped like any
// tail, the verdict stays PASS, and the run exits 3, as it is not done.
// Once the node ships the head that covers them, a run makes them.
func TestReapplyRevocationsWaitsForARunningNodesNextHead(t *testing.T) {
	fake := auditFake(t)
	since, tail := tailCell(t, fake, time.Minute)
	witness := tailArgs(fake, since, "--witness", "s3://witness/witness/", "--yes")
	h := newHarness(t)
	f := newFakeRevokes(t, h)
	code := h.run(witness...)
	out := h.stdout.String()
	if code != exitIncomplete || strings.Contains(strings.Join(f.made(), " "), tailToken) ||
		!strings.Contains(out, "PASS  node node-a") ||
		!strings.Contains(out, "after the newest witnessed head: 2 records, the node's next head should cover them") {
		t.Fatalf("calls %v\n%s", f.made(), h.transcript(code))
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if last := lines[len(lines)-1]; last != "2 revoke(s) were skipped: no witnessed head vouches for them yet. Run this again in a minute, when their node's next head covers them." {
		t.Fatalf("last line %q", last)
	}

	// The node's next head names its newest record.
	newAuditNodeWith("node-a", since, 0, nil).witness(fake, tail[len(tail)-1].EventHash, time.Now().UTC())
	if code := h.run(witness...); code != exitOK || strings.Contains(h.stdout.String(), "Skipped (") {
		t.Fatal(h.transcript(code))
	}
	made := strings.Join(f.made(), " ")
	if !strings.Contains(made, "/v1/tokens/"+tailToken) || !strings.Contains(made, "/v1/cluster/nodes/"+tailNode+"?force=true") {
		t.Fatalf("calls after the next head: %v", f.made())
	}
}

// TestReapplyRevocationsSkipsRecordsBeforeAGap: records before a gap in a
// node's export are linked to no head after it. --include-failed-nodes
// does not make them, and neither would --include-unwitnessed-tail: they
// are not after the newest head.
func TestReapplyRevocationsSkipsRecordsBeforeAGap(t *testing.T) {
	fake := auditFake(t)
	start := time.Now().UTC().Add(-6 * time.Hour).Truncate(time.Minute)
	node := newAuditNodeWith("node-a", start, 30, []auditlog.Event{
		apiRecord(time.Time{}, http.MethodDelete, "/v1/tokens/{id}", revokedTokA, 204, revokeCaller),
		apiRecord(time.Time{}, http.MethodDelete, "/v1/cluster/nodes/{id}", revokedNode, 200, revokeCaller),
	})
	// The batch of records 12-17 is lost: the revokes at 10 and 11 come
	// after head 9 and before the gap.
	for i, b := range node.batches {
		if i != 2 {
			fake.Put("audit", b.key, batchBody(b.evs))
		}
	}
	for i := 9; i < len(node.evs); i += 10 {
		node.witness(fake, node.evs[i].EventHash, node.evs[i].Time.Add(20*time.Second))
	}
	h := newHarness(t)
	f := newFakeRevokes(t, h)
	code := h.run(tailArgs(fake, start, "--witness", "s3://witness/witness/", "--include-failed-nodes", "--dry-run")...)
	out := h.stdout.String()
	if code != exitError || len(f.made()) != 0 || !strings.Contains(out, "FAIL  node node-a") ||
		!strings.Contains(out, "Skipped ("+gapDetail+"):") || strings.Contains(out, "Revoked since") ||
		!strings.Contains(collapseSpaces(out), collapseSpaces("token  "+revokedTokA+"  "+revokeCaller+"  node-a")) {
		t.Fatal(h.transcript(code))
	}
}

// TestReapplyRevocationsCountsARecordForItsChainsNode: a record's verdict
// is its chain's node's, whatever node the record names. A record in
// node-a's chain that says node-b is skipped when node-a fails, though
// node-b checks out, and is listed as node-a's.
func TestReapplyRevocationsCountsARecordForItsChainsNode(t *testing.T) {
	root := t.TempDir()
	at := time.Date(2026, 11, 20, 3, 0, 0, 0, time.UTC)
	const named = "tok_NamedNodeB01"
	claim := apiRecord(at, http.MethodDelete, "/v1/tokens/{id}", named, 204, revokeCaller)
	claim.NodeID = "node-b"
	writeNodeExport(t, root, "node-a", []auditlog.Event{
		claim,
		apiRecord(at.Add(time.Minute), http.MethodDelete, "/v1/tokens/{id}", "tok_LaterLater01", 204, revokeCaller),
	})
	batch := filepath.Join(root, "node=node-a", "2026", "11", "20", "node-a_0.jsonl")
	raw, err := os.ReadFile(batch)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"node_id":"node-b"`)) {
		t.Fatalf("the record does not name node-b:\n%s", raw)
	}
	// Break node-a's chain after the record: node-a fails.
	broken := bytes.Replace(raw, []byte(`"target":"tok_LaterLater01"`), []byte(`"target":"tok_OtherOther01"`), 1)
	if err := os.WriteFile(batch, broken, 0o644); err != nil {
		t.Fatal(err)
	}
	writeNodeExport(t, root, "node-b", []auditlog.Event{
		apiRecord(at.Add(2*time.Minute), http.MethodDelete, "/v1/cluster/join-tokens/{id}", revokedJoin, 204, revokeCaller),
	})
	h := newHarness(t)
	f := newFakeRevokes(t, h)
	h.app.stdin = strings.NewReader("y\n")
	code := h.run("reapply-revocations", "--since", revokeSince, "--export-dir", root, "--no-witness")
	out := h.stdout.String()
	if got := f.made(); code != exitError || len(got) != 1 || got[0] != "/v1/cluster/join-tokens/"+revokedJoin {
		t.Fatalf("calls %v, want only node-b's join token\n%s", got, h.transcript(code))
	}
	if !strings.Contains(out, "FAIL  node node-a") || !strings.Contains(out, "PASS  node node-b") ||
		!strings.Contains(collapseSpaces(out), collapseSpaces("token  "+named+"  "+revokeCaller+"  node-a")) ||
		!strings.Contains(collapseSpaces(out), collapseSpaces("token  "+named+"  skipped  "+skippedDetail)) {
		t.Fatal(h.transcript(code))
	}
}

// TestReapplyRevocationsSkipsRecordsBeforeAStub: forged revokes inside a
// span the witness covers, rejoined to the chain by a retention stub that
// carries the hash the next real record names, are never made, even with
// --yes: a stub's hash is its writer's choice, so no head after it vouches
// for what comes before it (#2649 review, probes D and D2). They are
// listed as before a gap or a stub.
func TestReapplyRevocationsSkipsRecordsBeforeAStub(t *testing.T) {
	for _, tc := range []struct {
		name string
		// replace drops record 13 for the stub (D2); otherwise the forged
		// records and the stub follow it (D).
		replace bool
	}{
		{"forged records rejoined after a real record", false},
		{"forged records in place of a real record", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now().UTC().Add(-6 * time.Hour).Truncate(time.Minute)
			fake := auditFake(t)
			node := newAuditNodeWith("node-a", start, 30, nil)
			node.publish(fake, 0)
			// Batch 2 holds records 12-17; heads are on 9, 19 and 29.
			b := node.batches[2]
			at := node.evs[13]
			prev := at.EventHash
			if tc.replace {
				prev = node.evs[12].EventHash
			}
			evil := []auditlog.Event{
				apiRecord(at.Time.Add(time.Minute), http.MethodDelete, "/v1/tokens/{id}", tailToken, 204, revokeCaller),
				apiRecord(at.Time.Add(2*time.Minute), http.MethodDelete, "/v1/cluster/nodes/{id}", tailNode, 200, revokeCaller),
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
				if ev.EventHash == at.EventHash {
					if !tc.replace {
						evs = append(evs, ev)
					}
					evs = append(append(evs, evil...), stub)
					continue
				}
				evs = append(evs, ev)
			}
			fake.Put("audit", b.key, batchBody(evs))

			h := newHarness(t)
			f := newFakeRevokes(t, h)
			code := h.run(tailArgs(fake, start, "--witness", "s3://witness/witness/", "--yes")...)
			out := collapseSpaces(h.stdout.String())
			// The heads on 9, 19 and 29 were stored after the cutoff, so the
			// witness refutes the stub (#2666): the node FAILs, and none of
			// its revokes is made without --include-failed-nodes.
			if code != exitError || len(f.made()) != 0 || !strings.Contains(out, collapseSpaces("Skipped ("+skippedDetail+"):")) ||
				!strings.Contains(out, collapseSpaces("token  "+tailToken+"  "+revokeCaller+"  node-a")) ||
				!strings.Contains(out, collapseSpaces("node  "+tailNode)) {
				t.Fatalf("calls %v\n%s", f.made(), h.transcript(code))
			}
			// Never says to run again (#2649 review, P3). The stub is in the
			// window too.
			if stdout := h.stdout.String(); !strings.Contains(stdout, "The export FAILED its check: 2 revoke(s) were skipped.") ||
				!strings.Contains(stdout, fmt.Sprintf("refuted by the witness: node-a-stub at place %d", map[bool]int{false: 17, true: 16}[tc.replace])) ||
				strings.Contains(stdout, "in a minute") || !strings.Contains(stdout, stubsLine(1)) {
				t.Fatalf("verdict lines\n%s", h.transcript(code))
			}
		})
	}
}

// TestReapplyRevocationsCountsStubsInTheWindow: a stub that stands where a
// real revoke stood, with that revoke's own links, still links, and every
// head still matches. Only the count of stubs in the window shows the
// revoke is gone, so the run lists the stub, makes no call and is never
// done (#2649 review, probe E3). The same revoke, whole, is made.
func TestReapplyRevocationsCountsStubsInTheWindow(t *testing.T) {
	for _, stubbed := range []bool{false, true} {
		t.Run(fmt.Sprintf("stubbed=%v", stubbed), func(t *testing.T) {
			start := time.Now().UTC().Add(-6 * time.Hour).Truncate(time.Minute)
			fake := auditFake(t)
			node := newAuditNodeWith("node-a", start, 30, []auditlog.Event{
				apiRecord(start, http.MethodGet, "/v1/sandboxes", "", 200, revokeCaller),
				apiRecord(start, http.MethodGet, "/v1/sandboxes", "", 200, revokeCaller),
				apiRecord(start, http.MethodGet, "/v1/sandboxes", "", 200, revokeCaller),
				apiRecord(start, http.MethodDelete, "/v1/tokens/{id}", tailToken, 204, revokeCaller),
			})
			node.publish(fake, 0)
			// Batch 2 holds records 12-17; heads are on 9, 19 and 29.
			b, at := node.batches[2], node.evs[13]
			if at.Request == nil || at.Request.Target != tailToken {
				t.Fatalf("record 13 is %+v, want the revoke", at.Request)
			}
			if stubbed {
				var evs []auditlog.Event
				for _, ev := range b.evs {
					if ev.EventHash == at.EventHash {
						ev = auditlog.Event{Time: at.Time, EventID: "node-a-stub", Result: "success", Reason: "prune",
							Kind: auditlog.KindRetentionRedacted, PrevHash: at.PrevHash, EventHash: at.EventHash}
					}
					evs = append(evs, ev)
				}
				fake.Put("audit", b.key, batchBody(evs))
			}
			h := newHarness(t)
			f := newFakeRevokes(t, h)
			code := h.run(tailArgs(fake, start, "--witness", "s3://witness/witness/", "--yes")...)
			out := collapseSpaces(h.stdout.String())
			if !stubbed {
				if code != exitOK || len(f.made()) != 1 || strings.Contains(out, "retention stub") {
					t.Fatalf("calls %v\n%s", f.made(), h.transcript(code))
				}
				return
			}
			// A head on record 9, stored after the cutoff, comes before the
			// stub, so the witness refutes it (#2666): the run FAILs, makes no
			// call and never says to run again.
			lines := strings.Split(strings.TrimSpace(h.stdout.String()), "\n")
			if code != exitError || len(f.made()) != 0 ||
				!strings.Contains(out, collapseSpaces(stubsLine(1)+":")) ||
				!strings.Contains(out, collapseSpaces(at.Time.UTC().Format(time.RFC3339)+"  node-a-stub  14  node-a")) ||
				!strings.Contains(out, "refuted by the witness: node-a-stub at place 14") ||
				!strings.HasPrefix(lines[len(lines)-1], "The export FAILED its check") ||
				strings.Contains(out, "caught up") {
				t.Fatalf("calls %v\n%s", f.made(), h.transcript(code))
			}
		})
	}
}
