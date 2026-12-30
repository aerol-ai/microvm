package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditexport"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/auditwitness"
	"github.com/aerol-ai/microvm/pkg/auditwitness/s3fake"
)

// nodeFromEvents lays a chain out in export batches, as newAuditNode does.
// A batch ships no earlier than the one before it, as the exporter's
// ShippedAt (time.Now) does: a batch of carried copies holds only their old
// times, and keyed by them it could fall on the day before the batch ahead
// of it when the test runs near midnight UTC.
func nodeFromEvents(id string, evs []auditlog.Event) *auditNode {
	node := &auditNode{id: id, evs: evs}
	for start := 0; start < len(evs); start += 6 {
		end := min(start+6, len(evs))
		last := maxTime(evs[start:end]).Add(time.Second)
		if n := len(node.batches); n > 0 && !last.After(node.batches[n-1].last) {
			last = node.batches[n-1].last.Add(time.Second)
		}
		batchID := fmt.Sprintf("%s:%d:%x", id, start*512, start)
		node.batches = append(node.batches, auditBatch{key: auditexport.ObjectKey("audit", id, batchID, last), evs: evs[start:end], last: last})
	}
	return node
}

func maxTime(evs []auditlog.Event) time.Time {
	var t time.Time
	for _, ev := range evs {
		if ev.Time.After(t) {
			t = ev.Time
		}
	}
	return t
}

// audit verify checks what a move carried onto a node against the handoff
// its source pinned, even when only the target is verified, and prints it;
// a handoff the source's witness never locked is reported as not proven.
func TestAuditVerifyChecksCarriedRecords(t *testing.T) {
	start := time.Now().UTC().Add(-30 * time.Hour).Truncate(time.Minute)
	since := start.Add(time.Hour)
	for _, tc := range []struct {
		name   string
		pin    bool
		extra  []string
		want   string
		wantJS bool
	}{
		{name: "both nodes", pin: true, want: "import: 2 records of sandbox sb from node-a: match the handoff"},
		{name: "the target only", pin: true, extra: []string{"--node", "node-b"}, want: "witnessed"},
		{name: "not pinned", extra: []string{"--node", "node-b"}, want: "are not proven to be node-a's"},
		{name: "json", pin: true, extra: []string{"--json"}, wantJS: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := auditFake(t)
			a, b, handoff := movedSandbox(start)
			a.publish(fake, 0)
			b.publish(fake, 0)
			if tc.pin {
				a.witness(fake, handoff.EventHash, handoff.Time.Add(time.Second))
			}
			h := newHarness(t)
			args := verifyArgs(fake, since, append([]string{"--export", "s3://audit/audit"}, tc.extra...)...)
			if code := h.run(args...); code != exitOK && code != exitIncomplete {
				t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, h.stdout.String(), h.stderr.String())
			}
			if tc.wantJS {
				var rep auditReport
				h.jsonOut(&rep)
				for _, n := range rep.Nodes {
					if n.NodeID == "node-b" && (len(n.Imports) != 1 || !n.Imports[0].Pinned || !n.Imports[0].OK) {
						t.Fatalf("node-b imports = %+v", n.Imports)
					}
				}
				return
			}
			if !strings.Contains(h.stdout.String(), tc.want) {
				t.Fatalf("report lacks %q:\n%s", tc.want, h.stdout.String())
			}
		})
	}
}

// audit search shows a carried record once, though the source's export
// and the target's both hold it.
func TestAuditSearchShowsACarriedRecordOnce(t *testing.T) {
	start := time.Now().UTC().Add(-30 * time.Hour).Truncate(time.Minute)
	fake := auditFake(t)
	a, b, _ := movedSandbox(start)
	a.publish(fake, 0)
	b.publish(fake, 0)
	h := newHarness(t)
	args := []string{"audit", "search", "--export", "s3://audit/audit", "--since", start.Add(-time.Hour).Format(time.RFC3339),
		"--endpoint", fake.URL, "--region", "us-east-1", "--path-style", "--kind", "guest_attestation", "--json"}
	if code := h.run(args...); code != exitOK && code != exitIncomplete {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, h.stdout.String(), h.stderr.String())
	}
	var rep auditSearchReport
	h.jsonOut(&rep)
	if rep.Matched != 2 || rep.Copies != 2 {
		t.Fatalf("matched %d copies %d: %s", rep.Matched, rep.Copies, h.stdout.String())
	}
	h2 := newHarness(t)
	if code := h2.run(args[:len(args)-1]...); code != exitOK && code != exitIncomplete {
		t.Fatalf("exit %d: %s", code, h2.stderr.String())
	}
	if !strings.Contains(h2.stdout.String(), "2 more were copies a move carried to another node, shown once") {
		t.Fatalf("summary lacks the copies line:\n%s", h2.stdout.String())
	}
}

// movedSandbox is node-a handing two of sandbox sb's attestation records to
// node-b: node-a's chain ends in the handoff, whose hash its witness can
// lock, and node-b's chain ends in the import frame.
func movedSandbox(start time.Time) (a, b *auditNode, handoff auditlog.Event) {
	aEvs := newAuditNode("node-a", start, 40).evs
	prev := aEvs[34].EventHash
	for i := 35; i < 40; i++ {
		ev := aEvs[i]
		if i == 35 || i == 36 {
			ev.Kind = "guest_attestation"
		}
		auditlog.LinkEvent(prev, &ev)
		prev = ev.EventHash
		aEvs[i] = ev
	}
	carried := []auditlog.Event{aEvs[35], aEvs[36]}
	h := auditlog.Handoff{Target: "node-b", Records: 2, Digest: auditlog.CarryDigest(auditlog.CarriedHashes(carried))}
	handoff = auditlog.Event{Time: aEvs[39].Time.Add(time.Minute), EventID: "node-a-handoff", NodeID: "node-a", SandboxID: "sb",
		Kind: auditlog.KindAuditHandoff, Result: "success", Reason: auditlog.ReasonMove, Ref: h.Ref()}
	auditlog.LinkEvent(aEvs[39].EventHash, &handoff)
	a = nodeFromEvents("node-a", append(aEvs, handoff))
	bEvs := newAuditNode("node-b", start, 40).evs
	hdr := auditlog.ImportHeader{Source: "node-a", HandoffID: handoff.EventID, Prev: handoff.PrevHash, Hash: handoff.EventHash,
		Records: 2, Hashes: auditlog.CarriedHashes(carried)}
	header := auditlog.Event{Time: handoff.Time.Add(time.Second), EventID: "node-b-import", NodeID: "node-b", SandboxID: "sb",
		Kind: auditlog.KindAuditImport, Result: "success", Reason: auditlog.ReasonMove, Ref: hdr.Ref()}
	prev = bEvs[len(bEvs)-1].EventHash
	for _, ev := range []auditlog.Event{header, handoff, carried[0], carried[1]} {
		auditlog.LinkEvent(prev, &ev)
		prev = ev.EventHash
		bEvs = append(bEvs, ev)
	}
	b = nodeFromEvents("node-b", bEvs)
	return a, b, handoff
}

// A lookup reads each day key once, and a witness that cannot be read
// stops the check rather than passing a handoff as not pinned.
func TestWitnessPinsReadEachDayOnce(t *testing.T) {
	ctx := context.Background()
	start := time.Now().UTC().Add(-30 * time.Hour).Truncate(time.Minute)
	fake := auditFake(t)
	a, _, handoff := movedSandbox(start)
	a.publish(fake, 0)
	a.witness(fake, handoff.EventHash, handoff.Time.Add(time.Second))
	reader, err := auditwitness.NewReader(ctx, auditexport.S3Config{Bucket: "witness", Prefix: "witness/", Endpoint: fake.URL, Region: "us-east-1", PathStyle: true})
	if err != nil {
		t.Fatal(err)
	}
	if newWitnessPins(nil) != nil {
		t.Fatal("pins without a witness")
	}
	p := newWitnessPins(reader)
	if _, ok, err := p.Pinned(ctx, "node-a", handoff.EventHash, handoff.Time); err != nil || !ok {
		t.Fatalf("pinned = %v, %v", ok, err)
	}
	if _, ok, err := p.Pinned(ctx, "node-a", strings.Repeat("e", 64), handoff.Time); err != nil || ok {
		t.Fatalf("an unknown head = %v, %v", ok, err)
	}
	lists := fake.Ops()["ListObjectVersions"]
	if _, ok, err := p.Pinned(ctx, "node-a", strings.Repeat("d", 64), handoff.Time); err != nil || ok {
		t.Fatalf("an unknown head = %v, %v", ok, err)
	}
	if fake.Ops()["ListObjectVersions"] != lists {
		t.Fatal("a second lookup on the same days read the witness again")
	}
	fake.Close()
	if _, _, err := p.Pinned(ctx, "node-a", handoff.EventHash, handoff.Time.AddDate(0, 0, 10)); err == nil {
		t.Fatal("a witness that cannot be read answered")
	}
}

// A pin carries the move note of the first version of its head: what
// the import checker matches a frame against before its pin proves the
// frame's stubs (#2666 review). A head with no note gives none.
func TestWitnessPinsCarryTheNote(t *testing.T) {
	ctx := context.Background()
	start := time.Now().UTC().Add(-30 * time.Hour).Truncate(time.Minute)
	fake := auditFake(t)
	a, _, handoff := movedSandbox(start)
	a.publish(fake, 0)
	at := handoff.Time.Add(time.Second)
	fake.SetClock(func() time.Time { return at })
	body, _ := json.Marshal(auditwitness.HeadRecord{NodeID: "node-a", HeadHex: handoff.EventHash, Observed: at,
		Handoff: &auditwitness.HandoffNote{Target: "node-b", Records: 2, Sandbox: auditlog.HandoffSandboxKey("sb", "")}})
	fake.Put("witness", auditwitness.HeadKey("witness/", "node-a", at), body)
	fake.SetClock(nil)
	reader, err := auditwitness.NewReader(ctx, auditexport.S3Config{Bucket: "witness", Prefix: "witness/", Endpoint: fake.URL, Region: "us-east-1", PathStyle: true})
	if err != nil {
		t.Fatal(err)
	}
	p := newWitnessPins(reader)
	pin, ok, err := p.Pinned(ctx, "node-a", handoff.EventHash, handoff.Time)
	if err != nil || !ok || pin.Note == nil || *pin.Note != (auditlog.PinNote{Target: "node-b", Records: 2, Sandbox: auditlog.HandoffSandboxKey("sb", "")}) {
		t.Fatalf("pin = %+v (note %+v), %v, %v", pin, pin.Note, ok, err)
	}
	if !pin.At.Equal(at) {
		t.Fatalf("pinned at %s, want %s", pin.At, at)
	}
	pin, ok, err = p.Pinned(ctx, "node-a", a.evs[9].EventHash, a.evs[9].Time)
	if err != nil || !ok || pin.Note != nil {
		t.Fatalf("a head with no note: %+v, %v, %v", pin, ok, err)
	}
}

// --retention takes days or a duration, and refuses anything else, on
// verify and on search; a value reaches the frame checker.
func TestAuditVerifyRetentionFlag(t *testing.T) {
	for raw, want := range map[string]time.Duration{"30d": 30 * 24 * time.Hour, "720h": 720 * time.Hour, " 7d ": 7 * 24 * time.Hour} {
		if got, err := parseRetention(raw); err != nil || got != want {
			t.Fatalf("parseRetention(%q) = %v, %v", raw, got, err)
		}
	}
	for _, raw := range []string{"", "0d", "-1h", "x", "40000d"} {
		if _, err := parseRetention(raw); err == nil {
			t.Fatalf("parseRetention(%q) passed", raw)
		}
	}
	fake := auditFake(t)
	since := time.Now().Add(-time.Hour)
	h := newHarness(t)
	if code := h.run(verifyArgs(fake, since, "--export", "s3://audit/audit", "--retention", "soon")...); code != exitUsage {
		t.Fatalf("a bad --retention on verify: exit %d", code)
	}
	if code := h.run("audit", "search", "--since", since.Format(time.RFC3339), "--export", "s3://audit/audit", "--endpoint", fake.URL,
		"--region", "us-east-1", "--path-style", "--retention", "soon"); code != exitUsage {
		t.Fatalf("a bad --retention on search: exit %d", code)
	}
	in, done, err := auditNodeInput(context.Background(), nil, nil, func() (auditlog.ExportSource, func(), error) { return nil, func() {}, nil },
		auditVerifyOptions{}, "node-a", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	done()
	if in.Retention != 30*24*time.Hour {
		t.Fatalf("no flag: retention %v, want the default 30d", in.Retention)
	}
}

// pinWithNote stores a move's pinned head the way the witness does: the
// head with its note, and the note under the head's own handoff key.
func pinWithNote(fake *s3fake.Server, node *auditNode, head string, at time.Time, target string, records int) {
	fake.SetClock(func() time.Time { return at })
	body, _ := json.Marshal(auditwitness.HeadRecord{NodeID: node.id, HeadHex: head, Observed: at,
		Handoff: &auditwitness.HandoffNote{Target: target, Records: records, Sandbox: auditlog.HandoffSandboxKey("sb", "")}})
	fake.Put("witness", auditwitness.HeadKey("witness/", node.id, at), body)
	fake.Put("witness", auditwitness.HandoffKey("witness/", node.id, at, head), body)
	fake.SetClock(nil)
}

// audit verify reads every verified node's handoff notes first, then fails
// a target that holds no import of a move to it though it ran the sandbox
// afterwards; one that holds it passes.
func TestAuditVerifyFailsATargetThatDroppedAHandoff(t *testing.T) {
	start := time.Now().UTC().Add(-30 * time.Hour).Truncate(time.Minute)
	since := start.Add(time.Hour)
	for _, tc := range []struct {
		kept bool
		args []string
	}{
		{kept: true},
		{kept: false},
		// The reviewer's probe: the operator verifies the one node left,
		// node-b. The note sits with node-a, which this run does not walk.
		{kept: false, args: []string{"--node", "node-b"}},
	} {
		kept := tc.kept
		t.Run(fmt.Sprintf("kept=%v%v", kept, tc.args), func(t *testing.T) {
			fake := auditFake(t)
			a, b, handoff := movedSandbox(start)
			pinAt := handoff.Time.Add(time.Second)
			if !kept {
				// node-b's own records, then one of the sandbox after the
				// move, but no import frame.
				evs := newAuditNode("node-b", start, 40).evs
				ev := auditlog.Event{Time: pinAt.Add(time.Hour), EventID: "node-b-boot", NodeID: "node-b", SandboxID: "sb", Kind: "guest_attestation", Result: "success"}
				auditlog.LinkEvent(evs[len(evs)-1].EventHash, &ev)
				b = nodeFromEvents("node-b", append(evs, ev))
			}
			a.publish(fake, 0)
			b.publish(fake, 0)
			pinWithNote(fake, a, handoff.EventHash, pinAt, "node-b", 2)
			h := newHarness(t)
			code := h.run(verifyArgs(fake, since, append([]string{"--export", "s3://audit/audit", "--json"}, tc.args...)...)...)
			var rep auditReport
			h.jsonOut(&rep)
			var nodeB auditlog.NodeReport
			for _, n := range rep.Nodes {
				if n.NodeID == "node-b" {
					nodeB = n
				}
			}
			if kept {
				if nodeB.Result == auditlog.ResultFail || len(nodeB.MissingImports) != 0 {
					t.Fatalf("exit %d, node-b %s %q", code, nodeB.Result, nodeB.Problems)
				}
				return
			}
			if code != exitError || nodeB.Result != auditlog.ResultFail || len(nodeB.MissingImports) != 1 ||
				!strings.Contains(strings.Join(nodeB.Problems, "\n"), "the records were dropped") {
				t.Fatalf("exit %d, node-b %s %q %+v", code, nodeB.Result, nodeB.Problems, nodeB.MissingImports)
			}
		})
	}
}

// A note that is not its head's is reported on its node, and not trusted.
func TestAuditVerifyReportsAForeignNote(t *testing.T) {
	start := time.Now().UTC().Add(-30 * time.Hour).Truncate(time.Minute)
	fake := auditFake(t)
	a, b, handoff := movedSandbox(start)
	a.publish(fake, 0)
	b.publish(fake, 0)
	at := handoff.Time.Add(time.Second)
	fake.SetClock(func() time.Time { return at })
	fake.Put("witness", auditwitness.HandoffKey("witness/", "node-a", at, strings.Repeat("f", 64)), []byte(`{"node_id":"node-a","head_hex":"`+handoff.EventHash+`"}`))
	fake.SetClock(nil)
	h := newHarness(t)
	h.run(verifyArgs(fake, start.Add(time.Hour), "--export", "s3://audit/audit")...)
	if !strings.Contains(h.stdout.String(), "is not the handoff note of its head") {
		t.Fatalf("report:\n%s", h.stdout.String())
	}
}

// A witness whose notes cannot be read stops the check rather than pass
// it without them: with --node, listing every node fails, and the notes of
// one node fail to list.
func TestAuditVerifyCannotReadTheNotes(t *testing.T) {
	fake := auditFake(t)
	since := time.Now().Add(-time.Hour)
	h := newHarness(t)
	if code := h.run("audit", "verify", "--witness", "s3://no-such-witness/witness/", "--since", since.Format(time.RFC3339),
		"--endpoint", fake.URL, "--region", "us-east-1", "--path-style", "--export", "s3://audit/audit", "--node", "node-b"); code != exitError {
		t.Fatalf("a witness that cannot be listed: exit %d", code)
	}
	reader, err := auditwitness.NewReader(context.Background(), auditexport.S3Config{Bucket: "no-such-witness", Prefix: "witness",
		Endpoint: fake.URL, Region: "us-east-1", PathStyle: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := handoffsByTarget(context.Background(), reader, []string{"node-a"}, since, 4); err == nil || !strings.Contains(err.Error(), "node node-a") {
		t.Fatalf("notes that cannot be read = %v", err)
	}
}

// A note's pinned retention reaches the check of the node the move went
// to; a note without one (an older source) reaches it as none.
func TestHandoffsByTargetCarriesThePinnedRetention(t *testing.T) {
	fake := auditFake(t)
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	days := 30
	for head, note := range map[string]*auditwitness.HandoffNote{
		strings.Repeat("a", 64): {Target: "node-b", Records: 1, Sandbox: "sha256:x", RetentionDays: &days},
		strings.Repeat("b", 64): {Target: "node-c", Records: 1, Sandbox: "sha256:y"},
	} {
		body, _ := json.Marshal(auditwitness.HeadRecord{NodeID: "node-a", HeadHex: head, Observed: at, Handoff: note})
		fake.Put("witness", auditwitness.HandoffKey("witness/", "node-a", at, head), body)
	}
	reader, err := auditwitness.NewReader(context.Background(), auditexport.S3Config{Bucket: "witness", Prefix: "witness",
		Endpoint: fake.URL, Region: "us-east-1", PathStyle: true})
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := handoffsByTarget(context.Background(), reader, []string{"node-a", "node-z"}, at.Add(-time.Hour), 2)
	if err != nil {
		t.Fatal(err)
	}
	if b := got["node-b"]; len(b) != 1 || b[0].RetentionDays == nil || *b[0].RetentionDays != 30 {
		t.Fatalf("node-b = %+v", b)
	}
	if c := got["node-c"]; len(c) != 1 || c[0].RetentionDays != nil {
		t.Fatalf("node-c = %+v", c)
	}
}
