package service

import (
	"fmt"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// TestNoteWasmWorkerGap (#2335): the node's mark of a worker that ended
// undrained is the sandbox's egress record with reason worker_stopped and
// no count, stamped with the sandbox's lifetime and owner. A blank sandbox
// (a worker whose sandboxes the node cannot name, #2382) gets a node gap
// with the same reason and no count, which names no sandbox. Nothing is
// written with attribution off, or with no sink.
func TestNoteWasmWorkerGap(t *testing.T) {
	for _, tc := range []struct {
		name        string
		attribution bool
		sandboxID   string
		cause       string
		want        int
		wantReason  string
		nodeGap     bool
	}{
		{name: "a mark", attribution: true, sandboxID: " sb-1 ", cause: "killed", want: 1, wantReason: secretAuditReasonWorkerStopped},
		// #2057: a worker killed in its last write has a reason of its own;
		// every other cause stays worker_stopped.
		{name: "a worker killed in its last write", attribution: true, sandboxID: "sb-1", cause: "killed_writing", want: 1, wantReason: secretAuditReasonWorkerKilledWriting},
		{name: "a worker whose last write failed", attribution: true, sandboxID: "sb-1", cause: "unwritten", want: 1, wantReason: secretAuditReasonWorkerStopped},
		{name: "attribution off", sandboxID: "sb-1", cause: "killed"},
		{name: "no sandbox: a node gap", attribution: true, sandboxID: "  ", cause: "killed", want: 1, wantReason: secretAuditReasonWorkerStopped, nodeGap: true},
		{name: "no sandbox, killed in its last write", attribution: true, sandboxID: "", cause: "killed_writing", want: 1, wantReason: secretAuditReasonWorkerKilledWriting, nodeGap: true},
		{name: "no sandbox, attribution off", sandboxID: "", cause: "killed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := &cb96Sink{}
			svc := &Service{logger: cov98Logger(), cfg: config.Config{EgressAttributionEnabled: tc.attribution}}
			svc.UseAuditSinkForTest(sink)
			svc.finalizeAuditIdentity("sb-1", "inc-1", "acct-1")
			svc.NoteWasmWorkerGap(tc.sandboxID, tc.cause)
			sink.mu.Lock()
			defer sink.mu.Unlock()
			if len(sink.events) != tc.want {
				t.Fatalf("wrote %d records, want %d: %+v", len(sink.events), tc.want, sink.events)
			}
			if tc.want == 0 {
				return
			}
			ev := sink.events[0]
			if tc.nodeGap {
				if ev.Kind != secretAuditKindGap || ev.Result != secretAuditResultGap || ev.Reason != tc.wantReason ||
					ev.Dropped != 0 || ev.SandboxID != "" || ev.IncarnationID != "" || ev.OwnerRef != "" || ev.EventID == "" {
					t.Fatalf("node gap = %+v", ev)
				}
				return
			}
			if ev.Kind != secretAuditKindEgress || ev.Reason != tc.wantReason || ev.Result != secretAuditResultSuccess ||
				ev.Dropped != 0 || ev.SandboxID != "sb-1" || ev.IncarnationID != "inc-1" || ev.OwnerRef != "acct-1" ||
				ev.EventID == "" || ev.Destination != "" {
				t.Fatalf("mark = %+v", ev)
			}
		})
	}
	var nilSvc *Service
	nilSvc.NoteWasmWorkerGap("sb-1", "killed")
	noSink := &Service{logger: cov98Logger(), cfg: config.Config{EgressAttributionEnabled: true}}
	noSink.UseAuditSinkForTest(nil)
	noSink.NoteWasmWorkerGap("sb-1", "killed")
}

// TestWorkerGapMarkPassesTheEgressBudget: a sandbox whose budget is spent
// still gets the mark, and it is filed under the sandbox, not as a node
// gap every page shows.
func TestWorkerGapMarkPassesTheEgressBudget(t *testing.T) {
	sink, err := newFileAuditSinkFrom(t.TempDir(), fileAuditSinkOptions{buffer: 64, egressRate: 0.001, egressBurst: 1, egressMarkerDelay: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sink.Close)
	svc := &Service{logger: cov98Logger(), cfg: config.Config{EgressAttributionEnabled: true}}
	svc.UseAuditSinkForTest(sink)
	sink.Emit(quotaTestEgress("sb-a", "a1"))
	sink.Emit(quotaTestEgress("sb-a", "a2"))
	svc.NoteWasmWorkerGap("sb-a", "crashed")
	if err := sink.Sync(); err != nil {
		t.Fatal(err)
	}
	var dials, marks int
	for _, ev := range readChain(t, sink.path) {
		switch {
		case ev.Kind == secretAuditKindEgress && ev.Reason == secretAuditReasonWorkerStopped:
			if ev.SandboxID != "sb-a" || ev.Dropped != 0 {
				t.Fatalf("mark = %+v", ev)
			}
			if key, ok := secretAuditIndexKeyFor(ev); !ok || key.SandboxID != "sb-a" {
				t.Fatalf("the mark is indexed under %+v, want sb-a", key)
			}
			marks++
		case ev.Kind == secretAuditKindEgress && ev.Reason == secretAuditReasonOK:
			dials++
		}
	}
	if dials != 1 || marks != 1 {
		t.Fatalf("dials %d, marks %d; want 1 (the budget refused the second) and 1", dials, marks)
	}
	if subjectToEgressQuota(SecretAuditEvent{Kind: secretAuditKindEgress, SandboxID: "sb-a", Reason: secretAuditReasonWorkerStopped}) {
		t.Fatal("the mark spends the sandbox's budget")
	}
	if subjectToEgressQuota(SecretAuditEvent{Kind: secretAuditKindEgress, SandboxID: "sb-a", Reason: secretAuditReasonWorkerKilledWriting}) {
		t.Fatal("the worker_killed_writing mark spends the sandbox's budget")
	}
}

// TestBeforeAuditSinkCloseRunsOnce (#2057): a hook runs once, before the
// writer closes, so what it emits (the WASM driver's owed gap marks) is
// written; a second close runs none.
func TestBeforeAuditSinkCloseRunsOnce(t *testing.T) {
	sink, err := newFileAuditSinkFrom(t.TempDir(), fileAuditSinkOptions{buffer: 64})
	if err != nil {
		t.Fatal(err)
	}
	svc := &Service{logger: cov98Logger(), cfg: config.Config{EgressAttributionEnabled: true}}
	svc.UseAuditSinkForTest(sink)
	svc.secretAuditFile = sink
	runs := 0
	svc.BeforeAuditSinkClose(func() {
		runs++
		svc.NoteWasmWorkerGap("sb-a", "killed")
	})
	svc.BeforeAuditSinkClose(nil)
	var nilSvc *Service
	nilSvc.BeforeAuditSinkClose(func() { t.Fatal("a nil service ran a hook") })
	svc.CloseSecretAuditSink()
	svc.CloseSecretAuditSink()
	if runs != 1 {
		t.Fatalf("the hook ran %d times, want 1", runs)
	}
	marks := 0
	for _, ev := range readChain(t, sink.path) {
		if ev.Reason == secretAuditReasonWorkerStopped && ev.SandboxID == "sb-a" {
			marks++
		}
	}
	if marks != 1 {
		t.Fatalf("%d marks in the log, want the hook's 1", marks)
	}
}

// TestNoteWasmWorkerGapsAtCloseKeepsEachUnderItsSandbox (#2057 review): the
// marks a WASM driver owes at close, one per running sandbox at most, are
// each written under their sandbox. One Emit each ran past the log's queue
// (1024 by default, no spill): at 10,000 owed, about 81% were kept only as
// a count in the node's overflow gap. Durable batches skip the queue, so
// none is. The count is above two batches, so the last is a short one.
func TestNoteWasmWorkerGapsAtCloseKeepsEachUnderItsSandbox(t *testing.T) {
	const n = 10_001
	sink, err := newFileAuditSinkFrom(t.TempDir(), fileAuditSinkOptions{buffer: defaultSecretAuditBuffer})
	if err != nil {
		t.Fatal(err)
	}
	svc := &Service{logger: cov98Logger(), cfg: config.Config{EgressAttributionEnabled: true}}
	svc.UseAuditSinkForTest(sink)
	svc.secretAuditFile = sink
	marks := make(map[string]string, n+1)
	for i := range n {
		cause := "killed"
		if i%2 == 1 {
			cause = "killed_writing"
		}
		marks[fmt.Sprintf("sb-%06d", i)] = cause
	}
	marks["  "] = "killed" // no sandbox: no mark
	svc.BeforeAuditSinkClose(func() { svc.NoteWasmWorkerGaps(marks) })
	svc.CloseSecretAuditSink()
	seen := map[string]string{}
	var counted int64
	for _, ev := range readChain(t, sink.path) {
		switch {
		case ev.Reason == secretAuditReasonWorkerStopped || ev.Reason == secretAuditReasonWorkerKilledWriting:
			seen[ev.SandboxID] = ev.Reason
		case ev.Kind == secretAuditKindGap:
			counted += ev.Dropped
		}
	}
	if len(seen) != n || counted != 0 {
		t.Fatalf("%d marks under their sandbox and %d only counted, want all %d under their sandbox", len(seen), counted, n)
	}
	if seen["sb-000000"] != secretAuditReasonWorkerStopped || seen["sb-000001"] != secretAuditReasonWorkerKilledWriting {
		t.Fatalf("causes lost: sb-000000 %q, sb-000001 %q", seen["sb-000000"], seen["sb-000001"])
	}
}

// TestNoteWasmWorkerGapsOtherwise: with attribution off, nothing owed, or
// no sink, nothing is written. A sink that is not the log file gets each
// mark by Emit, and so does a batch the file refuses (here, a closed one),
// where a mark that cannot be queued is counted, not lost unseen.
func TestNoteWasmWorkerGapsOtherwise(t *testing.T) {
	marks := map[string]string{"sb-1": "killed", "sb-2": "killed_writing"}
	for _, tc := range []struct {
		name        string
		attribution bool
		marks       map[string]string
		want        int
	}{
		{name: "a sink that is not the file", attribution: true, marks: marks, want: 2},
		{name: "attribution off", marks: marks},
		{name: "nothing owed", attribution: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := &cb96Sink{}
			svc := &Service{logger: cov98Logger(), cfg: config.Config{EgressAttributionEnabled: tc.attribution}}
			svc.UseAuditSinkForTest(sink)
			svc.NoteWasmWorkerGaps(tc.marks)
			sink.mu.Lock()
			defer sink.mu.Unlock()
			if len(sink.events) != tc.want {
				t.Fatalf("wrote %d records, want %d: %+v", len(sink.events), tc.want, sink.events)
			}
			for i, id := range []string{"sb-1", "sb-2"}[:tc.want] {
				if ev := sink.events[i]; ev.SandboxID != id || ev.Dropped != 0 {
					t.Fatalf("record %d = %+v, want %s's mark", i, ev, id)
				}
			}
		})
	}
	var nilSvc *Service
	nilSvc.NoteWasmWorkerGaps(marks)
	noSink := &Service{logger: cov98Logger(), cfg: config.Config{EgressAttributionEnabled: true}}
	noSink.UseAuditSinkForTest(nil)
	noSink.NoteWasmWorkerGaps(marks)

	file, err := newFileAuditSinkFrom(t.TempDir(), fileAuditSinkOptions{buffer: 64})
	if err != nil {
		t.Fatal(err)
	}
	closed := &Service{logger: cov98Logger(), cfg: config.Config{EgressAttributionEnabled: true}}
	closed.UseAuditSinkForTest(file)
	file.Close()
	closed.NoteWasmWorkerGaps(marks) // refused, then Emit on a closed log: no panic
}
