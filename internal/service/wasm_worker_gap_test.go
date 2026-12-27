package service

import (
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// TestNoteWasmWorkerGap (#2335): the node's mark of a worker that ended
// undrained is the sandbox's egress record with reason worker_stopped and
// no count, stamped with the sandbox's lifetime and owner. Nothing is
// written with attribution off, for a blank sandbox, or with no sink.
func TestNoteWasmWorkerGap(t *testing.T) {
	for _, tc := range []struct {
		name        string
		attribution bool
		sandboxID   string
		cause       string
		want        int
		wantReason  string
	}{
		{name: "a mark", attribution: true, sandboxID: " sb-1 ", cause: "killed", want: 1, wantReason: secretAuditReasonWorkerStopped},
		// #2057: a worker killed in its last write has a reason of its own;
		// every other cause stays worker_stopped.
		{name: "a worker killed in its last write", attribution: true, sandboxID: "sb-1", cause: "killed_writing", want: 1, wantReason: secretAuditReasonWorkerKilledWriting},
		{name: "a worker whose last write failed", attribution: true, sandboxID: "sb-1", cause: "unwritten", want: 1, wantReason: secretAuditReasonWorkerStopped},
		{name: "attribution off", sandboxID: "sb-1", cause: "killed"},
		{name: "no sandbox", attribution: true, sandboxID: "  ", cause: "killed"},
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
