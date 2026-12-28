package service

import (
	"errors"
	"fmt"
	"sync"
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
	svc.workerGaps.close() // the mark is on the log once the gap writer is done (#2431)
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

// gapFileService is a service over a real audit log file with the default
// queue, as sandboxd runs it.
func gapFileService(t *testing.T) (*Service, *fileAuditSink) {
	t.Helper()
	sink, err := newFileAuditSinkFrom(t.TempDir(), fileAuditSinkOptions{buffer: defaultSecretAuditBuffer})
	if err != nil {
		t.Fatal(err)
	}
	svc := &Service{logger: cov98Logger(), cfg: config.Config{EgressAttributionEnabled: true}}
	svc.UseAuditSinkForTest(sink)
	svc.secretAuditFile = sink
	t.Cleanup(svc.CloseSecretAuditSink)
	return svc, sink
}

// holdGapWriter holds the gap writer in its write until release: entered
// gets a value each time it starts one.
func holdGapWriter(t *testing.T) (entered <-chan struct{}, release func()) {
	t.Helper()
	in := make(chan struct{}, 1)
	gate := make(chan struct{})
	prev := workerGapWriteBatch
	workerGapWriteBatch = func(file *fileAuditSink, batch []SecretAuditEvent) error {
		select {
		case in <- struct{}{}:
		default:
		}
		<-gate
		return prev(file, batch)
	}
	var once sync.Once
	release = func() { once.Do(func() { close(gate) }) }
	t.Cleanup(func() { release(); workerGapWriteBatch = prev })
	return in, release
}

// waitEntered fails the test when the gap writer does not start a write.
func waitEntered(t *testing.T, entered <-chan struct{}) {
	t.Helper()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the gap writer never started its write")
	}
}

// gapMarksIn reads the marks in the log, sandbox to reasons in log order,
// and the records counted only in the node's gap records.
func gapMarksIn(t *testing.T, path string) (marks map[string][]string, counted int64, events map[string]SecretAuditEvent) {
	t.Helper()
	marks, events = map[string][]string{}, map[string]SecretAuditEvent{}
	for _, ev := range readChain(t, path) {
		mark := ev.Reason == secretAuditReasonWorkerStopped || ev.Reason == secretAuditReasonWorkerKilledWriting
		switch {
		case ev.Kind == secretAuditKindEgress && mark:
			marks[ev.SandboxID] = append(marks[ev.SandboxID], ev.Reason)
			events[ev.SandboxID] = ev
		case ev.Kind == secretAuditKindGap && mark && ev.Dropped == 0 && ev.SandboxID == "":
			marks[""] = append(marks[""], ev.Reason)
		case ev.Kind == secretAuditKindGap:
			counted += ev.Dropped
		}
	}
	return marks, counted, events
}

// TestWorkerGapMarksAtRunTimeKeepEachUnderItsSandbox (#2431): one resident
// host that served 10,000 sandboxes ends, and ends again within the
// minute: one mark per sandbox at its end, back to back, then one
// trailing mark each when their timers fire together a minute later, each
// on a goroutine of its own. Every one is in the log under its sandbox, in
// that order, and none is only counted. One Emit each ran past the log's
// queue (1024): most were kept only as a count in the node's overflow gap.
func TestWorkerGapMarksAtRunTimeKeepEachUnderItsSandbox(t *testing.T) {
	const n = 10_000
	svc, sink := gapFileService(t)
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf("sb-%05d", i)
	}
	for _, id := range ids {
		svc.NoteWasmWorkerGap(id, "killed")
	}
	var timers sync.WaitGroup
	for _, id := range ids {
		timers.Add(1)
		go func() {
			defer timers.Done()
			svc.NoteWasmWorkerGap(id, "killed_writing")
		}()
	}
	timers.Wait()
	svc.CloseSecretAuditSink()
	marks, counted, _ := gapMarksIn(t, sink.path)
	total := 0
	for _, id := range ids {
		total += len(marks[id])
	}
	if total != 2*n || counted != 0 {
		t.Fatalf("%d marks under their sandbox and %d records only counted, want all %d marks taken under their sandbox", total, counted, 2*n)
	}
	for _, id := range ids {
		if got := marks[id]; len(got) != 2 || got[0] != secretAuditReasonWorkerStopped || got[1] != secretAuditReasonWorkerKilledWriting {
			t.Fatalf("%s has the marks %v, want its end's and its trailing one", id, got)
		}
	}
}

// TestWorkerGapMarkIsMadeAtTheStop (#2431): a mark waits on nothing, not
// even a writer stuck in the log's fsync, and it carries the sandbox's
// lifetime and owner as they were at the stop: the Destroy that follows
// forgets them before the writer writes the mark.
func TestWorkerGapMarkIsMadeAtTheStop(t *testing.T) {
	svc, sink := gapFileService(t)
	entered, release := holdGapWriter(t)
	svc.finalizeAuditIdentity("sb-1", "inc-1", "acct-1")
	svc.NoteWasmWorkerGap("sb-1", "killed")
	waitEntered(t, entered)
	svc.invalidateAuditIdentity("sb-1")
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 5 {
			svc.NoteWasmWorkerGap(fmt.Sprintf("sb-%d", i+2), "killed")
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("a mark waited on the gap writer's write")
	}
	release()
	svc.CloseSecretAuditSink()
	marks, counted, events := gapMarksIn(t, sink.path)
	if len(marks) != 6 || counted != 0 {
		t.Fatalf("marks %v, counted %d; want 6 under their sandbox", marks, counted)
	}
	if ev := events["sb-1"]; ev.IncarnationID != "inc-1" || ev.OwnerRef != "acct-1" {
		t.Fatalf("sb-1's mark = %+v, want the lifetime and owner of its stop", ev)
	}
}

// TestWorkerGapWriterFullGoesByEmit (#2431): past workerGapPendingMax held
// marks, a mark goes by Emit at once, as marks went before, and
// aerolvm_audit_worker_gap_writer_full_total counts it. So is a node's
// mark (no sandbox), which the writer never takes. Every mark ends up in
// the log.
func TestWorkerGapWriterFullGoesByEmit(t *testing.T) {
	prev := workerGapPendingMax
	workerGapPendingMax = 3
	t.Cleanup(func() { workerGapPendingMax = prev })
	svc, sink := gapFileService(t)
	entered, release := holdGapWriter(t)
	svc.NoteWasmWorkerGap("sb-0", "killed") // taken, and the writer holds it in its write
	waitEntered(t, entered)
	before := auditWorkerGapWriterFullTotal.Value()
	for i := 1; i <= 5; i++ {
		svc.NoteWasmWorkerGap(fmt.Sprintf("sb-%d", i), "killed")
	}
	svc.NoteWasmWorkerGap("", "killed")
	if got := auditWorkerGapWriterFullTotal.Value() - before; got != 2 {
		t.Fatalf("aerolvm_audit_worker_gap_writer_full_total +%d, want +2 (sb-4, sb-5)", got)
	}
	if err := sink.Sync(); err != nil {
		t.Fatal(err)
	}
	marks, _, _ := gapMarksIn(t, sink.path)
	if len(marks) != 3 || len(marks["sb-4"]) != 1 || len(marks["sb-5"]) != 1 || len(marks[""]) != 1 {
		t.Fatalf("while the writer is held the log has %v, want only sb-4's, sb-5's and the node's mark", marks)
	}
	release()
	svc.CloseSecretAuditSink()
	marks, counted, _ := gapMarksIn(t, sink.path)
	if len(marks) != 7 || counted != 0 {
		t.Fatalf("marks %v, counted %d; want sb-0 to sb-5 and the node's, each once", marks, counted)
	}
}

// TestCloseWaitsForTheGapWriter (#2431): CloseSecretAuditSink returns only
// once the gap writer has written every mark it took, so none is lost to
// the close. A mark after the close goes by Emit to the closed log, as
// before, and starts no writer.
func TestCloseWaitsForTheGapWriter(t *testing.T) {
	svc, sink := gapFileService(t)
	entered, release := holdGapWriter(t)
	for i := range 3 {
		svc.NoteWasmWorkerGap(fmt.Sprintf("sb-%d", i), "killed")
	}
	waitEntered(t, entered)
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		svc.CloseSecretAuditSink()
	}()
	select {
	case <-closed:
		t.Fatal("CloseSecretAuditSink returned while the gap writer held marks")
	case <-time.After(200 * time.Millisecond):
	}
	release()
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("CloseSecretAuditSink did not return after the gap writer finished")
	}
	marks, counted, _ := gapMarksIn(t, sink.path)
	if len(marks) != 3 || counted != 0 {
		t.Fatalf("marks %v, counted %d; want the 3 taken before the close", marks, counted)
	}
	svc.NoteWasmWorkerGap("sb-late", "killed")
	svc.workerGaps.mu.Lock()
	running, held := svc.workerGaps.running, len(svc.workerGaps.pending)
	svc.workerGaps.mu.Unlock()
	if running || held != 0 {
		t.Fatalf("a mark after the close started the writer (%v) or was held (%d)", running, held)
	}
}

// TestWorkerGapBatchRefusedGoesByEmit (#2431): a batch the log file
// refuses goes one Emit per mark, where each is queued under its sandbox.
func TestWorkerGapBatchRefusedGoesByEmit(t *testing.T) {
	prev := workerGapWriteBatch
	workerGapWriteBatch = func(*fileAuditSink, []SecretAuditEvent) error { return errors.New("refused (test)") }
	t.Cleanup(func() { workerGapWriteBatch = prev })
	svc, sink := gapFileService(t)
	for i := range 3 {
		svc.NoteWasmWorkerGap(fmt.Sprintf("sb-%d", i), "killed")
	}
	svc.CloseSecretAuditSink()
	marks, counted, _ := gapMarksIn(t, sink.path)
	if len(marks) != 3 || counted != 0 {
		t.Fatalf("marks %v, counted %d; want all 3 by Emit", marks, counted)
	}
}
