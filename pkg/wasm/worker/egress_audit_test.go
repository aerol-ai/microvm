package worker

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
)

func TestPostOrSpillWorkerEgressUsesIngest(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := strings.TrimPrefix(ln.Addr().String(), "127.0.0.1:")
	gotCh := make(chan map[string]string, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/internal/audit/egress", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Aerol-Audit-Capability") != "cap" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var m map[string]string
		_ = json.Unmarshal(raw, &m)
		gotCh <- m
		w.WriteHeader(http.StatusAccepted)
	})
	go http.Serve(ln, mux)

	postOrSpillWorkerEgress(egressAuditJob{
		port: port, capability: "cap", node: "n1",
		sandboxID: "sb-1", network: "tcp", address: "example.com:443",
		eventTime: time.Now().UTC(),
	})
	select {
	case m := <-gotCh:
		if m["destination"] != "example.com:443" || m["kind"] != "" || m["sandbox_id"] != "" {
			t.Fatalf("got %+v", m)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ingest not called")
	}
}

func readWorkerSpill(t *testing.T, dir string) []workerEgressAuditEvent {
	t.Helper()
	f, err := os.Open(filepath.Join(dir, workerEgressSpillFile))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	defer f.Close()
	var out []workerEgressAuditEvent
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var ev workerEgressAuditEvent
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatalf("spill line does not parse: %v", err)
		}
		out = append(out, ev)
	}
	return out
}

func readWorkerSpillRecords(t *testing.T, dir string) []workerEgressSpillRecord {
	t.Helper()
	f, err := os.Open(filepath.Join(dir, workerEgressSpillFile))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	defer f.Close()
	var out []workerEgressSpillRecord
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var rec workerEgressSpillRecord
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatalf("spill line does not parse: %v", err)
		}
		out = append(out, rec)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// A 4xx is the daemon refusing this record's identity or shape (a stale or
// forged capability, a bad body). Spilling it would hand the same rejected
// capability to the same daemon's drain, so it is terminal like 429 — and,
// unlike a refused connection, not an IPC failure.
func TestPostOrSpillWorkerEgressTreatsRejectionAsFinal(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := strings.TrimPrefix(ln.Addr().String(), "127.0.0.1:")
	mux := http.NewServeMux()
	mux.HandleFunc("/internal/audit/egress", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "stale sandbox capability", http.StatusUnauthorized)
	})
	go http.Serve(ln, mux)

	spill := newWorkerEgressSpiller(t.TempDir(), "n1") // not started: anything enqueued stays visible
	rejected, ipcFail := workerEgressRejected.Value(), workerEgressIPCFail.Value()
	postOrSpillWorkerEgress(egressAuditJob{
		port: port, capability: "stale", node: "n1", spill: spill,
		sandboxID: "sb-1", network: "tcp", address: "example.com:443",
	})
	if len(spill.ch) != 0 {
		t.Fatalf("rejected record was spilled (%d queued)", len(spill.ch))
	}
	if workerEgressRejected.Value()-rejected != 1 || workerEgressIPCFail.Value() != ipcFail {
		t.Fatalf("rejected +%d ipc_fail +%d, want 1/0", workerEgressRejected.Value()-rejected, workerEgressIPCFail.Value()-ipcFail)
	}
}

// The daemon answers 503 when it cannot check the record's binding (a
// failed placement read, #2054). That record is real and must be kept: it
// goes to the spill, which the daemon's drain reads, never to the
// rejected count.
func TestPostOrSpillWorkerEgressSpillsWhenUnverified(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := strings.TrimPrefix(ln.Addr().String(), "127.0.0.1:")
	mux := http.NewServeMux()
	mux.HandleFunc("/internal/audit/egress", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "sandbox validation unavailable", http.StatusServiceUnavailable)
	})
	go http.Serve(ln, mux)

	spill := newWorkerEgressSpiller(t.TempDir(), "n1") // not started: anything enqueued stays visible
	rejected, ipcFail := workerEgressRejected.Value(), workerEgressIPCFail.Value()
	postOrSpillWorkerEgress(egressAuditJob{
		port: port, capability: "cap", node: "n1", spill: spill,
		sandboxID: "sb-1", network: "tcp", address: "example.com:443",
	})
	if len(spill.ch) != 1 {
		t.Fatalf("unverified record spilled = %d, want 1", len(spill.ch))
	}
	if workerEgressRejected.Value() != rejected || workerEgressIPCFail.Value()-ipcFail != 1 {
		t.Fatalf("rejected +%d ipc_fail +%d, want 0/1", workerEgressRejected.Value()-rejected, workerEgressIPCFail.Value()-ipcFail)
	}
}

// A long cut at a steady dial rate (#2054): every
// post gets 503, and the running spill writer keeps every record, in order,
// with no gap marker and no drop. The worker posts from one goroutine, so
// this test does too: the loopback round trip paces it the way it paces
// the real worker, several thousand records a second.
func TestLongCutSpillsEveryRecordWithoutGaps(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := strings.TrimPrefix(ln.Addr().String(), "127.0.0.1:")
	mux := http.NewServeMux()
	mux.HandleFunc("/internal/audit/egress", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "sandbox validation unavailable", http.StatusServiceUnavailable)
	})
	go http.Serve(ln, mux)

	dir := t.TempDir()
	spill := newWorkerEgressSpiller(dir, "n-cut")
	spill.start()
	defer spill.Close()
	dropped, markers := workerEgressDropped.Load(), workerEgressGapMarkers.Value()

	const n = 5000
	for i := range n {
		// This test checks that a writer that keeps up leaves no gap. A
		// writer that stalls (a slow fsync on a busy runner) lets the queue
		// fill; the records that do not fit are then dropped and reported
		// in loss markers, as designed, and this test would fail on that
		// (#2430). So wait while the queue is more than half full. n is
		// still past the queue's size, so the cut is longer than the queue.
		for wait := time.Now().Add(30 * time.Second); len(spill.ch) > cap(spill.ch)/2; time.Sleep(time.Millisecond) {
			if time.Now().After(wait) {
				t.Fatalf("the spill queue stayed more than half full for 30 s, at record %d", i)
			}
		}
		postOrSpillWorkerEgress(egressAuditJob{
			port: port, capability: "cap", node: "n-cut", spill: spill,
			sandboxID: fmt.Sprintf("sb-%d", i%25), network: "tcp", address: fmt.Sprintf("d%d.example:443", i),
		})
	}
	// Close does not flush: wait for the queue to empty first. Close then
	// returns only after the batch in hand is written.
	deadline := time.Now().Add(30 * time.Second)
	for len(spill.ch) > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	spill.Close()

	got := readWorkerSpill(t, dir)
	if len(got) != n {
		t.Fatalf("spilled %d records, want %d (dropped %d, gap markers %d)", len(got), n,
			workerEgressDropped.Load()-dropped, workerEgressGapMarkers.Value()-markers)
	}
	for i, ev := range got {
		if ev.Kind != "egress" || ev.Destination != fmt.Sprintf("d%d.example:443", i) {
			t.Fatalf("record %d = %+v, want egress to d%d.example:443 (a gap, a drop or a reorder)", i, ev, i)
		}
	}
	if d := workerEgressDropped.Load() - dropped; d != 0 {
		t.Fatalf("dropped %d records during the cut, want 0", d)
	}
	if m := workerEgressGapMarkers.Value() - markers; m != 0 {
		t.Fatalf("wrote %d gap markers during the cut, want 0", m)
	}
}

func TestPostOrSpillWorkerEgressFallsBackToSpill(t *testing.T) {
	dir := t.TempDir()
	spill := newWorkerEgressSpiller(dir, "n1") // not started: drained by hand
	postOrSpillWorkerEgress(egressAuditJob{
		port: "1", capability: "cap", spill: spill, node: "n1",
		sandboxID: "sb-1", network: "tcp", address: "host:9",
	})
	if got := readWorkerSpill(t, dir); len(got) != 0 {
		t.Fatalf("IPC failure wrote synchronously: %+v", got)
	}
	if n, err := spill.drainOnce(nil); err != nil || n != 1 {
		t.Fatalf("drain = %d, %v", n, err)
	}
	got := readWorkerSpill(t, dir)
	if len(got) != 1 || got[0].Kind != "egress" || got[0].SandboxID != "sb-1" || got[0].Destination != "host:9" || got[0].EventID == "" {
		t.Fatalf("spill event = %+v", got)
	}
	// The daemon's drain rebinds identity from the capability, so the line
	// must carry the one the worker would have sent on the ingest header.
	if recs := readWorkerSpillRecords(t, dir); len(recs) != 1 || recs[0].Capability != "cap" {
		t.Fatalf("spill record capability = %+v, want \"cap\"", recs)
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets.jsonl")); !os.IsNotExist(err) {
		t.Fatalf("worker must not write secrets.jsonl, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets.tip")); !os.IsNotExist(err) {
		t.Fatalf("worker must not write secrets.tip, err=%v", err)
	}
	// No spill writer at all: the drop is counted, nothing panics.
	before := workerEgressDropped.Load()
	postOrSpillWorkerEgress(egressAuditJob{port: "1", capability: "cap", sandboxID: "sb-1", address: "host:9"})
	if workerEgressDropped.Load() != before+1 {
		t.Fatal("IPC failure without a spill writer must count a drop")
	}
}

func TestInstallDefaultEgressObserverRespectsFlag(t *testing.T) {
	t.Setenv("SB_EGRESS_ATTRIBUTION_ENABLED", "false")
	t.Setenv("SB_AUDIT_SPILL_DIR", filepath.Join(t.TempDir(), "audit"))
	t.Setenv("SB_AUDIT_INGEST_PORT", "21215")
	t.Setenv("SB_AUDIT_INGEST_TOKEN", "tok")
	m := newNetMediator()
	installDefaultEgressObserver(m)
	if m.egressObserver() != nil {
		t.Fatal("expected no observer when disabled")
	}

	t.Setenv("SB_EGRESS_ATTRIBUTION_ENABLED", "true")
	t.Setenv("SB_AUDIT_SPILL_DIR", "")
	t.Setenv("SB_AUDIT_INGEST_PORT", "")
	t.Setenv("SB_AUDIT_INGEST_TOKEN", "")
	m2 := newNetMediator()
	installDefaultEgressObserver(m2)
	if m2.egressObserver() != nil {
		t.Fatal("expected no observer without ingest or spill path")
	}

	dir := t.TempDir()
	t.Setenv("SB_AUDIT_SPILL_DIR", filepath.Join(dir, "audit"))
	t.Setenv("SB_NODE_ID", "n1")
	m3 := newNetMediator()
	installDefaultEgressObserver(m3)
	t.Cleanup(func() {
		if s := workerEgressSpill.Swap(nil); s != nil {
			s.Close()
		}
	})
	if m3.egressObserver() == nil {
		t.Fatal("expected observer when enabled + DB path (spill fallback)")
	}
	m3.egressObserver()("sb-x", "tcp", "host:9")
	deadline := time.Now().Add(2 * time.Second)
	path := filepath.Join(dir, "audit", workerEgressSpillFile)
	for {
		if _, err := os.Stat(path); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("spill file not written")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestInstalledObserverSpillsWhenConfiguredIngestFails(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "audit")
	t.Setenv("SB_EGRESS_ATTRIBUTION_ENABLED", "true")
	t.Setenv("SB_AUDIT_INGEST_PORT", "1")
	t.Setenv("SB_AUDIT_SPILL_DIR", dir)
	t.Setenv("SB_NODE_ID", "node-a")

	m := newNetMediator()
	installDefaultEgressObserver(m, func(sandboxID string) (egressAuditBinding, bool) {
		return egressAuditBinding{capability: "cap", incarnationID: "inc-1"}, sandboxID == "sb-fallback"
	})
	t.Cleanup(func() {
		if s := workerEgressSpill.Swap(nil); s != nil {
			s.Close()
		}
	})
	observer := m.egressObserver()
	if observer == nil {
		t.Fatal("expected egress observer")
	}
	observer("sb-fallback", "tcp", "example.com:443")

	deadline := time.Now().Add(3 * time.Second)
	for {
		if got := readWorkerSpill(t, dir); len(got) > 0 {
			ev := got[0]
			if ev.SandboxID != "sb-fallback" || ev.IncarnationID != "inc-1" || ev.Destination != "example.com:443" || ev.NodeID != "node-a" {
				t.Fatalf("spill event = %+v", ev)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("spill file not written after ingest failure")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The dial-path overflow branch must do no I/O: no directory, file, lock, or
// fsync — only counters and a kick. The writer later turns the count into
// ONE marker.
func TestObserverOverflowDoesNoIOOnDialPath(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spill-not-created")
	spill := newWorkerEgressSpiller(dir, "n-ovf") // not started
	prev := workerEgressSpill.Swap(spill)
	t.Cleanup(func() { workerEgressSpill.Store(prev) })
	before := workerEgressDropped.Load()
	for range 37 {
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatalf("overflow touched the filesystem on the dial path (stat err=%v)", err)
		}
		noteWorkerEgressOverflow("", "")
	}
	if got := workerEgressDropped.Load() - before; got != 37 {
		t.Fatalf("dropped counter delta = %d, want 37", got)
	}
	if spill.owedTotal() != 37 {
		t.Fatalf("pending gap = %d, want 37", spill.owedTotal())
	}
	select {
	case <-spill.kick:
	default:
		t.Fatal("overflow must kick the writer")
	}
	markers := workerEgressGapMarkers.Value()
	if n, err := spill.drainOnce(nil); err != nil || n != 1 {
		t.Fatalf("drain = %d, %v (want exactly one marker)", n, err)
	}
	got := readWorkerSpill(t, dir)
	if len(got) != 1 || got[0].Kind != "gap" || got[0].Reason != "overflow" || got[0].Dropped != 37 || got[0].NodeID != "n-ovf" {
		t.Fatalf("marker = %+v", got)
	}
	if workerEgressGapMarkers.Value() != markers+1 {
		t.Fatal("marker not counted")
	}
	if n, err := spill.drainOnce(nil); err != nil || n != 0 {
		t.Fatalf("nothing pending: drain = %d, %v", n, err)
	}
	// Without a spill writer the counter is the only evidence; no panic.
	workerEgressSpill.Store(nil)
	before = workerEgressDropped.Load()
	noteWorkerEgressOverflow("", "")
	if workerEgressDropped.Load() != before+1 {
		t.Fatal("overflow without a spill writer must still count")
	}
	if newWorkerEgressSpiller("  ", "n") != nil {
		t.Fatal("blank spill dir must yield no writer")
	}
	var none *workerEgressSpiller
	none.start()
	none.noteLoss("", "", auditlog.LossOverflow, 1)
}

func TestWorkerEgressSpillerBatchesAndCoalesces(t *testing.T) {
	dir := t.TempDir()
	spill := newWorkerEgressSpiller(dir, "n-batch")
	for i := range 300 {
		spill.enqueue(workerEgressAuditEvent{SandboxID: fmt.Sprintf("sb-%d", i%7), Kind: "egress", Destination: fmt.Sprintf("d:%d", i), Result: "success"})
	}
	spill.noteLoss("", "", auditlog.LossOverflow, 5)
	batches := workerEgressSpillBatches.Value()
	// One marker plus one full batch; the remainder next time. Two lock
	// acquisitions and two fsyncs for 301 records.
	if n, err := spill.drainOnce(nil); err != nil || n != workerEgressSpillBatch+1 {
		t.Fatalf("first drain = %d, %v", n, err)
	}
	if n, err := spill.drainOnce(nil); err != nil || n != 300-workerEgressSpillBatch {
		t.Fatalf("second drain = %d, %v", n, err)
	}
	if workerEgressSpillBatches.Value() != batches+2 {
		t.Fatalf("batches counted = %d, want +2", workerEgressSpillBatches.Value()-batches)
	}
	got := readWorkerSpill(t, dir)
	if len(got) != 301 || got[0].Kind != "gap" || got[0].Dropped != 5 {
		t.Fatalf("spill = %d records, first %+v", len(got), got[0])
	}
	for i, ev := range got[1:] {
		if ev.Destination != fmt.Sprintf("d:%d", i) {
			t.Fatalf("record %d out of order: %+v", i, ev)
		}
	}
	// first is written ahead of the queue.
	head := workerEgressSpillRecord{Event: workerEgressAuditEvent{SandboxID: "sb-head", Kind: "egress", Destination: "head", Result: "success"}}
	spill.enqueue(workerEgressAuditEvent{SandboxID: "sb-tail", Kind: "egress", Destination: "tail", Result: "success"})
	if n, err := spill.drainOnce(&head); err != nil || n != 2 {
		t.Fatalf("drain with first = %d, %v", n, err)
	}
	got = readWorkerSpill(t, dir)
	if got[301].Destination != "head" || got[302].Destination != "tail" {
		t.Fatalf("first not written ahead: %+v %+v", got[301], got[302])
	}
}

func TestWorkerEgressSpillerOverflowAndFailureKeepTheLossOwed(t *testing.T) {
	// A tiny queue: the third record overflows and is owed as a gap.
	small := &workerEgressSpiller{file: newWorkerEgressSpiller(t.TempDir(), "n").file, node: "n", ch: make(chan workerEgressSpillRecord, 2), kick: make(chan struct{}, 1), sleep: time.Sleep}
	before := workerEgressDropped.Load()
	for i := range 3 {
		small.enqueue(workerEgressAuditEvent{SandboxID: "sb", Destination: fmt.Sprint(i)})
	}
	if workerEgressDropped.Load() != before+1 || small.owedTotal() != 1 {
		t.Fatalf("overflow: dropped delta %d pending %d", workerEgressDropped.Load()-before, small.owedTotal())
	}
	if n, err := small.drainOnce(nil); err != nil || n != 3 {
		t.Fatalf("drain = %d, %v (marker + 2)", n, err)
	}

	// The spill path is a directory: the append fails, every record in the
	// batch is a drop, and the owed count grows by the batch so the next
	// successful marker reports it.
	bad := t.TempDir()
	if err := os.Mkdir(filepath.Join(bad, workerEgressSpillFile), 0o700); err != nil {
		t.Fatal(err)
	}
	broken := newWorkerEgressSpiller(bad, "n")
	broken.enqueue(workerEgressAuditEvent{SandboxID: "a"})
	broken.enqueue(workerEgressAuditEvent{SandboxID: "b"})
	broken.noteLoss("", "", auditlog.LossOverflow, 4)
	before = workerEgressDropped.Load()
	fails := workerEgressSpillFail.Value()
	n, err := broken.drainOnce(nil)
	if err == nil || n != 0 {
		t.Fatalf("drain on a broken spill = %d, %v", n, err)
	}
	if workerEgressDropped.Load() != before+2 {
		t.Fatalf("failed batch dropped delta = %d, want 2 (the marker is not an event)", workerEgressDropped.Load()-before)
	}
	if broken.owedTotal() != 6 {
		t.Fatalf("owed after failure = %d, want 4 + 2", broken.owedTotal())
	}
	if workerEgressSpillFail.Value() != fails+1 {
		t.Fatal("spill failure not counted")
	}
	// Once the disk is back, the whole loss is reported, each part with
	// its own reason: the 4 a full queue lost keep "overflow", the 2 the
	// failed write lost say so (#2290).
	broken.file = newWorkerEgressSpiller(t.TempDir(), "n").file
	if n, err := broken.drainOnce(nil); err != nil || n != 2 {
		t.Fatalf("drain after recovery = %d, %v", n, err)
	}
	got := readWorkerSpill(t, filepath.Dir(broken.file.Path))
	if len(got) != 2 || got[0].Reason != auditlog.LossOverflow || got[0].Dropped != 4 ||
		got[1].Reason != auditlog.LossSpillWriteFailed || got[1].Dropped != 2 {
		t.Fatalf("recovery markers = %+v", got)
	}
}

func TestWorkerEgressSpillerRunBacksOffInsteadOfRetryingPerEvent(t *testing.T) {
	bad := t.TempDir()
	if err := os.Mkdir(filepath.Join(bad, workerEgressSpillFile), 0o700); err != nil {
		t.Fatal(err)
	}
	spill := newWorkerEgressSpiller(bad, "n")
	slept := make(chan time.Duration, 8)
	// Sleep must not block Close: the writer retries immediately after
	// recording the backoff, so the next send can fill the buffer.
	spill.sleep = func(d time.Duration) {
		select {
		case slept <- d:
		case <-spill.stop:
		}
	}
	spill.start()
	spill.start() // idempotent
	t.Cleanup(spill.Close)
	wait := func(want time.Duration) {
		t.Helper()
		select {
		case d := <-slept:
			if d != want {
				t.Fatalf("backoff = %v, want %v", d, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("writer did not back off")
		}
	}
	spill.enqueue(workerEgressAuditEvent{SandboxID: "a"})
	wait(workerEgressSpillBackoffMin)
	spill.enqueue(workerEgressAuditEvent{SandboxID: "b"})
	wait(2 * workerEgressSpillBackoffMin)
	spill.noteLoss("", "", auditlog.LossOverflow, 1) // a kick alone also drives a (failing) flush
	wait(4 * workerEgressSpillBackoffMin)
	// Sleeping never blocks producers: the queue and counters keep working.
	before := workerEgressDropped.Load()
	for range 10 {
		spill.enqueue(workerEgressAuditEvent{SandboxID: "c"})
	}
	if workerEgressDropped.Load() < before {
		t.Fatal("unreachable")
	}
}

// A worker stops at its spill file's cap: what it holds back is counted as
// drops, owed under its sandbox as spill_write_failed (#2290), and written
// first as that sandbox's loss marker once the drain has taken the file. A
// full file is not a dead disk: the writer retries at the shortest pause
// each time and never backs off further.
func TestWorkerEgressSpillerHoldsBackAtTheCap(t *testing.T) {
	dir := t.TempDir()
	spill := newWorkerEgressSpiller(dir, "n-cap")
	if spill.file.MaxBytes != auditlog.WorkerSpillMaxBytes {
		t.Fatalf("worker spill cap = %d, want %d", spill.file.MaxBytes, auditlog.WorkerSpillMaxBytes)
	}
	spill.enqueue(workerEgressAuditEvent{SandboxID: "sb", Kind: "egress", Destination: "first:1", Result: "success"})
	if n, err := spill.drainOnce(nil); err != nil || n != 1 {
		t.Fatalf("first batch = %d, %v", n, err)
	}
	st, err := os.Stat(spill.file.Path)
	if err != nil {
		t.Fatal(err)
	}
	spill.file.MaxBytes = st.Size() + 8 // the next record does not fit

	full, fails, dropped := workerEgressSpillFull.Value(), workerEgressSpillFail.Value(), workerEgressDropped.Load()
	for _, dest := range []string{"held:1", "held:2"} {
		spill.enqueueRecord(workerEgressSpillRecord{
			Event:      workerEgressAuditEvent{SandboxID: "sb", Kind: "egress", Destination: dest, Result: "success"},
			Capability: "cap-sb",
		})
	}
	if n, err := spill.drainOnce(nil); !errors.Is(err, auditlog.ErrSpillFull) || n != 0 {
		t.Fatalf("drain at the cap = %d, %v", n, err)
	}
	if workerEgressSpillFull.Value() != full+1 || workerEgressSpillFail.Value() != fails {
		t.Fatalf("full counted %d, failures %d: a full file is not a failure", workerEgressSpillFull.Value()-full, workerEgressSpillFail.Value()-fails)
	}
	if workerEgressDropped.Load() != dropped+2 || spill.owedTotal() != 2 {
		t.Fatalf("held back: dropped delta %d, owed %d, want 2 and 2", workerEgressDropped.Load()-dropped, spill.owedTotal())
	}
	if got := readWorkerSpill(t, dir); len(got) != 1 || got[0].Destination != "first:1" {
		t.Fatalf("the full file changed: %+v", got)
	}

	// The drain takes the file: the sandbox's loss marker goes first.
	spill.file.MaxBytes = auditlog.WorkerSpillMaxBytes
	if err := os.Remove(spill.file.Path); err != nil {
		t.Fatal(err)
	}
	spill.enqueue(workerEgressAuditEvent{SandboxID: "sb", Kind: "egress", Destination: "after:1", Result: "success"})
	if n, err := spill.drainOnce(nil); err != nil || n != 2 {
		t.Fatalf("drain after the take = %d, %v", n, err)
	}
	got := readWorkerSpill(t, dir)
	if len(got) != 2 || got[0].Kind != "gap" || got[0].Dropped != 2 || got[0].SandboxID != "sb" ||
		got[0].Reason != auditlog.LossSpillWriteFailed || got[1].Destination != "after:1" {
		t.Fatalf("after the take = %+v", got)
	}

	// A queue that overflows while the file is full loses its record to the
	// refused write, not to a burst: it is owed as spill_write_failed too.
	over := newWorkerEgressSpiller(t.TempDir(), "n-over")
	over.file.MaxBytes = 1
	over.enqueue(workerEgressAuditEvent{SandboxID: "sb", Kind: "egress", Destination: "refused:1", Result: "success"})
	if _, err := over.drainOnce(nil); !errors.Is(err, auditlog.ErrSpillFull) {
		t.Fatalf("drain at the cap = %v, want ErrSpillFull", err)
	}
	for len(over.ch) < cap(over.ch) {
		over.enqueue(workerEgressAuditEvent{SandboxID: "sb", Kind: "egress", Destination: "queued:1", Result: "success"})
	}
	over.enqueueRecord(workerEgressSpillRecord{
		Event:      workerEgressAuditEvent{SandboxID: "sb-over", Kind: "egress", Destination: "over:1", Result: "success"},
		Capability: "cap-over",
	})
	var overflow []owedLoss
	for _, o := range over.takeOwed() {
		if o.sandboxID == "sb-over" {
			overflow = append(overflow, o)
		}
	}
	if len(overflow) != 1 || overflow[0].reason != auditlog.LossSpillWriteFailed || overflow[0].n != 1 {
		t.Fatalf("a queue overflow while the file is full is owed as %+v, want one spill_write_failed", overflow)
	}

	// The writer loop, at the cap: the same short pause every time.
	looped := newWorkerEgressSpiller(t.TempDir(), "n-loop")
	looped.file.MaxBytes = 1
	slept := make(chan time.Duration, 8)
	looped.sleep = func(d time.Duration) {
		select {
		case slept <- d:
		case <-looped.stop:
		}
	}
	looped.start()
	t.Cleanup(looped.Close)
	for _, dest := range []string{"a", "b", "c"} {
		looped.enqueue(workerEgressAuditEvent{SandboxID: "sb", Destination: dest})
		select {
		case d := <-slept:
			if d != workerEgressSpillBackoffMin {
				t.Fatalf("pause at the cap = %v, want %v every time", d, workerEgressSpillBackoffMin)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("writer did not pause at the cap")
		}
	}
}

// 429 is the daemon saying "over budget, already counted": the record must not
// be spilled — the spill file is a path into the log, not around the budget —
// and it is not an IPC failure.
func TestPostOrSpillWorkerEgressTreatsThrottleAsFinal(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := strings.TrimPrefix(ln.Addr().String(), "127.0.0.1:")
	mux := http.NewServeMux()
	mux.HandleFunc("/internal/audit/egress", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "sandbox egress audit budget exhausted", http.StatusTooManyRequests)
	})
	go http.Serve(ln, mux)

	spill := newWorkerEgressSpiller(t.TempDir(), "n1") // not started: anything enqueued stays visible
	throttled, ipcFail := workerEgressThrottled.Value(), workerEgressIPCFail.Value()
	postOrSpillWorkerEgress(egressAuditJob{
		port: port, capability: "cap", node: "n1", spill: spill,
		sandboxID: "sb-1", network: "tcp", address: "example.com:443",
	})
	if len(spill.ch) != 0 {
		t.Fatalf("throttled record was spilled (%d queued)", len(spill.ch))
	}
	if workerEgressThrottled.Value()-throttled != 1 || workerEgressIPCFail.Value() != ipcFail {
		t.Fatalf("throttled +%d ipc_fail +%d, want 1/0", workerEgressThrottled.Value()-throttled, workerEgressIPCFail.Value()-ipcFail)
	}
}

// TestWorkerEgressDenialOutcome (H5): a denial job tells the daemon its
// outcome over the ingest and in the spill; a connection job sends none.
func TestWorkerEgressDenialOutcome(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := strings.TrimPrefix(ln.Addr().String(), "127.0.0.1:")
	gotCh := make(chan map[string]string, 2)
	mux := http.NewServeMux()
	mux.HandleFunc("/internal/audit/egress", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var m map[string]string
		_ = json.Unmarshal(raw, &m)
		gotCh <- m
		w.WriteHeader(http.StatusAccepted)
	})
	go http.Serve(ln, mux)
	postOrSpillWorkerEgress(egressAuditJob{port: port, capability: "cap", sandboxID: "sb-1", network: "tcp",
		address: "evil.example:443", deniedReason: "host_not_allowed"})
	select {
	case m := <-gotCh:
		if m["result"] != "failure" || m["reason"] != "host_not_allowed" {
			t.Fatalf("denial body = %+v", m)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ingest not called")
	}

	dir := t.TempDir()
	spill := newWorkerEgressSpiller(dir, "n1")
	postOrSpillWorkerEgress(egressAuditJob{port: "1", capability: "cap", spill: spill, sandboxID: "sb-1",
		network: "tcp", address: "evil.example:443", deniedReason: "sni_mismatch"})
	if n, err := spill.drainOnce(nil); err != nil || n != 1 {
		t.Fatalf("drain = %d, %v", n, err)
	}
	if got := readWorkerSpill(t, dir); len(got) != 1 || got[0].Result != "failure" || got[0].Reason != "sni_mismatch" {
		t.Fatalf("spilled denial = %+v", got)
	}
}

// The ingest counts a record it answers 5xx as lost only when the worker
// says it has no spill folder (internal/service auditIngestUnverifiedLostTotal),
// so every post says which.
func TestWorkerEgressPostSaysWhetherItSpills(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := strings.TrimPrefix(ln.Addr().String(), "127.0.0.1:")
	got := make(chan string, 2)
	mux := http.NewServeMux()
	mux.HandleFunc("/internal/audit/egress", func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Get(workerEgressSpillHdr)
		w.WriteHeader(http.StatusAccepted)
	})
	go http.Serve(ln, mux)
	for _, tc := range []struct {
		name  string
		spill *workerEgressSpiller
		want  string
	}{
		{"with a spill folder", newWorkerEgressSpiller(t.TempDir(), "n1"), "1"},
		{"without one", nil, "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			postOrSpillWorkerEgress(egressAuditJob{port: port, capability: "cap", spill: tc.spill, sandboxID: "sb-1", address: "example.com:443"})
			select {
			case h := <-got:
				if h != tc.want {
					t.Fatalf("%s = %q, want %q", workerEgressSpillHdr, h, tc.want)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("ingest not called")
			}
		})
	}
}

// A worker that outlives a sandboxd restart keeps the old ingest port, and
// no one answers there again. After one post that got no answer, records go
// straight to the spill for workerEgressIngestRetry, instead of each
// waiting out the client's timeout; then one post tries again. A 5xx is an
// answer about one record, and does not stop the next post.
func TestWorkerEgressSkipsAnIngestThatDoesNotAnswer(t *testing.T) {
	t.Cleanup(func() { workerEgressIngestDown.Store(nil) })
	gone, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadPort := strings.TrimPrefix(gone.Addr().String(), "127.0.0.1:")
	_ = gone.Close()

	spill := newWorkerEgressSpiller(t.TempDir(), "n1") // not started: anything enqueued stays visible
	job := egressAuditJob{port: deadPort, capability: "cap", spill: spill, sandboxID: "sb-1", address: "example.com:443"}
	ipcFail, skipped := workerEgressIPCFail.Value(), workerEgressIngestSkipped.Value()
	postOrSpillWorkerEgress(job)
	if workerEgressIPCFail.Value()-ipcFail != 1 || len(spill.ch) != 1 {
		t.Fatalf("refused post: ipc_fail +%d, spilled %d; want 1, 1", workerEgressIPCFail.Value()-ipcFail, len(spill.ch))
	}
	postOrSpillWorkerEgress(job)
	if workerEgressIPCFail.Value()-ipcFail != 1 || workerEgressIngestSkipped.Value()-skipped != 1 || len(spill.ch) != 2 {
		t.Fatalf("within the window: ipc_fail +%d skipped +%d spilled %d; want 1, 1, 2",
			workerEgressIPCFail.Value()-ipcFail, workerEgressIngestSkipped.Value()-skipped, len(spill.ch))
	}
	if workerEgressIngestUp(deadPort, time.Now()) || !workerEgressIngestUp(deadPort, time.Now().Add(workerEgressIngestRetry)) {
		t.Fatal("the window is not workerEgressIngestRetry long")
	}

	// Another port (the new ingest's) is not held back by the old one.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := strings.TrimPrefix(ln.Addr().String(), "127.0.0.1:")
	hits := make(chan struct{}, 4)
	mux := http.NewServeMux()
	mux.HandleFunc("/internal/audit/egress", func(w http.ResponseWriter, r *http.Request) {
		hits <- struct{}{}
		http.Error(w, "sandbox validation unavailable", http.StatusServiceUnavailable)
	})
	go http.Serve(ln, mux)
	job.port = port
	for range 2 {
		postOrSpillWorkerEgress(job)
	}
	if len(hits) != 2 || len(spill.ch) != 4 {
		t.Fatalf("posts after a 503 = %d, spilled %d; want 2, 4", len(hits), len(spill.ch))
	}
	if !workerEgressIngestUp(port, time.Now()) {
		t.Fatal("a 503 held the ingest back")
	}

	// A worker with no spill folder posts anyway: it could only drop the
	// record, and the ingest may be back on the same port.
	workerEgressIngestDown.Store(&ingestDown{port: port, until: time.Now().Add(time.Minute)})
	noSpill := job
	noSpill.port, noSpill.spill = port, nil
	postOrSpillWorkerEgress(noSpill)
	if len(hits) != 3 || workerEgressIngestSkipped.Value()-skipped != 1 {
		t.Fatalf("no spill folder: posts %d, skipped +%d; want 3, 1", len(hits), workerEgressIngestSkipped.Value()-skipped)
	}

	// Once the window ends, the old port is tried again.
	workerEgressIngestDown.Store(&ingestDown{port: deadPort, until: time.Now().Add(-time.Millisecond)})
	job.port = deadPort
	postOrSpillWorkerEgress(job)
	if workerEgressIPCFail.Value()-ipcFail != 5 {
		t.Fatalf("ipc_fail +%d after the window, want 5 (two refusals, three 503s)", workerEgressIPCFail.Value()-ipcFail)
	}
}

// In privilege mode split the drain is sandboxd's, which is not the worker's
// user but is in its group: the worker makes its spill file and lock
// group-readable. Otherwise they stay 0600.
func TestWorkerEgressSpillerSharesWithTheGroup(t *testing.T) {
	old := spillSharedWithGroup
	t.Cleanup(func() { spillSharedWithGroup = old })
	for _, tc := range []struct {
		share bool
		want  os.FileMode
	}{{false, 0}, {true, 0o640}} {
		spillSharedWithGroup = func() bool { return tc.share }
		if s := newWorkerEgressSpiller(t.TempDir(), "n1"); s.file.Mode != tc.want {
			t.Errorf("share %v: spill mode %v, want %v", tc.share, s.file.Mode, tc.want)
		}
	}
}

// The skip window is 5 s from the post that got no answer, on the
// worker's clock: a record 1 ns before it ends is spilled without a post,
// and the first one at its end is posted again. Long enough that a dead
// port costs one 2 s timeout per window, short enough that a sandboxd that
// comes back on the same port gets records again within 5 s.
func TestWorkerEgressSkipWindowIsFiveSeconds(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	now := t0
	oldNow := workerEgressNow
	workerEgressNow = func() time.Time { return now }
	t.Cleanup(func() { workerEgressNow = oldNow; workerEgressIngestDown.Store(nil) })
	workerEgressIngestDown.Store(nil)

	gone, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadPort := strings.TrimPrefix(gone.Addr().String(), "127.0.0.1:")
	_ = gone.Close()
	spill := newWorkerEgressSpiller(t.TempDir(), "n1") // not started: anything enqueued stays visible
	job := egressAuditJob{port: deadPort, capability: "cap", spill: spill, sandboxID: "sb-1", address: "example.com:443"}

	ipcFail, skipped := workerEgressIPCFail.Value(), workerEgressIngestSkipped.Value()
	postOrSpillWorkerEgress(job) // no answer at t0: the window opens
	if d := workerEgressIngestDown.Load(); d == nil || d.port != deadPort || !d.until.Equal(t0.Add(5*time.Second)) {
		t.Fatalf("window after a post with no answer at %s: %+v; want port %s until %s", t0, d, deadPort, t0.Add(5*time.Second))
	}
	for _, tc := range []struct {
		at         time.Duration
		posted     bool
		ipc, skips int64
	}{
		{at: 0, posted: false, ipc: 1, skips: 1},
		{at: 5*time.Second - time.Nanosecond, posted: false, ipc: 1, skips: 2},
		{at: 5 * time.Second, posted: true, ipc: 2, skips: 2},
	} {
		now = t0.Add(tc.at)
		postOrSpillWorkerEgress(job)
		if workerEgressIPCFail.Value()-ipcFail != tc.ipc || workerEgressIngestSkipped.Value()-skipped != tc.skips {
			t.Fatalf("at +%s: ipc_fail +%d skipped +%d; want +%d, +%d (posted: %v)",
				tc.at, workerEgressIPCFail.Value()-ipcFail, workerEgressIngestSkipped.Value()-skipped, tc.ipc, tc.skips, tc.posted)
		}
	}
	// The post at +5 s got no answer either: the next window runs from it.
	if d := workerEgressIngestDown.Load(); d == nil || !d.until.Equal(t0.Add(10*time.Second)) {
		t.Fatalf("window after the retry: %+v; want until %s", d, t0.Add(10*time.Second))
	}
	if len(spill.ch) != 4 {
		t.Fatalf("spilled %d records, want all 4", len(spill.ch))
	}
}

// A run of 5xx answers reuses one connection: the post reads each answer
// to its end before it closes it. Left unread, each post opened a new one,
// and a long run of them used up the host's local ports.
func TestWorkerEgressPostKeepsItsConnectionOn5xx(t *testing.T) {
	var conns atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "ingest busy: the audit writer is behind", http.StatusServiceUnavailable)
	}))
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			conns.Add(1)
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	port := strings.TrimPrefix(srv.Listener.Addr().String(), "127.0.0.1:")
	job := egressAuditJob{port: port, capability: "cap", sandboxID: "sb", address: "h:1", network: "tcp"}
	const posts = 5
	for i := range posts {
		if err := postWorkerEgressAudit(job, time.Now()); err == nil || err.Error() != "audit ingest status 503" {
			t.Fatalf("post %d: %v, want the 503", i, err)
		}
	}
	if n := conns.Load(); n != 1 {
		t.Fatalf("%d posts that got 503 opened %d connections, want 1", posts, n)
	}

	// An answer past the bound is not read to its end: the post still
	// returns its status, and closes that connection.
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write(make([]byte, 4*workerEgressBodyDrain))
	}))
	t.Cleanup(big.Close)
	job.port = strings.TrimPrefix(big.Listener.Addr().String(), "127.0.0.1:")
	if err := postWorkerEgressAudit(job, time.Now()); err == nil || err.Error() != "audit ingest status 500" {
		t.Fatalf("a long answer: %v, want the 500", err)
	}
}
