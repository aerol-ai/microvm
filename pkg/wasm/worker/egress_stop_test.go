package worker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
	wasmengine "github.com/aerol-ai/microvm/pkg/wasm"
)

// stopDrainState gives a test the process-wide stop state as a fresh
// worker has it, and puts it back after.
func stopDrainState(t *testing.T) {
	t.Helper()
	prev := workerEgressSpill.Load()
	t.Cleanup(func() {
		if s := workerEgressSpill.Swap(prev); s != nil && s != prev {
			s.Close()
		}
		workerEgressDraining.Store(false)
		takeHeldWorkerEgress()
	})
	workerEgressDraining.Store(false)
	takeHeldWorkerEgress()
}

// hungIngest is an ingest that takes every connection and never answers,
// as one stuck behind a stalled sandboxd: each post waits out its timeout.
func hungIngest(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	return strings.TrimPrefix(ln.Addr().String(), "127.0.0.1:")
}

// heldPosting counts the held jobs whose post is out.
func heldPosting() int {
	workerEgressHeld.mu.Lock()
	defer workerEgressHeld.mu.Unlock()
	n := 0
	for h := range workerEgressHeld.jobs {
		if h.posting {
			n++
		}
	}
	return n
}

// #2315: a stop with the ingest hung. The posters hold one post each, the
// rest wait in their queue. The stop drain writes every record, marks the
// held ones posted, and does not wait for a post.
func TestStopDrainTakesHeldAndQueuedRecords(t *testing.T) {
	stopDrainState(t)
	port := hungIngest(t)
	dir := t.TempDir()
	spill := newWorkerEgressSpiller(dir, "n-stop")
	spill.start()
	workerEgressSpill.Store(spill)
	ensureWorkerEgressPool()
	dropped, batches := workerEgressDropped.Load(), workerEgressSpillBatches.Value()

	const n = 1000
	for i := range n {
		sendWorkerEgress(workerEgressQ, egressAuditJob{
			port: port, capability: "cap", node: "n-stop", spill: spill,
			sandboxID: "sb-1", network: "tcp", address: fmt.Sprintf("d%d.example:443", i),
		})
	}
	waitFor(t, "every poster to hold a post", func() bool { return heldPosting() == workerEgressWorkers })

	start := time.Now()
	if err := drainWorkerEgress(); err != nil {
		t.Fatalf("drain: %v", err)
	}
	// A post waits out workerEgressHTTP's 2 s timeout: a drain that waited
	// for one would take that long.
	if took := time.Since(start); took > time.Second {
		t.Fatalf("the drain took %v: it waited for the hung posts", took)
	}
	got := readWorkerSpillRecords(t, dir)
	if len(got) != n {
		t.Fatalf("spilled %d records, want %d", len(got), n)
	}
	seen := map[string]bool{}
	ids := map[string]bool{}
	posted := 0
	for _, rec := range got {
		if rec.Kind != "egress" || rec.Capability != "cap" || rec.Result != "success" {
			t.Fatalf("record %+v", rec)
		}
		seen[rec.Destination], ids[rec.EventID] = true, true
		if rec.Posted {
			posted++
		}
	}
	if len(seen) != n || len(ids) != n {
		t.Fatalf("%d destinations and %d event ids, want %d each", len(seen), len(ids), n)
	}
	if posted != workerEgressWorkers {
		t.Fatalf("%d records marked posted, want the %d held in a post", posted, workerEgressWorkers)
	}
	if d := workerEgressDropped.Load() - dropped; d != 0 {
		t.Fatalf("dropped %d records, want 0", d)
	}
	if b := workerEgressSpillBatches.Value() - batches; b != 1 {
		t.Fatalf("%d appends, want the one last write", b)
	}
}

// #2315, fail closed: after the stop, a dial is refused before it opens a
// socket, and the refusal is recorded and written by the last write.
func TestStopRefusesNewEgressAndRecordsIt(t *testing.T) {
	stopDrainState(t)
	dir := filepath.Join(t.TempDir(), "audit")
	t.Setenv("SB_EGRESS_ATTRIBUTION_ENABLED", "true")
	t.Setenv("SB_AUDIT_INGEST_PORT", "")
	t.Setenv("SB_AUDIT_SPILL_DIR", dir)
	t.Setenv("SB_NODE_ID", "n-refuse")
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	var mu sync.Mutex
	accepted := 0
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			accepted++
			mu.Unlock()
			_ = c.Close()
		}
	}()
	m := newNetMediator()
	installDefaultEgressObserver(m, func(string) (egressAuditBinding, bool) {
		return egressAuditBinding{capability: "cap-1", incarnationID: "inc-1"}, true
	})
	addr := backend.Addr().String()
	conn, err := m.DialContext(context.Background(), "sb-1", "tcp", addr)
	if err != nil {
		t.Fatalf("a dial before the stop: %v", err)
	}
	_ = conn.Close()
	waitFor(t, "the first connection", func() bool { mu.Lock(); defer mu.Unlock(); return accepted == 1 })

	m.refuseNewEgress()
	_, err = m.DialContext(context.Background(), "sb-1", "tcp", addr)
	var denied *wasmengine.EgressDeniedError
	if !errors.As(err, &denied) || denied.Reason != reasonWorkerStopping || denied.Host != "127.0.0.1" || !errors.Is(err, wasmengine.ErrNetworkEgressBlocked) {
		t.Fatalf("a dial after the stop = %v, want a worker_stopping denial", err)
	}
	if err := drainWorkerEgress(); err != nil {
		t.Fatalf("drain: %v", err)
	}
	mu.Lock()
	if accepted != 1 {
		t.Fatalf("the backend saw %d connections, want 1: the refused dial reached it", accepted)
	}
	mu.Unlock()
	var made, refused int
	for _, rec := range readWorkerSpillRecords(t, dir) {
		switch {
		case rec.Result == "success" && rec.Destination == addr:
			made++
		case rec.Result == "failure" && rec.Reason == reasonWorkerStopping && rec.Destination == addr && rec.Capability == "cap-1":
			refused++
		default:
			t.Fatalf("unexpected record %+v", rec)
		}
	}
	if made != 1 || refused != 1 {
		t.Fatalf("%d connection records and %d refusals, want 1 each", made, refused)
	}
}

// A dial that was already under way when the worker stopped is closed and
// refused once it connects: it is not admitted after the stop.
func TestStopRefusesADialAlreadyUnderWay(t *testing.T) {
	stopDrainState(t)
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	entered, release := make(chan struct{}), make(chan struct{})
	prev := nodeCheck
	// Only the dial's own check waits. A connection that is admitted is
	// checked again (track), and that call must return, so a mediator that
	// lets the dial through fails this test instead of hanging it.
	var first sync.Once
	nodeCheck = func(netip.AddrPort) error {
		waits := false
		first.Do(func() { waits = true; close(entered) })
		if waits {
			<-release
		}
		return nil
	}
	t.Cleanup(func() { nodeCheck = prev })
	m := newNetMediator()
	var denials []string
	m.SetEgressDenialObserver(func(_, _, _, reason string) { denials = append(denials, reason) })
	made := false
	m.SetEgressObserver(func(string, string, string) { made = true })
	errc := make(chan error, 1)
	go func() {
		conn, err := m.DialContext(context.Background(), "sb-1", "tcp", backend.Addr().String())
		if conn != nil {
			_ = conn.Close()
		}
		errc <- err
	}()
	<-entered
	m.refuseNewEgress() // the dial holds no lock while it connects
	close(release)
	err = <-errc
	var denied *wasmengine.EgressDeniedError
	if !errors.As(err, &denied) || denied.Reason != reasonWorkerStopping {
		t.Fatalf("the dial under way = %v, want a worker_stopping denial", err)
	}
	if made || len(denials) != 1 || denials[0] != reasonWorkerStopping {
		t.Fatalf("recorded as made=%v, denials %v", made, denials)
	}
	m.connMu.Lock()
	defer m.connMu.Unlock()
	if len(m.conns) != 0 {
		t.Fatalf("the refused connection is still tracked: %v", m.conns)
	}
}

// The last write on its own, one case per way it can go.
func TestStopDrainLastWrite(t *testing.T) {
	rec := func(sb, dest string) workerEgressSpillRecord {
		return workerEgressSpillRecord{Event: workerEgressAuditEvent{Kind: "egress", SandboxID: sb, Destination: dest}, Capability: "cap-" + sb}
	}
	for _, tc := range []struct {
		name string
		// dir is the spill folder: "" a good one, "file" a file in its place.
		dir     string
		max     int64
		setup   func(t *testing.T, s *workerEgressSpiller)
		wantErr bool
		check   func(t *testing.T, got []workerEgressSpillRecord)
	}{
		{
			name:  "nothing to write writes nothing",
			setup: func(*testing.T, *workerEgressSpiller) {},
			check: func(t *testing.T, got []workerEgressSpillRecord) {
				if got != nil {
					t.Fatalf("wrote %+v", got)
				}
			},
		},
		{
			name: "queued records and the owed loss in one append",
			setup: func(t *testing.T, s *workerEgressSpiller) {
				for i := range 3 {
					s.enqueueRecord(rec("sb-a", fmt.Sprintf("d%d:443", i)))
				}
				s.noteLoss("sb-a", "cap-sb-a", auditlog.LossOverflow, 2)
			},
			check: func(t *testing.T, got []workerEgressSpillRecord) {
				if len(got) != 4 || got[0].Kind != "gap" || got[0].Reason != auditlog.LossOverflow || got[0].Dropped != 2 || got[0].Capability != "cap-sb-a" {
					t.Fatalf("wrote %+v", got)
				}
			},
		},
		{
			name: "a record after the queue closed is counted as worker_stopped",
			setup: func(t *testing.T, s *workerEgressSpiller) {
				s.intake.Lock()
				s.cut = true
				s.intake.Unlock()
				s.enqueueRecord(rec("sb-a", "late:443"))
				if len(s.ch) != 0 {
					t.Fatal("a record entered the closed queue")
				}
			},
			check: func(t *testing.T, got []workerEgressSpillRecord) {
				if len(got) != 1 || got[0].Reason != auditlog.LossWorkerStopped || got[0].Dropped != 1 || got[0].SandboxID != "sb-a" || got[0].Capability != "cap-sb-a" {
					t.Fatalf("wrote %+v", got)
				}
			},
		},
		{
			// The records do not fit under the cap; their count does.
			name: "a full file still gets the count",
			max:  2048,
			setup: func(t *testing.T, s *workerEgressSpiller) {
				for i := range 20 {
					s.enqueueRecord(rec("sb-a", fmt.Sprintf("%s-%d:443", strings.Repeat("d", 100), i)))
				}
			},
			check: func(t *testing.T, got []workerEgressSpillRecord) {
				if len(got) != 1 || got[0].Reason != auditlog.LossSpillWriteFailed || got[0].Dropped != 20 || got[0].SandboxID != "sb-a" {
					t.Fatalf("wrote %+v", got)
				}
			},
		},
		{
			name:    "nothing on disk is an error",
			dir:     "file",
			setup:   func(t *testing.T, s *workerEgressSpiller) { s.enqueueRecord(rec("sb-a", "d:443")) },
			wantErr: true,
		},
		{
			name:    "a ledger alone that does not land is an error",
			dir:     "file",
			setup:   func(t *testing.T, s *workerEgressSpiller) { s.noteLoss("sb-a", "cap-sb-a", auditlog.LossOverflow, 1) },
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.dir == "file" {
				dir = filepath.Join(dir, "not-a-folder")
				if err := os.WriteFile(dir, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			s := newWorkerEgressSpiller(dir, "n-final")
			s.file.MaxBytes = tc.max
			tc.setup(t, s)
			err := s.finish()
			if (err != nil) != tc.wantErr {
				t.Fatalf("finish = %v, want an error: %v", err, tc.wantErr)
			}
			if tc.check != nil {
				tc.check(t, readWorkerSpillRecords(t, dir))
			}
			if err := s.finish(); err != nil {
				t.Fatalf("a second finish wrote again: %v", err)
			}
			// After the last write the queue stays closed: a record is
			// counted, never left in a queue nobody will write.
			owed := s.owedTotal()
			s.enqueueRecord(rec("sb-a", "after:443"))
			if len(s.ch) != 0 || s.owedTotal() != owed+1 {
				t.Fatalf("a record after the last write: %d queued, %d owed (was %d)", len(s.ch), s.owedTotal(), owed)
			}
		})
	}
}

// The writer's backoff after a failed append does not hold up the stop:
// the last write is asked at once, and answers.
func TestStopDrainDoesNotWaitOutTheBackoff(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "not-a-folder")
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s := newWorkerEgressSpiller(dir, "n-backoff")
	s.start()
	defer s.Close()
	fails := workerEgressSpillFail.Value()
	s.enqueueRecord(workerEgressSpillRecord{Event: workerEgressAuditEvent{Kind: "egress", SandboxID: "sb-a", Destination: "d:443"}})
	waitFor(t, "the first failed append", func() bool { return workerEgressSpillFail.Value() > fails })
	start := time.Now()
	if err := s.finish(); err == nil {
		t.Fatal("finish into a file in the folder's place reported nothing")
	}
	// A quarter of the backoff: finish is a few ms when it wakes the
	// writer, and close to the whole backoff when it does not (it started
	// a little after the writer went to sleep).
	if took := time.Since(start); took >= workerEgressSpillBackoffMin/4 {
		t.Fatalf("finish took %v: it waited out the writer's backoff", took)
	}
}

// A writer parked by Close before the stop: the drain writes itself.
func TestStopDrainAfterTheWriterWasParked(t *testing.T) {
	dir := t.TempDir()
	s := newWorkerEgressSpiller(dir, "n-parked")
	s.start()
	s.Close()
	s.enqueueRecord(workerEgressSpillRecord{Event: workerEgressAuditEvent{Kind: "egress", SandboxID: "sb-a", Destination: "d:443"}})
	if err := s.finish(); err != nil {
		t.Fatal(err)
	}
	if got := readWorkerSpillRecords(t, dir); len(got) != 1 || got[0].Destination != "d:443" {
		t.Fatalf("wrote %+v", got)
	}
	var none *workerEgressSpiller
	if err := none.finish(); err != nil {
		t.Fatalf("no spill writer: %v", err)
	}
}

// A held job is the poster's or the drain's, never both.
func TestStopDrainHeldJobHasOneOwner(t *testing.T) {
	stopDrainState(t)
	job := egressAuditJob{sandboxID: "sb-1", address: "d:443"}

	taken := holdWorkerEgress(job)
	if got := takeHeldWorkerEgress(); len(got) != 1 || got[0].posting {
		t.Fatalf("took %+v, want one job not yet posted", got)
	}
	if taken.markPosting() {
		t.Fatal("a job the drain spilled as not posted could still be posted")
	}
	if taken.release() {
		t.Fatal("the poster still owns a job the drain took")
	}

	mine := holdWorkerEgress(job)
	if !mine.markPosting() || !mine.release() {
		t.Fatal("a job nobody took is the poster's")
	}
	if got := takeHeldWorkerEgress(); len(got) != 0 {
		t.Fatalf("a released job was still held: %+v", got)
	}
}

// Draining, a post is not started: the record goes to the spill, unposted.
func TestPostOrSpillDoesNotPostWhileDraining(t *testing.T) {
	stopDrainState(t)
	port := hungIngest(t)
	dir := t.TempDir()
	spill := newWorkerEgressSpiller(dir, "n-draining")
	workerEgressDraining.Store(true)
	start := time.Now()
	postOrSpillWorkerEgress(egressAuditJob{port: port, capability: "cap", spill: spill, sandboxID: "sb-1", address: "d:443"})
	if took := time.Since(start); took > time.Second {
		t.Fatalf("took %v: it posted to the hung ingest", took)
	}
	if err := spill.finish(); err != nil {
		t.Fatal(err)
	}
	if got := readWorkerSpillRecords(t, dir); len(got) != 1 || got[0].Posted {
		t.Fatalf("wrote %+v, want one record, not posted", got)
	}
}

// A job a poster has taken off the queue but not yet held is not lost: the
// drain waits for the hold, up to workerStopSettle, and then counts it.
func TestStopDrainWaitsForAJobBetweenQueueAndHold(t *testing.T) {
	for _, tc := range []struct {
		name string
		// holdAfter: when the poster holds the job; 0: never.
		holdAfter time.Duration
		// atStep: the poster holds it in the drain's first round, between
		// the pending read and the take (workerStopDrainStep). Before the
		// fix the drain took, then read: a job held there was never
		// written.
		atStep bool
	}{
		{name: "the poster holds it within the settle", holdAfter: 10 * time.Millisecond},
		{name: "the poster holds it between the drain's read and its take", atStep: true},
		{name: "the poster never does"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stopDrainState(t)
			dir := t.TempDir()
			spill := newWorkerEgressSpiller(dir, "n-settle")
			workerEgressSpill.Store(spill)
			q := newEgressQueue(4)
			prev := workerEgressQ
			workerEgressQ = q
			t.Cleanup(func() { workerEgressQ = prev })
			job := egressAuditJob{spill: spill, sandboxID: "sb-1", capability: "cap", address: "d:443"}
			// Taken off the channel by a poster that has not run on yet.
			q.pending.Add(1)
			posterHolds := func() {
				_ = prepareWorkerEgressJob(&job)
				holdWorkerEgress(job)
				q.pending.Add(-1)
			}
			if tc.holdAfter > 0 {
				go func() {
					time.Sleep(tc.holdAfter)
					posterHolds()
				}()
			}
			if tc.atStep {
				var once sync.Once
				workerStopDrainStep = func() { once.Do(posterHolds) }
				t.Cleanup(func() { workerStopDrainStep = nil })
			}
			start := time.Now()
			if err := drainWorkerEgress(); err != nil {
				t.Fatal(err)
			}
			took := time.Since(start)
			got := readWorkerSpillRecords(t, dir)
			if len(got) != 1 {
				t.Fatalf("wrote %+v, want one line", got)
			}
			if tc.holdAfter > 0 || tc.atStep {
				if got[0].Kind != "egress" || got[0].Destination != "d:443" || took >= workerStopSettle {
					t.Fatalf("took %v, wrote %+v: want the held record, before the settle ran out", took, got[0])
				}
				return
			}
			if got[0].Kind != "gap" || got[0].Reason != auditlog.LossWorkerStopped || got[0].Dropped != 1 || got[0].SandboxID != "" || took < workerStopSettle {
				t.Fatalf("took %v, wrote %+v: want a worker_stopped count after the settle", took, got[0])
			}
		})
	}
}

// #2315: a record sent once the drain has begun skips the posters' queue
// and goes to the spill writer, and pending is back to 0: the drain never
// waits for it.
func TestSendWorkerEgressWhileDraining(t *testing.T) {
	stopDrainState(t)
	spill := newWorkerEgressSpiller(t.TempDir(), "n-send")
	q := newEgressQueue(1)
	workerEgressDraining.Store(true)
	sendWorkerEgress(q, egressAuditJob{spill: spill, sandboxID: "sb-1", capability: "cap", address: "d:443", port: "1"})
	if len(q.ch) != 0 || q.pending.Load() != 0 || len(spill.ch) != 1 {
		t.Fatalf("queue %d, pending %d, spill queue %d: want 0, 0, 1", len(q.ch), q.pending.Load(), len(spill.ch))
	}
	if rec := <-spill.ch; rec.Posted || rec.Event.Destination != "d:443" || rec.Event.EventID == "" {
		t.Fatalf("spilled %+v: want the record, not posted, with an event id", rec)
	}
}
