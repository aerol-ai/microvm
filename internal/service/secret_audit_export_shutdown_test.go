package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/auditexport"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// scriptedExporter answers each batch from its script (nil once the
// script runs out), and can hold a batch until released.
type scriptedExporter struct {
	mu      sync.Mutex
	script  []error
	calls   atomic.Int32
	events  atomic.Int32
	hold    chan struct{} // non-nil: every call blocks until closed, ignoring ctx
	entered chan struct{}
}

func (e *scriptedExporter) ExportEvents(_ context.Context, b controlplane.AuditEventBatch) (string, error) {
	e.calls.Add(1)
	if e.hold != nil {
		if e.entered != nil {
			select {
			case e.entered <- struct{}{}:
			default:
			}
		}
		<-e.hold
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.script) > 0 {
		err := e.script[0]
		e.script = e.script[1:]
		if err != nil {
			return "", err
		}
	}
	e.events.Add(int32(len(b.Events)))
	return b.Offset, nil
}

// shutdownDrainService is a node with an exporter installed but its tailer
// not started, so only the shutdown drain ships anything, and n records
// written durably.
func shutdownDrainService(t *testing.T, cfg config.Config, ex controlplane.AuditExporter, n int) (*Service, *npLogBuffer) {
	t.Helper()
	cfg.DBPath = filepath.Join(t.TempDir(), "state.db")
	s := &Service{cfg: cfg}
	logs := captureServiceLogs(s)
	t.Cleanup(s.CloseSecretAuditSink)
	sink := s.secretAuditSink().(*fileAuditSink)
	for i := range n {
		sink.Emit(SecretAuditEvent{EventID: "ev-" + strconv.Itoa(i), SandboxID: "sb", Result: secretAuditResultSuccess})
	}
	if err := sink.Sync(); err != nil {
		t.Fatal(err)
	}
	setAuditExporter(s, ex)
	return s, logs
}

// A node that stops ships what its tailer had not: the drain runs after the
// writer closed, ignores the failure backoff, tries again inside its
// deadline, and runs once however often the sink is closed.
func TestSecretAuditShutdownDrainShipsTheTail(t *testing.T) {
	for _, tc := range []struct {
		name      string
		drain     time.Duration
		batchMax  int
		records   int
		script    []error
		backedOff bool
		// wantEvents shipped, and whether the log says it caught up.
		wantEvents int32
		wantCaught bool
	}{
		{name: "ships the tail", drain: 2 * time.Second, records: 3, wantEvents: 3, wantCaught: true},
		{name: "ignores the failure backoff", drain: 2 * time.Second, records: 2, backedOff: true, wantEvents: 2, wantCaught: true},
		{name: "tries a failed batch again", drain: 2 * time.Second, records: 2, script: []error{errors.New("receiver blip")}, wantEvents: 2, wantCaught: true},
		{name: "past the drain cap: another pass", drain: 30 * time.Second, batchMax: 1, records: secretAuditExportDrainLimit + 4, wantEvents: secretAuditExportDrainLimit + 4, wantCaught: true},
		{name: "off when 0", drain: 0, records: 2, wantEvents: 0},
		{name: "a backend that stays down: gives up at the deadline", drain: 300 * time.Millisecond, records: 1,
			script: []error{errors.New("down"), errors.New("down"), errors.New("down"), errors.New("down"), errors.New("down")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ex := &scriptedExporter{script: tc.script}
			s, logs := shutdownDrainService(t, config.Config{AuditExportShutdownDrain: tc.drain, AuditExportBatchMax: tc.batchMax}, ex, tc.records)
			if tc.backedOff {
				s.auditExportNotBefore = time.Now().Add(time.Hour)
			}
			started := time.Now()
			s.CloseSecretAuditSink()
			if took := time.Since(started); tc.drain > 0 && took > tc.drain+time.Second {
				t.Fatalf("close took %s, past the %s drain", took, tc.drain)
			}
			if got := ex.events.Load(); got != tc.wantEvents {
				t.Fatalf("shipped %d records, want %d", got, tc.wantEvents)
			}
			if tc.drain == 0 {
				if ex.calls.Load() != 0 {
					t.Fatal("the drain ran while off")
				}
				return
			}
			lag, err := s.secretAuditExportLag()
			if err != nil {
				t.Fatal(err)
			}
			if caught := strings.Contains(logs.String(), "caught up at shutdown"); caught != tc.wantCaught || (lag == 0) != tc.wantCaught {
				t.Fatalf("caught up: log %v, lag %d, want %v; logs:\n%s", caught, lag, tc.wantCaught, logs.String())
			}
			if !tc.wantCaught && !strings.Contains(logs.String(), "did not catch up at shutdown") {
				t.Fatalf("no warning for the records left behind; logs:\n%s", logs.String())
			}
			// The deferred close of a graceful stop does not drain again.
			calls := ex.calls.Load()
			s.CloseSecretAuditSink()
			if ex.calls.Load() != calls {
				t.Fatal("the shutdown drain ran twice")
			}
		})
	}
}

// An exporter that ignores its context must not hold the stop: the drain
// returns at its deadline and leaves the call behind.
func TestSecretAuditShutdownDrainDoesNotWaitOnAHungExporter(t *testing.T) {
	ex := &scriptedExporter{hold: make(chan struct{}), entered: make(chan struct{}, 1)}
	s, logs := shutdownDrainService(t, config.Config{AuditExportShutdownDrain: 200 * time.Millisecond}, ex, 1)
	started := time.Now()
	s.CloseSecretAuditSink()
	if took := time.Since(started); took > 2*time.Second {
		t.Fatalf("close took %s with a hung exporter", took)
	}
	select {
	case <-ex.entered:
	default:
		t.Fatal("the drain never called the exporter")
	}
	if !strings.Contains(logs.String(), "did not catch up at shutdown") || !strings.Contains(logs.String(), "lag_bytes=") {
		t.Fatalf("no warning with the bytes left; logs:\n%s", logs.String())
	}
	// Let the call it left behind finish, and its goroutine with it, before
	// the temp folder goes. Waiting for the lag to reach 0 is not enough:
	// the goroutine reads the lag once more after it writes the cursor, and
	// that read opens the lock file with O_CREATE. When it lands inside the
	// folder's RemoveAll, it puts the lock file back and the removal fails
	// with "directory not empty" (about 3 runs in 100).
	close(ex.hold)
	select {
	case <-s.secretAuditFinalDrainExited:
	case <-time.After(5 * time.Second):
		t.Fatal("the drain left behind never returned once its call did")
	}
	if lag, err := s.secretAuditExportLag(); err != nil || lag != 0 {
		t.Fatalf("the call left behind did not ship: lag %d, %v", lag, err)
	}
}

// Bytes the tailer never ships (blank lines after the last record) end the
// drain after one pass that moved nothing, instead of spinning to the
// deadline.
func TestSecretAuditShutdownDrainStopsWhenAPassMovesNothing(t *testing.T) {
	ex := &scriptedExporter{}
	s, _ := shutdownDrainService(t, config.Config{AuditExportShutdownDrain: time.Minute}, ex, 1)
	if err := s.drainSecretAuditExport(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.secretAuditFile.Close()
	f, err := os.OpenFile(s.secretAuditFile.path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("\n\n"); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	started := time.Now()
	if err := s.drainSecretAuditExportUntil(context.Background()); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(started); took > 5*time.Second {
		t.Fatalf("spun %s on bytes it never ships", took)
	}
	if lag, _ := s.secretAuditExportLag(); lag != 2 {
		t.Fatalf("lag %d, want the 2 blank bytes", lag)
	}
}

// AuditExportStatus is what a server reads before the operator deletes a
// worker's pod: configured or not, and the bytes not shipped, read now.
func TestAuditExportStatus(t *testing.T) {
	none := &Service{cfg: config.Config{DBPath: filepath.Join(t.TempDir(), "state.db")}}
	t.Cleanup(none.CloseSecretAuditSink)
	if st, err := none.AuditExportStatus(); err != nil || st.Configured || st.LagBytes != 0 {
		t.Fatalf("no exporter: %+v %v", st, err)
	}

	out := filepath.Join(t.TempDir(), "shipped.ndjson")
	// The backend without its tailer, so nothing ships behind the test.
	s := newConnectorService(t, config.Config{AuditExportBackend: auditexport.BackendFile, AuditExportFilePath: out})
	backend, err := auditexport.Open(s.cfg.AuditExportConfig())
	if err != nil {
		t.Fatal(err)
	}
	s.ensureSecretAuditSink()
	s.auditBackend = backend
	setAuditExporter(s, backendExporter{backend: backend})
	if err := s.secretAuditFile.EmitDurable(SecretAuditEvent{EventID: "st-1", SandboxID: "sb", Result: secretAuditResultSuccess}); err != nil {
		t.Fatal(err)
	}
	st, err := s.AuditExportStatus()
	if err != nil || !st.Configured || st.Backend != auditexport.BackendFile || st.LagBytes <= 0 || st.CaughtUp {
		t.Fatalf("behind: %+v %v", st, err)
	}
	if err := s.drainSecretAuditExport(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st, err = s.AuditExportStatus(); err != nil || st.LagBytes != 0 || !st.CaughtUp {
		t.Fatalf("caught up: %+v %v", st, err)
	}

	// A cursor for an older generation covers none of this file.
	offsetPath := filepath.Join(filepath.Dir(s.secretAuditFile.path), secretAuditExportOffset)
	if err := persistAuditExportCursor(offsetPath, auditExportCursor{Generation: "older", Offset: 1, Head: "h"}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(s.secretAuditFile.path)
	if err != nil {
		t.Fatal(err)
	}
	if st, err = s.AuditExportStatus(); err != nil || st.LagBytes != info.Size() {
		t.Fatalf("older cursor: lag %d, want the whole file %d (%v)", st.LagBytes, info.Size(), err)
	}

	// An unreadable audit file is an error, not "caught up".
	broken := &Service{cfg: config.Config{DBPath: filepath.Join(t.TempDir(), "state.db")}}
	broken.ensureSecretAuditSink()
	if err := broken.secretAuditFile.EmitDurable(SecretAuditEvent{EventID: "st-2", SandboxID: "sb", Result: secretAuditResultSuccess}); err != nil {
		t.Fatal(err)
	}
	setAuditExporter(broken, &scriptedExporter{})
	broken.CloseSecretAuditSink()
	if err := os.Rename(broken.secretAuditFile.path, broken.secretAuditFile.path+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(broken.secretAuditFile.path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := broken.AuditExportStatus(); err == nil {
		t.Fatal("an unreadable audit file reported a status")
	}
}

// The guards around the drain: no exporter, or no logger, or a context
// that already ended.
func TestSecretAuditShutdownDrainGuards(t *testing.T) {
	t.Run("no exporter: nothing to drain, nothing logged", func(t *testing.T) {
		s, logs := shutdownDrainService(t, config.Config{AuditExportShutdownDrain: time.Second}, nil, 1)
		s.CloseSecretAuditSink()
		if strings.Contains(logs.String(), "at shutdown") {
			t.Fatalf("drained with no exporter:\n%s", logs.String())
		}
	})
	t.Run("no logger: still ships", func(t *testing.T) {
		ex := &scriptedExporter{}
		s, _ := shutdownDrainService(t, config.Config{AuditExportShutdownDrain: time.Second}, ex, 2)
		s.logger = nil
		s.CloseSecretAuditSink()
		if got := ex.events.Load(); got != 2 {
			t.Fatalf("shipped %d records, want 2", got)
		}
	})
	t.Run("a context that already ended ships nothing", func(t *testing.T) {
		ex := &scriptedExporter{}
		s, _ := shutdownDrainService(t, config.Config{}, ex, 1)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := s.drainSecretAuditExportUntil(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if ex.calls.Load() != 0 {
			t.Fatal("exported after the context ended")
		}
	})
}

// ctxExporter blocks each batch until its context ends (honor) or until
// release is closed (ignore), and reports each call on entered.
type ctxExporter struct {
	honor   bool
	entered chan struct{}
	release chan struct{}
	ctxErr  atomic.Value
}

func (e *ctxExporter) ExportEvents(ctx context.Context, b controlplane.AuditEventBatch) (string, error) {
	select {
	case e.entered <- struct{}{}:
	default:
	}
	if e.honor {
		<-ctx.Done()
		e.ctxErr.Store(ctx.Err())
		return "", ctx.Err()
	}
	<-e.release
	return b.Offset, nil
}

// A stop cancels the export loop's pass in flight, so it is not left to its
// 15s ship timeout inside the pod's grace; one whose exporter ignores the
// context is waited for at most secretAuditShutdownRetry. A cancelled pass
// is the node stopping, not a failing backend: no backoff.
func TestStopSecretAuditExportLoopCancelsThePassInFlight(t *testing.T) {
	for _, honor := range []bool{true, false} {
		t.Run(map[bool]string{true: "the exporter honors its context", false: "the exporter ignores it"}[honor], func(t *testing.T) {
			ex := &ctxExporter{honor: honor, entered: make(chan struct{}, 1), release: make(chan struct{})}
			s := &Service{cfg: config.Config{DBPath: filepath.Join(t.TempDir(), "state.db"), AuditExportFlushInterval: 50 * time.Millisecond}}
			t.Cleanup(s.CloseSecretAuditSink)
			s.ensureSecretAuditSink()
			if err := s.secretAuditFile.EmitDurable(SecretAuditEvent{EventID: "in-flight", SandboxID: "sb", Result: secretAuditResultSuccess}); err != nil {
				t.Fatal(err)
			}
			s.SetAuditExporter(ex)
			select {
			case <-ex.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("the loop never shipped")
			}
			started := time.Now()
			s.stopSecretAuditExportLoop()
			took := time.Since(started)
			if honor {
				if took > time.Second || ex.ctxErr.Load() == nil {
					t.Fatalf("stop took %s; the pass saw %v", took, ex.ctxErr.Load())
				}
				s.auditExportRunMu.Lock()
				backedOff := !s.auditExportNotBefore.IsZero()
				s.auditExportRunMu.Unlock()
				if backedOff {
					t.Fatal("a cancelled pass backed off as if the backend failed")
				}
				// The cancelled batch did not ship, so the cursor stays put and
				// the shutdown drain ships it.
				if lag, err := s.secretAuditExportLag(); err != nil || lag == 0 {
					t.Fatalf("lag after a cancelled batch = %d, %v: the cursor moved past a record that never shipped", lag, err)
				}
				later := &scriptedExporter{}
				setAuditExporter(s, later)
				if err := s.drainSecretAuditExport(context.Background()); err != nil {
					t.Fatal(err)
				}
				if lag, _ := s.secretAuditExportLag(); lag != 0 || later.events.Load() != 1 {
					t.Fatalf("after the drain: lag %d, %d records shipped, want 0 and 1", lag, later.events.Load())
				}
				return
			}
			if took < secretAuditShutdownRetry || took > 2*time.Second {
				t.Fatalf("stop took %s with an exporter that ignores its context, want about %s", took, secretAuditShutdownRetry)
			}
			close(ex.release)
			s.secretAuditExportDone.Wait()
		})
	}
}

// The shutdown drain runs after the writer's Close, which writes what is
// still queued: here a record in the spill file, which only the writer's
// last pass moves into the audit file. A drain before Close would miss it.
func TestSecretAuditShutdownDrainShipsWhatTheWriterFlushesAtClose(t *testing.T) {
	ex := &scriptedExporter{}
	s, logs := shutdownDrainService(t, config.Config{AuditExportShutdownDrain: 2 * time.Second}, ex, 0)
	sink := s.secretAuditFile
	sink.Emit(SecretAuditEvent{EventID: "queued", SandboxID: "sb", Result: secretAuditResultSuccess})
	if err := sink.appendSpill(SecretAuditEvent{EventID: "spilled", SandboxID: "sb", Result: secretAuditResultSuccess, Kind: secretAuditKindSecretOpen}); err != nil {
		t.Fatal(err)
	}
	s.CloseSecretAuditSink()
	lag, err := s.secretAuditExportLag()
	if err != nil {
		t.Fatal(err)
	}
	if lag != 0 || ex.events.Load() < 2 || !strings.Contains(logs.String(), "caught up at shutdown") {
		t.Fatalf("lag %d after the stop, %d records shipped; logs:\n%s", lag, ex.events.Load(), logs.String())
	}
}

// ctxWitness blocks a witness read (or, with blockWrite, a write) until its
// context ends, and counts the writes that went through.
type ctxWitness struct {
	blockWrite bool
	// ignore, when set, holds a witness read until it is closed, whatever
	// its context says.
	ignore  chan struct{}
	entered chan struct{}
	ctxErr  atomic.Value
	writes  atomic.Int32
}

func (w *ctxWitness) block(ctx context.Context) error {
	select {
	case w.entered <- struct{}{}:
	default:
	}
	<-ctx.Done()
	w.ctxErr.Store(ctx.Err())
	return ctx.Err()
}

func (w *ctxWitness) WitnessHeads(ctx context.Context, _ []controlplane.AuditHead) (controlplane.WitnessReceipt, error) {
	if w.blockWrite {
		return controlplane.WitnessReceipt{}, w.block(ctx)
	}
	w.writes.Add(1)
	return controlplane.WitnessReceipt{ReceiptID: "r"}, nil
}

func (w *ctxWitness) LastWitnessedHead(ctx context.Context, _ string) (string, bool, error) {
	if w.ignore != nil {
		select {
		case w.entered <- struct{}{}:
		default:
		}
		<-w.ignore
		return "", false, nil
	}
	if w.blockWrite {
		return "", false, nil
	}
	return "", false, w.block(ctx)
}

// The witness loop's pass stops with the node, like the export loop's: a
// read or write in flight is cancelled, not left to its 10s timeouts in
// the pod's grace, and it ships nothing and counts no failure. The next
// start ships the head again once boot validation passes.
func TestStopSecretAuditWitnessLoopCancelsThePassInFlight(t *testing.T) {
	for _, blockWrite := range []bool{false, true} {
		t.Run(map[bool]string{false: "a witness read in flight", true: "a witness write in flight"}[blockWrite], func(t *testing.T) {
			w := &ctxWitness{blockWrite: blockWrite, entered: make(chan struct{}, 1)}
			s := &Service{cfg: config.Config{DBPath: filepath.Join(t.TempDir(), "state.db"), SecretAuditWitnessInterval: time.Hour}}
			t.Cleanup(s.CloseSecretAuditSink)
			s.ensureSecretAuditSink()
			if err := s.secretAuditFile.EmitDurable(SecretAuditEvent{EventID: "witnessed", SandboxID: "sb", Result: secretAuditResultSuccess}); err != nil {
				t.Fatal(err)
			}
			s.auditWitnessMu.Lock()
			s.auditWitness = w
			s.auditWitnessMu.Unlock()
			failures := secretAuditWitnessFailures.Value()
			s.startSecretAuditWitnessLoop()
			select {
			case <-w.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("the witness loop never reached the witness")
			}
			started := time.Now()
			s.stopSecretAuditWitnessLoop()
			if took := time.Since(started); took > time.Second || w.ctxErr.Load() == nil {
				t.Fatalf("stop took %s; the pass saw %v", took, w.ctxErr.Load())
			}
			if w.writes.Load() != 0 || secretAuditWitnessFailures.Value() != failures {
				t.Fatalf("a cancelled pass wrote %d heads and counted %d failures", w.writes.Load(), secretAuditWitnessFailures.Value()-failures)
			}
		})
	}
}

// A witness read that ignores its context does not hold the stop: it waits
// for the pass at most secretAuditShutdownRetry and leaves it behind.
func TestStopSecretAuditWitnessLoopIsBounded(t *testing.T) {
	w := &ctxWitness{ignore: make(chan struct{}), entered: make(chan struct{}, 1)}
	s := &Service{cfg: config.Config{DBPath: filepath.Join(t.TempDir(), "state.db"), SecretAuditWitnessInterval: time.Hour}}
	t.Cleanup(s.CloseSecretAuditSink)
	s.ensureSecretAuditSink()
	if err := s.secretAuditFile.EmitDurable(SecretAuditEvent{EventID: "witnessed", SandboxID: "sb", Result: secretAuditResultSuccess}); err != nil {
		t.Fatal(err)
	}
	s.auditWitnessMu.Lock()
	s.auditWitness = w
	s.auditWitnessMu.Unlock()
	s.startSecretAuditWitnessLoop()
	select {
	case <-w.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the witness loop never reached the witness")
	}
	started := time.Now()
	s.stopSecretAuditWitnessLoop()
	if took := time.Since(started); took < secretAuditShutdownRetry || took > 2*time.Second {
		t.Fatalf("stop took %s with a witness that ignores its context, want about %s", took, secretAuditShutdownRetry)
	}
	// Let the pass left behind end before the temp folder goes; with its
	// context cancelled it ships nothing.
	close(w.ignore)
	s.secretAuditWitnessDone.Wait()
	if w.writes.Load() != 0 {
		t.Fatal("the pass left behind shipped after the stop")
	}
}
