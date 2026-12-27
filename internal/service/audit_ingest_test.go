package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/models"
)

func scopedAuditCapability(t *testing.T, key, sandboxID, incarnationID string) string {
	t.Helper()
	capability, err := auditlog.MintEgressCapability(key, sandboxID, incarnationID, time.Now().UTC().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return capability
}

func TestAuditIngestRequiresScopedCapabilityAndDurableWrite(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "state.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Create(t.Context(), &models.Sandbox{ID: "sb-bound", Image: "wasm", Status: models.SandboxStatusStarted, AuditIncarnationID: "inc-1"}); err != nil {
		t.Fatal(err)
	}
	svc := &Service{cfg: config.Config{DBPath: dbPath, EnterpriseMode: true}, store: st}
	t.Cleanup(svc.CloseSecretAuditSink)
	ing := &auditIngestServer{svc: svc, token: "master-key"}
	body := []byte(`{"destination":"example.com:443","network":"tcp"}`)

	withoutCap := httptest.NewRequest(http.MethodPost, auditIngestPath, bytes.NewReader(body))
	withoutCap.RemoteAddr = "127.0.0.1:1234"
	withoutCap.Header.Set("X-Aerol-Audit-Token", "master-key")
	withoutCapRec := httptest.NewRecorder()
	ing.handleEgress(withoutCapRec, withoutCap)
	if withoutCapRec.Code != http.StatusUnauthorized {
		t.Fatalf("master-token-only status = %d, want 401", withoutCapRec.Code)
	}

	req := httptest.NewRequest(http.MethodPost, auditIngestPath, bytes.NewReader(body))
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set(auditIngestHeaderCap, scopedAuditCapability(t, "master-key", "sb-bound", "inc-1"))
	rec := httptest.NewRecorder()
	ing.handleEgress(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("scoped capability status = %d body=%s", rec.Code, rec.Body.String())
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(dbPath), "audit", secretAuditFileName))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"sandbox_id":"sb-bound"`)) || bytes.Contains(raw, []byte(`"sandbox_id":"forged"`)) {
		t.Fatalf("durable audit binding incorrect: %s", raw)
	}
	var event SecretAuditEvent
	if err := json.Unmarshal(bytes.TrimSpace(raw), &event); err != nil {
		t.Fatal(err)
	}
	if event.Time.Year() == 2000 || time.Since(event.Time) > time.Minute {
		t.Fatalf("audit ingest trusted worker event_time: %s", event.Time)
	}

	forged := httptest.NewRequest(http.MethodPost, auditIngestPath, bytes.NewBufferString(`{"sandbox_id":"forged","destination":"example.com:443","kind":"gap","event_time":"2000-01-01T00:00:00Z"}`))
	forged.RemoteAddr = "127.0.0.1:1234"
	forged.Header.Set(auditIngestHeaderCap, scopedAuditCapability(t, "master-key", "sb-bound", "inc-1"))
	forgedRec := httptest.NewRecorder()
	ing.handleEgress(forgedRec, forged)
	if forgedRec.Code != http.StatusBadRequest {
		t.Fatalf("worker-controlled audit fields status = %d, want 400", forgedRec.Code)
	}
}

func TestEnterpriseAuditIngestRejectsNonDurableSink(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Create(t.Context(), &models.Sandbox{ID: "sb", Image: "wasm", Status: models.SandboxStatusStarted, AuditIncarnationID: "inc"}); err != nil {
		t.Fatal(err)
	}
	svc := &Service{cfg: config.Config{EnterpriseMode: true}, store: st, secretAudit: &memSecretAuditSink{}}
	ing := &auditIngestServer{svc: svc, token: "master-key"}
	req := httptest.NewRequest(http.MethodPost, auditIngestPath, bytes.NewBufferString(`{"destination":"host:9"}`))
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set(auditIngestHeaderCap, scopedAuditCapability(t, "master-key", "sb", "inc"))
	rec := httptest.NewRecorder()
	ing.handleEgress(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
}

// #2060: with SB_SECRET_AUDIT_STRICT_BOOT=false and an audit file it cannot
// use, sandboxd runs on unavailableSecretAuditSink, which writes nothing. The
// ingest must not answer 202 then, in any mode: a worker takes a 2xx as kept
// and does not spill it. A 503 makes it spill the record, to be drained by a
// sandboxd whose sink works. A record from a worker with no spill folder is
// lost, and counted as dropped.
func TestAuditIngestRefusesWhenTheSinkWritesNothing(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Create(t.Context(), &models.Sandbox{ID: "sb", Image: "wasm", Status: models.SandboxStatusStarted, AuditIncarnationID: "inc"}); err != nil {
		t.Fatal(err)
	}
	// A data folder whose audit folder cannot be made: "audit" is a file.
	blocked := t.TempDir()
	if err := os.WriteFile(filepath.Join(blocked, "audit"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		enterprise bool
		sink       SecretAuditSink // nil: the one the sink set-up picks for the blocked folder
		spill      string          // the worker's X-Aerol-Audit-Spill
		want       int
		dropped    int64
	}{
		{name: "non-strict boot, the worker spills", spill: "1", want: http.StatusServiceUnavailable},
		{name: "non-strict boot, the worker has no spill folder", spill: "0", want: http.StatusServiceUnavailable, dropped: 1},
		{name: "enterprise, non-strict boot", enterprise: true, spill: "1", want: http.StatusServiceUnavailable},
		{name: "enterprise, no spill folder", enterprise: true, spill: "0", want: http.StatusServiceUnavailable, dropped: 1},
		{name: "a sink that writes still takes it", sink: &memSecretAuditSink{}, spill: "1", want: http.StatusAccepted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := &Service{cfg: config.Config{DBPath: filepath.Join(blocked, "state.db"), EnterpriseMode: tc.enterprise}, store: st, secretAudit: tc.sink}
			if tc.sink == nil {
				if _, ok := svc.secretAuditSink().(unavailableSecretAuditSink); !ok {
					t.Fatalf("the blocked audit folder gave sink %T, want the unavailable one", svc.secretAudit)
				}
			}
			ing := &auditIngestServer{svc: svc, token: "master-key"}
			req := httptest.NewRequest(http.MethodPost, auditIngestPath, bytes.NewBufferString(`{"destination":"host:9"}`))
			req.RemoteAddr = "127.0.0.1:1234"
			req.Header.Set(auditIngestHeaderCap, scopedAuditCapability(t, "master-key", "sb", "inc"))
			req.Header.Set(auditIngestHeaderSpill, tc.spill)
			dropped, accepted, rejected := auditEventsDroppedTotal.Value(), auditIngestAcceptedTotal.Value(), auditIngestRejectedTotal.Value()
			rec := httptest.NewRecorder()
			ing.handleEgress(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d", rec.Code, tc.want)
			}
			if d := auditEventsDroppedTotal.Value() - dropped; d != tc.dropped {
				t.Fatalf("dropped +%d, want +%d", d, tc.dropped)
			}
			if tc.want == http.StatusAccepted {
				if auditIngestAcceptedTotal.Value()-accepted != 1 {
					t.Fatal("a written record was not counted accepted")
				}
				return
			}
			if auditIngestAcceptedTotal.Value() != accepted || auditIngestRejectedTotal.Value()-rejected != 1 {
				t.Fatal("a record nothing wrote was counted accepted, or not counted rejected")
			}
		})
	}
	if auditSinkWrites(nil) || auditSinkWrites(unavailableSecretAuditSink{}) || !auditSinkWrites(&memSecretAuditSink{}) {
		t.Fatal("auditSinkWrites")
	}
}

// auditIngestTestStore is a store with one started WASM sandbox, "sb",
// of incarnation "inc".
func auditIngestTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Create(t.Context(), &models.Sandbox{ID: "sb", Image: "wasm", Status: models.SandboxStatusStarted, AuditIncarnationID: "inc"}); err != nil {
		t.Fatal(err)
	}
	return st
}

// A durable sink that refuses a record before its writer (shut at
// shutdown, or none) answers 503 as a failed write does. writeEventBatch
// never sees the record, so the ingest counts it as dropped when the
// worker has no spill folder to keep it, and not when it spills. A shut
// sink also owes a gap for the lost record in its gap file, which the
// next sink on the folder chains.
func TestAuditIngestCountsARecordAShutSinkLoses(t *testing.T) {
	st := auditIngestTestStore(t)
	for _, tc := range []struct {
		name    string
		shut    bool
		spill   string
		dropped int64
	}{
		{name: "shut sink, the worker spills", shut: true, spill: "1"},
		{name: "shut sink, no spill folder", shut: true, spill: "0", dropped: 1},
		{name: "no sink, no spill folder", spill: "0", dropped: 1},
		{name: "no sink, the worker spills", spill: "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sink SecretAuditSink = (*fileAuditSink)(nil)
			dir := t.TempDir()
			if tc.shut {
				fs, err := newFileAuditSink(dir, 16)
				if err != nil {
					t.Fatal(err)
				}
				fs.Close()
				sink = fs
			}
			svc := &Service{store: st, secretAudit: sink}
			svc.secretAuditOnce.Do(func() {})
			ing := &auditIngestServer{svc: svc, token: "master-key"}
			dropped, rejected := auditEventsDroppedTotal.Value(), auditIngestRejectedTotal.Value()
			rec := postEgressRecordSpill(t, ing, scopedAuditCapability(t, "master-key", "sb", "inc"), tc.spill)
			if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "audit persistence unavailable") {
				t.Fatalf("status = %d (%q), want 503 audit persistence unavailable", rec.Code, rec.Body.String())
			}
			if d := auditEventsDroppedTotal.Value() - dropped; d != tc.dropped {
				t.Fatalf("dropped +%d, want +%d", d, tc.dropped)
			}
			if auditIngestRejectedTotal.Value()-rejected != 1 {
				t.Fatal("the refused record was not counted rejected")
			}
			if !tc.shut {
				return
			}
			if owed := loadGapCount(filepath.Join(dir, "secrets.gap")); owed != tc.dropped {
				t.Fatalf("gap file owes %d, want %d", owed, tc.dropped)
			}
			next, err := newFileAuditSink(dir, 16)
			if err != nil {
				t.Fatal(err)
			}
			defer next.Close()
			if owed := next.pendingGap.Load(); owed != tc.dropped {
				t.Fatalf("the next sink owes a gap of %d, want %d", owed, tc.dropped)
			}
		})
	}
}

// Two records lost to the same shut sink at once both count in its gap
// file: the add and the write share gapMu.
func TestAuditIngestShutSinkOwesEveryLostRecord(t *testing.T) {
	st := auditIngestTestStore(t)
	dir := t.TempDir()
	fs, err := newFileAuditSink(dir, 16)
	if err != nil {
		t.Fatal(err)
	}
	fs.Close()
	svc := &Service{store: st, secretAudit: fs}
	svc.secretAuditOnce.Do(func() {})
	ing := &auditIngestServer{svc: svc, token: "master-key"}
	capability := scopedAuditCapability(t, "master-key", "sb", "inc")
	const posts = 32
	var wg sync.WaitGroup
	for range posts {
		wg.Go(func() {
			if rec := postEgressRecordSpill(t, ing, capability, "0"); rec.Code != http.StatusServiceUnavailable {
				t.Errorf("status = %d, want 503", rec.Code)
			}
		})
	}
	wg.Wait()
	if owed := loadGapCount(filepath.Join(dir, "secrets.gap")); owed != posts {
		t.Fatalf("gap file owes %d, want %d", owed, posts)
	}
}

// oweRefusedRecord owes nothing for a sink that is not shut: an open sink
// writes its own records, and none is no sink at all.
func TestOweRefusedRecordOnlyOnAShutSink(t *testing.T) {
	(*fileAuditSink)(nil).oweRefusedRecord()
	dir := t.TempDir()
	open, err := newFileAuditSink(dir, 16)
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	// An open sink's writer runs on: a call that waited for it to end
	// would never return.
	returned := make(chan struct{})
	go func() {
		open.oweRefusedRecord()
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("oweRefusedRecord on an open sink waits for its writer to end")
	}
	if owed := open.pendingGap.Load(); owed != 0 {
		t.Fatalf("an open sink owes %d, want 0", owed)
	}
	if owed := loadGapCount(filepath.Join(dir, "secrets.gap")); owed != 0 {
		t.Fatalf("an open sink's gap file owes %d, want 0", owed)
	}
	// A shut sink with no writer and no gap file still counts the record.
	shut := &fileAuditSink{}
	shut.closed.Store(true)
	shut.oweRefusedRecord()
	if owed := shut.pendingGap.Load(); owed != 1 {
		t.Fatalf("a shut sink owes %d, want 1", owed)
	}
}

// oweRefusedRecord waits for the writer's last flush. While the writer
// is held in its exit flushGap (a gap of 3), a refusal must not touch the
// owed count: a flush that ends after it would set the gap file to what
// the flush still owes, without the refused record. Once the writer ends,
// the log holds the flush's gap of 3, and the gap file owes the 1 refused
// record, which the next sink takes on.
func TestOweRefusedRecordWaitsForTheWritersLastFlush(t *testing.T) {
	dir := t.TempDir()
	sink, err := newFileAuditSink(dir, 4)
	if err != nil {
		t.Fatal(err)
	}
	hold, held := make(chan struct{}), make(chan struct{})
	var once sync.Once
	sink.writeHook = func() {
		once.Do(func() { close(held) })
		<-hold
	}
	sink.pendingGap.Store(3)
	closed := make(chan struct{})
	go func() {
		sink.Close()
		close(closed)
	}()
	<-held
	for !sink.closed.Load() {
		time.Sleep(time.Millisecond)
	}
	owed := make(chan struct{})
	go func() {
		sink.oweRefusedRecord()
		close(owed)
	}()
	release := func() {
		close(hold)
		<-closed
		<-owed
	}
	for deadline := time.Now().Add(300 * time.Millisecond); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if got := sink.pendingGap.Load(); got != 3 {
			release()
			t.Fatalf("the owed count moved to %d while the writer's last flush ran", got)
		}
	}
	release()
	if got := loadGapCount(filepath.Join(dir, "secrets.gap")); got != 1 {
		t.Fatalf("gap file owes %d after the writer ended, want 1", got)
	}
	raw, err := os.ReadFile(filepath.Join(dir, secretAuditFileName))
	if err != nil {
		t.Fatal(err)
	}
	var logged int64
	for _, line := range nonEmptyLines(string(raw)) {
		var ev SecretAuditEvent
		if json.Unmarshal([]byte(line), &ev) == nil && ev.Kind == secretAuditKindGap {
			logged += ev.Dropped
		}
	}
	if logged != 3 {
		t.Fatalf("the log's gap records drop %d, want 3", logged)
	}
	next, err := newFileAuditSink(dir, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if got := next.pendingGap.Load(); got != 1 {
		t.Fatalf("the next sink owes %d, want 1", got)
	}
}

// oweRefusedRecord adds under gapMu: while gapMu is held, a refusal on a
// shut sink cannot move the count. An add outside the lock would let two
// refusals write their counts out of order and leave the file one short.
func TestOweRefusedRecordAddsUnderGapMu(t *testing.T) {
	dir := t.TempDir()
	sink, err := newFileAuditSink(dir, 4)
	if err != nil {
		t.Fatal(err)
	}
	sink.Close()
	sink.gapMu.Lock()
	returned := make(chan struct{})
	go func() {
		sink.oweRefusedRecord()
		close(returned)
	}()
	for deadline := time.Now().Add(300 * time.Millisecond); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if got := sink.pendingGap.Load(); got != 0 {
			sink.gapMu.Unlock()
			<-returned
			t.Fatalf("the owed count moved to %d while gapMu was held: the add is outside the lock", got)
		}
	}
	sink.gapMu.Unlock()
	<-returned
	if got := loadGapCount(filepath.Join(dir, "secrets.gap")); got != 1 {
		t.Fatalf("gap file owes %d, want 1", got)
	}
}

// A write the writer itself fails is counted dropped once, by
// writeEventBatch (with its own owed gap), and not again by the ingest:
// only a refusal before the writer is the ingest's to count.
func TestAuditIngestCountsAFailedWriteOnce(t *testing.T) {
	st := auditIngestTestStore(t)
	sink, err := newFileAuditSink(t.TempDir(), 16)
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	sink.chainMu.Lock()
	sink.writePoison = errors.New("injected")
	sink.chainMu.Unlock()
	svc := &Service{store: st, secretAudit: sink}
	svc.secretAuditOnce.Do(func() {})
	ing := &auditIngestServer{svc: svc, token: "master-key"}
	dropped, owed := auditEventsDroppedTotal.Value(), sink.pendingGap.Load()
	rec := postEgressRecordSpill(t, ing, scopedAuditCapability(t, "master-key", "sb", "inc"), "0")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if d := auditEventsDroppedTotal.Value() - dropped; d != 1 {
		t.Fatalf("dropped +%d, want +1: the failed write is counted once", d)
	}
	if g := sink.pendingGap.Load() - owed; g != 1 {
		t.Fatalf("owed gap +%d, want +1", g)
	}
}

func TestAuditIngestRejectsCapabilityAfterSandboxDeletion(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	svc := &Service{store: st, secretAudit: &memSecretAuditSink{}}
	ing := &auditIngestServer{svc: svc, token: "master-key"}
	req := httptest.NewRequest(http.MethodPost, auditIngestPath, bytes.NewBufferString(`{"destination":"host:9"}`))
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set(auditIngestHeaderCap, scopedAuditCapability(t, "master-key", "deleted", "inc-old"))
	rec := httptest.NewRecorder()
	ing.handleEgress(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestAuditIngestRejectsCapabilityAfterStandaloneIDReuse(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	st.SetSecretCipher(newTestCipher(t))
	ctx := t.Context()
	old := &models.Sandbox{ID: "sb-reused", Image: "wasm", Status: models.SandboxStatusStarted, OwnerRef: "tenant-old", AuditIncarnationID: "inc-old"}
	if err := st.Create(ctx, old); err != nil {
		t.Fatal(err)
	}
	if err := st.Delete(ctx, old.ID); err != nil {
		t.Fatal(err)
	}
	replacement := &models.Sandbox{ID: old.ID, Image: "wasm", Status: models.SandboxStatusStarted, OwnerRef: "tenant-new", AuditIncarnationID: "inc-new"}
	if err := st.Create(ctx, replacement); err != nil {
		t.Fatal(err)
	}
	svc := &Service{store: st}
	if err := svc.validateEgressAuditBinding(ctx, old.ID, "inc-old"); !errors.Is(err, errAuditIngestBindingStale) {
		t.Fatalf("old capability binding error = %v, want stale", err)
	}
	if err := svc.validateEgressAuditBinding(ctx, old.ID, "inc-new"); err != nil {
		t.Fatalf("replacement capability binding error = %v", err)
	}
	if got, err := st.GetSandboxAuditACLOwnerRef(ctx, old.ID, "inc-old"); err != nil || got != "tenant-old" {
		t.Fatalf("retained old ACL = %q, %v", got, err)
	}
	if got, err := st.GetSandboxAuditACLOwnerRef(ctx, old.ID, "inc-new"); err != nil || got != "tenant-new" {
		t.Fatalf("replacement ACL = %q, %v", got, err)
	}
}

func TestPersistedStandaloneAuditIncarnationRotatesAndRollbackPreservesHistory(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	st.SetSecretCipher(newTestCipher(t))
	ctx := t.Context()
	svc := &Service{store: st}

	old := &models.Sandbox{ID: "sb-service-reuse", Image: "wasm", Status: models.SandboxStatusStarted, OwnerRef: "tenant-old", ToolboxToken: "toolbox-old"}
	if err := svc.persistSandboxCreate(ctx, old); err != nil {
		t.Fatalf("persist old sandbox: %v", err)
	}
	wantOld := auditlog.LocalIncarnationID(old.ID, old.ToolboxToken)
	if old.AuditIncarnationID != wantOld || svc.secretIncarnationForSeal(old.ID) != wantOld {
		t.Fatalf("old incarnation model=%q service=%q want=%q", old.AuditIncarnationID, svc.secretIncarnationForSeal(old.ID), wantOld)
	}
	if err := st.Delete(ctx, old.ID); err != nil {
		t.Fatal(err)
	}

	replacement := &models.Sandbox{ID: old.ID, Image: "wasm", Status: models.SandboxStatusStarted, OwnerRef: "tenant-new", ToolboxToken: "toolbox-new"}
	if err := svc.persistSandboxCreate(ctx, replacement); err != nil {
		t.Fatalf("persist replacement sandbox: %v", err)
	}
	wantNew := auditlog.LocalIncarnationID(replacement.ID, replacement.ToolboxToken)
	if replacement.AuditIncarnationID != wantNew || wantNew == wantOld {
		t.Fatalf("replacement incarnation=%q old=%q want=%q", replacement.AuditIncarnationID, wantOld, wantNew)
	}
	if err := svc.validateEgressAuditBinding(ctx, replacement.ID, wantOld); !errors.Is(err, errAuditIngestBindingStale) {
		t.Fatalf("old generated capability binding error = %v, want stale", err)
	}
	if err := svc.validateEgressAuditBinding(ctx, replacement.ID, wantNew); err != nil {
		t.Fatalf("replacement generated capability binding error = %v", err)
	}

	if err := st.RollbackSandboxCreate(ctx, replacement.ID, replacement.AuditIncarnationID); err != nil {
		t.Fatalf("rollback replacement: %v", err)
	}
	if got, err := st.GetSandboxAuditACLOwnerRef(ctx, old.ID, wantOld); err != nil || got != "tenant-old" {
		t.Fatalf("prior lifecycle ACL after replacement rollback = %q, %v", got, err)
	}
	if exists, err := st.HasSandboxAuditACL(ctx, old.ID, wantNew); err != nil || exists {
		t.Fatalf("replacement ACL after rollback exists=%v err=%v", exists, err)
	}
}

func TestPrepareAuditIncarnationRejectsConcurrentDifferentLifecycle(t *testing.T) {
	svc := &Service{}
	first, err := svc.prepareAuditIncarnation(context.Background(), "sb-concurrent", "toolbox-a")
	if err != nil {
		t.Fatalf("first prepare: %v", err)
	}
	if _, err := svc.prepareAuditIncarnation(context.Background(), "sb-concurrent", "toolbox-b"); err == nil {
		t.Fatal("different concurrent lifecycle reused pending audit incarnation")
	}
	if same, err := svc.prepareAuditIncarnation(context.Background(), "sb-concurrent", "toolbox-a"); err != nil || same != first {
		t.Fatalf("same lifecycle prepare = %q, %v; want %q", same, err, first)
	}
	svc.clearPendingAuditIncarnation("sb-concurrent", first)
	if got := svc.secretIncarnationForSeal("sb-concurrent"); got != "" {
		t.Fatalf("pending audit incarnation remained after clear: %q", got)
	}
}

func TestAuditIngestServerLifecycleAndScopedRequest(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "state.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Create(t.Context(), &models.Sandbox{ID: "sb-live", Image: "wasm", Status: models.SandboxStatusStarted, AuditIncarnationID: "inc-live"}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	sink := &memSecretAuditSink{}
	svc := &Service{
		cfg: config.Config{
			DBPath:                   dbPath,
			EgressAttributionEnabled: true,
			AuditIngestPort:          -1,
			AuditIngestToken:         "lifecycle-master-key",
		},
		store:       st,
		secretAudit: sink,
	}
	if err := svc.StartAuditIngestServer(ctx); err != nil {
		t.Fatalf("StartAuditIngestServer: %v", err)
	}
	t.Cleanup(svc.StopAuditIngestServer)

	port := os.Getenv("SB_AUDIT_INGEST_PORT")
	if n, err := strconv.Atoi(port); err != nil || n <= 0 {
		t.Fatalf("published ingest port = %q, want non-zero integer", port)
	}
	// Workers spill into a folder of their own inside the audit directory,
	// never into the audit directory itself.
	wantSpill := filepath.Join(filepath.Dir(dbPath), "audit", auditlog.WorkerSpillDirName)
	if got := os.Getenv("SB_AUDIT_SPILL_DIR"); got != wantSpill {
		t.Fatalf("published spill dir = %q, want %q", got, wantSpill)
	}
	if st, err := os.Stat(wantSpill); err != nil || !st.IsDir() || st.Mode().Perm() != 0o700 {
		t.Fatalf("worker spill folder = %v, %v; want a 0700 folder", st, err)
	}
	if got := svc.auditIngestToken(); got != "lifecycle-master-key" {
		t.Fatalf("auditIngestToken = %q", got)
	}

	capability, incarnationID, err := svc.IssueEgressAuditCapabilityForSandbox("sb-live", 0)
	if err != nil {
		t.Fatalf("IssueEgressAuditCapabilityForSandbox: %v", err)
	}
	if incarnationID != "inc-live" {
		t.Fatalf("standalone incarnation = %q, want inc-live", incarnationID)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
		"http://127.0.0.1:"+port+auditIngestPath,
		strings.NewReader(`{"destination":"api.example:443","network":"tcp"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(auditIngestHeaderCap, capability)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST audit ingest: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST status = %d, want 202", resp.StatusCode)
	}
	events := sink.Events()
	if len(events) != 1 || events[0].SandboxID != "sb-live" || events[0].Destination != "api.example:443" {
		t.Fatalf("events = %+v", events)
	}

	cancel()
	deadline := time.Now().Add(2 * time.Second)
	for os.Getenv("SB_AUDIT_INGEST_PORT") != "" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := os.Getenv("SB_AUDIT_INGEST_PORT"); got != "" {
		t.Fatalf("ingest port remained published after cancellation: %q", got)
	}
	if got := os.Getenv("SB_AUDIT_SPILL_DIR"); got != "" {
		t.Fatalf("spill dir remained published after cancellation: %q", got)
	}
	// Shutdown is intentionally idempotent; daemon cleanup may race context
	// cancellation during process exit.
	svc.StopAuditIngestServer()
}

func TestAuditIngestServerDisabledGeneratedTokenAndBindFailure(t *testing.T) {
	var nilService *Service
	if err := nilService.StartAuditIngestServer(context.Background()); err != nil {
		t.Fatalf("nil StartAuditIngestServer: %v", err)
	}
	nilService.StopAuditIngestServer()

	disabled := &Service{}
	if err := disabled.StartAuditIngestServer(context.Background()); err != nil {
		t.Fatalf("disabled StartAuditIngestServer: %v", err)
	}
	disabled.StopAuditIngestServer()
	if _, err := disabled.IssueEgressAuditCapability("sb", "inc", time.Minute); err == nil {
		t.Fatal("expected unavailable-token error")
	}

	generated := &Service{cfg: config.Config{EgressAttributionEnabled: true}}
	if err := generated.StartAuditIngestServer(nil); err != nil {
		t.Fatalf("generated-token StartAuditIngestServer: %v", err)
	}
	if got := generated.auditIngestToken(); len(got) != 64 {
		t.Fatalf("generated token length = %d, want 64 hex characters", len(got))
	}
	if _, err := generated.IssueEgressAuditCapability("sb", "inc", time.Minute); err != nil {
		t.Fatalf("IssueEgressAuditCapability: %v", err)
	}
	generated.StopAuditIngestServer()
	generated.StopAuditIngestServer()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	occupied := ln.Addr().(*net.TCPAddr).Port
	blocked := &Service{cfg: config.Config{EgressAttributionEnabled: true, AuditIngestPort: occupied, AuditIngestToken: "key"}}
	if err := blocked.StartAuditIngestServer(context.Background()); err == nil || !strings.Contains(err.Error(), "audit ingest listen") {
		t.Fatalf("bind error = %v", err)
	}
}

func TestAuditIngestRejectsMalformedAndNonLoopbackRequests(t *testing.T) {
	svc := &Service{secretAudit: &memSecretAuditSink{}}
	ing := &auditIngestServer{svc: svc, token: "master-key"}

	cases := []struct {
		name       string
		remoteAddr string
		body       string
		capability string
		want       int
	}{
		{name: "non_loopback", remoteAddr: "192.0.2.10:1234", body: `{"destination":"host:9"}`, capability: "x", want: http.StatusForbidden},
		// A peer address that does not parse must fail closed, not skip the check.
		{name: "unparsable_remote", remoteAddr: "not-an-address", body: `{"destination":"host:9"}`, capability: "x", want: http.StatusForbidden},
		{name: "empty_remote", remoteAddr: "", body: `{"destination":"host:9"}`, capability: "x", want: http.StatusForbidden},
		// IPv6 loopback passes the gate and reaches body parsing.
		{name: "ipv6_loopback_reaches_body", remoteAddr: "[::1]:1234", body: `{`, capability: "x", want: http.StatusBadRequest},
		{name: "bad_json", remoteAddr: "127.0.0.1:1234", body: `{`, capability: "x", want: http.StatusBadRequest},
		{name: "trailing_json", remoteAddr: "127.0.0.1:1234", body: `{"destination":"host:9"}{}`, capability: "x", want: http.StatusBadRequest},
		{name: "bad_capability", remoteAddr: "127.0.0.1:1234", body: `{"destination":"host:9"}`, capability: "invalid", want: http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, auditIngestPath, strings.NewReader(tc.body))
			req.RemoteAddr = tc.remoteAddr
			req.Header.Set(auditIngestHeaderCap, tc.capability)
			rec := httptest.NewRecorder()
			ing.handleEgress(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d", rec.Code, tc.want)
			}
		})
	}

	rec := httptest.NewRecorder()
	(*auditIngestServer)(nil).handleEgress(rec, httptest.NewRequest(http.MethodPost, auditIngestPath, nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil server status = %d, want 503", rec.Code)
	}
}

func TestValidateEgressAuditBindingClusterAndStoreFailures(t *testing.T) {
	if err := (*Service)(nil).validateEgressAuditBinding(context.Background(), "sb", "inc"); !errors.Is(err, errAuditIngestBindingStale) {
		t.Fatalf("nil service error = %v", err)
	}
	clustered := &Service{cfg: config.Config{EnableCluster: true}}
	if err := clustered.validateEgressAuditBinding(context.Background(), "sb", "inc"); !errors.Is(err, errAuditIngestBindingStale) {
		t.Fatalf("missing cluster error = %v", err)
	}
	// Swapping the cluster client under a live Service is a test-only move:
	// production replaces the SANDBOX, not the control plane, and every real
	// lifecycle boundary drops the binding lease. Drop it explicitly here so
	// each stub is actually exercised.
	clustered.cluster = &placementOnlyCluster{
		Noop: cluster.NewNoop("self", "", ""),
		placement: cluster.Placement{
			SandboxID:     "sb",
			OwnerNodeID:   "other",
			IncarnationID: "inc",
		},
	}
	clustered.invalidateAuditOwnershipLease("sb")
	if err := clustered.validateEgressAuditBinding(context.Background(), "sb", "inc"); !errors.Is(err, errAuditIngestBindingStale) {
		t.Fatalf("foreign-owner error = %v", err)
	}
	clustered.cluster = &placementOnlyCluster{
		Noop: cluster.NewNoop("self", "", ""),
		placement: cluster.Placement{
			SandboxID:     "sb",
			OwnerState:    cluster.PlacementOwnerStateOrphaned,
			IncarnationID: "inc",
		},
	}
	clustered.invalidateAuditOwnershipLease("sb")
	if err := clustered.validateEgressAuditBinding(context.Background(), "sb", "inc"); !errors.Is(err, errAuditIngestBindingStale) {
		t.Fatalf("orphaned-owner error = %v", err)
	}
	clustered.cluster = &placementOnlyCluster{
		Noop: cluster.NewNoop("self", "", ""),
		placement: cluster.Placement{
			SandboxID:     "sb",
			OwnerNodeID:   "self",
			IncarnationID: "inc-current",
		},
	}
	clustered.invalidateAuditOwnershipLease("sb")
	if err := clustered.validateEgressAuditBinding(context.Background(), "sb", "inc-old"); !errors.Is(err, errAuditIngestBindingStale) {
		t.Fatalf("stale-incarnation error = %v", err)
	}
	if err := clustered.validateEgressAuditBinding(context.Background(), "sb", "inc-current"); err != nil {
		t.Fatalf("current cluster binding: %v", err)
	}

	local := &Service{}
	if err := local.validateEgressAuditBinding(context.Background(), "sb", ""); !errors.Is(err, errAuditIngestBindingStale) {
		t.Fatalf("missing store error = %v", err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	local.store = st
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := local.validateEgressAuditBinding(context.Background(), "sb", "inc"); err == nil || errors.Is(err, errAuditIngestBindingStale) {
		t.Fatalf("closed-store error = %v, want storage failure", err)
	}
}

// A sandbox over its egress evidence budget gets 429 per refused record and the
// refusal is recorded once, as that sandbox's own rate_limited entry, so a
// flood cannot grow the shared log or hide the fact that it was throttled.
func TestAuditIngestThrottlesASandboxOverItsEgressBudget(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "state.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Create(t.Context(), &models.Sandbox{ID: "sb-flood", Image: "wasm", Status: models.SandboxStatusStarted, AuditIncarnationID: "inc-1"}); err != nil {
		t.Fatal(err)
	}
	svc := &Service{cfg: config.Config{DBPath: dbPath, EnterpriseMode: true, AuditEgressSandboxRate: 1, AuditEgressSandboxBurst: 2}, store: st}
	ing := &auditIngestServer{svc: svc, token: "master-key"}
	capability := scopedAuditCapability(t, "master-key", "sb-flood", "inc-1")
	throttled := auditIngestThrottledTotal.Value()

	var codes []int
	for i := 0; i < 5; i++ {
		req := httptest.NewRequest(http.MethodPost, auditIngestPath, strings.NewReader(`{"destination":"example.com:443","network":"tcp"}`))
		req.RemoteAddr = "127.0.0.1:1234"
		req.Header.Set(auditIngestHeaderCap, capability)
		rec := httptest.NewRecorder()
		ing.handleEgress(rec, req)
		codes = append(codes, rec.Code)
		if rec.Code == http.StatusTooManyRequests && rec.Header().Get("Retry-After") != "1" {
			t.Fatalf("429 without Retry-After: %v", rec.Header())
		}
	}
	want := []int{http.StatusAccepted, http.StatusAccepted, http.StatusTooManyRequests, http.StatusTooManyRequests, http.StatusTooManyRequests}
	for i := range want {
		if codes[i] != want[i] {
			t.Fatalf("status codes = %v, want %v", codes, want)
		}
	}
	if auditIngestThrottledTotal.Value()-throttled != 3 {
		t.Fatalf("throttled counter +%d, want 3", auditIngestThrottledTotal.Value()-throttled)
	}
	// Close flushes what is owed regardless of the marker delay.
	svc.CloseSecretAuditSink()
	egress, markers, _ := quotaTestRecords(t, filepath.Join(secretAuditDataDir(dbPath), "audit", secretAuditFileName))
	if egress["sb-flood"] != 2 || len(markers) != 1 || markers[0].Dropped != 3 || markers[0].SandboxID != "sb-flood" || markers[0].IncarnationID != "inc-1" {
		t.Fatalf("file egress=%d markers=%+v, want 2 records and one marker owing 3", egress["sb-flood"], markers)
	}
}

// TestAuditIngestRecordsWorkerDenials (H5, P1-7): a WASM worker reports a
// mediator denial with a reason from the fixed vocabulary; the daemon chains
// it as a failure and counts it. Any other claimed outcome is refused.
func TestAuditIngestRecordsWorkerDenials(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "state.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Create(t.Context(), &models.Sandbox{ID: "sb-bound", Image: "wasm", Status: models.SandboxStatusStarted, AuditIncarnationID: "inc-1"}); err != nil {
		t.Fatal(err)
	}
	svc := &Service{cfg: config.Config{DBPath: dbPath, EnterpriseMode: true}, store: st}
	t.Cleanup(svc.CloseSecretAuditSink)
	ing := &auditIngestServer{svc: svc, token: "master-key"}
	post := func(body string) int {
		req := httptest.NewRequest(http.MethodPost, auditIngestPath, bytes.NewBufferString(body))
		req.RemoteAddr = "127.0.0.1:1234"
		req.Header.Set(auditIngestHeaderCap, scopedAuditCapability(t, "master-key", "sb-bound", "inc-1"))
		rec := httptest.NewRecorder()
		ing.handleEgress(rec, req)
		return rec.Code
	}
	before := deniedTotal("sni_mismatch")
	if code := post(`{"destination":"evil.example:443","network":"tcp","result":"failure","reason":"sni_mismatch"}`); code != http.StatusAccepted {
		t.Fatalf("denial status = %d", code)
	}
	if deniedTotal("sni_mismatch") != before+1 {
		t.Fatal("an ingested denial must be counted")
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(dbPath), "audit", secretAuditFileName))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"result":"failure"`)) || !bytes.Contains(raw, []byte(`"reason":"sni_mismatch"`)) {
		t.Fatalf("denial not chained as a failure: %s", raw)
	}
	for _, bad := range []string{
		`{"destination":"x:443","result":"failure","reason":"recipient_denied"}`,
		`{"destination":"x:443","result":"gap"}`,
		`{"destination":"x:443","reason":"sni_mismatch"}`,
	} {
		if code := post(bad); code != http.StatusBadRequest {
			t.Fatalf("%s: status = %d, want 400", bad, code)
		}
	}
}

func TestWorkerEgressOutcome(t *testing.T) {
	for _, tc := range []struct {
		result, reason, wantResult, wantReason string
		ok                                     bool
	}{
		{"", "", secretAuditResultSuccess, secretAuditReasonOK, true},
		{"success", "ok", secretAuditResultSuccess, secretAuditReasonOK, true},
		{"failure", "host_not_allowed", secretAuditResultFailure, "host_not_allowed", true},
		// #2315: a stopping worker's refusal is a denial, not a made-up
		// outcome.
		{"failure", "worker_stopping", secretAuditResultFailure, "worker_stopping", true},
		{"failure", "made_up", "", "", false},
		{"success", "sni_mismatch", "", "", false},
	} {
		r, why, ok := workerEgressOutcome(tc.result, tc.reason)
		if r != tc.wantResult || why != tc.wantReason || ok != tc.ok {
			t.Errorf("workerEgressOutcome(%q,%q) = %q %q %v", tc.result, tc.reason, r, why, ok)
		}
	}
}
