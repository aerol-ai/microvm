package service

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/models"
)

const (
	rotationNewKey = "rotation-new-key"
	rotationOldKey = "rotation-old-key"
)

// rotationService is a node with one running WASM sandbox (sb-rot, inc-1)
// whose ingest key is rotationNewKey, and the ingest that serves it.
func rotationService(t *testing.T, cfg config.Config) (*Service, *auditIngestServer, *bytes.Buffer) {
	t.Helper()
	if cfg.DBPath == "" {
		cfg.DBPath = filepath.Join(t.TempDir(), "state.db")
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Create(t.Context(), &models.Sandbox{ID: "sb-rot", Image: "wasm", Status: models.SandboxStatusStarted, AuditIncarnationID: "inc-1"}); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	svc := &Service{cfg: cfg, store: st, secretAudit: &memSecretAuditSink{}, logger: slog.New(slog.NewTextHandler(&logs, nil))}
	return svc, &auditIngestServer{svc: svc, token: rotationNewKey}, &logs
}

// #2059, env case: SB_AUDIT_INGEST_TOKEN_PREVIOUS keeps what the old token
// signed verifying for 24 hours after start, then not.
func TestAuditIngestAcceptsThePreviousEnvKeyForADay(t *testing.T) {
	svc, ing, logs := rotationService(t, config.Config{EgressAttributionEnabled: true, AuditIngestToken: rotationNewKey, AuditIngestTokenPrevious: " " + rotationOldKey + " "})
	// A worker's capability, good for 30 days: it outlives the window.
	signedByOld, err := auditlog.MintEgressCapability(rotationOldKey, "sb-rot", "inc-1", time.Now().UTC().Add(30*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	accepted := auditIngestPreviousKeyAcceptedTotal.Value()
	start := time.Now().UTC()
	if rec := postEgressRecordSpill(t, ing, signedByOld, "1"); rec.Code != http.StatusAccepted {
		t.Fatalf("a record the previous key signed: status %d, want 202 (body %q)", rec.Code, rec.Body.String())
	}
	if got := auditIngestPreviousKeyAcceptedTotal.Value() - accepted; got != 1 {
		t.Fatalf("previous-key acceptances = %d, want 1", got)
	}
	if rec := postEgressRecordSpill(t, ing, scopedAuditCapability(t, rotationNewKey, "sb-rot", "inc-1"), "1"); rec.Code != http.StatusAccepted {
		t.Fatalf("a record the current key signed: status %d, want 202", rec.Code)
	}
	svc.auditIngestMu.Lock()
	until := svc.auditIngestPrev.until
	svc.auditIngestMu.Unlock()
	if until.Before(start.Add(auditIngestPreviousKeyWindow)) || until.After(time.Now().UTC().Add(auditIngestPreviousKeyWindow)) {
		t.Fatalf("window ends %v, want 24 hours after the first check at %v", until, start)
	}
	if !strings.Contains(logs.String(), "previous audit ingest key accepted for 24 hours") || !strings.Contains(logs.String(), "SB_AUDIT_INGEST_TOKEN_PREVIOUS") {
		t.Fatalf("no line says the previous key is accepted, and from where: %s", logs.String())
	}
	if strings.Contains(logs.String(), rotationOldKey) {
		t.Fatal("the previous key is in the log")
	}
	// The window's last second, and its end.
	if _, _, err := svc.verifyEgressCapability(rotationNewKey, signedByOld, until.Add(-time.Second)); err != nil {
		t.Fatalf("in the window's last second: %v", err)
	}
	if _, _, err := svc.verifyEgressCapability(rotationNewKey, signedByOld, until); !errors.Is(err, auditlog.ErrCapabilityMismatch) {
		t.Fatalf("at the window's end: err = %v, want ErrCapabilityMismatch", err)
	}
	if !strings.Contains(logs.String(), "remove SB_AUDIT_INGEST_TOKEN_PREVIOUS before the next start") {
		t.Fatalf("the end of the window does not ask for the env key to go: %s", logs.String())
	}
	if rec := postEgressRecordSpill(t, ing, signedByOld, "1"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("a record the previous key signed after the window: status %d, want 503", rec.Code)
	}
}

// #2059, generated key: the operator moves audit-ingest.key to
// audit-ingest.key.previous before a restart. What the old key signed, and
// what workers spilled while sandboxd was down, verifies for a day; then
// the file is taken away, so no later start accepts it again.
func TestAuditIngestAcceptsThePreviousKeyFileForADayThenTakesItAway(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	prevPath := filepath.Join(dir, auditIngestKeyPreviousFile)
	if err := os.WriteFile(prevPath, []byte(rotationOldKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	svc, _, logs := rotationService(t, config.Config{EgressAttributionEnabled: true, DBPath: dbPath})
	svc.secretAudit = nil // the real sink, whose spill drain verifies with the ring
	t.Cleanup(svc.CloseSecretAuditSink)
	current, err := svc.auditIngestSigningKey()
	if err != nil || current == "" || current == rotationOldKey {
		t.Fatalf("current key = %q err=%v, want a newly minted one", current, err)
	}
	sink, ok := svc.secretAuditSink().(*fileAuditSink)
	if !ok || sink.spillVerify == nil {
		t.Fatalf("sink = %T, want the file sink with its spill check", svc.secretAuditSink())
	}
	signedByOld := scopedAuditCapability(t, rotationOldKey, "sb-rot", "inc-1")
	now := time.Now().UTC()
	if sb, inc, err := sink.spillVerify(signedByOld, now); err != nil || sb != "sb-rot" || inc != "inc-1" {
		t.Fatalf("a spilled line the previous key signed: %q %q %v, want it verified", sb, inc, err)
	}
	ing := &auditIngestServer{svc: svc, token: current}
	if rec := postEgressRecordSpill(t, ing, signedByOld, "1"); rec.Code != http.StatusAccepted {
		t.Fatalf("a post the previous key signed: status %d, want 202", rec.Code)
	}
	svc.auditIngestMu.Lock()
	until := svc.auditIngestPrev.until
	svc.auditIngestMu.Unlock()
	if _, _, err := sink.spillVerify(signedByOld, until); !errors.Is(err, auditlog.ErrCapabilityMismatch) {
		t.Fatalf("a spilled line the previous key signed, after the window: err = %v, want ErrCapabilityMismatch", err)
	}
	if _, err := os.Stat(prevPath); !os.IsNotExist(err) {
		t.Fatalf("previous key file still there after the window: %v", err)
	}
	if !strings.Contains(logs.String(), "no longer accepted") {
		t.Fatalf("no line marks the window's end: %s", logs.String())
	}
	// The next start: nothing to accept.
	again := &Service{cfg: config.Config{EgressAttributionEnabled: true, DBPath: dbPath}}
	if _, _, err := again.verifyEgressCapability(current, signedByOld, time.Now().UTC()); !errors.Is(err, auditlog.ErrCapabilityMismatch) {
		t.Fatalf("after a restart past the window: err = %v, want ErrCapabilityMismatch", err)
	}
}

// With no previous key, a rotation is a hard cut: a record the old key
// signed is answered 503, so the worker spills it and the drain makes it a
// gap, and the refusals are counted and logged with their reason. The
// lost-record counter that pages stays still: anyone on the host can post
// a forged capability. A capability this key signed that is bad another
// way is still a 401.
func TestAuditIngestHardCutRefusesTheOldKeyVisibly(t *testing.T) {
	_, ing, logs := rotationService(t, config.Config{EgressAttributionEnabled: true, AuditIngestToken: rotationNewKey})
	signedByOld := scopedAuditCapability(t, rotationOldKey, "sb-rot", "inc-1")
	unknown, dropped, lost := auditIngestUnknownKeyTotal.Value(), auditEventsDroppedTotal.Value(), auditIngestUnverifiedLostTotal.Value()
	for _, spill := range []string{"1", "0", ""} {
		if rec := postEgressRecordSpill(t, ing, signedByOld, spill); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("spill %q: a record the old key signed: status %d, want 503", spill, rec.Code)
		}
	}
	if got := auditIngestUnknownKeyTotal.Value() - unknown; got != 3 {
		t.Fatalf("unknown-key refusals = %d, want 3", got)
	}
	if auditEventsDroppedTotal.Value() != dropped || auditIngestUnverifiedLostTotal.Value() != lost {
		t.Fatal("an unknown key's refusal counted a lost record")
	}
	if n := strings.Count(logs.String(), "signed by a key this sandboxd does not hold"); n != 1 {
		t.Fatalf("hard-cut log lines = %d, want 1 (at most one a minute): %s", n, logs.String())
	}
	if !strings.Contains(logs.String(), "count_since_start=1") || !strings.Contains(logs.String(), "aerolvm_audit_ingest_unknown_key_total") {
		t.Fatalf("the hard-cut line does not give the count and the metric: %s", logs.String())
	}
	expired, err := auditlog.MintEgressCapability(rotationNewKey, "sb-rot", "inc-1", time.Now().Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	for name, capability := range map[string]string{"expired": expired, "malformed": "sb-rot|inc-1|x|y"} {
		if rec := postEgressRecordSpill(t, ing, capability, "1"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s capability: status %d, want 401", name, rec.Code)
		}
	}
	if got := auditIngestUnknownKeyTotal.Value() - unknown; got != 3 {
		t.Fatalf("unknown-key refusals after other refusals = %d, want still 3", got)
	}
}

func TestNoteUnknownAuditIngestKeyLogsOnceAMinute(t *testing.T) {
	var logs bytes.Buffer
	svc := &Service{logger: slog.New(slog.NewTextHandler(&logs, nil))}
	t0 := time.Now()
	svc.noteUnknownAuditIngestKey(t0)
	svc.noteUnknownAuditIngestKey(t0.Add(30 * time.Second))
	svc.noteUnknownAuditIngestKey(t0.Add(auditIngestUnknownKeyLogEvery))
	if n := strings.Count(logs.String(), "does not hold"); n != 2 {
		t.Fatalf("lines = %d, want 2: %s", n, logs.String())
	}
	if !strings.Contains(logs.String(), "count_since_start=3") {
		t.Fatalf("the second line does not count all three: %s", logs.String())
	}
	var nilSvc *Service
	nilSvc.noteUnknownAuditIngestKey(t0)
	(&Service{}).noteUnknownAuditIngestKey(t0)
}

func TestPreviousAuditIngestKeyEdges(t *testing.T) {
	now := time.Now().UTC()
	var nilSvc *Service
	if keys := nilSvc.auditIngestPreviousKeys("k", now); keys != nil {
		t.Fatalf("nil service keys = %v", keys)
	}

	// The same key in both places, or the current key, is no previous key;
	// a file that holds nothing usable is still taken away at the end.
	dir := t.TempDir()
	prevPath := filepath.Join(dir, auditIngestKeyPreviousFile)
	if err := os.WriteFile(prevPath, []byte(rotationNewKey), 0o600); err != nil {
		t.Fatal(err)
	}
	same := &Service{cfg: config.Config{DBPath: filepath.Join(dir, "state.db"), AuditIngestTokenPrevious: rotationNewKey}}
	if keys := same.auditIngestPreviousKeys(rotationNewKey, now); len(keys) != 0 {
		t.Fatalf("keys = %v, want none: the file and the env hold the current key", keys)
	}
	same.auditIngestPreviousKeys(rotationNewKey, now.Add(auditIngestPreviousKeyWindow))
	if _, err := os.Stat(prevPath); !os.IsNotExist(err) {
		t.Fatalf("a file with the current key outlived the window: %v", err)
	}

	// Env and file both, one key each, no duplicates.
	dir2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir2, auditIngestKeyPreviousFile), []byte(" "+rotationOldKey+" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	both := &Service{cfg: config.Config{DBPath: filepath.Join(dir2, "state.db"), AuditIngestTokenPrevious: "env-old"}}
	if keys := both.auditIngestPreviousKeys(rotationNewKey, now); len(keys) != 2 || keys[0] != "env-old" || keys[1] != rotationOldKey {
		t.Fatalf("keys = %v, want [env-old %s]", keys, rotationOldKey)
	}
	dup := &Service{cfg: config.Config{DBPath: filepath.Join(dir2, "state.db"), AuditIngestTokenPrevious: rotationOldKey}}
	if keys := dup.auditIngestPreviousKeys(rotationNewKey, now); len(keys) != 1 {
		t.Fatalf("keys = %v, want one", keys)
	}

	// A previous key file that cannot be read is not accepted, and said so.
	dir3 := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir3, auditIngestKeyPreviousFile), 0o700); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	unreadable := &Service{cfg: config.Config{DBPath: filepath.Join(dir3, "state.db")}, logger: slog.New(slog.NewTextHandler(&logs, nil))}
	if keys := unreadable.auditIngestPreviousKeys(rotationNewKey, now); len(keys) != 0 {
		t.Fatalf("keys = %v, want none", keys)
	}
	if !strings.Contains(logs.String(), "unreadable") {
		t.Fatalf("no line about the unreadable file: %s", logs.String())
	}

	// A previous key's capability that has run out is refused as expired,
	// and is not counted as an unknown key.
	env := &Service{cfg: config.Config{AuditIngestTokenPrevious: rotationOldKey}}
	expired, err := auditlog.MintEgressCapability(rotationOldKey, "sb", "inc", now.Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	unknown := auditIngestUnknownKeyTotal.Value()
	if _, _, err := env.verifyEgressCapability(rotationNewKey, expired, now); !errors.Is(err, auditlog.ErrCapabilityExpired) {
		t.Fatalf("expired previous-key capability: err = %v, want ErrCapabilityExpired", err)
	}
	if auditIngestUnknownKeyTotal.Value() != unknown {
		t.Fatal("an expired capability of the previous key counted as an unknown key")
	}

	// A previous key file that cannot be taken away is said so.
	var endLogs bytes.Buffer
	stuck := &Service{logger: slog.New(slog.NewTextHandler(&endLogs, nil))}
	stuck.endPreviousAuditIngestKeys(filepath.Join(dir3, auditIngestKeyPreviousFile, "child"))
	stuck.endPreviousAuditIngestKeys(dir3)
	if !strings.Contains(endLogs.String(), "not taken away") {
		t.Fatalf("no line about the file left behind: %s", endLogs.String())
	}
	(&Service{}).endPreviousAuditIngestKeys("")
	if laterOf(now, now.Add(time.Second)) != now.Add(time.Second) || laterOf(now.Add(time.Second), now) != now.Add(time.Second) {
		t.Fatal("laterOf")
	}
}

// The window ends on time on a node no record comes to: the watcher takes
// the previous key file away when the window's timer fires, and stops with
// the ingest.
func TestWatchPreviousAuditIngestKeysEndsTheWindowOnTime(t *testing.T) {
	dir := t.TempDir()
	prevPath := filepath.Join(dir, auditIngestKeyPreviousFile)
	if err := os.WriteFile(prevPath, []byte(rotationOldKey), 0o600); err != nil {
		t.Fatal(err)
	}
	svc := &Service{cfg: config.Config{DBPath: filepath.Join(dir, "state.db")}}
	svc.auditIngestPreviousKeys(rotationNewKey, time.Now().UTC())
	svc.auditIngestMu.Lock()
	svc.auditIngestPrev.until = time.Now().UTC().Add(50 * time.Millisecond)
	svc.auditIngestMu.Unlock()
	done := make(chan struct{})
	go func() { svc.watchPreviousAuditIngestKeys(context.Background(), rotationNewKey); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("watcher did not end the window")
	}
	if _, err := os.Stat(prevPath); !os.IsNotExist(err) {
		t.Fatalf("previous key file still there: %v", err)
	}

	// Nothing to watch: returns at once. A watch cut short by its context
	// leaves the window open.
	(&Service{}).watchPreviousAuditIngestKeys(context.Background(), rotationNewKey)
	open := &Service{cfg: config.Config{AuditIngestTokenPrevious: rotationOldKey}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	open.watchPreviousAuditIngestKeys(ctx, rotationNewKey)
	if keys := open.auditIngestPreviousKeys(rotationNewKey, time.Now().UTC()); len(keys) != 1 {
		t.Fatalf("keys after a cancelled watch = %v, want the previous key", keys)
	}
}
