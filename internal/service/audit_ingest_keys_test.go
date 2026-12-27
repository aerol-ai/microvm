package service

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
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
	until, _ := svc.nextPreviousAuditIngestKeyEnd()
	if until.Before(start.Add(auditIngestPreviousKeyWindow)) || until.After(time.Now().UTC().Add(auditIngestPreviousKeyWindow)) {
		t.Fatalf("window ends %v, want 24 hours after the first check at %v", until, start)
	}
	if !strings.Contains(logs.String(), "previous audit ingest key accepted until") || !strings.Contains(logs.String(), "SB_AUDIT_INGEST_TOKEN_PREVIOUS") {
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
	// A worker's capability, good for 30 days: it outlives the window.
	signedByOld, err := auditlog.MintEgressCapability(rotationOldKey, "sb-rot", "inc-1", time.Now().UTC().Add(30*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if sb, inc, err := sink.spillVerify(signedByOld, now); err != nil || sb != "sb-rot" || inc != "inc-1" {
		t.Fatalf("a spilled line the previous key signed: %q %q %v, want it verified", sb, inc, err)
	}
	ing := &auditIngestServer{svc: svc, token: current}
	if rec := postEgressRecordSpill(t, ing, signedByOld, "1"); rec.Code != http.StatusAccepted {
		t.Fatalf("a post the previous key signed: status %d, want 202", rec.Code)
	}
	until, _ := svc.nextPreviousAuditIngestKeyEnd()
	if until.Before(now.Add(auditIngestPreviousKeyWindow-time.Minute)) || until.After(time.Now().UTC().Add(auditIngestPreviousKeyWindow)) {
		t.Fatalf("window ends %v, want 24 hours after %v", until, now)
	}
	// The deadline is kept beside the file, 0600.
	untilPath := filepath.Join(dir, auditIngestKeyPreviousUntilFile)
	if st, err := os.Stat(untilPath); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("deadline file %v, %v; want a 0600 file", st, err)
	}
	// P2-3: a restart 23 hours on does not open a new day: the window
	// still ends at the first start's deadline (to the second).
	restarted := &Service{cfg: config.Config{EgressAttributionEnabled: true, DBPath: dbPath}}
	if _, _, err := restarted.verifyEgressCapability(current, signedByOld, now.Add(23*time.Hour)); err != nil {
		t.Fatalf("after a restart 23 hours on, in the window: %v", err)
	}
	if again, _ := restarted.nextPreviousAuditIngestKeyEnd(); !again.Equal(until.Truncate(time.Second)) {
		t.Fatalf("after a restart the window ends %v, want the first start's %v", again, until.Truncate(time.Second))
	}
	if _, _, err := restarted.verifyEgressCapability(current, signedByOld, until); !errors.Is(err, auditlog.ErrCapabilityMismatch) {
		t.Fatalf("after a restart, at the first start's deadline: err = %v, want ErrCapabilityMismatch", err)
	}
	if _, _, err := sink.spillVerify(signedByOld, until); !errors.Is(err, auditlog.ErrCapabilityMismatch) {
		t.Fatalf("a spilled line the previous key signed, after the window: err = %v, want ErrCapabilityMismatch", err)
	}
	for _, p := range []string{prevPath, untilPath} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s still there after the window: %v", filepath.Base(p), err)
		}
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

// A second hygiene rotation within the day puts another key in
// audit-ingest.key.previous. The deadline file is tied to the key it was
// written for, so the second previous key gets a full 24 hours of its own,
// not what is left of the first one's; a restart after that keeps the
// second key's end time.
func TestAuditIngestSecondRotationGetsAFullDay(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Config{EgressAttributionEnabled: true, DBPath: filepath.Join(dir, "state.db")}
	prevPath := filepath.Join(dir, auditIngestKeyPreviousFile)
	const firstKey, secondKey, current = "first-previous-key", "second-previous-key", "third-current-key"
	if err := os.WriteFile(prevPath, []byte(firstKey), 0o600); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now().UTC().Truncate(time.Second)
	first := &Service{cfg: cfg}
	if keys := first.auditIngestPreviousKeys(current, t0); len(keys) != 1 || keys[0] != firstKey {
		t.Fatalf("first rotation: keys = %v", keys)
	}
	if end, _ := first.nextPreviousAuditIngestKeyEnd(); !end.Equal(t0.Add(auditIngestPreviousKeyWindow)) {
		t.Fatalf("first rotation: window ends %v, want %v", end, t0.Add(auditIngestPreviousKeyWindow))
	}

	// 20 hours on: stop, move the key of the first rotation in, start.
	t20 := t0.Add(20 * time.Hour)
	if err := os.WriteFile(prevPath, []byte(secondKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	second := &Service{cfg: cfg, logger: slog.New(slog.NewTextHandler(&logs, nil))}
	if keys := second.auditIngestPreviousKeys(current, t20); len(keys) != 1 || keys[0] != secondKey {
		t.Fatalf("second rotation: keys = %v", keys)
	}
	want := t20.Add(auditIngestPreviousKeyWindow)
	if end, _ := second.nextPreviousAuditIngestKeyEnd(); !end.Equal(want) {
		t.Fatalf("second rotation: window ends %v, want a full day to %v", end, want)
	}
	if !strings.Contains(logs.String(), "a second rotation") {
		t.Fatalf("no line says the key changed: %s", logs.String())
	}
	signed, err := auditlog.MintEgressCapability(secondKey, "sb-rot", "inc-1", t0.Add(30*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	// Past where the first window ended, the second key still verifies.
	if _, _, err := second.verifyEgressCapability(current, signed, t0.Add(30*time.Hour)); err != nil {
		t.Fatalf("10 hours past the first window, in the second: %v", err)
	}
	// A restart within the second day keeps the second key's end time.
	again := &Service{cfg: cfg}
	again.auditIngestPreviousKeys(current, t0.Add(40*time.Hour))
	if end, _ := again.nextPreviousAuditIngestKeyEnd(); !end.Equal(want) {
		t.Fatalf("restart in the second window: ends %v, want %v", end, want)
	}
	if _, _, err := again.verifyEgressCapability(current, signed, want); !errors.Is(err, auditlog.ErrCapabilityMismatch) {
		t.Fatalf("at the second window's end: err = %v, want ErrCapabilityMismatch", err)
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
	for name, capability := range map[string]string{"malformed": "sb-rot|inc-1|x|y", "missing": ""} {
		if rec := postEgressRecordSpill(t, ing, capability, "1"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s capability: status %d, want 401", name, rec.Code)
		}
	}
	if got := auditIngestUnknownKeyTotal.Value() - unknown; got != 3 {
		t.Fatalf("unknown-key refusals after other refusals = %d, want still 3", got)
	}
}

// #2059: a capability this node signed whose time is up (the refresh did
// not reach its worker for 15 days) gets 503, as an unknown key does, so
// the worker spills the record and the drain records a gap. A 401 made the
// worker drop it with no gap. Counted on its own metric, at the post and
// again at the drain. Another key's ended capability is an unknown key:
// the mac is checked first. A malformed one stays 401 (above).
func TestAuditIngestEndedCapabilityIsKeptAsAGap(t *testing.T) {
	svc, ing, _ := rotationService(t, config.Config{EgressAttributionEnabled: true, AuditIngestToken: rotationNewKey, AuditIngestTokenPrevious: rotationOldKey})
	ended, err := auditlog.MintEgressCapability(rotationNewKey, "sb-rot", "inc-1", time.Now().Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	endedOld, err := auditlog.MintEgressCapability(rotationOldKey, "sb-rot", "inc-1", time.Now().Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	endedStranger, err := auditlog.MintEgressCapability("a-key-this-node-never-held", "sb-rot", "inc-1", time.Now().Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	endedCount, unknown, dropped, lost := auditIngestEndedCapabilityTotal.Value(), auditIngestUnknownKeyTotal.Value(), auditEventsDroppedTotal.Value(), auditIngestUnverifiedLostTotal.Value()
	for _, spill := range []string{"1", "0", ""} {
		if rec := postEgressRecordSpill(t, ing, ended, spill); rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "capability ended") {
			t.Fatalf("spill %q: an ended capability of the current key: status %d (%q), want 503 capability ended", spill, rec.Code, rec.Body.String())
		}
	}
	// The previous key's, in its window.
	if rec := postEgressRecordSpill(t, ing, endedOld, "1"); rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "capability ended") {
		t.Fatalf("an ended capability of the previous key: status %d (%q), want 503 capability ended", rec.Code, rec.Body.String())
	}
	if got := auditIngestEndedCapabilityTotal.Value() - endedCount; got != 4 {
		t.Fatalf("ended-capability refusals = %d, want 4", got)
	}
	if auditIngestUnknownKeyTotal.Value() != unknown || auditEventsDroppedTotal.Value() != dropped || auditIngestUnverifiedLostTotal.Value() != lost {
		t.Fatal("an ended capability was counted as an unknown key or a lost record")
	}
	if rec := postEgressRecordSpill(t, ing, endedStranger, "1"); rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "unknown key") {
		t.Fatalf("another key's ended capability: status %d (%q), want 503 unknown key", rec.Code, rec.Body.String())
	}
	if auditIngestEndedCapabilityTotal.Value()-endedCount != 4 || auditIngestUnknownKeyTotal.Value()-unknown != 1 {
		t.Fatal("another key's ended capability was counted as ended")
	}
	// The ingest writes nothing for a refused post, gap or record: only the
	// drain does, from a worker's own spill. Else anyone holding an ended
	// capability could add gap marks to the log.
	if events := svc.secretAudit.(*memSecretAuditSink).Events(); len(events) != 0 {
		t.Fatalf("the ingest wrote %d audit events for refused posts: %+v", len(events), events)
	}
	// The drain checks a spilled line the same way: an error, so the line
	// becomes a gap, counted again.
	if _, _, err := svc.verifyEgressCapability(rotationNewKey, ended, time.Now().UTC()); !errors.Is(err, auditlog.ErrCapabilityExpired) {
		t.Fatalf("drain check of an ended capability: err = %v, want ErrCapabilityExpired", err)
	}
	if got := auditIngestEndedCapabilityTotal.Value() - endedCount; got != 5 {
		t.Fatalf("ended-capability count after a drain check = %d, want 5", got)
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
	if end, open := same.nextPreviousAuditIngestKeyEnd(); !open || !end.Equal(now.Add(auditIngestPreviousKeyWindow)) {
		t.Fatalf("a file with no usable key: window end %v open=%v, want its deadline, so it is taken away", end, open)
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
	stuck.endPreviousAuditIngestKeys(false, filepath.Join(dir3, auditIngestKeyPreviousFile, "child"), "")
	stuck.endPreviousAuditIngestKeys(false, dir3, "")
	if !strings.Contains(endLogs.String(), "not taken away") {
		t.Fatalf("no line about the file left behind: %s", endLogs.String())
	}
	(&Service{}).endPreviousAuditIngestKeys(true, "", "")

	// P3-2: a previous key file others can read is made 0600 on load.
	dir4 := t.TempDir()
	loose := filepath.Join(dir4, auditIngestKeyPreviousFile)
	if err := os.WriteFile(loose, []byte(rotationOldKey), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o644); err != nil {
		t.Fatal(err)
	}
	var looseLogs bytes.Buffer
	tighten := &Service{cfg: config.Config{DBPath: filepath.Join(dir4, "state.db")}, logger: slog.New(slog.NewTextHandler(&looseLogs, nil))}
	if keys := tighten.auditIngestPreviousKeys(rotationNewKey, now); len(keys) != 1 {
		t.Fatalf("keys = %v, want the file's", keys)
	}
	if st, err := os.Stat(loose); err != nil || st.Mode().Perm() != 0o600 || !strings.Contains(looseLogs.String(), "made 0600") {
		t.Fatalf("loose previous key file: %v, %v, log %q; want it made 0600 and said so", st, err, looseLogs.String())
	}

	// The deadline file: one that says more than a day is cut to a day;
	// one that cannot be read starts a new day; one left with no key file
	// is taken away; one past its deadline ends the window at load.
	dir5 := t.TempDir()
	prev5, until5 := filepath.Join(dir5, auditIngestKeyPreviousFile), filepath.Join(dir5, auditIngestKeyPreviousUntilFile)
	writeKeyAndDeadline := func(deadline string) {
		t.Helper()
		if err := os.WriteFile(prev5, []byte(rotationOldKey), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(until5, []byte(deadline), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg5 := config.Config{DBPath: filepath.Join(dir5, "state.db")}
	writeKeyAndDeadline(strconv.FormatInt(now.Add(72*time.Hour).Unix(), 10) + " " + auditIngestKeyTag(rotationOldKey))
	far := &Service{cfg: cfg5}
	far.auditIngestPreviousKeys(rotationNewKey, now)
	if end, _ := far.nextPreviousAuditIngestKeyEnd(); end.After(now.Add(auditIngestPreviousKeyWindow)) {
		t.Fatalf("a deadline 3 days out was kept: %v", end)
	}
	writeKeyAndDeadline("not a time")
	var badLogs bytes.Buffer
	bad := &Service{cfg: cfg5, logger: slog.New(slog.NewTextHandler(&badLogs, nil))}
	bad.auditIngestPreviousKeys(rotationNewKey, now)
	if end, _ := bad.nextPreviousAuditIngestKeyEnd(); !end.Equal(now.Add(auditIngestPreviousKeyWindow)) || !strings.Contains(badLogs.String(), "deadline file unreadable") {
		t.Fatalf("an unreadable deadline: window ends %v, log %q", end, badLogs.String())
	}
	writeKeyAndDeadline(strconv.FormatInt(now.Add(-time.Hour).Unix(), 10) + " " + auditIngestKeyTag(rotationOldKey))
	past := &Service{cfg: cfg5}
	if keys := past.auditIngestPreviousKeys(rotationNewKey, now); len(keys) != 0 {
		t.Fatalf("keys past the deadline = %v, want none", keys)
	}
	for _, p := range []string{prev5, until5} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s kept past its deadline: %v", filepath.Base(p), err)
		}
	}
	if err := os.WriteFile(until5, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	(&Service{cfg: cfg5}).auditIngestPreviousKeys(rotationNewKey, now)
	if _, err := os.Stat(until5); !os.IsNotExist(err) {
		t.Fatalf("a deadline file with no key file was kept: %v", err)
	}
	// A deadline that cannot be written: said, and the window is this
	// start's. A deadline that cannot be taken away: said.
	dir6 := t.TempDir()
	until6 := filepath.Join(dir6, auditIngestKeyPreviousUntilFile)
	if err := os.MkdirAll(filepath.Join(until6, "busy"), 0o700); err != nil {
		t.Fatal(err)
	}
	var stuckLogs bytes.Buffer
	cfg6 := config.Config{DBPath: filepath.Join(dir6, "state.db")}
	(&Service{cfg: cfg6, logger: slog.New(slog.NewTextHandler(&stuckLogs, nil))}).auditIngestPreviousKeys(rotationNewKey, now)
	if !strings.Contains(stuckLogs.String(), "deadline file not taken away") {
		t.Fatalf("no line about a deadline left with no key file: %s", stuckLogs.String())
	}
	if err := os.WriteFile(filepath.Join(dir6, auditIngestKeyPreviousFile), []byte(rotationOldKey), 0o600); err != nil {
		t.Fatal(err)
	}
	stuckLogs.Reset()
	unkept := &Service{cfg: cfg6, logger: slog.New(slog.NewTextHandler(&stuckLogs, nil))}
	if keys := unkept.auditIngestPreviousKeys(rotationNewKey, now); len(keys) != 1 {
		t.Fatalf("keys with a deadline that cannot be written = %v, want the file's", keys)
	}
	if end, _ := unkept.nextPreviousAuditIngestKeyEnd(); !end.Equal(now.Add(auditIngestPreviousKeyWindow)) || !strings.Contains(stuckLogs.String(), "deadline not kept") {
		t.Fatalf("a deadline that cannot be written: window ends %v, log %q", end, stuckLogs.String())
	}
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
	// The env key and the file, with different ends: the watcher ends both.
	svc := &Service{cfg: config.Config{DBPath: filepath.Join(dir, "state.db"), AuditIngestTokenPrevious: "env-old"}}
	svc.auditIngestPreviousKeys(rotationNewKey, time.Now().UTC())
	svc.auditIngestMu.Lock()
	for i := range svc.auditIngestPrev.keys {
		svc.auditIngestPrev.keys[i].until = time.Now().UTC().Add(time.Duration(30*(i+1)) * time.Millisecond)
	}
	svc.auditIngestPrev.fileUntil = time.Now().UTC().Add(60 * time.Millisecond)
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
