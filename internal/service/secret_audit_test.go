package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	storepkg "github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

func TestClassifySecretAuditReason(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{nil, secretAuditReasonOK},
		{secrets.ErrNotFound, secretAuditReasonNotFound},
		{fmt.Errorf("%w: ref", secrets.ErrNotFound), secretAuditReasonNotFound},
		{secrets.ErrRecipientDenied, secretAuditReasonRecipientDenied},
		{secrets.ErrVersionMismatch, secretAuditReasonVersionMismatch},
		{secrets.ErrDecryptFailed, secretAuditReasonDecryptFailed},
		{errors.New("decrypt: message authentication failed"), secretAuditReasonDecryptFailed},
		{errors.New("something else"), secretAuditReasonError},
	}
	for _, tc := range cases {
		if got := classifySecretAuditReason(tc.err); got != tc.want {
			t.Fatalf("classifySecretAuditReason(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
}

func TestSandboxIDFromSecretRef(t *testing.T) {
	if got := sandboxIDFromSecretRef("cluster-secret://sandbox/sb-1/i/abc/v1"); got != "sb-1" {
		t.Fatalf("incarnation ref got %q, want sb-1", got)
	}
	if got := sandboxIDFromSecretRef("not-a-ref"); got != "" {
		t.Fatalf("got %q, want empty", got)
	}
}

func TestEmitSecretAuditNilSinkNoPanic(t *testing.T) {
	emitSecretAudit(nil, "sb", "ref", "node-a", "", "", nil)
	var sink SecretAuditSink
	emitSecretAudit(sink, "sb", "ref", "node-a", "", "", secrets.ErrNotFound)
}

func TestSecretAuditStrictBootAndUnavailableSink(t *testing.T) {
	s := &Service{cfg: config.Config{SecretAuditStrictBoot: true}}
	if err := s.ValidateSecretAuditSink(); err == nil {
		t.Fatal("ValidateSecretAuditSink error = nil, want missing DBPath failure")
	}
	before := auditEventsDroppedTotal.Value()
	s.secretAuditSink().Emit(SecretAuditEvent{SandboxID: "sb"})
	if got := auditEventsDroppedTotal.Value() - before; got != 1 {
		t.Fatalf("dropped delta = %d, want 1", got)
	}
	if _, ok := s.secretAudit.(unavailableSecretAuditSink); !ok {
		t.Fatalf("sink type = %T, want unavailable", s.secretAudit)
	}
}

func TestSecretAuditSuccessAndFailureClasses(t *testing.T) {
	ctx := context.Background()
	st, err := storepkg.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	mem := &memSecretAuditSink{}
	cipher := newTestCipher(t)
	s := &Service{
		cipher:         cipher,
		store:          st,
		secretProvider: secrets.NewLocalProvider(cipher, newSecretBlobStore(st)),
		secretAudit:    mem,
		cluster:        cluster.NewNoop("node-a", "", ""),
	}

	const password = "super-secret-password-value"
	req := models.CreateSandboxRequest{
		Image:    "private.example.com/app:latest",
		Registry: &models.RegistryAuth{Server: "private.example.com", Username: "u", Password: password},
	}
	handle, err := s.SealAndDistribute(ctx, "sb-audit", req, []string{"node-a"})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	redacted := RedactClusterSecrets(req)

	// success
	if _, err := s.OpenClusterSecretsForNode(ctx, "sb-audit", redacted, handle, "node-a"); err != nil {
		t.Fatalf("open success: %v", err)
	}
	// recipient denied
	if _, err := s.OpenClusterSecretsForNode(ctx, "sb-audit", redacted, handle, "node-b"); err == nil {
		t.Fatal("expected recipient denied")
	}
	// version mismatch
	badVer := handle
	badVer.Version++
	if _, err := s.OpenClusterSecretsForNode(ctx, "sb-audit", redacted, badVer, "node-a"); err == nil {
		t.Fatal("expected version mismatch")
	}
	// not found
	missing := cluster.PlacementSecrets{Ref: secrets.FormatRef("missing", "inc-missing", secrets.RefVersion), Version: secrets.RefVersion, IncarnationID: "inc-missing", SealGeneration: 1}
	if _, err := s.OpenClusterSecretsForNode(ctx, "missing", redacted, missing, "node-a"); err == nil {
		t.Fatal("expected not found")
	}

	events := mem.Events()
	if len(events) != 4 {
		t.Fatalf("events = %d, want 4: %+v", len(events), events)
	}
	want := []struct {
		result string
		reason string
	}{
		{secretAuditResultSuccess, secretAuditReasonOK},
		{secretAuditResultFailure, secretAuditReasonRecipientDenied},
		{secretAuditResultFailure, secretAuditReasonVersionMismatch},
		{secretAuditResultFailure, secretAuditReasonNotFound},
	}
	for i, w := range want {
		if events[i].Result != w.result || events[i].Reason != w.reason {
			t.Fatalf("event[%d] = {%s,%s}, want {%s,%s}", i, events[i].Result, events[i].Reason, w.result, w.reason)
		}
		if events[i].SandboxID == "" || events[i].Ref == "" || events[i].Actor == "" {
			t.Fatalf("event[%d] missing fields: %+v", i, events[i])
		}
		raw, err := json.Marshal(events[i])
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if bytes.Contains(raw, []byte(password)) {
			t.Fatalf("event[%d] leaked plaintext password: %s", i, raw)
		}
		if bytes.Contains(raw, []byte("not allowed")) || bytes.Contains(raw, []byte("version mismatch:")) {
			t.Fatalf("event[%d] leaked wrapped error string: %s", i, raw)
		}
	}
}

func TestSecretAuditDecryptFailedClass(t *testing.T) {
	mem := &memSecretAuditSink{}
	s := &Service{
		cipher:      newTestCipher(t),
		secretAudit: mem,
		cluster:     cluster.NewNoop("node-a", "", ""),
	}
	_, err := s.UnsealRegistry(context.Background(), "sb-reg", []byte("not-valid-ciphertext"))
	if err == nil {
		t.Fatal("expected decrypt failure")
	}
	if !errors.Is(err, secrets.ErrDecryptFailed) {
		t.Fatalf("err = %v, want ErrDecryptFailed", err)
	}
	events := mem.Events()
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1", len(events))
	}
	if events[0].Result != secretAuditResultFailure || events[0].Reason != secretAuditReasonDecryptFailed {
		t.Fatalf("event = %+v", events[0])
	}
	if events[0].Ref != "registry:sb-reg" {
		t.Fatalf("ref = %q", events[0].Ref)
	}
}

func TestSecretAuditLoadMounts(t *testing.T) {
	ctx := context.Background()
	st, err := storepkg.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	mem := &memSecretAuditSink{}
	s := &Service{
		cipher:      newTestCipher(t),
		store:       st,
		secretAudit: mem,
		cluster:     cluster.NewNoop("node-a", "", ""),
	}
	const secret = "mount-password-should-not-appear"
	sealed, err := s.sealMounts([]models.MountSpec{{
		Type:        models.MountTypeS3,
		Target:      "/data",
		Source:      "bucket",
		Credentials: map[string]string{"password": secret},
	}})
	if err != nil {
		t.Fatalf("sealMounts: %v", err)
	}
	now := time.Now().UTC()
	if err := st.Create(ctx, &models.Sandbox{
		ID: "sb-mnt", Image: "alpine", Status: models.SandboxStatusStarted,
		CPU: 1, MemoryMB: 512, Runtime: models.RuntimeDocker,
		CreatedAt: now, UpdatedAt: now, LastActiveAt: now,
	}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := st.PutMounts(ctx, "sb-mnt", sealed); err != nil {
		t.Fatalf("PutMounts: %v", err)
	}
	got, err := s.loadMounts(ctx, "sb-mnt")
	if err != nil {
		t.Fatalf("loadMounts: %v", err)
	}
	if len(got) != 1 || got[0].Credentials["password"] != secret {
		t.Fatalf("mounts = %+v", got)
	}
	events := mem.Events()
	if len(events) != 1 || events[0].Result != secretAuditResultSuccess {
		t.Fatalf("events = %+v", events)
	}
	if events[0].Ref != "mounts:sb-mnt" {
		t.Fatalf("ref = %q", events[0].Ref)
	}
	raw, _ := json.Marshal(events[0])
	if bytes.Contains(raw, []byte(secret)) {
		t.Fatalf("leaked mount secret: %s", raw)
	}
}

func TestFileAuditSinkOverflowDropsWithGapMarker(t *testing.T) {
	dir := t.TempDir()
	sink, err := newFileAuditSink(dir, 1)
	if err != nil {
		t.Fatalf("newFileAuditSink: %v", err)
	}
	block := make(chan struct{})
	started := make(chan struct{})
	var startOnce sync.Once
	sink.writeHook = func() {
		startOnce.Do(func() { close(started) })
		<-block
	}

	droppedBefore := auditEventsDroppedTotal.Value()
	sink.Emit(SecretAuditEvent{Result: secretAuditResultSuccess, Reason: secretAuditReasonOK, Ref: "a"})
	<-started // writer blocked inside writeHook with channel empty

	sink.Emit(SecretAuditEvent{Result: secretAuditResultSuccess, Reason: secretAuditReasonOK, Ref: "b"}) // fills buffer
	sink.Emit(SecretAuditEvent{Result: secretAuditResultSuccess, Reason: secretAuditReasonOK, Ref: "c"}) // drop
	if got := auditEventsDroppedTotal.Value() - droppedBefore; got != 1 {
		t.Fatalf("dropped delta = %d, want 1", got)
	}

	close(block)
	sink.Sync()
	sink.Close()

	raw, err := os.ReadFile(filepath.Join(dir, secretAuditFileName))
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	lines := nonEmptyLines(string(raw))
	var sawGap bool
	for _, line := range lines {
		var ev SecretAuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("unmarshal %q: %v", line, err)
		}
		if ev.Result == secretAuditResultGap && ev.Reason == secretAuditReasonOverflow {
			sawGap = true
			if ev.Dropped < 1 {
				t.Fatalf("gap marker Dropped = %d, want >= 1", ev.Dropped)
			}
		}
	}
	if !sawGap {
		t.Fatalf("expected gap marker in stream, got:\n%s", raw)
	}
}

func TestFileAuditSinkEmitAsyncWhenWriterBlocked(t *testing.T) {
	dir := t.TempDir()
	sink, err := newFileAuditSink(dir, 8)
	if err != nil {
		t.Fatalf("newFileAuditSink: %v", err)
	}
	t.Cleanup(sink.Close)

	block := make(chan struct{})
	started := make(chan struct{})
	var startOnce sync.Once
	sink.writeHook = func() {
		startOnce.Do(func() { close(started) })
		<-block
	}

	sink.Emit(SecretAuditEvent{Result: secretAuditResultSuccess, Ref: "first"})
	<-started

	done := make(chan struct{})
	go func() {
		sink.Emit(SecretAuditEvent{Result: secretAuditResultSuccess, Ref: "second"})
		close(done)
	}()
	select {
	case <-done:
		// ok — Emit returned without waiting on the blocked writer
	case <-time.After(500 * time.Millisecond):
		close(block)
		t.Fatal("Emit blocked while writer was stalled")
	}
	close(block)
	sink.Sync()
}

func TestFileAuditSinkStartupIgnoresStaleTipAndContinuesVerifiedChain(t *testing.T) {
	dir := t.TempDir()
	sink, err := newFileAuditSink(dir, 4)
	if err != nil {
		t.Fatalf("newFileAuditSink: %v", err)
	}
	if err := sink.writeEvent(SecretAuditEvent{Result: secretAuditResultSuccess, Ref: "first"}); err != nil {
		t.Fatalf("write first: %v", err)
	}
	sink.Close()

	// Simulate a crash after the JSONL fsync but before the sidecar tip update.
	if err := os.WriteFile(filepath.Join(dir, "secrets.tip"), []byte("0\n\n"), 0o600); err != nil {
		t.Fatalf("write stale tip: %v", err)
	}
	reopened, err := newFileAuditSink(dir, 4)
	if err != nil {
		t.Fatalf("reopen with stale tip: %v", err)
	}
	if err := reopened.writeEvent(SecretAuditEvent{Result: secretAuditResultSuccess, Ref: "second"}); err != nil {
		t.Fatalf("write second: %v", err)
	}
	reopened.Close()
	if _, _, err := RecomputeChainHead(filepath.Join(dir, secretAuditFileName)); err != nil {
		t.Fatalf("chain forked after stale sidecar: %v", err)
	}
}

func TestFileAuditSinkStartupFailsClosedOnCorruptChain(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, secretAuditFileName)
	if err := os.WriteFile(path, []byte("{not-json}\n"), 0o600); err != nil {
		t.Fatalf("write corrupt chain: %v", err)
	}
	if sink, err := newFileAuditSink(dir, 4); err == nil {
		sink.Close()
		t.Fatal("newFileAuditSink accepted corrupt audit evidence")
	}
}

func TestFileAuditSinkEnterpriseSpillDrainAndMalformedGap(t *testing.T) {
	dir := t.TempDir()
	sink, err := newFileAuditSinkOpts(dir, 1, true)
	if err != nil {
		t.Fatalf("newFileAuditSinkOpts: %v", err)
	}
	t.Cleanup(sink.Close)

	block := make(chan struct{})
	started := make(chan struct{})
	var startOnce sync.Once
	sink.writeHook = func() {
		startOnce.Do(func() { close(started) })
		<-block
	}

	sink.Emit(SecretAuditEvent{Result: secretAuditResultSuccess, Reason: secretAuditReasonOK, Ref: "a"})
	<-started
	sink.Emit(SecretAuditEvent{Result: secretAuditResultSuccess, Reason: secretAuditReasonOK, Ref: "b"}) // fills buffer
	sink.Emit(SecretAuditEvent{Result: secretAuditResultSuccess, Reason: secretAuditReasonOK, Ref: "c"}) // spill
	// Inject a malformed spill line ahead of a valid one while writer is blocked.
	if err := os.WriteFile(sink.spillPath, append([]byte("{not-json}\n"), mustRead(t, sink.spillPath)...), 0o600); err != nil {
		t.Fatalf("inject malformed: %v", err)
	}
	close(block)
	sink.Sync()

	raw, err := os.ReadFile(sink.path)
	if err != nil {
		t.Fatal(err)
	}
	var sawGap, sawC bool
	for _, line := range nonEmptyLines(string(raw)) {
		var ev SecretAuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if ev.Kind == secretAuditKindGap {
			sawGap = true
		}
		if ev.Ref == "c" {
			sawC = true
		}
	}
	if !sawGap || !sawC {
		t.Fatalf("expected gap+spilled event in jsonl, got:\n%s", raw)
	}
	if _, err := os.Stat(sink.spillPath); !os.IsNotExist(err) {
		if b, _ := os.ReadFile(sink.spillPath); len(strings.TrimSpace(string(b))) != 0 {
			t.Fatalf("spill should be drained, got %q", b)
		}
	}
	if _, _, err := RecomputeChainHead(sink.path); err != nil {
		t.Fatalf("chain after spill drain: %v", err)
	}
}

func TestFileAuditSinkFailedGapFlushKeepsPendingCount(t *testing.T) {
	sink, err := newFileAuditSink(t.TempDir(), 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sink.Close)
	sink.pendingGap.Store(3)
	persistGapCount(sink.gapPath, 3)
	sink.chainMu.Lock()
	sink.writePoison = errors.New("injected ambiguous append")
	sink.chainMu.Unlock()
	_ = sink.Sync()
	if got := sink.pendingGap.Load(); got != 3 {
		t.Fatalf("pending gap = %d, want 3 after failed marker write", got)
	}
	if got := loadGapCount(sink.gapPath); got != 3 {
		t.Fatalf("durable gap count = %d, want 3", got)
	}
}

func TestFileAuditSinkRetentionCheckpointDoesNotBlockNextPrune(t *testing.T) {
	sink, err := newFileAuditSink(t.TempDir(), 8)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sink.Close)
	now := time.Now().UTC()
	for _, ev := range []SecretAuditEvent{
		{Time: now.Add(-72 * time.Hour), EventID: "old", SandboxID: "sb", Result: secretAuditResultSuccess},
		{Time: now.Add(-36 * time.Hour), EventID: "middle", SandboxID: "sb", Result: secretAuditResultSuccess},
		{Time: now, EventID: "fresh", SandboxID: "sb", Result: secretAuditResultSuccess},
	} {
		if err := sink.EmitDurable(ev); err != nil {
			t.Fatal(err)
		}
	}
	if err := sink.Prune(now.Add(-48 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := sink.Prune(now.Add(-24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(sink.path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(`"event_id":"old"`)) || bytes.Contains(raw, []byte(`"event_id":"middle"`)) {
		t.Fatalf("successive retention left expired prefix behind: %s", raw)
	}
	if !bytes.Contains(raw, []byte(`"event_id":"fresh"`)) {
		t.Fatalf("successive retention removed fresh event: %s", raw)
	}
	if _, _, err := RecomputeChainHead(sink.path); err != nil {
		t.Fatalf("chain after successive retention: %v", err)
	}
}

func TestFileAuditSinkPruneCarriesWitnessedDroppedAncestor(t *testing.T) {
	sink, err := newFileAuditSink(t.TempDir(), 8)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sink.Close)
	now := time.Now().UTC()
	for _, ev := range []SecretAuditEvent{
		{Time: now.Add(-72 * time.Hour), EventID: "old-witnessed", SandboxID: "sb", Result: secretAuditResultSuccess},
		{Time: now.Add(-60 * time.Hour), EventID: "old-later", SandboxID: "sb", Result: secretAuditResultSuccess},
		{Time: now, EventID: "fresh", SandboxID: "sb", Result: secretAuditResultSuccess},
	} {
		if err := sink.EmitDurable(ev); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(sink.path)
	if err != nil {
		t.Fatal(err)
	}
	var witnessed SecretAuditEvent
	if err := json.Unmarshal([]byte(nonEmptyLines(string(raw))[0]), &witnessed); err != nil {
		t.Fatal(err)
	}
	if err := persistWitnessReceipt("", sink.witnessTipPath, witnessReceiptRecord{HeadHex: witnessed.EventHash}); err != nil {
		t.Fatal(err)
	}
	if err := sink.Prune(now.Add(-48 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(sink.path)
	if err != nil {
		t.Fatal(err)
	}
	var checkpoint SecretAuditEvent
	if err := json.Unmarshal([]byte(nonEmptyLines(string(raw))[0]), &checkpoint); err != nil {
		t.Fatal(err)
	}
	if checkpoint.Kind != secretAuditKindRetentionCheckpoint || checkpoint.WitnessedThrough != witnessed.EventHash {
		t.Fatalf("checkpoint = %+v, want witnessed ancestor %q", checkpoint, witnessed.EventHash)
	}
}

func TestFileAuditSinkPruneWitnessTriggerIsChangedOnlyAndNonBlocking(t *testing.T) {
	sink, err := newFileAuditSink(t.TempDir(), 8)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sink.Close)
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	sink.afterPrune = func() {
		started <- struct{}{}
		<-release
	}
	now := time.Now().UTC()
	if err := sink.EmitDurable(SecretAuditEvent{Time: now, EventID: "fresh", Result: secretAuditResultSuccess}); err != nil {
		t.Fatal(err)
	}
	if err := sink.Prune(now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
		t.Fatal("witness triggered when retention changed no evidence")
	default:
	}
	// Use a new sink whose first row is expired to exercise a real rotation.
	other, err := newFileAuditSink(t.TempDir(), 8)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(other.Close)
	other.afterPrune = sink.afterPrune
	if err := other.EmitDurable(SecretAuditEvent{Time: now.Add(-2 * time.Hour), EventID: "old", Result: secretAuditResultSuccess}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- other.Prune(now.Add(-time.Hour)) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		close(release)
		t.Fatal("retention blocked on external witness callback")
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("retention did not trigger witness after rotation")
	}
	close(release)
}

func TestFileAuditSinkEmitDurablePersistsBeforeReturn(t *testing.T) {
	sink, err := newFileAuditSink(t.TempDir(), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sink.Close)
	if err := sink.EmitDurable(SecretAuditEvent{EventID: "durable-1", SandboxID: "sb", Result: secretAuditResultSuccess}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(sink.path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte("durable-1")) {
		t.Fatalf("durable event absent after return: %s", raw)
	}
}

func TestSecretAuditChainVerifierRejectsLegacyAndBrokenLinks(t *testing.T) {
	var nilVerifier *secretAuditChainVerifier
	if err := nilVerifier.Add(SecretAuditEvent{}); err == nil {
		t.Fatal("nil verifier accepted an event")
	}
	v := newSecretAuditChainVerifier()
	if err := v.Add(SecretAuditEvent{EventID: "legacy"}); err == nil || !strings.Contains(err.Error(), "prev_hash") {
		t.Fatalf("missing hash fields error = %v", err)
	}
	first := SecretAuditEvent{EventID: "first", Result: secretAuditResultSuccess}
	auditlog.LinkEvent(auditlog.GenesisPrevHash, &first)
	if err := v.Add(first); err != nil {
		t.Fatalf("first event: %v", err)
	}
	broken := SecretAuditEvent{EventID: "broken", Result: secretAuditResultSuccess}
	auditlog.LinkEvent(strings.Repeat("a", 64), &broken)
	if err := v.Add(broken); err == nil || !strings.Contains(err.Error(), "prev_hash mismatch") {
		t.Fatalf("broken link error = %v", err)
	}

	checkpoint := SecretAuditEvent{EventID: "checkpoint", Kind: secretAuditKindRetentionCheckpoint, Result: secretAuditResultSuccess}
	auditlog.LinkEvent(strings.Repeat("b", 64), &checkpoint)
	if err := v.Add(checkpoint); err == nil || !strings.Contains(err.Error(), "first event") {
		t.Fatalf("mid-stream retention checkpoint error = %v", err)
	}

	retentionVerifier := newSecretAuditChainVerifier()
	if err := retentionVerifier.Add(checkpoint); err != nil {
		t.Fatalf("leading retention checkpoint: %v", err)
	}
	retained := SecretAuditEvent{EventID: "retained", Result: secretAuditResultSuccess}
	auditlog.LinkEvent(strings.Repeat("c", 64), &retained)
	if err := retentionVerifier.Add(retained); err != nil {
		t.Fatalf("first retained event may bridge deleted prefix: %v", err)
	}
	next := SecretAuditEvent{EventID: "next", Result: secretAuditResultSuccess}
	auditlog.LinkEvent(retained.EventHash, &next)
	if err := retentionVerifier.Add(next); err != nil {
		t.Fatalf("post-retention chain: %v", err)
	}
}

func TestRecomputeChainRejectsStructurallyLegacyJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), secretAuditFileName)
	raw, err := json.Marshal(SecretAuditEvent{EventID: "legacy", Result: secretAuditResultSuccess})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := RecomputeChainHead(path); err == nil || !strings.Contains(err.Error(), "prev_hash") {
		t.Fatalf("legacy audit file error = %v", err)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return b
}

func nonEmptyLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if strings.TrimSpace(line) != "" {
			out = append(out, line)
		}
	}
	return out
}

// A durable write that fails tells whether its rename landed (#2299):
// before the rename the file is as it was and no temp file is left; after
// it, the file holds the new bytes and the error wraps
// errRenamedNotSynced and its cause.
func TestWriteFileAtomicDurableTellsTheRenameApart(t *testing.T) {
	cause := errors.New("the folder's fsync failed")
	fileCause := errors.New("the temp file's fsync failed")
	for _, tc := range []struct {
		name string
		// setup makes the folder and returns the file's path in it, and
		// what undoes it before the checks.
		setup    func(t *testing.T) (string, func())
		syncFile func(*os.File) error
		syncDir  func(*os.File) error
		renamed  bool // the file holds the new bytes
		err      error
		// keepsOld: the file still holds oldFile's bytes. slowFsync: the
		// planted slow fsync is in aerolvm_audit_fsync_seconds_bucket,
		// failed or not.
		keepsOld, slowFsync bool
	}{
		{name: "written", setup: oldFile, renamed: true},
		{name: "the folder's fsync fails", setup: oldFile, syncDir: func(*os.File) error { return cause }, renamed: true, err: cause},
		// A failed fsync of the temp file never renames a half-written
		// file into place (#2610). The fsync is slow too, so its failure
		// is seen in the histogram's slow buckets.
		{name: "the temp file's fsync fails", setup: oldFile, syncFile: func(*os.File) error {
			time.Sleep(plantedFsync)
			return fileCause
		}, err: fileCause, keepsOld: true, slowFsync: true},
		{name: "the folder cannot be opened after the rename", setup: func(t *testing.T) (string, func()) {
			if os.Geteuid() == 0 {
				t.Skip("root opens a folder it may not read")
			}
			path, _ := oldFile(t)
			dir := filepath.Dir(path)
			// Write and search, no read: the temp file and the rename
			// work, the open of the folder for its fsync does not.
			if err := os.Chmod(dir, 0o300); err != nil {
				t.Fatal(err)
			}
			undo := func() { _ = os.Chmod(dir, 0o700) }
			t.Cleanup(undo)
			return path, undo
		}, renamed: true, err: os.ErrPermission},
		{name: "the temp file cannot be made", setup: func(t *testing.T) (string, func()) {
			return filepath.Join(t.TempDir(), "gone", "floor.json"), func() {}
		}, err: os.ErrNotExist},
		{name: "the rename fails", setup: func(t *testing.T) (string, func()) {
			// A folder that is not empty at the path: no rename over it.
			path := filepath.Join(t.TempDir(), "floor.json")
			if err := os.MkdirAll(filepath.Join(path, "in"), 0o700); err != nil {
				t.Fatal(err)
			}
			return path, func() {}
		}, syncDir: func(*os.File) error { return cause }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, undo := tc.setup(t)
			slow := auditSlowCount(auditFsyncSeconds)
			err := writeFileAtomicDurableSync(path, []byte("new\n"), 0o600, tc.syncFile, tc.syncDir)
			undo()
			if tc.err != nil && !errors.Is(err, tc.err) {
				t.Fatalf("err = %v does not wrap %v", err, tc.err)
			}
			if tc.err == nil && !tc.renamed {
				tc.err = errors.New("any")
			}
			switch {
			case tc.err == nil && err != nil:
				t.Fatalf("err = %v", err)
			case tc.err != nil && err == nil:
				t.Fatal("no error")
			case errors.Is(err, errRenamedNotSynced) != (tc.renamed && tc.err != nil):
				t.Fatalf("err = %v: after the rename %v, want %v", err, errors.Is(err, errRenamedNotSynced), tc.renamed && tc.err != nil)
			}
			raw, _ := os.ReadFile(path)
			if got := string(raw) == "new\n"; got != tc.renamed {
				t.Fatalf("the file holds %q", raw)
			}
			if tc.keepsOld && string(raw) != "old\n" {
				t.Fatalf("the file holds %q, want its old bytes", raw)
			}
			if ents, _ := os.ReadDir(filepath.Dir(path)); len(ents) > 1 {
				t.Fatalf("left in the folder: %v", ents)
			}
			if tc.slowFsync && auditSlowCount(auditFsyncSeconds) == slow {
				t.Fatalf("the failed %v fsync is not in aerolvm_audit_fsync_seconds_bucket", plantedFsync)
			}
		})
	}
	if err := writeFileAtomicDurable(filepath.Join(t.TempDir(), "plain"), []byte("x"), 0o600); err != nil {
		t.Fatalf("the plain write: %v", err)
	}
}

// oldFile is a file holding "old\n" in a folder of its own.
func oldFile(t *testing.T) (string, func()) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "floor.json")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, func() {}
}
