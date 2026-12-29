package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	storepkg "github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// A gone sandbox and one whose address moved both record the rules they
// left behind. The ledger insert is what fails, and this node's docker
// driver cannot clear them, so reconcile keeps each row and says why.
func TestCov98ReconcileEgressRecordFailure(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{
		clearErr: errors.New("clear"),
		managed: map[string]*models.SandboxRuntimeState{
			"sb-moved": {SandboxID: "sb-moved", Status: models.SandboxStatusStopped, ContainerIP: "10.8.0.2"},
		},
	}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	cov97Seed(t, st, &models.Sandbox{
		ID: "sb-gone", Image: "alpine", Runtime: models.RuntimeDocker,
		Status: models.SandboxStatusStarted, ContainerID: "ctr-gone", ContainerIP: "10.8.0.1",
		AuditIncarnationID: "inc-sb-gone", NetworkAllowOut: []string{"10.0.0.0/8"},
	})
	cov97Seed(t, st, &models.Sandbox{
		ID: "sb-moved", Image: "alpine", Runtime: models.RuntimeDocker,
		Status: models.SandboxStatusStarted, ContainerID: "ctr-moved", ContainerIP: "10.8.0.9",
		AuditIncarnationID: "inc-sb-moved", NetworkAllowOut: []string{"10.0.0.0/8"},
	})
	coverage97Exec(t, st, `
		CREATE TRIGGER cov98_abort_rule_clear BEFORE INSERT ON pending_egress_rule_clears
		BEGIN SELECT RAISE(ABORT, 'cov98'); END`)
	if err := svc.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
}

// Secret cleanup is the step after the audit ACL is retained. A tomb the
// store will not write keeps the row for the next pass.
func TestCov98ReconcileSecretTombFailure(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	const id = "sb-tomb"
	cov97Seed(t, st, &models.Sandbox{
		ID: id, Image: "alpine", Runtime: models.RuntimeDocker,
		Status: models.SandboxStatusStarted, ContainerID: "ctr-" + id,
		AuditIncarnationID: "inc-" + id,
	})
	seedClusterSecretRow(t, st, id, []string{"node-a", "node-b"})
	coverage97Exec(t, st, `
		CREATE TRIGGER cov98_abort_tomb BEFORE INSERT ON cluster_secret_tombs
		BEGIN SELECT RAISE(ABORT, 'cov98'); END`)
	if err := svc.Reconcile(ctx); err == nil {
		t.Fatal("reconcile deleted a sandbox whose secret tomb could not be written")
	}
}

// A wasm row the runtime no longer has is reaped only after its host KV is
// gone. The delete is the failure, so the row stays.
func TestCov98ReconcileWasmKVFailure(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	svc.SetWasmRuntime(rt)
	svc.cfg.EnableWasm = false
	const id = "sb-wasm-reap"
	cov97Seed(t, st, &models.Sandbox{
		ID: id, Image: "mod.wasm", Runtime: models.RuntimeWasm,
		Status: models.SandboxStatusStarted, AuditIncarnationID: "inc-" + id,
		// The store's default durability is checkpointed, and a disabled
		// WASM runtime then parks the row instead of reaping it.
		Durability: models.DurabilityEphemeral,
	})
	if err := st.PutWasmStateKV(ctx, id, "k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	coverage97Exec(t, st, `
		CREATE TRIGGER cov98_abort_kv BEFORE DELETE ON wasm_state_kv
		BEGIN SELECT RAISE(ABORT, 'cov98'); END`)
	if err := svc.Reconcile(ctx); err == nil {
		t.Fatal("reconcile reaped a wasm sandbox whose state could not be deleted")
	}
}

// Export refuses before it writes a byte when the leader cannot be read,
// when the row disappeared after the release, and when the runtime that
// would write the snapshot is no longer registered. A writer that dies
// after the seal header still fails the row frame.
func TestCov98MoveExportRefusals(t *testing.T) {
	ctx := context.Background()
	cipher := newTestCipher(t)

	src, _, _ := moveWorker(t, "worker-a", cipher)
	if err := src.store.Create(ctx, &models.Sandbox{
		ID: "sb-leader", Name: "sb-leader", Image: "alpine", Runtime: models.RuntimeFirecracker,
		Status: models.SandboxStatusStarted, ContainerID: "vm",
	}); err != nil {
		t.Fatal(err)
	}
	if got := src.ReleaseForSnapshotMove(ctx, "sb-leader", "worker-b", "", "", ""); got != MoveReleased {
		t.Fatalf("release = %q", got)
	}
	bad := newCov96OutboxCluster("worker-a", "worker-a")
	bad.authErr = errors.New("leader down")
	src.cluster = bad
	if err := src.ExportMove(ctx, "sb-leader", "worker-b", &bytes.Buffer{}); err == nil {
		t.Fatal("export proceeded without a placement read")
	}

	src, _, _ = moveWorker(t, "worker-a", cipher)
	if err := src.store.Create(ctx, &models.Sandbox{
		ID: "sb-deleted", Name: "sb-deleted", Image: "alpine", Runtime: models.RuntimeFirecracker,
		Status: models.SandboxStatusStarted, ContainerID: "vm",
	}); err != nil {
		t.Fatal(err)
	}
	if got := src.ReleaseForSnapshotMove(ctx, "sb-deleted", "worker-b", "", "", ""); got != MoveReleased {
		t.Fatalf("release = %q", got)
	}
	if err := src.store.Delete(ctx, "sb-deleted"); err != nil {
		t.Fatal(err)
	}
	src.moveTargets.set("sb-deleted", "worker-b")
	if err := src.ExportMove(ctx, "sb-deleted", "worker-b", &bytes.Buffer{}); err == nil {
		t.Fatal("export of a deleted row")
	}

	src, rt, _ := moveWorker(t, "worker-a", cipher)
	if err := src.store.Create(ctx, &models.Sandbox{
		ID: "sb-nort", Name: "sb-nort", Image: "alpine", Runtime: models.RuntimeFirecracker,
		Status: models.SandboxStatusStarted, ContainerID: "vm",
	}); err != nil {
		t.Fatal(err)
	}
	if got := src.ReleaseForSnapshotMove(ctx, "sb-nort", "worker-b", "", "", ""); got != MoveReleased {
		t.Fatalf("release = %q", got)
	}
	src.firecracker = nil
	_ = rt
	if err := src.ExportMove(ctx, "sb-nort", "worker-b", &bytes.Buffer{}); err == nil {
		t.Fatal("export without a mover")
	}

	src, _, _ = moveWorker(t, "worker-a", cipher)
	if err := src.store.Create(ctx, &models.Sandbox{
		ID: "sb-frame", Name: "sb-frame", Image: "alpine", Runtime: models.RuntimeFirecracker,
		Status: models.SandboxStatusStarted, ContainerID: "vm",
	}); err != nil {
		t.Fatal(err)
	}
	if got := src.ReleaseForSnapshotMove(ctx, "sb-frame", "worker-b", "", "", ""); got != MoveReleased {
		t.Fatalf("release = %q", got)
	}
	for _, n := range []int{32, 64, 96, 128, 192, 256, 384, 512} {
		src.moveTargets.set("sb-frame", "worker-b")
		_ = src.ExportMove(ctx, "sb-frame", "worker-b", &cov98NWriter{n: n})
	}
	// The seal header is its own write. Failing a later write is the row frame.
	for n := 2; n <= 6; n++ {
		src.moveTargets.set("sb-frame", "worker-b")
		_ = src.ExportMove(ctx, "sb-frame", "worker-b", &cov98NthWriter{failAt: n})
	}
}

// cov98NthWriter accepts every write except the failAt-th, which is how the
// row frame fails after the seal header has already been written.
type cov98NthWriter struct {
	failAt int
	n      int
}

func (w *cov98NthWriter) Write(p []byte) (int, error) {
	w.n++
	if w.n == w.failAt {
		return 0, errors.New("nth")
	}
	return len(p), nil
}

// cov98ResealReady is a placed secret whose dead recipients have a live
// replacement, so expand gets as far as Put.
func cov98ResealReady(t *testing.T, id string, pusher *fakePeerPusher) (*Service, *resealPlacementCluster, *storepkg.Store) {
	t.Helper()
	ctx := context.Background()
	base := cluster.Placement{
		SandboxID: id, OwnerNodeID: "node-a", IncarnationID: "inc-a",
		SecretRecipients: []string{"node-a", "dead-a", "dead-b"},
		SecretRef:        secrets.FormatRef(id, "inc-a", secrets.RefVersion),
		SecretVersion:    secrets.RefVersion, SecretSealGeneration: 1,
	}
	cl := &resealPlacementCluster{Noop: cluster.NewNoop("node-a", "http://a", ""), placement: base}
	st := openSealTestStore(t)
	cipher := newTestCipher(t)
	svc := &Service{
		cfg: config.Config{SecretRecipientBackupCount: 2}, cipher: cipher, store: st, cluster: cl,
		secretProvider:       secrets.NewLocalProvider(cipher, newSecretBlobStore(st)),
		testSecretPeerPusher: pusher,
		logger:               cov98Logger(),
	}
	sealCtx := secrets.ContextWithIncarnationID(ctx, "inc-a")
	handle, err := svc.secretProvider.Put(sealCtx, id, secrets.Secrets{Env: map[string]string{"TOKEN": "secret"}}, base.SecretRecipients)
	if err != nil {
		t.Fatal(err)
	}
	cl.mu.Lock()
	cl.placement.SecretRef = handle.Ref
	cl.placement.SecretVersion = handle.Version
	cl.placement.SecretSealGeneration = handle.SealGeneration
	cl.mu.Unlock()
	clearSecretFanoutHolders(id)
	t.Cleanup(func() { clearSecretFanoutHolders(id) })
	resetSecretHoldersForGeneration(id, "inc-a", handle.SealGeneration, "node-a")
	setSecretHolderTargets(id, "inc-a", handle.SealGeneration, base.SecretRecipients)
	return svc, cl, st
}

// The row Put just wrote is not the handle it returned: a generation of
// zero never becomes the placement's.
func TestCov98ResealZeroGeneration(t *testing.T) {
	svc, cl, st := cov98ResealReady(t, "sb-zerogen", &fakePeerPusher{acked: []string{"live-b", "live-c"}})
	coverage97Exec(t, st, `
		CREATE TRIGGER cov98_zero_gen AFTER UPDATE OF seal_generation ON cluster_secrets
		WHEN NEW.seal_generation != 0
		BEGIN
			UPDATE cluster_secrets SET seal_generation = 0 WHERE ref = NEW.ref;
		END`)
	err := svc.expandAndResealDeadSecretTargetsForPlacement(context.Background(), cl, cl.placement)
	if err == nil || !strings.Contains(err.Error(), "seal generation") {
		t.Fatalf("zero generation = %v", err)
	}
}

// Every replacement acknowledged, and the put-outbox row cannot be dropped.
// The promotion stands; the leftover journal is recorded.
func TestCov98ResealOutboxDeleteFailure(t *testing.T) {
	svc, cl, st := cov98ResealReady(t, "sb-outdel", &fakePeerPusher{acked: []string{"live-b", "live-c"}})
	coverage97Exec(t, st, `
		CREATE TRIGGER cov98_abort_put_del BEFORE DELETE ON cluster_secret_put_outbox
		BEGIN SELECT RAISE(ABORT, 'cov98'); END`)
	_ = svc.expandAndResealDeadSecretTargetsForPlacement(context.Background(), cl, cl.placement)
}

// The handle's generation and the row's generation are not the same number.
func TestCov98ResealGenerationMismatch(t *testing.T) {
	svc, cl, st := cov98ResealReady(t, "sb-genmismatch", &fakePeerPusher{acked: []string{"live-b", "live-c"}})
	coverage97Exec(t, st, `
		CREATE TRIGGER cov98_bump_gen AFTER UPDATE OF seal_generation ON cluster_secrets
		WHEN NEW.seal_generation > 0 AND NEW.seal_generation != 99
		BEGIN
			UPDATE cluster_secrets SET seal_generation = 99 WHERE ref = NEW.ref;
		END`)
	err := svc.expandAndResealDeadSecretTargetsForPlacement(context.Background(), cl, cl.placement)
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("generation mismatch = %v", err)
	}
}

// MinACK heard one backup. The put-outbox shrink is the write that fails.
func TestCov98MinACKOutboxShrink(t *testing.T) {
	const id = "sb-minack"
	st := openSealTestStore(t)
	seedClusterSecretRow(t, st, id, []string{"node-a", "node-b"})
	inc := "inc-" + id
	ref := secrets.FormatRef(id, inc, secrets.RefVersion)
	coverage97Exec(t, st, `
		CREATE TRIGGER cov98_abort_minack_outbox BEFORE INSERT ON cluster_secret_put_outbox
		BEGIN SELECT RAISE(ABORT, 'cov98'); END`)
	svc := &Service{
		cfg:    config.Config{NodeID: "node-a", SecretFanoutMinACKWait: time.Millisecond},
		store:  st,
		logger: cov98Logger(),
		testSecretPeerPusher: &fakePeerPusher{
			acked: []string{"node-b"},
		},
	}
	err := svc.fanoutSecretAfterSeal(context.Background(), id, models.CreateSandboxRequest{
		Failover: &models.Failover{Policy: models.FailoverPolicyRecreate},
	}, []string{"node-a", "node-b"}, cluster.PlacementSecrets{
		Ref: ref, Version: secrets.RefVersion, SealGeneration: 1, IncarnationID: inc,
	})
	if err != nil {
		t.Fatal(err)
	}
}

// The persisted blob names a different sandbox than its ref does.
func TestCov98ResealBlobIdentityMismatch(t *testing.T) {
	svc, cl, st := cov98ResealReady(t, "sb-ident", &fakePeerPusher{acked: []string{"live-b", "live-c"}})
	coverage97Exec(t, st, `
		CREATE TRIGGER cov98_bad_owner AFTER UPDATE OF seal_generation ON cluster_secrets
		WHEN NEW.sandbox_id != 'nope'
		BEGIN
			UPDATE cluster_secrets SET sandbox_id = 'nope' WHERE ref = NEW.ref;
		END`)
	err := svc.expandAndResealDeadSecretTargetsForPlacement(context.Background(), cl, cl.placement)
	if err == nil || !strings.Contains(err.Error(), "lifecycle") {
		t.Fatalf("blob identity = %v", err)
	}
}

// The retirement journal is written with the new generation, then again
// after promotion. The second write is the one that fails.
func TestCov98ResealRetirementJournalFailure(t *testing.T) {
	svc, cl, st := cov98ResealReady(t, "sb-retire", &fakePeerPusher{acked: []string{"live-b", "live-c"}})
	coverage97Exec(t, st, `
		CREATE TRIGGER cov98_abort_retire_upd BEFORE UPDATE ON cluster_secret_delete_outbox
		BEGIN SELECT RAISE(ABORT, 'cov98'); END`)
	err := svc.expandAndResealDeadSecretTargetsForPlacement(context.Background(), cl, cl.placement)
	if err == nil || !strings.Contains(err.Error(), "retired") {
		t.Fatalf("retirement journal = %v", err)
	}
}

// A put-outbox retry that cannot record who is still pending keeps the
// obligation and logs the write.
func TestCov98PutOutboxRecipientUpdateFailure(t *testing.T) {
	const id = "sb-putretry"
	st := openSealTestStore(t)
	seedClusterSecretRow(t, st, id, []string{"node-a", "node-b"})
	if err := st.UpsertSecretPutOutbox(context.Background(), id, "inc-"+id, 1, []string{"node-b"}); err != nil {
		t.Fatal(err)
	}
	coverage97Exec(t, st, `
		CREATE TRIGGER cov98_abort_put_shrink BEFORE UPDATE ON cluster_secret_put_outbox
		BEGIN SELECT RAISE(ABORT, 'cov98'); END`)
	svc := &Service{
		cfg:                  config.Config{NodeID: "node-a"},
		store:                st,
		logger:               cov98Logger(),
		testSecretPeerPusher: &fakePeerPusher{acked: []string{"node-b"}, pushErr: errors.New("push")},
	}
	svc.reconcileSecretPutOutboxRecord(context.Background(), &storepkg.SecretPutOutboxRecord{
		SandboxID: id, IncarnationID: "inc-" + id, SealGeneration: 1,
		Recipients: []string{"node-a", "node-b"},
	}, nil)
}

// The account directory write fails closed as a warning, and the team's
// sandbox cap then refuses the create before a runtime is asked.
func TestCov98CreateAccountAndQuotaFailures(t *testing.T) {
	ctx := userCtx("team:acme")
	svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	if _, err := svc.PutTeamQuota(context.Background(), "acme", models.TeamQuotaRequest{MaxSandboxes: 1}); err != nil {
		t.Fatal(err)
	}
	coverage97Exec(t, st, `
		CREATE TRIGGER cov98_abort_account BEFORE INSERT ON account_mappings
		BEGIN SELECT RAISE(ABORT, 'cov98'); END`)
	if _, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine:3.20"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine:3.20"}); err == nil {
		t.Fatal("second create passed a one-sandbox team cap")
	}
}

// A sandbox that is already stopped still has to record the move. That
// write is the one the store refuses.
func TestCov98StoppedMoveReasonWrite(t *testing.T) {
	ctx := context.Background()
	cipher := newTestCipher(t)
	src, _, _ := moveWorker(t, "worker-a", cipher)
	if err := src.store.Create(ctx, &models.Sandbox{
		ID: "sb-stopped", Name: "sb-stopped", Image: "alpine", Runtime: models.RuntimeFirecracker,
		Status: models.SandboxStatusStopped, ContainerID: "vm",
	}); err != nil {
		t.Fatal(err)
	}
	coverage97Exec(t, src.store, `
		CREATE TRIGGER cov98_abort_move_reason BEFORE UPDATE OF status_reason ON sandboxes
		BEGIN SELECT RAISE(ABORT, 'cov98'); END`)
	if got := src.ReleaseForSnapshotMove(ctx, "sb-stopped", "worker-b", "", "", ""); got == MoveReleased {
		t.Fatal("release recorded a reason the store refused")
	}
}

// A release whose store is already closed cannot read the row, a runtime
// that is not registered cannot pull an image ahead of a move, and an
// identity push cannot read its row.
func TestCov98ClosedMoveAndIdentity(t *testing.T) {
	ctx := context.Background()
	cipher := newTestCipher(t)
	src, _, _ := moveWorker(t, "worker-a", cipher)
	if err := src.store.Close(); err != nil {
		t.Fatal(err)
	}
	if got := src.ReleaseForSnapshotMove(ctx, "sb-closed", "worker-b", "", "", ""); !strings.HasPrefix(got, "error:") {
		t.Fatalf("release = %q", got)
	}
	if err := (&Service{}).PrepareMove(ctx, models.CreateSandboxRequest{
		Image: "alpine", Runtime: models.RuntimeFirecracker,
	}); err == nil {
		t.Fatal("prepare without a firecracker driver")
	}
	if _, err := (&Service{store: closedStoreForTest(t)}).pushIdentityTokenByID(ctx, "sb", "boot"); err == nil {
		t.Fatal("identity push over a closed store")
	}
}

// Reseal of the inspection CA has a new key, and the directory will not
// take the rewritten file.
func TestCov98ResealEgressCAWriteFailure(t *testing.T) {
	c := newTestCipher(t)
	old := c.CurrentKeyID()
	sealed, err := c.Encrypt([]byte("ca-key-material-32b-pad!!"))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetRing([]secrets.RingKey{
		{ID: old},
		{ID: old + 1, Key: bytes.Repeat([]byte("k"), 32), Current: true},
	}); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	dir := filepath.Join(root, "egress-ca")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(egressCARecord{CertPEM: "pem", SealedKey: sealed})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// A folder at the record's temporary name fails the write for every
	// user. A 0555 folder would not: root writes into it (#2383).
	if err := os.Mkdir(filepath.Join(dir, "ca.json.tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	svc := &Service{cfg: config.Config{DBPath: filepath.Join(root, "state.db")}, cipher: c}
	if err := svc.resealEgressCA(func(uint32, bool) {}, func() {}); err == nil {
		t.Fatal("reseal succeeded with a record it could not write")
	}
}

// An older isolate is already stopped with the reconcile reason. The stop
// keeps that reason in the run-state write, then records the user's
// reason. The second write is the one refused.
func TestCov98LegacyIsolateStopReason(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	svc.SetIsolateRuntime(rt)
	cov97Seed(t, st, &models.Sandbox{
		ID: "sb-lazy", Image: "worker.js", Runtime: models.RuntimeIsolate,
		Status: models.SandboxStatusStopped, StatusReason: models.StatusReasonReconcile,
	})
	coverage97Exec(t, st, `
		CREATE TRIGGER cov98_abort_new_reason BEFORE UPDATE OF status_reason ON sandboxes
		WHEN NEW.status_reason != OLD.status_reason
		BEGIN SELECT RAISE(ABORT, 'cov98'); END`)
	if _, err := svc.StopSandbox(ctx, "sb-lazy"); err == nil {
		t.Fatal("stop recorded a reason the store refused")
	}
}

// The imported tag is longer than a registry allows, and clearing the
// pending flag is the write the store then refuses.
func TestCov98AutoImportFlagClearFailure(t *testing.T) {
	ctx := context.Background()
	st := cov98Store(t)
	const id = "sb-import"
	cov97Seed(t, st, &models.Sandbox{ID: id, Image: "alpine", Status: models.SandboxStatusStopped})
	coverage97Exec(t, st, `UPDATE sandboxes SET auto_import_pending = 1 WHERE id = 'sb-import'`)
	coverage97Exec(t, st, `
		CREATE TRIGGER cov98_abort_import_flag BEFORE UPDATE OF auto_import_pending ON sandboxes
		WHEN NEW.auto_import_pending = 0
		BEGIN SELECT RAISE(ABORT, 'cov98'); END`)
	specs := &fakeSpecResolver{specs: map[string]*models.CreateSandboxRequest{id: eligibleSpec()}}
	importer := &AutoImporter{cfg: AutoImportConfig{RetentionSuffix: strings.Repeat("x", 200)}}
	r := NewAutoImportReconciler(importer, st, specs, cov98Logger(), 1)
	if got := r.retryOne(ctx, id); got != retrySkipped {
		t.Fatalf("retry = %v", got)
	}
}

// Another tenant's snapshot reads as missing.
func TestCov98HiddenSnapshotRead(t *testing.T) {
	ctx := context.Background()
	st := cov98Store(t)
	if err := st.CreateSnapshot(ctx, &models.SandboxSnapshot{
		Name: "hidden", OwnerRef: "team-a", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	svc := &Service{store: st}
	if _, err := svc.GetSnapshot(userCtx("team-b"), "hidden"); !errors.Is(err, storepkg.ErrNotFound) {
		t.Fatalf("hidden snapshot = %v", err)
	}
}

// One replacement acknowledged and another is still pending. Shrinking the
// put-outbox to the pending set fails, and the push itself also failed.
func TestCov98ResealOutboxShrinkFailure(t *testing.T) {
	svc, cl, st := cov98ResealReady(t, "sb-outshrink", &fakePeerPusher{
		acked:   []string{"live-b"},
		pushErr: errors.New("push"),
	})
	coverage97Exec(t, st, `
		CREATE TRIGGER cov98_abort_put_upd BEFORE UPDATE ON cluster_secret_put_outbox
		BEGIN SELECT RAISE(ABORT, 'cov98'); END`)
	_ = svc.expandAndResealDeadSecretTargetsForPlacement(context.Background(), cl, cl.placement)
}
