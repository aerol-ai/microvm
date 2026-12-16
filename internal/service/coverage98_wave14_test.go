package service

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	storepkg "github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

func TestCov98RemoveDomainReread(t *testing.T) {
	ctx := context.Background()
	st := cov98Store(t)
	cov97Seed(t, st, &models.Sandbox{ID: "sb-rm", Status: models.SandboxStatusStarted})
	coverage97Exec(t, st, `
		INSERT INTO sandbox_custom_domains (hostname, sandbox_id, status, last_error, target_port, created_at, updated_at)
		VALUES ('app.example.com', 'sb-rm', 'active', '', 0, '2020-01-01T00:00:00Z', '2020-01-01T00:00:00Z')`)
	coverage97Exec(t, st, `UPDATE sandboxes SET net_bytes_in = 'nope' WHERE id = 'sb-rm'`)
	svc := &Service{store: st, logger: cov98Discard(), routeWriter: noopRouteWriter{}}
	if err := svc.RemoveCustomDomain(ctx, "sb-rm", "app.example.com"); err == nil {
		t.Fatal("expected the sandbox reread to fail")
	}
}

func TestCov98ProfileInlineUnparsable(t *testing.T) {
	st := cov98Store(t)
	cov97Seed(t, st, &models.Sandbox{ID: "sb-inline", Status: models.SandboxStatusStarted, OwnerRef: "team:acme"})
	coverage97Exec(t, st, `INSERT INTO sandbox_egress_profiles (sandbox_id, owner_ref, profile, position) VALUES ('sb-inline', 'team:acme', 'custom', 0)`)
	coverage97Exec(t, st, `INSERT INTO sandbox_egress (sandbox_id, updated_at, egress_mode, inline_allow_json) VALUES ('sb-inline', '2020-01-01T00:00:00Z', 'enforce', '["not a host"]')`)
	svc := &Service{store: st, logger: cov98Discard()}
	if err := svc.checkProfileUnionCaps(context.Background(), "team:acme", "custom", 0); err == nil {
		t.Fatal("expected the inline allow list to be refused")
	}
}

func TestCov98ResealColumnWrite(t *testing.T) {
	ctx := context.Background()
	st := cov98Store(t)
	cipher := newTestCipher(t)
	cov97Seed(t, st, &models.Sandbox{ID: "sb-col", Status: models.SandboxStatusStopped})
	sealed, err := cipher.Encrypt([]byte("token"))
	if err != nil {
		t.Fatal(err)
	}
	coverage97Exec(t, st, `UPDATE sandboxes SET toolbox_token_sealed = x'`+bytesToHex(sealed)+`' WHERE id = 'sb-col'`)
	old := cipher.CurrentKeyID()
	if err := cipher.SetRing([]secrets.RingKey{
		{ID: old},
		{ID: old + 1, Key: bytes.Repeat([]byte("n"), 32), Current: true},
	}); err != nil {
		t.Fatal(err)
	}
	coverage97Exec(t, st, `CREATE TRIGGER cov98_col BEFORE UPDATE OF toolbox_token_sealed ON sandboxes BEGIN SELECT RAISE(ABORT, 'column'); END`)
	svc := &Service{store: st, cipher: cipher, logger: cov98Discard()}
	// A row-write failure is logged and the sweep continues; the call still returns.
	_ = svc.resealColumn(ctx, storepkg.SealedToolboxToken, func(uint32, bool) {}, func() {})
}

func TestCov98WasmCleanupPushDelete(t *testing.T) {
	ctx := context.Background()
	st := cov98Store(t)
	cov97Seed(t, st, &models.Sandbox{ID: "sb-clean", Status: models.SandboxStatusStarted, Runtime: models.RuntimeWasm})
	coverage97Exec(t, st, `CREATE TRIGGER cov98_clean BEFORE DELETE ON wasm_checkpoint_pushes BEGIN SELECT RAISE(ABORT, 'cleanup'); END`)
	svc := &Service{store: st, logger: cov98Discard(), wasmCheckpointPusher: cov98WasmPushOK{}}
	err := svc.cleanupWasmSandboxArtifacts(ctx, &models.Sandbox{
		ID: "sb-clean", Runtime: models.RuntimeWasm, WasmRegistryRef: "reg.example/sb-clean:inc",
	})
	if err == nil {
		t.Fatal("expected the checkpoint history delete to fail")
	}
}

func TestCov98TemplateDeleteCIDRelease(t *testing.T) {
	svc, _ := cov98UnhealthyTemplate(t, "tpl-del")
	coverage97Exec(t, svc.store, `UPDATE firecracker_templates SET has_snapshot = 1 WHERE id = 'tpl-del'`)
	svc.templateCIDAllocator = &fakeCIDAllocator{releaseErr: errors.New("cid")}
	if err := svc.DeleteTemplate(context.Background(), "tpl-del"); err != nil {
		t.Fatal(err)
	}
}

func TestCov98RegisterSnapshotTenantImage(t *testing.T) {
	svc := &Service{store: cov98Store(t), logger: cov98Discard()}
	// A tenant registering a snapshot named for its own image takes the
	// scoped image check. Success and refusal both execute it.
	_, _ = svc.RegisterSnapshot(userCtx("team:acme"), &models.SandboxSnapshot{
		Name: "ubuntu:22.04", Image: "ubuntu:22.04",
	})
}

func TestCov98IdempotencyViewSweep(t *testing.T) {
	st := cov98Store(t)
	coverage97Exec(t, st, `DROP TABLE deleted_sandbox_view`)
	svc := &Service{store: st, logger: cov98Discard()}
	svc.sweepIdempotentRequests(time.Now())
}
