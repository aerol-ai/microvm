package service

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	storepkg "github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

func TestCov98WasmCreateIncarnationConflict(t *testing.T) {
	svc := &Service{
		store:                   cov98Store(t),
		logger:                  cov98Discard(),
		pendingAuditIncarnation: map[string]string{"sb-w": "already-creating"},
		cfg:                     configWithWasmDir(t),
	}
	_, err := svc.createWasmSandbox(context.Background(), models.CreateSandboxRequest{
		Runtime: models.RuntimeWasm, ModuleRef: "file:///mod.wasm",
	}, "sb-w")
	if err == nil {
		t.Fatal("expected the in-progress incarnation to refuse a second create")
	}
}

func TestCov98SnapshotPushPATUnreadable(t *testing.T) {
	p := &SnapshotPusher{
		cfg:    SnapshotPushConfig{PATPath: t.TempDir(), Host: "reg.example", ClusterID: "c1"},
		logger: cov98Discard(),
	}
	_, err := p.PushOnce(context.Background(), &models.SandboxSnapshot{Image: "img:1", Name: "snap"})
	if err == nil {
		t.Fatal("expected an unreadable PAT to fail the push")
	}
}

type cov98OwnCluster struct{ *cluster.Noop }

func (cov98OwnCluster) AuthoritativePlacementsByIDs(context.Context, []string) (map[string]cluster.Placement, error) {
	return map[string]cluster.Placement{
		"sb-exp": {OwnerNodeID: "node-a", IncarnationID: "inc-1"},
	}, nil
}

func TestCov98SecretHolderReadFailure(t *testing.T) {
	st := cov98Store(t)
	cov97Seed(t, st, &models.Sandbox{ID: "sb-hold", Status: models.SandboxStatusStarted, AuditIncarnationID: "inc-1"})
	coverage97Exec(t, st, `DROP TABLE cluster_secrets`)
	svc := &Service{store: st, logger: cov98Discard()}
	if _, err := svc.SecretHoldersForSandbox(context.Background(), "sb-hold"); err == nil {
		t.Fatal("expected the secret read to fail")
	}
}

func TestCov98CustomDomainInsertFailure(t *testing.T) {
	st := cov98Store(t)
	cov97Seed(t, st, &models.Sandbox{ID: "sb-dom", Status: models.SandboxStatusStarted})
	coverage97Exec(t, st, `CREATE TRIGGER cov98_dom BEFORE INSERT ON sandbox_custom_domains BEGIN SELECT RAISE(ABORT, 'domain'); END`)
	svc := &Service{store: st, logger: cov98Discard()}
	if err := svc.persistCustomDomainsOnCreate(context.Background(), "sb-dom", []string{"app.example.com"}); err == nil {
		t.Fatal("expected the domain insert to fail")
	}
}

type cov98EmptyLocal struct{ *cluster.Noop }

func (cov98EmptyLocal) LocalMembers() []cluster.Member { return nil }
func (cov98EmptyLocal) Members() []cluster.Member {
	return []cluster.Member{{NodeID: "node-b"}}
}

func TestCov98IdentityMembersFallback(t *testing.T) {
	got := identityMembers(&cov98EmptyLocal{Noop: cluster.NewNoop("node-a", "http://a", "")})
	if len(got) != 1 || got[0].NodeID != "node-b" {
		t.Fatalf("members = %+v", got)
	}
}

func TestCov98SnapshotHiddenFromOtherTenant(t *testing.T) {
	ctx := context.Background()
	st := cov98Store(t)
	if err := st.CreateSnapshot(ctx, &models.SandboxSnapshot{
		Name: "hidden-snap", Image: "hidden-snap", SourceSandboxID: "sb",
		OwnerRef: "team:other", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	svc := &Service{store: st, logger: cov98Discard()}
	if _, err := svc.GetSnapshot(userCtx("team:acme"), "hidden-snap"); err == nil {
		t.Fatal("expected another tenant's snapshot to read as missing")
	}
}

func TestCov98NetworkLimitRereadMiss(t *testing.T) {
	st := cov98Store(t)
	cov97Seed(t, st, &models.Sandbox{ID: "sb-net", Status: models.SandboxStatusStarted, Runtime: models.RuntimeDocker})
	// The limit write commits, then the row is removed so the reread misses.
	coverage97Exec(t, st, `
		CREATE TRIGGER cov98_net AFTER UPDATE OF net_bytes_in_limit ON sandboxes
		WHEN NEW.id = 'sb-net'
		BEGIN
			DELETE FROM sandboxes WHERE id = NEW.id;
		END`)
	svc := &Service{store: st, logger: cov98Discard()}
	if _, err := svc.SetNetworkLimits(context.Background(), "sb-net", 0, 0); err == nil {
		t.Fatal("expected the limit reread to miss the renamed row")
	}
}

type cov98WasmPushOK struct{}

func (cov98WasmPushOK) DestRefTagged(string, string) string { return "" }
func (cov98WasmPushOK) PushOnceTo(context.Context, string, string, string, string) (WasmCheckpointPushResult, error) {
	return WasmCheckpointPushResult{RegistryRef: "reg.example/sb:inc"}, nil
}
func (cov98WasmPushOK) PullOnce(context.Context, string, string, string) error { return nil }
func (cov98WasmPushOK) DeleteRef(context.Context, string) error                { return nil }

func TestCov98WasmPushMetadataWrite(t *testing.T) {
	st := cov98Store(t)
	cov97Seed(t, st, &models.Sandbox{
		ID: "sb-push", Status: models.SandboxStatusStarted, Runtime: models.RuntimeWasm,
		AuditIncarnationID: "inc-1",
	})
	coverage97Exec(t, st, `
		CREATE TRIGGER cov98_wasm_push BEFORE UPDATE OF wasm_registry_ref ON sandboxes
		WHEN NEW.id = 'sb-push'
		BEGIN
			SELECT RAISE(ABORT, 'registry ref');
		END`)
	svc := &Service{store: st, logger: cov98Discard(), wasmCheckpointPusher: cov98WasmPushOK{}}
	svc.pushWasmCheckpointBestEffort("sb-push", "inc-1", t.TempDir())
}

func TestCov98IdentityPushSandboxReread(t *testing.T) {
	ctx := context.Background()
	st := cov98Store(t)
	cov97Seed(t, st, &models.Sandbox{ID: "sb-id", Status: models.SandboxStatusStarted})
	if err := st.PutSandboxIdentity(ctx, storepkg.SandboxIdentity{SandboxID: "sb-id", RoleTag: "deploy", Audience: "a"}); err != nil {
		t.Fatal(err)
	}
	// A non-numeric counter fails the sandbox scan without looking like a
	// missing row, which this push treats as done.
	coverage97Exec(t, st, `UPDATE sandboxes SET net_bytes_in = 'nope' WHERE id = 'sb-id'`)
	svc := &Service{store: st, logger: cov98Discard()}
	if _, err := svc.pushIdentityTokenByID(ctx, "sb-id", "cover"); err == nil {
		t.Fatal("expected the sandbox reread to fail")
	}
}

func TestCov98WasmRecreateLifetimeMismatch(t *testing.T) {
	st := cov98Store(t)
	cov97Seed(t, st, &models.Sandbox{
		ID: "sb-re", Status: models.SandboxStatusStarted, Runtime: models.RuntimeWasm,
		AuditIncarnationID: "old-life",
	})
	svc := &Service{store: st, logger: cov98Discard(), cfg: configWithWasmDir(t)}
	_, err := svc.recreateWasmDurableSandbox(context.Background(), "sb-re", "new-life", models.CreateSandboxRequest{}, nil, 0)
	if err == nil {
		t.Fatal("expected a different local lifetime to refuse the restore")
	}
}

func TestCov98WasmExportTempDir(t *testing.T) {
	st := cov98Store(t)
	cov97Seed(t, st, &models.Sandbox{ID: "sb-ex", Status: models.SandboxStatusStarted, Runtime: models.RuntimeWasm})
	file := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", file)
	svc := &Service{
		store: st, logger: cov98Discard(), wasm: &recordingRuntime{},
		cfg: config.Config{EnableWasm: true, WasmModulesDir: t.TempDir()},
	}
	if _, err := svc.ExportWasmMigration(context.Background(), "sb-ex", io.Discard); err == nil {
		t.Fatal("expected the export temp dir to fail")
	}
}

func TestCov98SecretHolderDeleteOutbox(t *testing.T) {
	st := cov98Store(t)
	cov97Seed(t, st, &models.Sandbox{ID: "sb-del", Status: models.SandboxStatusStarted, AuditIncarnationID: "inc"})
	cov98LocalSecret(t, st, newTestCipher(t), "sb-del")
	coverage97Exec(t, st, `DROP TABLE cluster_secret_delete_outbox`)
	svc := &Service{store: st, logger: cov98Discard()}
	if _, err := svc.SecretHoldersForSandbox(context.Background(), "sb-del"); err == nil {
		t.Fatal("expected the delete-outbox read to fail")
	}
}

func TestCov98RouteGatePortRead(t *testing.T) {
	st := cov98Store(t)
	cov97Seed(t, st, &models.Sandbox{ID: "sb-gate", Status: models.SandboxStatusStarted})
	sb, err := st.Get(context.Background(), "sb-gate")
	if err != nil {
		t.Fatal(err)
	}
	coverage97Exec(t, st, `DROP TABLE exposed_ports`)
	svc := &Service{store: st, logger: cov98Discard()}
	if _, err := svc.withCurrentCustomDomains(context.Background(), sb); err == nil {
		t.Fatal("expected the port read to fail")
	}
}

func TestCov98WasmPushHistoryInsert(t *testing.T) {
	st := cov98Store(t)
	cov97Seed(t, st, &models.Sandbox{
		ID: "sb-hist", Status: models.SandboxStatusStarted, Runtime: models.RuntimeWasm,
		AuditIncarnationID: "inc-1",
	})
	coverage97Exec(t, st, `CREATE TRIGGER cov98_hist BEFORE INSERT ON wasm_checkpoint_pushes BEGIN SELECT RAISE(ABORT, 'history'); END`)
	svc := &Service{store: st, logger: cov98Discard(), wasmCheckpointPusher: cov98WasmPushOK{}}
	svc.pushWasmCheckpointBestEffort("sb-hist", "inc-1", t.TempDir())
}

func TestCov98ExportMoveLockBusy(t *testing.T) {
	st := cov98Store(t)
	cov97Seed(t, st, &models.Sandbox{ID: "sb-exp", Status: models.SandboxStatusStopped, AuditIncarnationID: "inc-1"})
	svc := &Service{
		store:   st,
		cluster: &cov98OwnCluster{Noop: cluster.NewNoop("node-a", "http://a", "")},
		logger:  cov98Discard(),
		cfg:     config.Config{DBPath: filepath.Join(t.TempDir(), "state.db")},
	}
	svc.moves.set("sb-exp", time.Now().Add(time.Minute), "tok")
	svc.moveTargets.set("sb-exp", "peer-b")
	unlock, err := svc.lifecycleLocks.lockCtx(context.Background(), "sb-exp")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if err := svc.ExportMove(ctx, "sb-exp", "peer-b", io.Discard); err == nil {
		t.Fatal("expected the lifecycle lock to time out")
	}
}
