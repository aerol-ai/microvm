package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/sandboxtoken"
)

type cov98WasmPull struct{}

func (cov98WasmPull) DestRefTagged(string, string) string { return "" }
func (cov98WasmPull) PushOnceTo(context.Context, string, string, string, string) (WasmCheckpointPushResult, error) {
	return WasmCheckpointPushResult{}, errors.New("push")
}
func (cov98WasmPull) PullOnce(context.Context, string, string, string) error {
	return errors.New("pull")
}
func (cov98WasmPull) DeleteRef(context.Context, string) error { return errors.New("delete") }

func TestCov98WasmCheckpointLocalGaps(t *testing.T) {
	ctx := context.Background()
	svc := &Service{cfg: configWithWasmDir(t)}
	if _, err := svc.ensureWasmCheckpointLocal(ctx, &models.Sandbox{ID: "sb-miss", Durability: models.DurabilityEphemeral}); err == nil {
		t.Fatal("expected a missing ephemeral checkpoint to fail")
	}
	if _, err := svc.ensureWasmCheckpointLocal(ctx, &models.Sandbox{ID: "sb-off", Durability: models.DurabilityDurable}); err == nil {
		t.Fatal("expected a disabled pull to fail")
	}
	svc.wasmCheckpointPusher = cov98WasmPull{}
	if _, err := svc.ensureWasmCheckpointLocal(ctx, &models.Sandbox{ID: "sb-life", Durability: models.DurabilityDurable}); err == nil {
		t.Fatal("expected a missing lifetime to fail")
	}
	if _, err := svc.ensureWasmCheckpointLocal(ctx, &models.Sandbox{
		ID: "sb-ref", Durability: models.DurabilityDurable, AuditIncarnationID: "inc",
	}); err == nil {
		t.Fatal("expected a missing registry ref to fail")
	}
	if _, err := svc.ensureWasmCheckpointLocal(ctx, &models.Sandbox{
		ID: "sb-pull", Durability: models.DurabilityDurable, AuditIncarnationID: "inc",
		WasmRegistryRef: "registry.example/sb:inc",
	}); err == nil {
		t.Fatal("expected the pull to fail")
	}
}

func configWithWasmDir(t *testing.T) config.Config {
	t.Helper()
	return config.Config{WasmModulesDir: t.TempDir(), EnableWasm: true}
}

type cov98AuthErrCluster struct{ *cluster.Noop }

func (cov98AuthErrCluster) AuthoritativePlacementsByIDs(context.Context, []string) (map[string]cluster.Placement, error) {
	return nil, errors.New("raft")
}

func TestCov98UnplacedDestroyAndCACreate(t *testing.T) {
	ctx := context.Background()
	closed := &Service{store: closedStoreForTest(t), cluster: cluster.NewNoop("node-a", "http://a", ""), logger: cov98Discard()}
	if err := closed.destroyUnplacedLocalSandbox(ctx, "sb-gone", "inc", "replay"); err == nil {
		t.Fatal("expected a closed store to fail the reread")
	}

	st := cov98Store(t)
	cov97Seed(t, st, &models.Sandbox{ID: "sb-place", Status: models.SandboxStatusStarted, AuditIncarnationID: "inc-1"})
	svc := &Service{
		store:   st,
		cluster: &cov98AuthErrCluster{Noop: cluster.NewNoop("node-a", "http://a", "")},
		logger:  cov98Discard(),
	}
	if err := svc.destroyUnplacedLocalSandbox(ctx, "sb-place", "inc-1", "replay"); err == nil {
		t.Fatal("expected the placement read to fail")
	}

	// A file where the state folder should be fails the CA folder's mkdir
	// for every user. A 0555 folder would not: root makes folders in it
	// (#2383).
	root := t.TempDir()
	ro := filepath.Join(root, "ro")
	if err := os.WriteFile(ro, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	ca := &Service{
		cfg:    config.Config{DBPath: filepath.Join(ro, "state.db")},
		cipher: newTestCipher(t),
		logger: cov98Discard(),
	}
	if _, err := ca.createEgressCA(); err == nil {
		t.Fatal("expected the CA directory create to fail")
	}
}

func TestCov98PolicyProfileReadAndCAWrites(t *testing.T) {
	ctx := context.Background()
	st := cov98Store(t)
	cov97Seed(t, st, &models.Sandbox{ID: "sb-pol", Status: models.SandboxStatusStarted})
	coverage97Exec(t, st, `DROP TABLE sandbox_egress_profiles`)
	svc := &Service{store: st, logger: cov98Discard()}
	if _, err := svc.updateNetworkPolicy(ctx, "sb-pol", models.NetworkPolicyRequest{}, false); err == nil {
		t.Fatal("expected the profile read to fail")
	}

	revoked := &Service{
		cfg:    config.Config{DBPath: filepath.Join(t.TempDir(), "state.db")},
		cipher: newTestCipher(t),
		logger: cov98Discard(),
	}
	revoked.cipher.Revoke()
	if _, err := revoked.createEgressCA(); err == nil {
		t.Fatal("expected a revoked cipher to refuse the CA key")
	}

	// A folder at the certificate's temporary name fails the write for
	// every user. A 0555 CA folder would not: root writes into it (#2383).
	root := t.TempDir()
	ro := &Service{
		cfg:    config.Config{DBPath: filepath.Join(root, "state.db")},
		cipher: newTestCipher(t),
		logger: cov98Discard(),
	}
	if err := os.MkdirAll(ro.egressCACertPath()+".tmp", 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ro.createEgressCA(); err == nil {
		t.Fatal("expected the CA certificate write to fail")
	}
}

func TestCov98TemplatePullPartialClear(t *testing.T) {
	dir := t.TempDir()
	partial := filepath.Join(dir, "tpl1.partial")
	if err := os.MkdirAll(partial, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(partial, "x"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	p := &TemplateArtifactPuller{docker: cov98PullDocker{}, templatesDir: dir, logger: cov98Discard()}
	if err := p.PullOnce(context.Background(), &models.Template{ID: "tpl1", RegistryRef: "reg.example/tpl:1"}); err == nil {
		t.Fatal("expected clearing the partial dir to fail")
	}
}

type cov98SignCluster struct{ *cluster.Noop }

func (cov98SignCluster) ServerSigningRecord() (cluster.ServerSigning, bool) {
	return cluster.ServerSigning{}, true
}
func (cov98SignCluster) ServerSigningGate(bool) cluster.ServerSigningGate {
	return cluster.ServerSigningGate{}
}
func (cov98SignCluster) WriteServerSigning(context.Context, cluster.ServerSigningWrite, bool) (cluster.ServerSigning, error) {
	return cluster.ServerSigning{}, errors.New("write")
}
func (cov98SignCluster) IsLeader() bool { return false }

func TestCov98SignTokenWithoutCipher(t *testing.T) {
	svc := &Service{
		cfg:     config.Config{EnableCluster: true},
		cluster: &cov98SignCluster{Noop: cluster.NewNoop("node-a", "http://a", "")},
		logger:  cov98Discard(),
	}
	if _, _, err := svc.signSandboxToken(context.Background(), sandboxtoken.Claims{SandboxID: "sb"}); err == nil {
		t.Fatal("expected opening the server keys to fail")
	}
}

func TestCov98SnapshotChainTenantRefusal(t *testing.T) {
	svc := &Service{store: closedStoreForTest(t), logger: cov98Discard()}
	if _, _, err := svc.resolveSnapshotChain(context.Background(), "img:latest", ""); err == nil {
		t.Fatal("expected the chain lookup to fail")
	}
}
