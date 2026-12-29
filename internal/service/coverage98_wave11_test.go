package service

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/models"
)

func cov98UnhealthyTemplate(t *testing.T, id string) (*Service, string) {
	t.Helper()
	st := cov98Store(t)
	dir := t.TempDir()
	rootfs := filepath.Join(dir, "rootfs.ext4")
	if err := os.WriteFile(rootfs, []byte("rootfs"), 0o644); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := st.CreateTemplate(context.Background(), &models.Template{
		ID: id, Image: "img:latest", Status: models.TemplateStatusUnhealthy,
		RootfsPath: rootfs, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	svc := &Service{store: st, logger: cov98Discard()}
	svc.templateCIDAllocator = &fakeCIDAllocator{cid: 4}
	return svc, rootfs
}

func TestCov98TemplateRebuildStoreFailures(t *testing.T) {
	ctx := context.Background()
	fail, _ := cov98UnhealthyTemplate(t, "tplfail")
	fail.templateSnapshotter = &fakeTemplateSnapshotter{err: errors.New("snap")}
	fail.templateCIDAllocator = &fakeCIDAllocator{cid: 4, releaseErr: errors.New("release")}
	coverage97Exec(t, fail.store, `CREATE TRIGGER cov98_tpl BEFORE UPDATE ON firecracker_templates BEGIN SELECT RAISE(ABORT, 'tpl'); END`)
	if err := fail.RebuildTemplateSnapshot(ctx, "tplfail"); err == nil {
		t.Fatal("expected the snapshotter failure")
	}

	ok, _ := cov98UnhealthyTemplate(t, "tplok")
	ok.templateSnapshotter = &fakeTemplateSnapshotter{}
	// The snapshot-ready write is the first status=ready update. The
	// following status write is the one that must fail.
	coverage97Exec(t, ok.store, `
		CREATE TABLE cov98_n (n INTEGER);
		INSERT INTO cov98_n VALUES (0);
		CREATE TRIGGER cov98_tpl BEFORE UPDATE ON firecracker_templates
		WHEN NEW.status = 'ready'
		BEGIN
			UPDATE cov98_n SET n = n + 1;
			SELECT RAISE(ABORT, 'second ready') WHERE (SELECT n FROM cov98_n) > 1;
		END`)
	if err := ok.RebuildTemplateSnapshot(ctx, "tplok"); err == nil || !bytes.Contains([]byte(err.Error()), []byte("final status")) {
		t.Fatalf("final status: %v", err)
	}
}

func TestCov98WasmCheckpointAndTokenRevoke(t *testing.T) {
	ctx := context.Background()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	wasm := &Service{cfg: config.Config{EnableWasm: true, WasmModulesDir: t.TempDir()}}
	if err := wasm.ImportWasmMigration(ctx, "sb-w", "", bytes.NewReader(buf.Bytes())); err == nil {
		t.Fatal("expected an empty checkpoint to fail")
	}

	st := cov98Store(t)
	cov97Seed(t, st, &models.Sandbox{ID: "sb-tok", Status: models.SandboxStatusStarted})
	coverage97Exec(t, st, `CREATE TRIGGER cov98_tok BEFORE UPDATE OF tokens_not_before ON sandboxes BEGIN SELECT RAISE(ABORT, 'tokens'); END`)
	if _, err := (&Service{store: st, logger: cov98Discard()}).RevokeSandboxTokens(ctx, "sb-tok"); err == nil {
		t.Fatal("expected the revoke write to fail")
	}

	id := &Service{
		cfg:      config.Config{IdentityIssuerURL: "https://issuer.example"},
		cluster:  cluster.NewNoop("node-a", "", ""),
		cipher:   newTestCipher(t),
		identity: identityState{backend: &cov98IDBackend{}},
		logger:   cov98Discard(),
	}
	if _, err := id.RotateIdentityKey(ctx, ""); err == nil {
		t.Fatal("expected key bootstrap to fail")
	}
}

func TestCov98EgressCALoadFailures(t *testing.T) {
	dir := t.TempDir()
	caDir := filepath.Join(dir, "egress-ca")
	if err := os.MkdirAll(filepath.Join(caDir, "ca.json"), 0o755); err != nil {
		t.Fatal(err)
	}
	svc := &Service{cfg: config.Config{DBPath: filepath.Join(dir, "state.db")}}
	if _, _, err := svc.loadEgressCA(); err == nil {
		t.Fatal("expected a directory ca.json to fail")
	}
	if err := os.RemoveAll(filepath.Join(caDir, "ca.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caDir, "ca.json"), []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	svc.cipher = newTestCipher(t)
	if _, _, err := svc.loadEgressCA(); err == nil {
		t.Fatal("expected a truncated CA record to fail")
	}
	rec, err := json.Marshal(egressCARecord{CertPEM: "Y2VydA==", SealedKey: []byte("not-sealed")})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caDir, "ca.json"), rec, 0o644); err != nil {
		t.Fatal(err)
	}
	svc.cipher = nil
	if _, _, err := svc.loadEgressCA(); err == nil {
		t.Fatal("expected a missing cipher to fail")
	}
	svc.cipher = newTestCipher(t)
	if _, _, err := svc.loadEgressCA(); err == nil {
		t.Fatal("expected a key the cipher did not seal to fail")
	}
	sealed, err := svc.cipher.Encrypt([]byte("cert-key"))
	if err != nil {
		t.Fatal(err)
	}
	rec, err = json.Marshal(egressCARecord{CertPEM: "Y2VydA==", SealedKey: sealed})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caDir, "ca.json"), rec, 0o644); err != nil {
		t.Fatal(err)
	}
	// A folder at the certificate's temporary name fails the write for
	// every user. A 0555 caDir would not: root writes into it (#2383).
	if err := os.Mkdir(svc.egressCACertPath()+".tmp", 0o755); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.loadEgressCA(); err == nil {
		t.Fatal("expected the certificate write to fail")
	}
}

func TestCov98ProfileCapReadError(t *testing.T) {
	st := cov98Store(t)
	cov97Seed(t, st, &models.Sandbox{ID: "sb-cap", Status: models.SandboxStatusStarted, OwnerRef: "team:acme"})
	coverage97Exec(t, st, `INSERT INTO sandbox_egress_profiles (sandbox_id, owner_ref, profile, position) VALUES ('sb-cap', 'team:acme', 'custom', 0)`)
	coverage97Exec(t, st, `DROP TABLE sandbox_egress`)
	svc := &Service{store: st}
	if err := svc.checkProfileUnionCaps(context.Background(), "team:acme", "custom", 1); err == nil {
		t.Fatal("expected the profile state read to fail")
	}
}
