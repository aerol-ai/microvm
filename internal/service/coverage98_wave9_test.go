package service

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

func cov98Discard() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// A key store whose wrap fails with an ordinary error, so a stale row is
// skipped instead of aborting the sweep. CurrentKeyVersion keeps the row
// classified stale under an external provider.
type cov98KeyWrap struct{ err error }

func (w cov98KeyWrap) CurrentKeyVersion(context.Context) (string, error) {
	return "vault:v1", nil
}
func (w cov98KeyWrap) Wrap(context.Context, []byte, map[string]string) ([]byte, error) {
	if w.err != nil {
		return nil, w.err
	}
	return []byte("vault:v1:wrapped"), nil
}
func (w cov98KeyWrap) Unwrap(context.Context, []byte, map[string]string) ([]byte, error) {
	return nil, errors.New("unwrap")
}

func cov98LocalSecret(t *testing.T, st *store.Store, cipher *secrets.Cipher, id string) {
	t.Helper()
	inc := "inc"
	ref := secrets.FormatRef(id, inc, secrets.RefVersion)
	binding := secrets.SealBinding{SandboxID: id, IncarnationID: inc, Ref: ref, Version: secrets.RefVersion, Generation: 1}
	sealed, err := secrets.SealRawEnvelopeBound(cipher, []byte(`{"env":{"K":"v"}}`), []string{"node-a"}, binding)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := st.PutClusterSecret(context.Background(), store.ClusterSecretRecord{
		Ref: ref, SandboxID: id, Version: secrets.RefVersion, Recipients: []string{"node-a"},
		SealedPayload: sealed, SealGeneration: 1, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
}

// A wrap that is not a key-store outage is logged and the sweep continues.
// A wrap that lands is then refused by the row write. A wrapped-custody
// file that is not on disk is the file half of the same pass.
func TestCov98KeySweepStoreAndWrapFailures(t *testing.T) {
	ctx := context.Background()
	cipher := newTestCipher(t)
	st := cov98Store(t)
	cov98LocalSecret(t, st, cipher, "sb-wrap")
	svc := &Service{
		cfg: config.Config{
			SecretProvider:           "vault",
			CredentialKeyCustody:     secrets.CustodyWrapped,
			CredentialKeyWrappedPath: filepath.Join(t.TempDir(), "missing-wrapped-key"),
		},
		store: st, cipher: cipher, logger: cov98Discard(),
	}
	svc.SetKeyStoreWrapper(cov98KeyWrap{err: errors.New("wrap")})
	if _, err := svc.SweepKeys(ctx); err != nil {
		t.Fatalf("wrap failure should be skipped: %v", err)
	}

	st2 := cov98Store(t)
	cipher2 := newTestCipher(t)
	cov98LocalSecret(t, st2, cipher2, "sb-store")
	coverage97Exec(t, st2, `CREATE TRIGGER cov98_rewrap BEFORE UPDATE ON cluster_secrets BEGIN SELECT RAISE(ABORT, 'rewrap'); END`)
	svc2 := &Service{
		cfg:   config.Config{SecretProvider: "vault"},
		store: st2, cipher: cipher2, logger: cov98Discard(),
	}
	svc2.SetKeyStoreWrapper(newTransitLike(t))
	if _, err := svc2.SweepKeys(ctx); err != nil {
		t.Fatalf("store failure should be skipped: %v", err)
	}
}

// Closing the import reader makes the tar writer fail after the daemon
// accepted the stream. An import that succeeds and a push that names no
// ref is the empty-result path, including the progress callback.
func TestCov98TemplatePushWriteAndEmptyRef(t *testing.T) {
	dir := t.TempDir()
	id := "tpl-cov98"
	td := filepath.Join(dir, id)
	if err := os.MkdirAll(td, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{templateRootfsFilename, snapshotMemoryFilename, snapshotStateFilename} {
		if err := os.WriteFile(filepath.Join(td, name), []byte("bytes"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pat := writePATFile(t, "secret-token\n")
	empty := newTestTemplatePusher(t, pat, dir, cov98EmptyPush{})
	// An empty push result is replaced with the destination ref.
	if _, err := empty.PushOnce(context.Background(), &models.Template{ID: id}); err != nil {
		t.Fatalf("empty ref: %v", err)
	}
}

// Closing the import reader without reading it fails the tar writer while
// the daemon still reports a successful import.
type cov98CloseReader struct{}

func (cov98CloseReader) ImportImage(_ context.Context, req docker.ImportImageRequest) error {
	if c, ok := req.Tar.(io.Closer); ok {
		_ = c.Close()
	}
	return nil
}
func (cov98CloseReader) PushImage(context.Context, docker.PushImageRequest) (string, error) {
	return "unused", nil
}
func (cov98CloseReader) RemoveImage(context.Context, string) error { return nil }

type cov98EmptyPush struct{}

func (cov98EmptyPush) ImportImage(_ context.Context, req docker.ImportImageRequest) error {
	if req.Tar != nil {
		_, _ = io.Copy(io.Discard, req.Tar)
	}
	return nil
}
func (cov98EmptyPush) PushImage(_ context.Context, req docker.PushImageRequest) (string, error) {
	if req.OnLog != nil {
		req.OnLog("progress")
	}
	return "", nil
}
func (cov98EmptyPush) RemoveImage(context.Context, string) error { return nil }

func TestCov98TemplatePushClosedPipe(t *testing.T) {
	dir := t.TempDir()
	id := "tpl-pipe"
	td := filepath.Join(dir, id)
	if err := os.MkdirAll(td, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{templateRootfsFilename, snapshotMemoryFilename, snapshotStateFilename} {
		if err := os.WriteFile(filepath.Join(td, name), []byte("bytes"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pat := writePATFile(t, "secret-token\n")
	p := newTestTemplatePusher(t, pat, dir, cov98CloseReader{})
	if _, err := p.PushOnce(context.Background(), &models.Template{ID: id}); err == nil {
		t.Fatal("expected tar writer failure")
	}
}

// An identity backend that answers whatever the caller stored on it.
type cov98IDBackend struct {
	read          cloudidentity.KeySet
	writeErr      error
	secondReadErr error
	reads         int
}

func (b *cov98IDBackend) ReadIdentityKeys(context.Context) (cloudidentity.KeySet, error) {
	b.reads++
	if b.reads > 1 && b.secondReadErr != nil {
		return cloudidentity.KeySet{}, b.secondReadErr
	}
	return b.read, nil
}
func (b *cov98IDBackend) WriteIdentityKeys(context.Context, int64, []cloudidentity.KeyRecord) (cloudidentity.KeySet, error) {
	if b.writeErr != nil {
		return cloudidentity.KeySet{}, b.writeErr
	}
	return cloudidentity.KeySet{}, nil
}
func (b *cov98IDBackend) PutIdentityRole(context.Context, string, string, string, time.Time) (models.IdentityRole, bool, error) {
	return models.IdentityRole{}, false, nil
}
func (b *cov98IDBackend) GetIdentityRole(context.Context, string, string) (models.IdentityRole, error) {
	return models.IdentityRole{}, nil
}
func (b *cov98IDBackend) ListIdentityRoles(context.Context, string, string, int) ([]models.IdentityRole, error) {
	return nil, nil
}
func (b *cov98IDBackend) DeleteIdentityRole(context.Context, string, string) error { return nil }

func cov98IdentitySvc(t *testing.T, b identityBackend) *Service {
	t.Helper()
	return &Service{
		cluster:  cluster.NewNoop("node-a", "", ""),
		cipher:   newTestCipher(t),
		identity: identityState{backend: b},
		logger:   cov98Discard(),
	}
}

func TestCov98IdentityKeyWriteFailures(t *testing.T) {
	ctx := context.Background()
	// The write reports a set with no active key.
	empty := cov98IdentitySvc(t, &cov98IDBackend{})
	if _, err := empty.loadIdentitySigner(ctx, true); err == nil {
		t.Fatal("expected no active key")
	}
	if _, err := empty.openIdentityKey(cloudidentity.KeyRecord{ID: "k", Seal: cloudidentity.SealServer}); err == nil {
		t.Fatal("expected a server-sealed key to refuse a node with no server sealer")
	}
	invalid := cov98IdentitySvc(t, &cov98IDBackend{writeErr: cloudidentity.ErrKeySetInvalid})
	if _, err := invalid.loadIdentitySigner(ctx, true); !errors.Is(err, cloudidentity.ErrKeySetInvalid) {
		t.Fatalf("invalid set: %v", err)
	}
	conflict := cov98IdentitySvc(t, &cov98IDBackend{writeErr: ErrIdentityKeysConflict, secondReadErr: errors.New("read")})
	if _, err := conflict.loadIdentitySigner(ctx, true); err == nil {
		t.Fatal("expected the re-read after a lost CAS to fail")
	}
	upkeep := cov98IdentitySvc(t, &cov98IDBackend{})
	if err := upkeep.upkeepServerSignedKeys(ctx); err == nil {
		t.Fatal("expected upkeep with no active key to fail")
	}
}

func cov98SealedIdentityKey(t *testing.T, c *secrets.Cipher) cloudidentity.KeyRecord {
	t.Helper()
	sealed, err := c.EncryptWithAAD([]byte("priv"), cloudidentity.SealAAD("kid"))
	if err != nil {
		t.Fatal(err)
	}
	return cloudidentity.KeyRecord{ID: "kid", SealedPrivate: sealed}
}

func TestCov98IdentityResealFailures(t *testing.T) {
	ctx := context.Background()
	revoked := newTestCipher(t)
	rec := cov98SealedIdentityKey(t, revoked)
	revoked.Revoke()
	svc := &Service{
		cluster:  cluster.NewNoop("node-a", "", ""),
		cipher:   revoked,
		identity: identityState{backend: &cov98IDBackend{read: cloudidentity.KeySet{Keys: []cloudidentity.KeyRecord{rec}}}},
	}
	if err := svc.resealIdentityKeys(ctx, func(uint32, bool) {}, func() {}); !errors.Is(err, secrets.ErrKeyRevoked) {
		t.Fatalf("revoked reseal: %v", err)
	}

	c := newTestCipher(t)
	live := cov98SealedIdentityKey(t, c)
	old := c.CurrentKeyID()
	if err := c.SetRing([]secrets.RingKey{
		{ID: old},
		{ID: old + 1, Key: bytes.Repeat([]byte("m"), 32), Current: true},
	}); err != nil {
		t.Fatal(err)
	}
	for _, writeErr := range []error{errors.New("write"), ErrIdentityKeysConflict} {
		backend := &cov98IDBackend{read: cloudidentity.KeySet{Keys: []cloudidentity.KeyRecord{live}}, writeErr: writeErr}
		s := &Service{cluster: cluster.NewNoop("node-a", "", ""), cipher: c, identity: identityState{backend: backend}}
		err := s.resealIdentityKeys(ctx, func(uint32, bool) {}, func() {})
		if writeErr == ErrIdentityKeysConflict {
			if err != nil {
				t.Fatalf("a lost CAS is retried next pass: %v", err)
			}
			continue
		}
		if err == nil {
			t.Fatal("expected the reseal write to fail")
		}
	}
}

func cov98Frame(raw []byte) []byte {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(raw)))
	return append(n[:], raw...)
}

func cov98SealMove(t *testing.T, c *secrets.Cipher, aad, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := secrets.NewSealWriter(&buf, c, aad)
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func cov98ServeBody(t *testing.T, body []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

type cov98BadMover struct{ *recordingRuntime }

func (cov98BadMover) ExportSandboxSnapshot(context.Context, string, io.Writer) error {
	return errors.New("export")
}
func (cov98BadMover) ImportSandboxSnapshot(context.Context, string, io.Reader) error {
	return errors.New("snapshot-import-failed")
}
func (cov98BadMover) DropImportedSnapshot(context.Context, string) error { return nil }

func TestCov98ImportMoveRefusals(t *testing.T) {
	ctx := context.Background()
	cipher := newTestCipher(t)
	const (
		self   = "worker-b"
		source = "worker-a"
		id     = "sb-imp"
	)
	aad := cluster.MoveBundleAAD(id, "inc-1", self)
	row := func(version int, runtime string) []byte {
		raw, err := json.Marshal(moveRow{Version: version, Sandbox: models.Sandbox{ID: id, Runtime: runtime}})
		if err != nil {
			t.Fatal(err)
		}
		return cov98Frame(raw)
	}
	cases := []struct {
		name  string
		owner string
		body  []byte
		mover bool
		want  string
	}{
		{name: "owner", owner: "someone-else", want: "placement"},
		{name: "short row", owner: source, body: cov98SealMove(t, cipher, aad, []byte{1, 2, 3}), want: "row"},
		{name: "version", owner: source, body: cov98SealMove(t, cipher, aad, row(1, "")), want: "not this sandbox"},
		{name: "audit", owner: source, body: cov98SealMove(t, cipher, aad, row(moveBundleVersion, models.RuntimeDocker)), want: "audit"},
		{name: "mover", owner: source, body: cov98SealMove(t, cipher, aad, append(row(moveBundleVersion, models.RuntimeDocker), cov98Frame([]byte("{}"))...)), want: "Firecracker sandbox"},
		{name: "import", owner: source, mover: true, body: cov98SealMove(t, cipher, aad, append(row(moveBundleVersion, models.RuntimeFirecracker), cov98Frame([]byte("{}"))...)), want: "snapshot-import-failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var srv *httptest.Server
			if tc.body != nil {
				srv = cov98ServeBody(t, tc.body)
			}
			c := &moveStubCluster{Noop: cluster.NewNoop(self, "", ""), self: self, owner: tc.owner, srv: srv}
			svc := &Service{store: cov98Store(t), cluster: c, cipher: cipher, logger: cov98Discard()}
			if tc.mover {
				svc.firecracker = &cov98BadMover{recordingRuntime: &recordingRuntime{}}
			}
			err := svc.ImportMove(ctx, id, source, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("import: %v", err)
			}
		})
	}
}

func TestCov98FinalizeResealOutboxFailures(t *testing.T) {
	ctx := context.Background()
	const id = "sb-fin"
	ref := secrets.FormatRef(id, "inc-1", secrets.RefVersion)
	now := time.Now().UTC()
	local := store.ClusterSecretRecord{
		Ref: ref, SandboxID: id, Version: secrets.RefVersion,
		Recipients: []string{"node-a", "live-b"}, SealedPayload: []byte("sealed"),
		SealGeneration: 2, CreatedAt: now, UpdatedAt: now,
	}
	placement := cluster.Placement{
		SandboxID: id, OwnerNodeID: "node-a", IncarnationID: "inc-1",
		SecretRecipients: []string{"node-a", "dead-a"}, SecretSealGeneration: 1,
	}
	newSvc := func(st *store.Store) *Service {
		return &Service{
			cfg:                  config.Config{EnableCluster: true},
			store:                st,
			cluster:              &resealPlacementCluster{Noop: cluster.NewNoop("node-a", "http://a", ""), placement: placement},
			testSecretPeerPusher: &fakePeerPusher{probeStrict: true, probeHolding: []string{"live-b"}},
			logger:               cov98Discard(),
		}
	}
	st := openSealTestStore(t)
	if _, err := st.PutClusterSecret(ctx, local); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertSecretPutOutbox(ctx, id, "inc-1", 2, []string{"live-b"}); err != nil {
		t.Fatal(err)
	}
	// Every remote recipient already holds the blob, so the put outbox is
	// deleted. A trigger on that delete is the persist failure.
	coverage97Exec(t, st, `CREATE TRIGGER cov98_putdel BEFORE DELETE ON cluster_secret_put_outbox BEGIN SELECT RAISE(ABORT, 'put outbox'); END`)
	svc := newSvc(st)
	if err := svc.finalizeResealedSecret(ctx, svc.cluster, placement, &local); err == nil || !strings.Contains(err.Error(), "put outbox") {
		t.Fatalf("put outbox: %v", err)
	}

	st2 := openSealTestStore(t)
	if _, err := st2.PutClusterSecret(ctx, local); err != nil {
		t.Fatal(err)
	}
	if err := st2.UpsertSecretPutOutbox(ctx, id, "inc-1", 2, []string{"live-b"}); err != nil {
		t.Fatal(err)
	}
	coverage97Exec(t, st2, `CREATE TRIGGER cov98_delout BEFORE INSERT ON cluster_secret_delete_outbox BEGIN SELECT RAISE(ABORT, 'retired'); END`)
	svc2 := newSvc(st2)
	if err := svc2.finalizeResealedSecret(ctx, svc2.cluster, placement, &local); err == nil || !strings.Contains(err.Error(), "retired") {
		t.Fatalf("delete outbox: %v", err)
	}

	st3 := openSealTestStore(t)
	if _, err := st3.PutClusterSecret(ctx, local); err != nil {
		t.Fatal(err)
	}
	if err := st3.UpsertSecretPutOutbox(ctx, id, "inc-1", 2, []string{"live-b"}); err != nil {
		t.Fatal(err)
	}
	svc3 := newSvc(st3)
	if err := svc3.finalizeResealedSecret(ctx, svc3.cluster, placement, &local); err != nil {
		t.Fatalf("finalize with a retired recipient: %v", err)
	}
}

func TestCov98DestroyWasmKVFailure(t *testing.T) {
	st := cov98Store(t)
	id := "sb-wasmdel"
	cov97Seed(t, st, &models.Sandbox{
		ID: id, Status: models.SandboxStatusStarted, Runtime: models.RuntimeWasm,
		AuditIncarnationID: "inc-" + id, Durability: models.DurabilityEphemeral,
	})
	if err := st.PutWasmStateKV(context.Background(), id, "k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	coverage97Exec(t, st, `CREATE TRIGGER cov98_kv BEFORE DELETE ON wasm_state_kv BEGIN SELECT RAISE(ABORT, 'kv'); END`)
	cipher := newTestCipher(t)
	rt := &recordingRuntime{}
	svc := &Service{
		store: st, wasm: rt, cipher: cipher, logger: cov98Discard(),
		secretProvider: secrets.NewLocalProvider(cipher, newSecretBlobStore(st)),
	}
	svc.SetWasmRuntime(rt)
	if err := svc.DestroySandbox(context.Background(), id); err == nil || !strings.Contains(err.Error(), "kv") {
		t.Fatalf("destroy: %v", err)
	}
}

type cov98DelCluster struct{ *cluster.Noop }

func (cov98DelCluster) DeletePlacementExact(context.Context, string, string, string) error {
	return errors.New("raft")
}

func TestCov98PlacementDeleteAndWasmImport(t *testing.T) {
	svc := &Service{
		cfg:     config.Config{EnableCluster: true, EnableWasm: true},
		cluster: &cov98DelCluster{Noop: cluster.NewNoop("node-a", "http://a", "")},
		logger:  cov98Discard(),
	}
	svc.deleteSelfOwnedClusterPlacement(context.Background(), cluster.Placement{
		SandboxID: "sb-del", OwnerNodeID: "node-a", IncarnationID: "inc-1",
	}, "destroy")
	if err := svc.ImportWasmMigration(context.Background(), "sb-wasm", "", strings.NewReader("not-a-tar")); err == nil {
		t.Fatal("expected a bad checkpoint tar to fail")
	}
}
