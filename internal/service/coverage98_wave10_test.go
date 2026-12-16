package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

func TestCov98ResealPassAndColumnFailures(t *testing.T) {
	ctx := context.Background()
	count := func(uint32, bool) {}
	unopenable := func() {}

	// No store and no CA file: the pass ends on the identity step's nil.
	empty := &Service{
		cfg:      config.Config{DBPath: filepath.Join(t.TempDir(), "state.db")},
		cluster:  cluster.NewNoop("node-a", "", ""),
		cipher:   newTestCipher(t),
		identity: identityState{backend: &cov98IDBackend{}},
	}
	if err := empty.resealPass(ctx, count, unopenable); err != nil {
		t.Fatalf("empty pass: %v", err)
	}

	revoked := newTestCipher(t)
	rec := cov98SealedIdentityKey(t, revoked)
	revoked.Revoke()
	failing := &Service{
		cfg:     config.Config{DBPath: filepath.Join(t.TempDir(), "state.db")},
		cluster: cluster.NewNoop("node-a", "", ""),
		cipher:  revoked,
		identity: identityState{backend: &cov98IDBackend{read: cloudidentity.KeySet{
			Keys: []cloudidentity.KeyRecord{rec},
		}}},
	}
	if err := failing.resealPass(ctx, count, unopenable); !errors.Is(err, secrets.ErrKeyRevoked) {
		t.Fatalf("identity reseal: %v", err)
	}

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "egress-ca", "ca.json"), 0o755); err != nil {
		t.Fatal(err)
	}
	ca := &Service{cfg: config.Config{DBPath: filepath.Join(dir, "state.db")}, cipher: newTestCipher(t)}
	if err := ca.resealEgressCA(count, unopenable); err == nil {
		t.Fatal("expected reading a directory as the CA file to fail")
	}

	st := cov98Store(t)
	cipher := newTestCipher(t)
	cov97Seed(t, st, &models.Sandbox{ID: "sb-seal", Status: models.SandboxStatusStopped})
	sealed, err := cipher.Encrypt([]byte("token"))
	if err != nil {
		t.Fatal(err)
	}
	coverage97Exec(t, st, `UPDATE sandboxes SET toolbox_token_sealed = x'`+bytesToHex(sealed)+`' WHERE id = 'sb-seal'`)
	cipher.Revoke()
	col := &Service{store: st, cipher: cipher, logger: cov98Discard()}
	if err := col.resealColumn(ctx, store.SealedToolboxToken, count, unopenable); !errors.Is(err, secrets.ErrKeyRevoked) {
		t.Fatalf("revoked column: %v", err)
	}
}

func bytesToHex(b []byte) string {
	const hexdigits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[i*2] = hexdigits[c>>4]
		out[i*2+1] = hexdigits[c&0x0f]
	}
	return string(out)
}

func TestCov98ResealSecretStoreFailure(t *testing.T) {
	ctx := context.Background()
	st := cov98Store(t)
	cipher := newTestCipher(t)
	cov98LocalSecret(t, st, cipher, "sb-reseal")
	old := cipher.CurrentKeyID()
	if err := cipher.SetRing([]secrets.RingKey{
		{ID: old},
		{ID: old + 1, Key: bytes.Repeat([]byte("n"), 32), Current: true},
	}); err != nil {
		t.Fatal(err)
	}
	coverage97Exec(t, st, `CREATE TRIGGER cov98_reseal BEFORE UPDATE ON cluster_secrets BEGIN SELECT RAISE(ABORT, 'reseal'); END`)
	svc := &Service{store: st, cipher: cipher, logger: cov98Discard()}
	if err := svc.resealLocalClusterSecrets(ctx, func(uint32, bool) {}); err != nil {
		t.Fatalf("a failed row write is logged: %v", err)
	}

	st2 := cov98Store(t)
	cipher2 := newTestCipher(t)
	cov98LocalSecret(t, st2, cipher2, "sb-revoked")
	cipher2.Revoke()
	rev := &Service{store: st2, cipher: cipher2}
	if err := rev.resealLocalClusterSecrets(ctx, func(uint32, bool) {}); !errors.Is(err, secrets.ErrKeyRevoked) {
		t.Fatalf("revoked envelope: %v", err)
	}
}

func TestCov98SecretIdentityAndResizeEdges(t *testing.T) {
	ctx := context.Background()
	cipher := newTestCipher(t)
	idSvc := &Service{cipher: cipher, cluster: cluster.NewNoop("node-a", "", "")}
	sealed, err := cipher.EncryptWithAAD([]byte("not-a-key"), cloudidentity.SealAAD("kid"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := idSvc.openIdentityKey(cloudidentity.KeyRecord{ID: "kid", SealedPrivate: sealed}); err == nil {
		t.Fatal("expected a non-key to fail to parse")
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := (&Service{}).ResizeSandbox(canceled, "sb", models.ResizeSandboxRequest{}); err == nil {
		t.Fatal("expected a canceled resize to fail")
	}

	closed := closedStoreForTest(t)
	rows, ok := (&Service{store: closed, logger: cov98Discard()}).localArtifactRows(ctx, cluster.ArtifactKindTemplate)
	if ok || rows != nil {
		t.Fatalf("closed catalogue: ok=%v rows=%v", ok, rows)
	}
}

type cov98WasmCluster struct {
	*cluster.Noop
	ownerErr error
	owner    cluster.OwnerInfo
	members  []cluster.Member
	drained  bool
}

func (c *cov98WasmCluster) OwnerOf(string) (cluster.OwnerInfo, error) {
	if c.ownerErr != nil {
		return cluster.OwnerInfo{}, c.ownerErr
	}
	return c.owner, nil
}
func (c *cov98WasmCluster) Members() []cluster.Member { return c.members }
func (c *cov98WasmCluster) IsNodeDrained(string) bool { return c.drained }
func (c *cov98WasmCluster) PlacementOf(string) (cluster.Placement, bool) {
	return cluster.Placement{}, false
}

func TestCov98WasmMigrateRefusals(t *testing.T) {
	ctx := context.Background()
	live := []cluster.Member{{NodeID: "node-b", Alive: true, APIURL: "http://b"}}
	cases := []struct {
		name string
		c    *cov98WasmCluster
		want string
	}{
		{name: "owner", c: &cov98WasmCluster{ownerErr: errors.New("owner")}, want: "owner"},
		{name: "missing", c: &cov98WasmCluster{owner: cluster.OwnerInfo{NodeID: "node-a", IsSelf: true}}, want: "not found"},
		{name: "drained", c: &cov98WasmCluster{
			owner: cluster.OwnerInfo{NodeID: "node-c"}, members: live, drained: true,
		}, want: "drained"},
		{name: "remote", c: &cov98WasmCluster{
			owner: cluster.OwnerInfo{NodeID: "node-c"}, members: live,
		}, want: "export"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.c.Noop = cluster.NewNoop("node-a", "http://a", "")
			svc := &Service{cfg: config.Config{EnableCluster: true, EnableWasm: true}, cluster: tc.c}
			_, err := svc.MigrateWasmSandboxToNode(ctx, "sb-mig", "node-b")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("migrate: %v", err)
			}
		})
	}
}

func TestCov98ProfileReapplyReadError(t *testing.T) {
	st := cov98Store(t)
	cov97Seed(t, st, &models.Sandbox{ID: "sb-prof", Status: models.SandboxStatusStarted, OwnerRef: "team:acme"})
	coverage97Exec(t, st, `INSERT INTO sandbox_egress_profiles (sandbox_id, owner_ref, profile, position) VALUES ('sb-prof', 'team:acme', 'custom', 0)`)
	coverage97Exec(t, st, `DROP TABLE egress_profiles`)
	svc := &Service{store: st, logger: cov98Discard()}
	svc.reapplyEgressProfiles(context.Background())
}

type cov98HoldRT struct{ *recordingRuntime }

func (cov98HoldRT) ApplyEgressHold(string) error { return errors.New("hold") }
func (cov98HoldRT) ClearEgressHold(string) error { return nil }

func TestCov98EgressHoldFailures(t *testing.T) {
	ctx := context.Background()
	st := cov98Store(t)
	coverage97Exec(t, st, `CREATE TRIGGER cov98_hold BEFORE INSERT ON sandbox_egress BEGIN SELECT RAISE(ABORT, 'hold'); END`)
	svc := &Service{store: st, logger: cov98Discard()}
	svc.holdSandboxEgressLocked(ctx, &models.Sandbox{ID: "sb-hold"}, nil, "apply_failed")

	st2 := cov98Store(t)
	rt := &cov98HoldRT{recordingRuntime: &recordingRuntime{}}
	svc2 := &Service{store: st2, logger: cov98Discard()}
	svc2.holdSandboxEgressLocked(ctx, &models.Sandbox{ID: "sb-hold2", ContainerIP: "10.1.0.1"}, rt, "apply_failed")
}

func TestCov98ImportMoveTrailingBytes(t *testing.T) {
	ctx := context.Background()
	cipher := newTestCipher(t)
	const (
		self   = "worker-b"
		source = "worker-a"
		id     = "sb-tail"
	)
	raw, err := json.Marshal(moveRow{Version: moveBundleVersion, Sandbox: models.Sandbox{ID: id, Runtime: models.RuntimeFirecracker}})
	if err != nil {
		t.Fatal(err)
	}
	// A full chunk, then a final chunk with its tail cut off. The row and
	// audit are read first; the copy that proves the stream then fails.
	payload := append(append(cov98Frame(raw), cov98Frame([]byte("{}"))...), bytes.Repeat([]byte("p"), 70<<10)...)
	body := cov98SealMove(t, cipher, cluster.MoveBundleAAD(id, "inc-1", self), payload)
	body = body[:len(body)-8]
	c := &moveStubCluster{
		Noop: cluster.NewNoop(self, "", ""), self: self, owner: source,
		srv: cov98ServeBody(t, body),
	}
	svc := &Service{
		store: cov98Store(t), cluster: c, cipher: cipher, logger: cov98Discard(),
		firecracker: &cov98NilMover{recordingRuntime: &recordingRuntime{}},
	}
	if err := svc.ImportMove(ctx, id, source, nil); err == nil {
		t.Fatal("expected the trailing bytes to fail the import")
	}
}

type cov98NilMover struct{ *recordingRuntime }

func (cov98NilMover) ExportSandboxSnapshot(context.Context, string, io.Writer) error { return nil }
func (cov98NilMover) ImportSandboxSnapshot(context.Context, string, io.Reader) error { return nil }
func (cov98NilMover) DropImportedSnapshot(context.Context, string) error             { return nil }

func TestCov98FloodEvaluatorStopped(t *testing.T) {
	svc := &Service{}
	svc.apiFlood.control = &apiFloodControl{}
	svc.apiFlood.configured = apiFloodCoalesce
	svc.apiFlood.stopped = true
	svc.startAPIFloodEvaluator()
}
