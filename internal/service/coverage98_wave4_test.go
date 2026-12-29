package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// cov98SigningFeed is both a server's signing record and a worker's feed,
// so a sign call takes the feed after the mode has already said servers sign.
type cov98SigningFeed struct {
	*cluster.Noop
}

func (c *cov98SigningFeed) ServerSigningRecord() (cluster.ServerSigning, bool) {
	return cluster.ServerSigning{}, true
}
func (c *cov98SigningFeed) ServerSigningGate(bool) cluster.ServerSigningGate {
	return cluster.ServerSigningGate{}
}
func (c *cov98SigningFeed) WriteServerSigning(context.Context, cluster.ServerSigningWrite, bool) (cluster.ServerSigning, error) {
	return cluster.ServerSigning{}, nil
}
func (c *cov98SigningFeed) IsLeader() bool { return true }
func (c *cov98SigningFeed) FetchSigningKeys(context.Context) (cluster.SigningKeys, error) {
	return cluster.SigningKeys{}, nil
}
func (c *cov98SigningFeed) SignSandboxToken(context.Context, cluster.SandboxTokenSignRequest) (cluster.SandboxTokenSignResponse, error) {
	return cluster.SandboxTokenSignResponse{}, errors.New("no server")
}
func (c *cov98SigningFeed) SignIdentityToken(context.Context, cluster.IdentityTokenSignRequest) (cluster.IdentityTokenSignResponse, error) {
	return cluster.IdentityTokenSignResponse{}, errors.New("no server")
}

type cov98RetainFail struct{ *fakeGateway }

func (cov98RetainFail) RetainLearned(context.Context, []string) error {
	return errors.New("retain")
}

type cov98DurableSink struct{}

func (cov98DurableSink) Emit(SecretAuditEvent) {}

func (cov98DurableSink) EmitDurable(SecretAuditEvent) error { return errors.New("disk") }

func TestCov98MovesAndIdentity(t *testing.T) {
	ctx := context.Background()
	open := cov98Store(t)
	svc := &Service{store: open, logger: cov98Logger()}
	if err := svc.dropImport(ctx, "missing", ""); err != nil {
		t.Fatal(err)
	}
	row := &models.Sandbox{
		ID: "sb-moved", Status: models.SandboxStatusStopped, Runtime: models.RuntimeFirecracker,
		StatusReason: statusReasonMovedIn,
	}
	cov97Seed(t, open, row)
	if err := svc.dropImport(ctx, row.ID, ""); err == nil {
		t.Fatal("a moved firecracker row has no runtime to drop")
	}

	closed := cov98Store(t)
	_ = closed.Close()
	down := &Service{store: closed, logger: cov98Logger()}
	if _, _, err := down.localMoveLifetime(ctx, "sb"); err == nil {
		t.Fatal("closed store")
	}
	if err := down.dropImport(ctx, "sb", ""); err == nil {
		t.Fatal("closed store")
	}
	down.recordMovedIn(ctx, "sb")

	if done, err := svc.pushIdentityTokenByID(ctx, "gone", "start"); !done || err != nil {
		t.Fatalf("missing identity = %v %v", done, err)
	}
	if svc.refreshOne(ctx, store.SandboxIdentity{SandboxID: "gone"}) {
		t.Fatal("missing sandbox refreshed")
	}

	signed := &Service{logger: cov98Logger(), cfg: config.Config{EnableCluster: true}}
	signed.AttachCluster(&cov98SigningFeed{Noop: cluster.NewNoop("self", "http://self", "")})
	if _, err := signed.signIdentityToken(ctx, &models.Sandbox{ID: "sb"}, store.SandboxIdentity{}); err == nil {
		t.Fatal("feed should refuse the signature")
	}
}

func TestCov98AuditAndCustodyEdges(t *testing.T) {
	ctx := context.Background()
	svc := &Service{logger: cov98Logger(), cfg: config.Config{EgressAttributionEnabled: true}}
	svc.UseAuditSinkForTest(nil)
	svc.emitEgressAudit("sb", "net", "example.com")
	svc.startSecretAuditPruneTicker()

	dir := t.TempDir()
	auditDir := filepath.Join(dir, "audit")
	if err := os.MkdirAll(auditDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(auditDir, "key-custody.last"), 0o700); err != nil {
		t.Fatal(err)
	}
	unreadable := &Service{logger: cov98Logger(), cfg: config.Config{DBPath: filepath.Join(dir, "state.db")}}
	unreadable.UseAuditSinkForTest(cov98DurableSink{})
	unreadable.RecordKeyCustody()

	if err := os.Remove(filepath.Join(auditDir, "key-custody.last")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(auditDir, "key-custody.last"), []byte("wrapped\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	unreadable.RecordKeyCustody()
	_ = ctx
}

func TestCov98EgressRetainAndCA(t *testing.T) {
	ctx := context.Background()
	closed := cov98Store(t)
	_ = closed.Close()
	down := &Service{store: closed, logger: cov98Logger(), cfg: config.Config{EgressFQDNEnabled: true}}
	down.retainLearnedLocked(ctx)
	down.retryEgressHolds(ctx)

	open := cov98Store(t)
	row := &models.Sandbox{ID: "sb", Status: models.SandboxStatusStopped, Runtime: models.RuntimeDocker}
	cov97Seed(t, open, row)
	if err := open.SetEgressHoldRanked(ctx, row.ID, egressHoldLayoutLost, map[string]int{egressHoldLayoutLost: 1}, row.CreatedAt); err != nil {
		t.Fatal(err)
	}
	live := &Service{store: open, logger: cov98Logger(), cfg: config.Config{EgressFQDNEnabled: true}}
	live.retryEgressHolds(ctx)
	gw := newFakeGateway()
	live.egressWired.Store(&egressWiring{api: cov98RetainFail{gw}})
	live.retainLearnedLocked(ctx)

	parent := filepath.Join(t.TempDir(), "notdir")
	if err := os.WriteFile(parent, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	maker := &Service{
		logger: cov98Logger(), cipher: newTestCipher(t),
		cfg: config.Config{DBPath: filepath.Join(parent, "state.db")},
	}
	maker.AttachCluster(cluster.NewNoop("node-a", "http://self", ""))
	if _, err := maker.createEgressCA(); err == nil {
		t.Fatal("CA directory parent is a file")
	}

	ready := &Service{
		logger: cov98Logger(), cipher: newTestCipher(t),
		cfg: config.Config{DBPath: filepath.Join(t.TempDir(), "state.db"), EgressFQDNEnabled: true},
	}
	// DBPath is set, so its first audit record below starts the audit sink
	// in that TempDir: stop the writer first (see
	// TestKeyRingsOpenSingleRingRows).
	t.Cleanup(ready.CloseSecretAuditSink)
	var wg sync.WaitGroup
	start := make(chan struct{})
	wg.Add(2)
	for i := 0; i < 2; i++ {
		go func() {
			defer wg.Done()
			<-start
			_, _ = ready.ensureEgressCA()
		}()
	}
	close(start)
	wg.Wait()

	ca := egress.InspectCA{CertPEM: []byte("pem")}
	ready.egressCA.Store(&ca)
	ready.egressReady.Store(true)
	ready.egressCAPushed.Store(true)
	ready.egressWired.Store(&egressWiring{api: newFakeGateway()})
	if _, _, err := ready.prepareInspect(ctx, nil, nil); err != nil {
		t.Fatal(err)
	}
	ready.store = closed
	if err := ready.checkInjectKeys(ctx, &models.Sandbox{ID: "sb"}, []string{"TOKEN"}); err == nil {
		t.Fatal("no sealed env")
	}
	if got := ready.egressSecrets(ctx, &models.Sandbox{
		ID: "sb", NetworkEgressRules: []models.EgressRule{{
			Inject: &models.EgressInject{Header: "Authorization", SecretRef: "env:TOKEN"},
		}},
	}); got != nil {
		t.Fatalf("secrets = %v", got)
	}
}
