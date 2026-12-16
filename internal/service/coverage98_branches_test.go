package service

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/rootclient"
	"github.com/aerol-ai/microvm/internal/runtime"
	storepkg "github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/sandboxtoken"
	"github.com/aerol-ai/microvm/pkg/secrets"
	"golang.org/x/time/rate"
)

// cov98SigningCluster is a server's signing view whose record can disappear
// between the mode read and the key open. That gap is the only way
// signSandboxToken observes a nil key after it has already decided that
// servers sign.
type cov98SigningCluster struct {
	*cluster.Noop
	rec   cluster.ServerSigning
	have  bool
	flip  bool
	calls atomic.Int32
	lead  bool
}

func (c *cov98SigningCluster) ServerSigningRecord() (cluster.ServerSigning, bool) {
	if c.flip && c.calls.Add(1) > 1 {
		return cluster.ServerSigning{}, false
	}
	return c.rec, c.have
}

func (c *cov98SigningCluster) ServerSigningGate(bool) cluster.ServerSigningGate {
	return cluster.ServerSigningGate{}
}

func (c *cov98SigningCluster) WriteServerSigning(context.Context, cluster.ServerSigningWrite, bool) (cluster.ServerSigning, error) {
	return cluster.ServerSigning{}, nil
}

func (c *cov98SigningCluster) IsLeader() bool { return c.lead }

// cov98FeedCluster is a worker's signing feed. Upkeep takes this branch
// before the server one, and the fetch returns so the goroutine can see a
// cancelled context instead of sitting on the refresh ticker.
type cov98FeedCluster struct {
	*cluster.Noop
	fetched chan struct{}
}

func (c *cov98FeedCluster) FetchSigningKeys(context.Context) (cluster.SigningKeys, error) {
	select {
	case <-c.fetched:
	default:
		close(c.fetched)
	}
	return cluster.SigningKeys{}, nil
}

func (c *cov98FeedCluster) SignSandboxToken(context.Context, cluster.SandboxTokenSignRequest) (cluster.SandboxTokenSignResponse, error) {
	return cluster.SandboxTokenSignResponse{}, errors.New("no server")
}

func (c *cov98FeedCluster) SignIdentityToken(context.Context, cluster.IdentityTokenSignRequest) (cluster.IdentityTokenSignResponse, error) {
	return cluster.IdentityTokenSignResponse{}, errors.New("no server")
}

// cov98Preparer pulls images as well as moving snapshots, so prefetchMovedImage
// starts the goroutine it skips for a plain mover.
type cov98Preparer struct {
	done chan error
}

func (p *cov98Preparer) ExportSandboxSnapshot(context.Context, string, io.Writer) error {
	return nil
}
func (p *cov98Preparer) ImportSandboxSnapshot(context.Context, string, io.Reader) error {
	return nil
}
func (p *cov98Preparer) DropImportedSnapshot(context.Context, string) error { return nil }
func (p *cov98Preparer) PrepareImage(context.Context, string) error {
	err := errors.New("registry refused")
	p.done <- err
	return err
}

func cov98Store(t *testing.T) *storepkg.Store {
	t.Helper()
	st, err := storepkg.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func cov98Logger() *slog.Logger { return slog.New(slog.DiscardHandler) }

func TestCov98NilSinksAndPureBranches(t *testing.T) {
	ctx := context.Background()
	svc := &Service{logger: cov98Logger(), cfg: config.Config{NodeID: "node-a"}}
	// Consuming the once without a writer leaves the sink nil. ensure would
	// otherwise install the unavailable sink, which is not this branch.
	svc.UseAuditSinkForTest(nil)

	svc.RecordClusterJoin(cluster.JoinAuditEvent{})
	svc.RecordClusterUpgrade(cluster.UpgradeAuditEvent{})
	svc.RecordFailoverRefused(cluster.FailoverRefusal{})
	svc.RecordRootRefusal(ctx, rootclient.Refusal{})
	svc.RecordGuestAttestation(ctx, runtime.GuestAttestation{SandboxID: "sb"})
	svc.noteUnflushedFreshBoot(ctx, "sb", "owner", "no snapshot")
	svc.recordGuestRelease(ctx, "sb", cluster.GuestReleaseResponse{})
	svc.recordIdentityTokenIssued(&models.Sandbox{ID: "sb"}, "runner", cloudidentity.Token{})
	svc.emitAPIEvent(SecretAuditEvent{}, false)
	svc.emitKeyCustodyEvent(KindKeyRecovered, "test")
	svc.NoticeDecommission(ctx, []string{"sb"}, time.Now())

	// Attribution off, a blank id, and a missing sink each drop the decision
	// before a record is built. Learn-mode is the allowed reason that is kept.
	svc.emitEgressDecision("sb", "tcp", "example.com:443", false, "denied")
	var nilSvc *Service
	nilSvc.emitEgressDecision("sb", "tcp", "example.com:443", true, "")
	svc.cfg.EgressAttributionEnabled = true
	svc.emitEgressDecision("  ", "tcp", "example.com:443", true, "")
	svc.emitEgressDecision("sb", "tcp", "example.com:443", true, egressAuditReasonLearnMode)
	// The learn-mode reason is only copied once a writer exists.
	svc.UseAuditSinkForTest(&cb96Sink{})
	svc.emitEgressDecision("sb", "tcp", "example.com:443", true, egressAuditReasonLearnMode)

	if roleRank(controlplane.RoleViewer) != 0 {
		t.Fatal("a viewer ranks below the roles that can create a sandbox")
	}
	svc.identity.rand = strings.NewReader("seed")
	if svc.identityRand() == nil {
		t.Fatal("custom identity rand")
	}
	if classifyWakeError(errors.New("host capacity exhausted")) != "capacity" {
		t.Fatal("capacity string")
	}
	if classifyServiceMetricError(nil) != "" || classifySecretMetricError(nil) != "" {
		t.Fatal("nil metric errors")
	}
	if got := newEgressAuditQuota(1, 0, 0); got == nil || got.burst != 1 {
		t.Fatalf("burst floored = %+v", got)
	}
	if isRebuiltSpec(nil) || snapshotResolvableForCreate(ctx, nil) || snapshotImageIsOwnedTag(nil) {
		t.Fatal("nil inputs are not a rebuilt spec, a resolvable snapshot, or an owned tag")
	}
	if movedIdentityFrom(nil) != nil {
		t.Fatal("nil context has no moved identity")
	}
	if _, err := readMoveRow(bytes.NewReader([]byte{0, 0, 0, 0})); err == nil {
		t.Fatal("zero-length move row")
	}
	if _, err := platformOriginalDstPort(nil); err == nil {
		t.Fatal("original destination is linux-only")
	}

	domain, host, issuer := (&Service{cfg: config.Config{
		Domain: "sandboxes.example", IngressAdvertiseHost: "edge.example", TLSIssuer: "internal",
	}}).JoinPublicSetup()
	if domain != "sandboxes.example" || host != "edge.example" || issuer != "internal" {
		t.Fatalf("join setup = %q %q %q", domain, host, issuer)
	}
	if _, host, issuer = (&Service{cfg: config.Config{
		Domain: "sandboxes.example", IngressAdvertiseHost: "SANDBOXES.example", TLSIssuer: "acme",
	}}).JoinPublicSetup(); host != "" || issuer != "" {
		t.Fatalf("same host and external issuer leaked %q %q", host, issuer)
	}

	if svc.keyStoreNodeID() != "node-a" {
		t.Fatalf("node id = %q", svc.keyStoreNodeID())
	}
	svc.clusterReady.Store(true)
	if err := svc.EnsureClusterReady(ctx); err != nil {
		t.Fatal(err)
	}
	svc.netstatsReady.Store(true)
	if err := svc.EnsureNetstatsReady(ctx); err != nil {
		t.Fatal(err)
	}

	// Feature on, client unwired: the gateway answer is the no-op client.
	svc.cfg.EgressFQDNEnabled = true
	_ = svc.egressGateway()

	if !svc.mayBeAttached(ctx, &models.Sandbox{ID: "sb", NetworkAllowOut: []string{"example.com"}}) {
		t.Fatal("hostname policy may be attached")
	}
	closed := cov98Store(t)
	_ = closed.Close()
	if !(&Service{store: closed, logger: cov98Logger()}).mayBeAttached(ctx, &models.Sandbox{ID: "sb", NetworkBlockAll: true}) {
		t.Fatal("an unreadable install record counts as attached")
	}

	if err := svc.reapplyEgressOnStart(ctx, nil, &models.Sandbox{}); err != nil {
		t.Fatal(err)
	}
	if err := svc.reapplyEgressOnStart(ctx, nil, &models.Sandbox{NetworkBlockAll: true, Runtime: models.RuntimeWasm}); err == nil {
		t.Fatal("a runtime without host rules should refuse a block-all policy")
	}

	// commit after undo must not take the create lock again.
	(&earlyEgressAttach{ip: "10.0.0.1", settled: true}).commit()
	if err := (&earlyEgressAttach{}).OpenEgress(ctx); err == nil {
		t.Fatal("open before the address is reported")
	}
	gatewayReleaser{}.AddressKnown("10.0.0.1")

	timer := svc.restartAfter(time.Hour, func() {})
	if timer != nil {
		timer.Stop()
	}

	// An id that also carries '@' still skips digest pinning; a name that
	// does not parse does too, when no digest was asked for.
	digest := strings.Repeat("ab", 32)
	if err := pinImageDigest(&models.CreateSandboxRequest{Image: "sha256:abc@sha256:" + digest}); err != nil {
		t.Fatal(err)
	}
	if err := pinImageDigest(&models.CreateSandboxRequest{Image: "not a name@sha256:" + digest}); err != nil {
		t.Fatal(err)
	}

	svc.logSigningHeld(cluster.ServerSigningGate{})
	if _, _, err := (&serverKeys{}).SandboxTokenSigner(); err == nil {
		t.Fatal("empty key ring")
	}
	if _, ok := (&serverKeys{}).SandboxTokenVerifyKey(1); ok {
		t.Fatal("missing verify key")
	}
	if _, ok := (tokenKeySource{}).SandboxTokenVerifyKey(secrets.ServerKeyIDBit); ok {
		t.Fatal("server key bit with no server source")
	}

	if _, err := svc.SignIdentityTokenFor(ctx, "peer", false, cluster.IdentityTokenSignRequest{}); !errors.Is(err, ErrIdentityDisabled) {
		t.Fatalf("identity off: %v", err)
	}
	svc.cfg.IdentityIssuerURL = "https://id.example"
	if _, err := svc.SignIdentityTokenFor(ctx, "peer", false, cluster.IdentityTokenSignRequest{}); !errors.Is(err, ErrServerSigningOff) {
		t.Fatalf("no cluster: %v", err)
	}

	if err := svc.ImportMove(ctx, "sb", "other", nil); err == nil {
		t.Fatal("import without a cluster")
	}
	if _, err := svc.ownedIncarnation(ctx, "sb"); err == nil {
		t.Fatal("owned incarnation without a cluster")
	}
	svc.AttachCluster(cluster.NewNoop("self", "http://self", ""))
	if _, err := svc.ownedIncarnation(ctx, "sb"); err == nil {
		t.Fatal("this node does not own an unknown sandbox")
	}
	svc.ClearClusterForTest()

	clusterSvc := &Service{cfg: config.Config{EnableCluster: true}, logger: cov98Logger()}
	if err := clusterSvc.destroyUnmaterializedPlacement(ctx, "sb", storepkg.ErrNotFound); !errors.Is(err, storepkg.ErrNotFound) {
		t.Fatalf("destroy unmaterialized: %v", err)
	}
	if owned, _, err := clusterSvc.failoverRecreateStillOwned(ctx, "sb", cluster.PlacementSecrets{}); err != nil || !owned {
		t.Fatalf("failover outside a client = %v %v", owned, err)
	}

	// systemctl is absent here; the error return is the path this OS takes.
	if err := restartEgressGatewayUnit(ctx); err == nil {
		t.Fatal("systemctl restart should fail off Linux")
	}
}

func TestCov98SigningRecordGaps(t *testing.T) {
	ctx := context.Background()
	cipher := newTestCipher(t)
	short, err := cipher.EncryptWithAAD([]byte("short"), serverSigningAAD)
	if err != nil {
		t.Fatal(err)
	}

	noCipher := &Service{
		cfg:    config.Config{EnableCluster: true},
		logger: cov98Logger(),
		cipher: nil,
	}
	noCipher.AttachCluster(&cov98SigningCluster{Noop: cluster.NewNoop("self", "http://self", ""), have: true, rec: cluster.ServerSigning{Sealed: short}, lead: true})
	if _, err := noCipher.openServerKeys(); err == nil {
		t.Fatal("opening a seed needs the server key ring")
	}
	if _, err := noCipher.StartServerSigning(ctx); !errors.Is(err, ErrSandboxTokensUnavailable) {
		t.Fatalf("start without a cipher: %v", err)
	}

	badSeed := &Service{
		cfg:    config.Config{EnableCluster: true},
		logger: cov98Logger(),
		cipher: cipher,
	}
	badSeed.AttachCluster(&cov98SigningCluster{Noop: cluster.NewNoop("self", "http://self", ""), have: true, rec: cluster.ServerSigning{Sealed: short}, lead: true})
	if _, err := badSeed.openServerKeys(); !errors.Is(err, secrets.ErrServerSeed) {
		t.Fatalf("short seed: %v", err)
	}

	flip := &Service{cfg: config.Config{EnableCluster: true}, logger: cov98Logger(), cipher: cipher}
	flip.AttachCluster(&cov98SigningCluster{Noop: cluster.NewNoop("self", "http://self", ""), have: true, flip: true, lead: true})
	if _, _, err := flip.signSandboxToken(ctx, sandboxtoken.Claims{SandboxID: "sb"}); !errors.Is(err, ErrServerSigningOff) {
		t.Fatalf("record vanished: %v", err)
	}

	if _, err := (&Service{logger: cov98Logger()}).SigningKeysFeed(); !errors.Is(err, ErrServerSigningOff) {
		t.Fatalf("feed off a server: %v", err)
	}
}

func TestCov98SigningUpkeepGoroutines(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	feed := &cov98FeedCluster{Noop: cluster.NewNoop("self", "http://self", ""), fetched: make(chan struct{})}
	worker := &Service{cfg: config.Config{EnableCluster: true}, logger: cov98Logger()}
	worker.AttachCluster(feed)
	worker.StartServerSigningUpkeep(ctx)
	select {
	case <-feed.fetched:
	case <-time.After(5 * time.Second):
		t.Fatal("feed refresh did not run")
	}
	cancel()

	// A leader whose sealed seed does not open logs the failure and retries
	// until the context ends. Cancel before the call so the select returns
	// on the first pass instead of waiting out the upkeep ticker.
	ctx2, cancel2 := context.WithCancel(context.Background())
	cancel2()
	leader := &Service{cfg: config.Config{EnableCluster: true}, logger: cov98Logger(), cipher: newTestCipher(t)}
	leader.AttachCluster(&cov98SigningCluster{
		Noop: cluster.NewNoop("self", "http://self", ""),
		have: true, lead: true,
		rec: cluster.ServerSigning{Sealed: []byte("not-a-seed")},
	})
	leader.StartServerSigningUpkeep(ctx2)
	time.Sleep(50 * time.Millisecond)
}

func TestCov98RestartAlreadyScheduled(t *testing.T) {
	ctx := context.Background()
	st := cov98Store(t)
	at := time.Now().Add(time.Hour)
	sb := &models.Sandbox{
		ID:           "sb-restart",
		Status:       models.SandboxStatusStopped,
		StatusReason: models.StatusReasonCrashed,
		Runtime:      models.RuntimeDocker,
		Lifecycle:    models.Lifecycle{RestartOnFailure: true},
		RestartAt:    &at,
	}
	cov97Seed(t, st, sb)
	svc := &Service{store: st, logger: cov98Logger()}
	svc.scheduleRestartAfterFailure(ctx, sb.ID)
	svc.cancelRestartTimer(sb.ID)
}

func TestCov98VolumeDeleteRetry(t *testing.T) {
	st := cov98Store(t)
	svc := &Service{store: st, logger: cov98Logger()}
	vol := models.Volume{ID: "vol-missing", Tenant: "acme", Name: "data", Source: "mem://data", Backend: "memory"}
	svc.retrySandboxVolumeDelete("sb", vol, []time.Duration{0})

	_ = st.Close()
	closed := &Service{store: st, logger: cov98Logger()}
	closed.retrySandboxVolumeDelete("sb", vol, []time.Duration{0})
}

func TestCov98HoldForProfiles(t *testing.T) {
	ctx := context.Background()
	st := cov98Store(t)
	svc := &Service{store: st, logger: cov98Logger()}
	svc.holdForProfiles(ctx, &models.Sandbox{ID: "sb-stopped", Status: models.SandboxStatusStopped}, "profile_unavailable")
	svc.holdForProfiles(ctx, &models.Sandbox{ID: "sb-started", Status: models.SandboxStatusStarted, Runtime: models.RuntimeDocker}, "profile_unavailable")
}

func TestCov98APIFloodEdges(t *testing.T) {
	now := time.Now()
	c := newAPIFloodControl(apiFloodBudget, 1, 1, time.Second)
	c.burst = 0
	ev := auditlog.Event{SandboxID: "sb", Result: auditlog.APIResultError, Ref: "GET /v1/sandboxes", Caller: &auditlog.Caller{ID: "u", Kind: "user"}}
	if c.spend(ev, now) {
		t.Fatal("a zero burst should refuse the call")
	}
	ev2 := ev
	ev2.SandboxID = "sb-b"
	ev2.Caller = &auditlog.Caller{ID: "u2", Kind: "user"}
	_ = c.spend(ev2, now)
	ev3 := ev
	ev3.Caller = &auditlog.Caller{ID: "u3", Kind: "user"}
	_ = c.spend(ev3, now)
	c.buckets[apiBudgetKey(ev)].failed = true
	c.buckets[apiBudgetKey(ev)].suppressed = 2
	c.buckets[apiBudgetKey(ev)].firstSuppressed = now.Add(-time.Hour)
	c.buckets[apiBudgetKey(ev2)].suppressed = 1
	c.buckets[apiBudgetKey(ev2)].firstSuppressed = now.Add(-time.Hour)
	c.buckets[apiBudgetKey(ev3)].suppressed = 1
	c.buckets[apiBudgetKey(ev3)].firstSuppressed = now.Add(-time.Hour)
	if got := c.markers(now, true); len(got) != 3 {
		t.Fatalf("markers = %d", len(got))
	}

	c.window = time.Hour
	c.pending = map[apiCoalesceKey]*apiCoalesceEntry{
		{sandboxID: "a"}: {at: now, seq: 2},
		{sandboxID: "b"}: {at: now.Add(-time.Minute), seq: 1},
	}
	_ = c.dueMergedAt(now, false)

	// The cap is large on purpose: a full map of live callers is the only
	// way bucket refuses to track one more.
	full := &apiFloodControl{
		limit: rate.Limit(1), burst: 1, buckets: map[string]*apiBudgetEntry{},
	}
	for i := 0; i < egressQuotaMaxEntries; i++ {
		full.buckets[strconv.Itoa(i)] = &apiBudgetEntry{lastSeen: now}
	}
	if full.bucket(auditlog.Event{SandboxID: "overflow"}, now) != nil {
		t.Fatal("a full live map should leave the caller untracked")
	}
}

func TestCov98SpillClaimFailures(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, auditlog.LockFileName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, auditlog.SpillFileName), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sink := &fileAuditSink{}
	// The claim writes its label before the rename. A missing parent is the
	// write failing, which must not leave the spill half-moved.
	if _, err := sink.claimSpillFrom(dir, "worker-a", filepath.Join(t.TempDir(), "missing", "working")); err == nil {
		t.Fatal("claim label write should fail")
	}

	if err := os.WriteFile(filepath.Join(dir, auditlog.SpillFileName), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	working := filepath.Join(t.TempDir(), "working-dir")
	if err := os.Mkdir(working, 0o700); err != nil {
		t.Fatal(err)
	}
	// Renaming a file onto a directory fails; the label file is removed.
	if _, err := sink.claimSpillFrom(dir, "worker-a", working); err == nil {
		t.Fatal("claim rename onto a directory should fail")
	}
}

func TestCov98WasmTarCopyError(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "config.json", Mode: 0o600, Size: 32, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("not-enough")); err != nil {
		t.Fatal(err)
	}
	// Stop before the declared size so the reader fails mid-copy. Closing
	// the writer would pad the body and hide the error.
	r := io.MultiReader(&buf, cov98ShortReader{})
	if err := extractWasmCheckpointTar(r, filepath.Join(t.TempDir(), "out")); err == nil {
		t.Fatal("short tar body")
	}
}

type cov98ShortReader struct{}

func (cov98ShortReader) Read([]byte) (int, error) { return 0, errors.New("short") }

func TestCov98PrefetchAndRefanout(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	prep := &cov98Preparer{done: make(chan error, 1)}
	svc := &Service{logger: cov98Logger(), store: cov98Store(t)}
	svc.prefetchMovedImage(prep, "sb", "ghcr.io/example/app:1")
	select {
	case <-prep.done:
	case <-time.After(5 * time.Second):
		t.Fatal("prefetch did not run")
	}

	cancel()
	svc.StartServerSigningUpkeep(ctx) // not a signing cluster: returns immediately
	svc.startSecretRefanoutScan(ctx, nil)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		svc.secretRefanoutMu.Lock()
		running := svc.secretRefanoutRunning
		svc.secretRefanoutMu.Unlock()
		if !running {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("secret refanout scan did not finish")
}
