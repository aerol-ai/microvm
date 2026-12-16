package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/runtime"
	storepkg "github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/caddy"
	"github.com/aerol-ai/microvm/pkg/models"
)

// cov98AcceptListener fails the first Accept with an error that is not
// "listener closed", then blocks so the accept loop can be stopped.
type cov98AcceptListener struct {
	mu    sync.Mutex
	n     int
	block chan struct{}
}

func (l *cov98AcceptListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	n := l.n
	l.n++
	l.mu.Unlock()
	if n == 0 {
		return nil, errors.New("accept")
	}
	<-l.block
	return nil, net.ErrClosed
}

func (l *cov98AcceptListener) Close() error { return nil }
func (l *cov98AcceptListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
}

// cov98PodView is a pod driver that reports one parked address held by
// another pod, so the parked entry is left out of the gateway sync.
type cov98PodView struct{ *recordingRuntime }

func (cov98PodView) ParkedAddresses() []runtime.ParkedAddress {
	return []runtime.ParkedAddress{{ID: "pod-a", IP: "10.9.0.1"}}
}

func (cov98PodView) AddressHolders() (map[string][]string, bool) {
	return map[string][]string{"10.9.0.1": {"pod-b"}}, true
}

func TestCov98PoolsPortsAndWake(t *testing.T) {
	ctx := context.Background()

	// One worker is inside the checkpoint callback, so the next sandbox
	// cannot be queued. Cancelling then takes the pool's done path.
	pool := &Service{logger: cov98Logger(), cfg: config.Config{WasmCheckpointMaxParallel: 1}}
	started := make(chan struct{})
	release := make(chan struct{})
	pctx, cancel := context.WithCancel(ctx)
	go func() {
		<-started
		cancel()
		time.Sleep(20 * time.Millisecond)
		close(release)
	}()
	err := pool.runWasmCheckpointPool(pctx, []*models.Sandbox{{ID: "a"}, {ID: "b"}}, func(sb *models.Sandbox) error {
		if sb.ID == "a" {
			close(started)
			<-release
		}
		return nil
	})
	if err == nil {
		t.Fatal("cancelled checkpoint pool")
	}

	// The host-port reservation itself fails (store already closed), so the
	// candidate is returned without walking the rest of the pool.
	closed := cov98Store(t)
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	ports := &Service{
		store: closed, logger: cov98Logger(),
		caddy: caddy.New(config.Config{EnableCaddy: false, HTTPClientTimeout: time.Second}),
		cfg:   config.Config{L4PortRangeStart: 20000, L4PortRangeEnd: 20002},
	}
	if _, _, _, err := ports.allocateHostPort(ctx, "sb-ports", 80, time.Now(), 0); err == nil {
		t.Fatal("closed store should refuse the host port")
	}

	// A push with a lifetime and a failing registry is logged and dropped.
	pusher := &Service{logger: cov98Logger(), wasmCheckpointPusher: failingWasmCheckpointPusher{}}
	pusher.pushWasmCheckpointBestEffort("sb", "inc", t.TempDir())

	// Accept fails for a reason other than the listener being closed.
	block := make(chan struct{})
	ln := &cov98AcceptListener{block: block}
	actx, acancel := context.WithCancel(ctx)
	go ports.acceptL4Redirect(actx, ln)
	time.Sleep(30 * time.Millisecond)
	acancel()
	close(block)
	time.Sleep(30 * time.Millisecond)

	// A hold DROP the runtime cannot lift stays in the clear result.
	_ = clearRules(&cov98Holder{recordingRuntime: &recordingRuntime{}, clearErr: errors.New("clear")}, "10.4.0.1", ruleClear{hold: true}, func(error) {})

	// The parked pod's address is already held by a different pod.
	parked := &Service{
		logger: cov98Logger(),
		cfg: config.Config{
			ContainerEngine: models.ContainerEngineKubepod,
			Kubepod:         config.KubepodConfig{EgressService: "egress"},
		},
		kubepod: cov98PodView{recordingRuntime: &recordingRuntime{}},
	}
	if got := parked.parkedEgressSpecs(map[string][]string{"10.9.0.1": {"pod-b"}}, nil); len(got) != 0 {
		t.Fatalf("parked specs = %d", len(got))
	}
}

func TestCov98WakeRereadAndEarlyUndo(t *testing.T) {
	ctx := context.Background()
	st := cov98Store(t)
	svc := &Service{store: st, logger: cov98Logger(), cfg: config.Config{EnableServerless: true}}
	armed := true
	sb := &models.Sandbox{
		ID: "sb-wake", Status: models.SandboxStatusStopped, Runtime: models.RuntimeDocker,
		Lifecycle: models.Lifecycle{Serverless: true}, WakeArmed: true, AllowPublicTraffic: &armed,
	}
	cov97Seed(t, st, sb)

	// Hold the wake flight so the re-read happens after the store is closed.
	flight := svc.wakeFlightFor(sb.ID)
	flight.mu.Lock()
	wakeErr := make(chan error, 1)
	go func() {
		_, _, err := svc.ensureSandboxAwake(ctx, sb.ID)
		wakeErr <- err
	}()
	time.Sleep(50 * time.Millisecond)
	if err := st.Close(); err != nil {
		flight.mu.Unlock()
		t.Fatal(err)
	}
	flight.mu.Unlock()
	select {
	case err := <-wakeErr:
		if err == nil {
			t.Fatal("wake re-read")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("wake did not return")
	}

	// Early attach undo cannot tell whether the row committed.
	done := make(chan struct{})
	close(done)
	early := &earlyEgressAttach{
		s: svc, ctx: ctx, sb: models.Sandbox{ID: "sb-early"}, ip: "10.8.0.1", done: done,
	}
	early.undo()

	// Wake reconstruction installs the route, then the store write fails.
	allow := true
	recon := &Service{
		store: closedStoreForTest(t), logger: cov98Logger(),
		routeWriter: noopRouteWriter{},
		cfg:         config.Config{EnableServerless: true},
	}
	recon.ReconstructWakeArmedIfNeeded(ctx, &models.Sandbox{
		ID: "sb-recon", Status: models.SandboxStatusStopped,
		Lifecycle: models.Lifecycle{Serverless: true}, AllowPublicTraffic: &allow,
		ExposedPorts: []models.ExposedPort{{Port: 8080, Protocol: models.ExposedPortProtocolHTTP}},
	})
}

// cov98PortCluster fails selected exposed-port records so the host-port
// allocator takes the branches that only run once the cluster has the route.
type cov98PortCluster struct {
	*cluster.Noop
	calls     int
	reserved  int
	hardAfter int
	failHost  int
}

func (c *cov98PortCluster) AddExposedPort(_ context.Context, _ string, _ int, route cluster.ExposedPortRoute) error {
	c.calls++
	if c.failHost > 0 && route.HostPort == c.failHost {
		return errors.New("record existing")
	}
	if c.reserved > 0 && c.calls <= c.reserved {
		return cluster.ErrHostPortReserved
	}
	if c.hardAfter > 0 && c.calls > c.hardAfter {
		return errors.New("linear scan")
	}
	return nil
}

func cov98PortService(t *testing.T, st *storepkg.Store, cl cluster.Client, start, end int) *Service {
	t.Helper()
	svc := &Service{
		store: st, logger: cov98Logger(),
		caddy: caddy.New(config.Config{EnableCaddy: false, HTTPClientTimeout: time.Second}),
		cfg: config.Config{
			EnableCluster: true, NodeID: "n1",
			L4PortRangeStart: start, L4PortRangeEnd: end,
		},
	}
	svc.AttachCluster(cl)
	return svc
}

func TestCov98HostPortPool(t *testing.T) {
	ctx := context.Background()
	now := time.Now()

	// The cluster recorded the candidate, then the local reserve failed.
	closed := closedStoreForTest(t)
	closedSvc := cov98PortService(t, closed, cluster.NewNoop("n1", "", ""), 20000, 20001)
	if _, _, _, err := closedSvc.allocateHostPort(ctx, "sb", 80, now, 20000); err == nil {
		t.Fatal("closed store with a recorded cluster route")
	}

	st := cov98Store(t)
	cov97Seed(t, st, &models.Sandbox{ID: "sb-http", Runtime: models.RuntimeDocker})
	if err := st.UpsertPort(ctx, models.ExposedPort{
		SandboxID: "sb-http", Port: 80, Protocol: models.ExposedPortProtocolHTTP,
		HostPort: 20001, PublicURL: "tcp://127.0.0.1:20001", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	coverage97Exec(t, st, `UPDATE exposed_ports SET protocol = '' WHERE sandbox_id = 'sb-http'`)
	blank := cov98PortService(t, st, cluster.NewNoop("n1", "", ""), 20000, 20002)
	if _, _, _, err := blank.allocateHostPort(ctx, "sb-http", 80, now, 20000); err == nil {
		t.Fatal("blank protocol should refuse the existing exposure")
	}

	cov97Seed(t, st, &models.Sandbox{ID: "sb-tcp", Runtime: models.RuntimeDocker})
	if err := st.UpsertPort(ctx, models.ExposedPort{
		SandboxID: "sb-tcp", Port: 81, Protocol: models.ExposedPortProtocolTCP,
		HostPort: 20050, PublicURL: "tcp://127.0.0.1:20050", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	moved := &cov98PortCluster{Noop: cluster.NewNoop("n1", "", ""), failHost: 20050}
	movedSvc := cov98PortService(t, st, moved, 20040, 20050)
	if _, _, _, err := movedSvc.allocateHostPort(ctx, "sb-tcp", 81, now, 20040); err == nil {
		t.Fatal("recording the existing host port")
	}

	// Other sandboxes own both host ports, so each recorded route is dropped.
	cov97Seed(t, st, &models.Sandbox{ID: "sb-owner", Runtime: models.RuntimeDocker})
	cov97Seed(t, st, &models.Sandbox{ID: "sb-owner-b", Runtime: models.RuntimeDocker})
	cov97Seed(t, st, &models.Sandbox{ID: "sb-other", Runtime: models.RuntimeDocker})
	for _, row := range []models.ExposedPort{
		{SandboxID: "sb-owner", Port: 90, HostPort: 20100},
		{SandboxID: "sb-owner-b", Port: 91, HostPort: 20101},
	} {
		row.Protocol = models.ExposedPortProtocolTCP
		row.PublicURL = "tcp://127.0.0.1"
		row.CreatedAt = now
		if err := st.UpsertPort(ctx, row); err != nil {
			t.Fatal(err)
		}
	}
	taken := cov98PortService(t, st, cluster.NewNoop("n1", "", ""), 20100, 20101)
	if _, _, _, err := taken.allocateHostPort(ctx, "sb-other", 90, now, 0); err == nil {
		t.Fatal("exhausted pool")
	}

	// Random attempts are told the port is reserved; the linear scan then fails.
	scan := &cov98PortCluster{Noop: cluster.NewNoop("n1", "", ""), reserved: allocatorRandomAttempts, hardAfter: allocatorRandomAttempts}
	scanSvc := cov98PortService(t, st, scan, 20200, 20201)
	if _, _, _, err := scanSvc.allocateHostPort(ctx, "sb-scan", 90, now, 0); err == nil {
		t.Fatal("linear scan")
	}

	// The same reserved answers, then the linear scan's first free port is taken.
	okCl := &cov98PortCluster{Noop: cluster.NewNoop("n1", "", ""), reserved: allocatorRandomAttempts}
	okSvc := cov98PortService(t, st, okCl, 20300, 20301)
	cov97Seed(t, st, &models.Sandbox{ID: "sb-scan-ok", Runtime: models.RuntimeDocker})
	if _, _, _, err := okSvc.allocateHostPort(ctx, "sb-scan-ok", 91, now, 0); err != nil {
		t.Fatal(err)
	}
}

func TestCov98ResealDeadRecipient(t *testing.T) {
	ctx := context.Background()
	cl := cluster.NewNoop("n1", "http://127.0.0.1", "")
	svc := &Service{
		logger: cov98Logger(),
		cfg:    config.Config{EnableCluster: true, NodeID: "n1", SecretRecipientBackupCount: 2},
	}
	svc.AttachCluster(cl)
	err := svc.expandAndResealDeadSecretTargetsForPlacement(ctx, cl, cluster.Placement{
		SandboxID: "sb-reseal", IncarnationID: "inc-1", OwnerNodeID: "n1",
		SecretRecipients:     []string{"n1", "gone"},
		SecretSealGeneration: 1,
	})
	if err == nil {
		t.Fatal("reseal with no replacement backup")
	}
}

func TestCov98CreateRollbackDuplicates(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{leftover: map[string]bool{"sb-runtime-dup": true}}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	rt.onCreate = func(id string) {
		cov97Seed(t, st, &models.Sandbox{ID: id, Runtime: models.RuntimeDocker, Status: models.SandboxStatusStarted})
	}
	resp, err := svc.CreateSandboxWithID(ctx, models.CreateSandboxRequest{Image: "alpine:3.20"}, "sb-runtime-dup")
	if err != nil || resp == nil || !resp.Replayed {
		t.Fatalf("runtime duplicate = %v %v", resp, err)
	}

	rt2 := &recordingRuntime{}
	svc2, st2, _ := newServiceRuntimeHarness(t, rt2)
	rt2.onCreate = func(id string) {
		cov97Seed(t, st2, &models.Sandbox{ID: id, Runtime: models.RuntimeDocker, Status: models.SandboxStatusStarted})
		coverage97Exec(t, st2, `INSERT INTO sandbox_create_digests (sandbox_id, digest) VALUES ('sb-store-dup', 'hmac:k1:stored')`)
	}
	_, err = svc2.CreateSandboxWithID(ctx, models.CreateSandboxRequest{
		Image: "alpine:3.20", CreateRequestDigests: []string{"hmac:k1:other"},
	}, "sb-store-dup")
	if err == nil {
		t.Fatal("digest mismatch should refuse the persisted duplicate")
	}
}

// cov98ExportFail is a snapshot mover whose export fails after the bundle
// header has been sealed.
type cov98ExportFail struct{ *fakeMoverRuntime }

func (cov98ExportFail) ExportSandboxSnapshot(context.Context, string, io.Writer) error {
	return errors.New("export")
}

// cov98NWriter fails once it has accepted n bytes, so a sealed export can
// fail on its header or on a later frame.
type cov98NWriter struct{ n int }

func (w *cov98NWriter) Write(p []byte) (int, error) {
	if w.n <= 0 {
		return 0, errors.New("full")
	}
	if len(p) > w.n {
		p = p[:w.n]
	}
	w.n -= len(p)
	return len(p), nil
}

// cov98BlockReclaim blocks in Reclaim until release is closed, after
// signalling that the first delete has started.
type cov98BlockReclaim struct {
	once    sync.Once
	entered chan struct{}
	release chan struct{}
	cancel  func()
}

func (r *cov98BlockReclaim) Reclaim(context.Context, string, string) error {
	// Cancel while this worker still holds the only slot, so the sender's
	// next hand-off takes the context path instead of another job.
	r.once.Do(func() {
		if r.cancel != nil {
			r.cancel()
		}
		close(r.entered)
	})
	<-r.release
	return nil
}

func TestCov98MoveExportAndVolumeCancel(t *testing.T) {
	ctx := context.Background()
	cipher := newTestCipher(t)
	src, rt, _ := moveWorker(t, "worker-a", cipher)
	src.firecracker = &cov98ExportFail{fakeMoverRuntime: rt}
	if err := src.store.Create(ctx, &models.Sandbox{
		ID: "sb-vm", Name: "sb-vm", Image: "alpine", Runtime: models.RuntimeFirecracker,
		Status: models.SandboxStatusStarted, ContainerID: "vm", ToolboxToken: "guest-token",
	}); err != nil {
		t.Fatal(err)
	}
	if got := src.ReleaseForSnapshotMove(ctx, "sb-vm", "worker-b", "", "", ""); got != MoveReleased {
		t.Fatalf("release = %q", got)
	}
	if err := src.ExportMove(ctx, "sb-vm", "worker-b", &cov98NWriter{}); err == nil {
		t.Fatal("export header write")
	}
	// take() consumed the target. Name it again for the export that fails
	// inside the mover, after the row is sealed.
	src.moveTargets.set("sb-vm", "worker-b")
	if err := src.ExportMove(ctx, "sb-vm", "worker-b", &bytes.Buffer{}); err == nil {
		t.Fatal("export snapshot")
	}

	vols := enabledVolumeService(t)
	vols.logger = cov98Logger()
	vols.cfg.PlatformVolumes.ReclaimConcurrency = 1
	vctx, cancel := context.WithCancel(ctx)
	block := &cov98BlockReclaim{entered: make(chan struct{}), release: make(chan struct{}), cancel: cancel}
	vols.SetVolumeReclaimer(block)
	for i, name := range []string{"data", "logs", "cache", "tmp"} {
		seedDeletedVolume(t, vols, fmt.Sprintf("v%d", i), name, "aerol-volumes/volumes/"+testVolTenant+"/"+name)
	}
	if pending, err := vols.store.ListPendingVolumeDeletions(ctx); err != nil || len(pending) < 2 {
		t.Fatalf("pending deletions = %d (%v)", len(pending), err)
	}
	done := make(chan struct{})
	go func() {
		vols.runVolumeReclaim(vctx)
		close(done)
	}()
	select {
	case <-block.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("reclaim did not start")
	}
	cancel()
	close(block.release)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("reclaim did not stop")
	}
}

func closedStoreForTest(t *testing.T) *storepkg.Store {
	t.Helper()
	st := cov98Store(t)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	return st
}
