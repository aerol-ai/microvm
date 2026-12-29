package service

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/pkg/caddy"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
)

func TestCov98TeamQuotaBranches(t *testing.T) {
	ctx := context.Background()
	req := models.TeamQuotaRequest{MaxSandboxes: 1}
	closed := cov98Store(t)
	_ = closed.Close()
	svc := &Service{store: closed, logger: cov98Logger()}
	if _, err := svc.PutTeamQuota(ctx, "acme", req); err == nil {
		t.Fatal("put on a closed store")
	}
	if err := svc.DeleteTeamQuota(ctx, "acme"); err == nil {
		t.Fatal("delete on a closed store")
	}
	if _, err := svc.withTeamUsage(ctx, models.TeamQuota{Team: "acme"}); err == nil {
		t.Fatal("usage on a closed store")
	}

	nostore := &Service{logger: cov98Logger()}
	sb := &models.Sandbox{ID: "sb", OwnerRef: "team:acme", CPU: 1, MemoryMB: 128}
	if _, err := nostore.admitTeamQuotaResize(ctx, sb, models.ResizeSandboxRequest{}); err != nil {
		t.Fatal(err)
	}
	if err := nostore.checkTeamQuotaForStart(ctx, sb); err != nil {
		t.Fatal(err)
	}
	nostore.cfg.EnableCluster = true
	if _, err := nostore.admitTeamQuotaResize(ctx, sb, models.ResizeSandboxRequest{CPU: 2}); err != nil {
		t.Fatal(err)
	}
	nostore.unwriteResizeSpec(&teamQuotaResize{sandboxID: "sb", wroteCPU: 2, wroteMem: 256, oldCPU: 1, oldMem: 128})
	(&teamQuotaLedger{}).dropQuota("acme")

	open := cov98Store(t)
	ledger := &Service{store: open, logger: cov98Logger()}
	if _, err := ledger.teamQuotas.usage(ctx, open, "acme"); err != nil {
		t.Fatal(err)
	}
	_ = open.Close()
	if _, err := ledger.teamQuotas.usage(ctx, open, "acme"); err == nil {
		t.Fatal("counting a team after the store closed")
	}
	ledger.teamQuotas.dropQuota("acme")
	ledger.teamQuotas.teams = map[string]*teamLedger{"acme": {entries: map[string]teamLedgerEntry{}}}
	ledger.teamQuotas.settle("acme", "missing", "")
}

func TestCov98WarmPoolsAndTemplates(t *testing.T) {
	ctx := context.Background()
	st := cov98Store(t)
	svc := &Service{store: st, logger: cov98Logger(), warmPoolStore: st}
	if svc.warmPoolBackend() != st {
		t.Fatal("explicit warm-pool store")
	}
	clustered := &Service{logger: cov98Logger(), cfg: config.Config{EnableCluster: true}}
	clustered.AttachCluster(cluster.NewNoop("self", "http://self", ""))
	if _, _, ok, err := clustered.readWarmPoolsForSync(ctx); ok || err != nil {
		t.Fatalf("noop cluster is not a warm-pool source: ok=%v err=%v", ok, err)
	}
	clustered.ClearClusterForTest()
	clustered.warmPoolStatuses()
	clustered.logger = nil
	clustered.syncWarmPoolsLogged(ctx)

	marked := &Service{store: st, logger: cov98Logger()}
	if err := marked.MarkSnapshotCorrupt(ctx, "missing-template", "torn"); err != nil {
		t.Fatal(err)
	}
	marked.removeUnusedTemplateSnapshotFiles(&models.Template{})
	marked.removeUnusedTemplateSnapshotFiles(&models.Template{
		ID: "t", RootfsPath: filepath.Join(t.TempDir(), "gone", "rootfs"),
		SnapshotMemoryPath: "m", SnapshotStatePath: "s",
	})
	dir := t.TempDir()
	for _, name := range []string{"rootfs", "snapshot.memory", "snapshot.state", "snapshot.old.memory"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	marked.removeUnusedTemplateSnapshotFiles(&models.Template{
		ID: "t", RootfsPath: filepath.Join(dir, "rootfs"),
		SnapshotMemoryPath: filepath.Join(dir, "snapshot.memory"),
		SnapshotStatePath:  filepath.Join(dir, "snapshot.state"),
	})
}

func TestCov98EgressCAAndPid(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	caDir := filepath.Join(dir, "egress-ca")
	if err := os.MkdirAll(caDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(caDir, "ca.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	svc := &Service{logger: cov98Logger(), cfg: config.Config{DBPath: filepath.Join(dir, "state.db")}}
	if _, _, err := svc.loadEgressCA(); err == nil {
		t.Fatal("a directory is not a CA file")
	}
	cached := egress.InspectCA{CertPEM: []byte("pem")}
	svc.egressCA.Store(&cached)
	if _, err := svc.ensureEgressCA(); err != nil {
		t.Fatal(err)
	}

	parent := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(parent, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(filepath.Join(parent, "ca.pem"), []byte("pem"), 0o644); err == nil {
		t.Fatal("parent is a file")
	}
	// A folder at the temporary name fails the write for every user. A
	// 0555 folder would not: root writes into it (#2383).
	ro := t.TempDir()
	if err := os.Mkdir(filepath.Join(ro, "ca.pem.tmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(filepath.Join(ro, "ca.pem"), []byte("pem"), 0o644); err == nil {
		t.Fatal("wrote through a temporary name that is a folder")
	}
	destDir := t.TempDir()
	dest := filepath.Join(destDir, "ca.pem")
	if err := os.Mkdir(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dest, "child"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(dest, []byte("pem"), 0o644); err == nil {
		t.Fatal("rename onto a directory")
	}

	gw := newFakeGateway()
	pusher := &Service{logger: cov98Logger()}
	pusher.egressWired.Store(&egressWiring{api: gw})
	var wg sync.WaitGroup
	start := make(chan struct{})
	wg.Add(2)
	for i := 0; i < 2; i++ {
		go func() {
			defer wg.Done()
			<-start
			_ = pusher.pushEgressCA(ctx, egress.InspectCA{CertPEM: []byte("pem")})
		}()
	}
	close(start)
	wg.Wait()

	pidSvc := &Service{logger: cov98Logger()}
	rules := []models.EgressRule{{Binaries: []string{"/bin/curl"}}}
	if pidSvc.egressPid(ctx, &models.Sandbox{ID: "sb", Runtime: models.RuntimeDocker, ContainerID: "c", NetworkEgressRules: rules}) != 0 {
		t.Fatal("no runtime")
	}
	pidSvc.docker = &recordingRuntime{}
	if pidSvc.egressPid(ctx, &models.Sandbox{ID: "sb", Runtime: models.RuntimeDocker, ContainerID: "c", NetworkEgressRules: rules}) != 0 {
		t.Fatal("runtime has no pid")
	}

	names := svc.routableCustomHostnames(cluster.Placement{SandboxID: "sb", CustomHostnames: []string{"not a host"}})
	if len(names) != 0 {
		t.Fatalf("reserved name routed: %v", names)
	}
	svc.cfg.Domain = "example.com"
	if n, err := countHostnames([]string{":::"}); err == nil || n != 0 {
		t.Fatalf("count = %d %v", n, err)
	}
	closed := cov98Store(t)
	_ = closed.Close()
	shown := &Service{store: closed, logger: cov98Logger()}
	shown.showEgressProfiles(ctx, &models.Sandbox{ID: "sb"})
	open := cov98Store(t)
	held := &Service{store: open, logger: cov98Logger()}
	row := &models.Sandbox{ID: "sb-hold", Status: models.SandboxStatusStopped, Runtime: models.RuntimeDocker}
	cov97Seed(t, open, row)
	held.holdForProfiles(ctx, row, egressHoldProfileUnavailable)
}

func TestCov98MoveRowsAndKeys(t *testing.T) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], 8)
	if _, err := readMoveRow(bytes.NewReader(lenBuf[:])); err == nil {
		t.Fatal("truncated row")
	}
	binary.BigEndian.PutUint32(lenBuf[:], 2)
	body := append(append([]byte{}, lenBuf[:4]...), '{', 'x')
	if _, err := readMoveRow(bytes.NewReader(body)); err == nil {
		t.Fatal("row is not json")
	}
	if err := writeMoveRow(cov98FailWriter{}, moveRow{}); err == nil {
		t.Fatal("writer failed")
	}

	ringDir := t.TempDir()
	svc := &Service{logger: cov98Logger(), cfg: config.Config{CredentialKeyRingPath: ringDir}}
	if _, err := svc.serverKeyRing(); err == nil {
		t.Fatal("a directory is not a key ring")
	}

	var wg sync.WaitGroup
	ready := &Service{cluster: cluster.NewNoop("self", "http://self", "")}
	start := make(chan struct{})
	wg.Add(8)
	for i := 0; i < 8; i++ {
		go func() {
			defer wg.Done()
			<-start
			_ = ready.EnsureClusterReady(context.Background())
		}()
	}
	close(start)
	wg.Wait()
}

func TestCov98TrafficAndEvents(t *testing.T) {
	ctx := context.Background()
	routes := &cov98LeafRoutes{port: true}
	st := cov98Store(t)
	_ = st.Close()
	svc := &Service{
		store: st, logger: cov98Logger(), caddy: &caddy.Client{}, routeWriter: routes,
		cfg: config.Config{EnableServerless: true},
	}
	sb := &models.Sandbox{
		ID: "sb", WakeArmed: true,
		ExposedPorts: []models.ExposedPort{{Port: 8080, Protocol: models.ExposedPortProtocolHTTP}},
	}
	svc.ReconstructWakeArmedIfNeeded(ctx, sb)

	live := cov98Store(t)
	row := &models.Sandbox{
		ID: "sb-srv", Status: models.SandboxStatusStopped, Runtime: models.RuntimeDocker,
		Lifecycle: models.Lifecycle{Serverless: true},
	}
	cov97Seed(t, live, row)
	if err := live.UpsertPort(ctx, models.ExposedPort{SandboxID: row.ID, Port: 9, Protocol: models.ExposedPortProtocolTCP}); err != nil {
		t.Fatal(err)
	}
	shaped := &Service{store: live, logger: cov98Logger(), cfg: config.Config{EnableServerless: true}}
	if err := shaped.ForceReconcileHTTPWakeShape(ctx); err != nil {
		t.Fatal(err)
	}

	qctx := context.Background()
	queues := shaped.newEventQueues(qctx)
	ectx, cancel := context.WithCancel(context.Background())
	cancel()
	shaped.feedEvents(ectx, make(chan docker.DockerEvent), queues)

	if _, _, ok, err := shaped.toolboxChannel(ctx, &models.Sandbox{ID: "sb", Runtime: models.RuntimeDocker}); ok || err != nil {
		t.Fatalf("toolbox channel = %v %v", ok, err)
	}
}

type cov98FailWriter struct{}

func (cov98FailWriter) Write([]byte) (int, error) { return 0, errors.New("write") }

func TestCov98StoppedMoveTimer(t *testing.T) {
	var m moveTimers
	m.after(20*time.Millisecond, func() { t.Error("callback ran after stop") })
	m.mu.Lock()
	m.stopped = true
	m.mu.Unlock()
	deadline := time.Now().Add(200 * time.Millisecond)
	for {
		m.mu.Lock()
		left := len(m.pending)
		m.mu.Unlock()
		if left == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("stopped timer did not run")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
