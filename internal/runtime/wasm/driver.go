// Package wasm is the WASM/WASI runtime driver — the third implementation of
// internal/runtime.Runtime (after pkg/docker and internal/runtime/firecracker).
package wasm

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/internal/multipartspool"
	"github.com/aerol-ai/microvm/internal/runtime/wasm/statekv"
	"github.com/aerol-ai/microvm/pkg/egresspolicy"
	"github.com/aerol-ai/microvm/pkg/hostproc"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
	wasmengine "github.com/aerol-ai/microvm/pkg/wasm"
	"github.com/aerol-ai/microvm/pkg/wasm/worker"
)

// Driver implements runtime.Runtime for WASM sandboxes. WASM satisfies only the
// core Runtime interface — not ContainerRuntime (host-mediated networking).
type Driver struct {
	cfg    Config
	logger *slog.Logger

	resolver              ModuleResolver
	supervisor            WorkerSupervisor
	newWorkerClient       WorkerClientFactory
	net                   *networkGateway
	warmPool              WarmPool
	stateKV               statekv.Store
	auditCapabilityIssuer func(sandboxID string, ttl time.Duration) (capability, incarnationID string, err error)
	// The egress audit capabilities handed to workers (audit_refresh.go):
	// auditCaps is each sandbox's last one, auditSockets what is known of a
	// worker's support for a new one while it runs. auditMu guards both;
	// auditRefreshMu runs one refresh pass at a time; auditFirstPass is set
	// when the first has run. auditNow, auditRefreshEvery and
	// auditRetryEvery stand in for the clock, the day and the retry wait in
	// tests.
	auditMu           sync.Mutex
	auditCaps         map[string]auditCapState
	auditSockets      map[string]auditSocketState
	auditRefreshMu    sync.Mutex
	auditFirstPass    atomic.Bool
	auditNow          func() time.Time
	auditRefreshEvery time.Duration
	auditRetryEvery   time.Duration
	// waitListenReady overrides guest TCP readiness polling (tests).
	waitListenReady func(host string, port int) error

	// residentSupervisor spawns/owns shared resident-host processes
	// (--wasm-resident-host), one per (digest, memoryMB) bucket. Nil unless
	// cfg.ResidentHostEnabled and wired via SetResidentHostSupervisor.
	residentSupervisor WorkerSupervisor
	residentMu         sync.Mutex
	residentBuckets    map[string]*residentBucket

	// workerCgroup is where the workers run, outside sandboxd's unit
	// (adopt.go). pendingWorkers holds, by socket, the per-sandbox workers
	// AdoptWorkers found at boot until a sandbox claims one; residentMu
	// guards it.
	workerCgroup   *hostproc.Cgroup
	pendingWorkers map[string]worker.FoundWorker
	// workerLister lists the running workers in privilege mode split,
	// where the root helper holds them (SetWorkerLister).
	workerLister func(context.Context) ([]worker.FoundWorker, error)

	// The shared compile cache (sharedcache.go): precompile is the trusted
	// compile step and sharedState single-flights it per module digest;
	// different modules compile at once, each in a staging folder of its
	// own, which stageSweep clears of a crashed run's once per process.
	precompile  precompileFunc
	sharedMu    sync.Mutex
	sharedState map[string]*sharedCompile
	stageSweep  sync.Once

	// The warm slots' compile caches (SlotCompileCache): swept of slots
	// that are gone at most once per slotCacheSweepEvery.
	slotSweepMu sync.Mutex
	slotSweepAt time.Time

	// legacyLogged holds the sandboxes legacyRoot has spoken for.
	legacyLogged sync.Map

	// hostDirsReady latches once ensureHostDirs has made the driver's own
	// dirs under the run dir; hostDirsMu single-flights the first call.
	hostDirsReady atomic.Bool
	hostDirsMu    sync.Mutex

	mu   sync.Mutex
	byID map[string]*sandboxInstance
	// workerGap marks a possible gap under a sandbox whose worker ended
	// without writing the egress records it held; destroying names, by
	// worker key, the sandbox Destroy is stopping that worker for
	// (worker_gap.go, #2335). gapMarks and gapLogs hold when each sandbox
	// last got a mark and each worker a log line, and gapUnlogged the
	// ends since a worker's last line (one per minute each); gapUnlogged
	// keeps only workers gapLogs holds. All under mu.
	workerGap   func(sandboxID, cause string)
	destroying  map[string]string
	gapMarks    gapLimit
	gapLogs     gapLimit
	gapUnlogged map[string]int
	// gapTrailing holds the mark each sandbox is owed for ends gapMarks
	// skipped, with its timer (worker_gap.go, #2057). Under mu.
	gapTrailing map[string]*trailingGapMark
	// residentServed names, by resident host key, the sandboxes Destroy took
	// off that host in the last residentServedFor: its end marks them too
	// (#2382). residentServedSwept is when the map was last swept whole.
	residentServed      map[string][]servedUntil
	residentServedSwept time.Time

	// codeRunPaths caches the resolved module path per code-run language
	// (coderun.go); codeRunMu guards it.
	codeRunMu    sync.Mutex
	codeRunPaths map[string]string

	rehydrate sync.Map // sandboxID -> *sync.Mutex single-flight gates

	// uploads is the toolbox upload spool (cfg.UploadSpoolDir). It lives
	// here, not on the per-request toolhost, so its folder is made once.
	uploads *multipartspool.Spool
}

// New constructs a WASM driver. The zero value is not usable.
func New(cfg Config, logger *slog.Logger) *Driver {
	if logger == nil {
		logger = slog.Default()
	}
	d := &Driver{
		cfg:             cfg,
		logger:          logger,
		newWorkerClient: defaultWorkerClientFactory,
		precompile:      worker.Precompile,
		byID:            make(map[string]*sandboxInstance),
		uploads:         multipartspool.New(cfg.UploadSpoolDir),
	}
	d.net = newNetworkGateway()
	d.net.SetHTTPProxy(d.guestHTTPProxy)
	return d
}

// SetModuleResolver injects the module resolver (pkg/wasmmod.Resolver in production).
func (d *Driver) SetModuleResolver(r ModuleResolver) {
	d.resolver = r
}

// SetWorkerSupervisor injects the worker subprocess supervisor.
func (d *Driver) SetWorkerSupervisor(s WorkerSupervisor) {
	d.supervisor = s
	d.observeWorkerEnds(s)
}

// SetWorkerClientFactory overrides worker IPC for tests.
func (d *Driver) SetWorkerClientFactory(f WorkerClientFactory) {
	if f != nil {
		d.newWorkerClient = f
	}
}

// SetResidentHostSupervisor wires the supervisor that owns shared resident-host
// processes. Only consulted when cfg.ResidentHostEnabled; leaving it nil (the
// default) keeps every create on the per-sandbox worker path.
func (d *Driver) SetResidentHostSupervisor(s WorkerSupervisor) {
	d.residentSupervisor = s
	d.observeWorkerEnds(s)
}

// SetStateKV wires the durable host-KV store (§4.6).
func (d *Driver) SetStateKV(kv statekv.Store) {
	d.stateKV = kv
}

// SetAuditCapabilityIssuer installs the daemon-owned capability mint. Workers
// receive only a sandbox-scoped token; they never inherit the master key.
// The driver picks each capability's lifetime (audit_refresh.go).
func (d *Driver) SetAuditCapabilityIssuer(issuer func(sandboxID string, ttl time.Duration) (string, string, error)) {
	d.auditCapabilityIssuer = issuer
}

// bindAuditCapability puts sandboxID's capability into caps, for the worker
// on socket to instantiate it with.
func (d *Driver) bindAuditCapability(sandboxID, socket string, caps *wasmengine.Capabilities) error {
	if d == nil || caps == nil || d.auditCapabilityIssuer == nil {
		return nil
	}
	capability, incarnationID, err := d.auditCapabilityIssuer(sandboxID, d.auditTTLFor(socket))
	if err != nil {
		return fmt.Errorf("issue egress audit capability: %w", err)
	}
	caps.AuditCapability = capability
	caps.AuditIncarnation = incarnationID
	d.noteAuditCapability(sandboxID, socket, capability)
	return nil
}

// bindNetworkBlocks copies the sandbox's current network blocks into caps so
// the worker enforces them before the guest's first instruction (egress plan
// P0-1). The driver-side gateway map is the single record: create and start
// seed it from the request or row, and quota updates go through
// SetNetworkBlocks.
func (d *Driver) bindNetworkBlocks(sandboxID string, caps *wasmengine.Capabilities) {
	if d == nil || d.net == nil || caps == nil {
		return
	}
	caps.NetworkBlockIngress, caps.NetworkBlockEgress = d.net.blocksFor(sandboxID)
	// The policy rides along every time, marked as set, so the mediator
	// always has the current one and a re-instantiation can't drop it.
	pol := d.net.policyFor(sandboxID)
	caps.EgressAllowOut, caps.EgressDenyOut, caps.EgressPolicySet, caps.EgressLearn = pol.allow, pol.deny, true, pol.learn
}

// seedNetworkPolicy records a sandbox's egress lists before any worker
// message, so bindNetworkBlocks carries them into the first instantiation.
func (d *Driver) seedNetworkPolicy(sandboxID string, allow, deny []string, learn bool) {
	if d == nil || d.net == nil {
		return
	}
	d.net.setPolicy(sandboxID, allow, deny, learn)
}

// egressPolicySetter is the optional live-update hook on a worker client.
type egressPolicySetter interface {
	SetEgressPolicy(sandboxID string, allowOut, denyOut []string, learn bool) error
}

// egressLearnReader is the optional recording read on a worker client.
type egressLearnReader interface {
	EgressLearned(sandboxID string) (egresspolicy.Learned, error)
}

// SetEgressPolicy replaces a WASM sandbox's egress policy live (Phase 2
// PUT): the driver's record for future instantiations, and the running
// worker's mediator now.
func (d *Driver) SetEgressPolicy(sandboxID string, allow, deny []string, learn bool) error {
	if d == nil {
		return nil
	}
	d.seedNetworkPolicy(sandboxID, allow, deny, learn)
	d.mu.Lock()
	inst := d.byID[sandboxID]
	d.mu.Unlock()
	if inst == nil || inst.status != models.SandboxStatusStarted || inst.socketPath == "" {
		return nil
	}
	setter, ok := d.newWorkerClient(inst.socketPath).(egressPolicySetter)
	if !ok {
		return fmt.Errorf("wasm worker client cannot update egress policy")
	}
	return setter.SetEgressPolicy(sandboxID, allow, deny, learn)
}

// EgressLearned reads a sandbox's learn-mode recording from its running
// worker. The recording lives in the worker's mediator, so a sandbox that
// isn't running has none to read: that is an empty recording, not an error.
func (d *Driver) EgressLearned(sandboxID string) (egresspolicy.Learned, error) {
	empty := egresspolicy.NewRecorder(0).Snapshot()
	if d == nil {
		return empty, nil
	}
	d.mu.Lock()
	inst := d.byID[sandboxID]
	d.mu.Unlock()
	if inst == nil || inst.status != models.SandboxStatusStarted || inst.socketPath == "" {
		return empty, nil
	}
	reader, ok := d.newWorkerClient(inst.socketPath).(egressLearnReader)
	if !ok {
		return egresspolicy.Learned{}, fmt.Errorf("wasm worker client cannot read learn recordings")
	}
	return reader.EgressLearned(sandboxID)
}

// seedNetworkBlocks records blocks known before any worker message, so
// bindNetworkBlocks can carry them into the first instantiation.
func (d *Driver) seedNetworkBlocks(sandboxID string, blockIngress, blockEgress bool) {
	if d == nil || d.net == nil || (!blockIngress && !blockEgress) {
		return
	}
	d.net.SetNetworkBlocks(sandboxID, blockIngress, blockEgress)
}

// sandboxNetworkBlocks derives a stored sandbox's blocks: network_block_all
// blocks both directions, and a crossed byte quota blocks its direction.
func sandboxNetworkBlocks(sb *models.Sandbox) (ingress, egress bool) {
	if sb == nil {
		return false, false
	}
	overIn := sb.NetworkBytesInLimit > 0 && sb.NetworkBytesIn >= sb.NetworkBytesInLimit
	overOut := sb.NetworkBytesOutLimit > 0 && sb.NetworkBytesOut >= sb.NetworkBytesOutLimit
	return sb.NetworkBlockAll || overIn, sb.NetworkBlockAll || overOut
}

func (d *Driver) CreateSnapshot(ctx context.Context, sandboxID, _ string) (string, error) {
	sb := &models.Sandbox{ID: sandboxID}
	path, _, err := d.CheckpointSandbox(ctx, sb)
	if err != nil {
		return "", err
	}
	return path, nil
}

func (d *Driver) Inspect(ctx context.Context, sandboxID string) (*models.SandboxRuntimeState, error) {
	d.mu.Lock()
	inst := d.byID[sandboxID]
	d.mu.Unlock()
	if inst == nil {
		return nil, nil
	}
	inst = d.refreshWorkerInstanceState(ctx, sandboxID, inst)
	return d.runtimeState(inst), nil
}

// ManagedCount is how many WASM sandboxes this driver holds, without
// ListManaged's per-instance worker probe. The capacity heartbeat reads it
// to advertise free instances under SB_WASM_MAX_INSTANCES; it may count an
// instance whose worker just died, which only makes the advertisement
// conservative until the next refresh.
func (d *Driver) ManagedCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.byID)
}

func (d *Driver) ListManaged(ctx context.Context) (map[string]*models.SandboxRuntimeState, error) {
	d.mu.Lock()
	instances := make(map[string]*sandboxInstance, len(d.byID))
	for id, inst := range d.byID {
		instances[id] = inst
	}
	d.mu.Unlock()

	out := make(map[string]*models.SandboxRuntimeState, len(instances))
	for id, inst := range instances {
		inst = d.refreshWorkerInstanceState(ctx, id, inst)
		if inst == nil {
			continue
		}
		out[id] = d.runtimeState(inst)
	}
	return out, nil
}

func (d *Driver) refreshWorkerInstanceState(ctx context.Context, sandboxID string, inst *sandboxInstance) *sandboxInstance {
	if inst == nil || strings.TrimSpace(inst.socketPath) == "" {
		return inst
	}
	// Resident-hosted instances live on a shared process. Verify the host socket
	// is still alive (D8) — after a host crash, Inspect/List must not report
	// started for gone instances. Per-sandbox spawn-count does not apply.
	if inst.fromResidentHost {
		statusCtx := ctx
		if statusCtx == nil {
			statusCtx = context.Background()
		}
		if _, ok := statusCtx.Deadline(); !ok {
			var cancel context.CancelFunc
			statusCtx, cancel = context.WithTimeout(statusCtx, 2*time.Second)
			defer cancel()
		}
		loaded, err := d.newWorkerClient(inst.socketPath).InstanceLoaded(statusCtx, sandboxID)
		if err != nil || !loaded {
			return d.markWorkerInstanceStopped(sandboxID, inst)
		}
		return inst
	}
	if count, ok := d.supervisorSpawnCount(d.workerKeyForInstance(sandboxID, inst)); ok {
		if inst.workerSpawnCount > 0 && count != inst.workerSpawnCount {
			return d.markWorkerInstanceStopped(sandboxID, inst)
		}
		if inst.workerSpawnCount == 0 && count > 0 {
			d.mu.Lock()
			if current := d.byID[sandboxID]; current == inst {
				current.workerSpawnCount = count
				inst = current
			}
			d.mu.Unlock()
		}
		return inst
	}
	statusCtx := ctx
	if statusCtx == nil {
		statusCtx = context.Background()
	}
	if _, ok := statusCtx.Deadline(); !ok {
		var cancel context.CancelFunc
		statusCtx, cancel = context.WithTimeout(statusCtx, 2*time.Second)
		defer cancel()
	}
	loaded, err := d.newWorkerClient(inst.socketPath).InstanceLoaded(statusCtx, sandboxID)
	if err != nil || loaded {
		return inst
	}
	return d.markWorkerInstanceStopped(sandboxID, inst)
}

func (d *Driver) markWorkerInstanceStopped(sandboxID string, inst *sandboxInstance) *sandboxInstance {
	d.mu.Lock()
	defer d.mu.Unlock()
	current := d.byID[sandboxID]
	if current != inst {
		return current
	}
	if current.status == models.SandboxStatusStarted || current.status == models.SandboxStatusCreating {
		current.status = models.SandboxStatusStopped
	}
	return current
}

func (d *Driver) supervisorSpawnCount(workerKey string) (int, bool) {
	if d == nil || d.supervisor == nil {
		return 0, false
	}
	counter, ok := d.supervisor.(WorkerSupervisorSpawnCounter)
	if !ok {
		return 0, false
	}
	return counter.SpawnCount(workerKey), true
}

func (d *Driver) workerKeyForInstance(sandboxID string, inst *sandboxInstance) string {
	if inst != nil && strings.TrimSpace(inst.workerKey) != "" {
		return inst.workerKey
	}
	return sandboxID
}

func (d *Driver) noteWorkerSpawnCount(inst *sandboxInstance) {
	if inst == nil {
		return
	}
	key := d.workerKeyForInstance(inst.sandboxID, inst)
	if count, ok := d.supervisorSpawnCount(key); ok {
		inst.workerSpawnCount = count
	}
}

func (d *Driver) Ping(context.Context) error {
	if d.cfg.ModulesDir == "" {
		return fmt.Errorf("wasm runtime: modules dir not configured: %w", models.ErrRuntimeNotImplemented)
	}
	if d.resolver == nil || d.supervisor == nil {
		return fmt.Errorf("wasm runtime: driver not fully wired: %w", models.ErrRuntimeNotImplemented)
	}
	return nil
}

// Ensure Driver still satisfies runtime.Runtime at compile time.
var _ interface {
	Create(context.Context, models.CreateSandboxRequest, string, string, []mounts.ContainerBind) (*models.SandboxRuntimeState, error)
	Start(context.Context, string) (*models.SandboxRuntimeState, error)
	Stop(context.Context, string) error
	Destroy(context.Context, *models.Sandbox) error
} = (*Driver)(nil)
