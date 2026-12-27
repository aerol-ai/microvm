package daemon

import (
	"context"
	"expvar"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/network/workerfence"
	wasmpool "github.com/aerol-ai/microvm/internal/pool/wasm"
	"github.com/aerol-ai/microvm/internal/rootd/rootdpb"
	wasmruntime "github.com/aerol-ai/microvm/internal/runtime/wasm"
	"github.com/aerol-ai/microvm/internal/runtime/wasm/statekv"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/hostproc"
	"github.com/aerol-ai/microvm/pkg/wasm/worker"
	"github.com/aerol-ai/microvm/pkg/wasmmod"
)

// wireWasmRuntime constructs the WASM driver and optional warm pool. The returned
// pool is non-nil only when SB_WASM_POOL_ENABLED=true; the caller should Close
// it on daemon shutdown.
//
// hosts is the root helper in privilege mode split, nil in single: there
// the helper starts and holds every worker as the worker user, and keeps
// that user's fence; this sandboxd, which is not root, shares the guests'
// files with it by group (wasmruntime split.go).
func wireWasmRuntime(ctx context.Context, cfg config.Config, logger *slog.Logger, svc *service.Service, st *store.Store, hosts hostHelper) *wasmpool.Pool {
	// Workers drop to their own uid, without root's powers, before they run
	// a module (pkg/wasm/worker/confine.go); the driver hands them what they
	// need on the host and nothing else.
	confine := worker.ConfinementFor(cfg.WasmWorkerDropPrivs, cfg.WasmWorkerUID, cfg.WasmWorkerGID)
	if hosts != nil {
		// The helper drops every worker (checkPrivilegeMode refuses a node
		// that turned the drop off).
		confine = worker.Confinement{UID: cfg.WasmWorkerUID, GID: cfg.WasmWorkerGID}
		logger.Info("wasm workers run as their own uid, started by the root helper", "uid", confine.UID, "gid", confine.GID,
			"sockets", cfg.RootdWasmSocketDir)
	} else {
		logWasmWorkerConfinement(logger, cfg, confine)
	}
	driverCfg := wasmruntime.FromDaemonConfig(cfg)
	driverCfg.Worker = confine
	driverCfg.CompileCacheDir = effectiveWasmCompileCacheDir(cfg)
	// Before any worker starts: what the worker uid may reach on the node,
	// and the gate that refuses a dropped worker while that is not in place.
	// In split the helper keeps the fence and refuses a worker without it.
	if hosts != nil {
		driverCfg.HelperSockets = cfg.RootdWasmSocketDir
		worker.SetConfineGate(nil)
		if cfg.EnableNetworkRules || cfg.EnterpriseMode {
			driverCfg.GuestListenHost = workerfence.GuestListenHost
		}
	} else {
		driverCfg.GuestListenHost = wireWasmWorkerFence(ctx, cfg, confine, logger)
	}
	driver := wasmruntime.New(driverCfg, logger)
	// Sandboxes still on a root worker because their s3/rclone mounts were
	// started before workers dropped (recreate them to finish the upgrade).
	if expvar.Get("aerolvm_wasm_workers_legacy_root") == nil {
		expvar.Publish("aerolvm_wasm_workers_legacy_root", expvar.Func(func() any {
			return driver.LegacyRootWorkers()
		}))
	}
	// One ModuleResolver chokepoint shared by the runtime driver (create-time
	// resolution) and the service (CreateWasmModule registration), so allowlist
	// + validation + content-addressed pull happen in exactly one place.
	resolver := wasmmod.NewModuleResolver(cfg.WasmModulesDir, cfg.WasmCacheDir)
	resolver.SetDigestMode(cfg.WasmModuleDigestMode)
	resolver.Reserved = cfg.WasmStandardModules
	resolver.Allowlist = make(map[string]struct{}, len(cfg.WasmRegistryAllowlist))
	for _, h := range cfg.WasmRegistryAllowlist {
		resolver.Allowlist[h] = struct{}{}
	}
	resolver.PullTimeout = cfg.WasmPullTimeout
	// The trusted folders the paths sandboxd passes to workers live under:
	// each is opened from its folder one name at a time, never following a
	// link, and refused through a folder a worker could write
	// (worker.GrantPolicy).
	grants := worker.GrantPolicy{
		Roots:  []string{cfg.WasmRunDir, cfg.WasmModulesDir, resolver.CacheDir, cfg.MountsRootPath, effectiveWasmCompileCacheDir(cfg)},
		Worker: confine,
	}
	if lender, ok := hosts.(mountLender); ok {
		// A sandbox's external mounts are the helper's: it lends their
		// mount points to the worker (M1 PR 15).
		grants.Lend = splitMountLender(lender, cfg.RootdWasmSocketDir)
	}
	worker.SetGrantPolicy(grants)
	resolver.Auth = wasmmod.ModuleAuth{
		Username: cfg.WasmRegistryUsername,
		PATPath:  cfg.WasmRegistryPATPath,
	}
	// Wire step-3 of the resolution precedence: a BYO catalogue id (returned by
	// CreateWasmModule) maps to its already-local, already-validated path +
	// pinned digest. Catalogue ids are per owner (Service.ResolveOwnedWasmModule):
	// the id resolves in the booting owner's namespace, then to an
	// operator-published row, so a tenant cannot boot a sandbox from another
	// tenant's catalogued module by naming its id. Only "ready" rows resolve; a
	// pending/failed/foreign row falls through to a 404 rather than booting a
	// half-staged or someone else's artifact.
	resolver.CatalogueLookup = svc.ResolveOwnedWasmModule
	supervisor := worker.NewSupervisor(worker.Confine(worker.DefaultSpawner, confine))
	var workerCgroup *hostproc.Cgroup
	if hosts != nil {
		// The helper's own cgroup for them, outside both processes.
		supervisor.SetLauncher(splitWasmLauncher{h: hosts, kind: rootdpb.HostKind_HOST_KIND_WASM_WORKER, cacheRoot: driverCfg.CompileCacheDir,
			spillGID: cfg.WasmWorkerGID})
		driver.SetWorkerLister(splitWasmWorkers(hosts, cfg.RootdWasmSocketDir, logger))
	} else {
		// Workers run in their own cgroup, outside sandboxd's unit, so a
		// restart or an upgrade does not stop them (pkg/hostproc); the next
		// sandboxd takes them over below. Off by itself where cgroup v2 is
		// not usable, and then workers die with sandboxd as before. In a
		// worker pod the cgroup is under the runtime container's sandboxes
		// group (C14).
		workerCgroup = hostproc.NewCgroup(logger, cfg.HostProcessCgroupRoot(), wasmWorkerCgroup, "WASM workers")
		if cfg.HostProcessCgroupParent != "" {
			// In the pod, not the agent container's log pipes: a worker
			// holding them would hold the container's stop (C14).
			workerCgroup.SetLogFile(filepath.Join(cfg.WasmRunDir, "workers.log"))
		}
		supervisor.SetCgroup(workerCgroup)
		driver.SetWorkerCgroup(workerCgroup)
	}
	driver.SetModuleResolver(resolver)
	// A worker that ends without writing the egress records it held leaves
	// a mark under each sandbox it served (#2335).
	driver.SetWorkerGapRecorder(svc.NoteWasmWorkerGap)
	// The marks owed for ends the limit skipped are written before the
	// log closes, not lost with the daemon (#2057).
	svc.BeforeAuditSinkClose(func() { wasmGapMarksAtClose(svc, driver) })
	driver.SetWorkerSupervisor(supervisor)
	wireWasmAuditCapabilities(driver, svc)
	// Resident-module host (compile-once/instantiate-many): opt-in, default off.
	// A second supervisor owns the shared host processes so their lifecycle is
	// independent of per-sandbox workers. Wired only when enabled — otherwise the
	// driver's residentHostEnabled() stays false and every create takes the
	// per-sandbox path. See plans/wasm-resident-module-host.md.
	if cfg.WasmResidentHostEnabled {
		residentSupervisor := worker.NewSupervisor(worker.Confine(worker.DefaultResidentSpawner, confine))
		if hosts != nil {
			residentSupervisor.SetLauncher(splitWasmLauncher{h: hosts, kind: rootdpb.HostKind_HOST_KIND_WASM_RESIDENT, cacheRoot: driverCfg.CompileCacheDir,
				spillGID: cfg.WasmWorkerGID})
		} else {
			residentSupervisor.SetCgroup(workerCgroup)
		}
		driver.SetResidentHostSupervisor(residentSupervisor)
	}
	if st != nil {
		// Wrap the durable host-KV store in a per-sandbox write limiter so a
		// chatty guest cannot starve the single-writer boot path (§4.6).
		// NewRateLimitedStore returns the inner store unchanged when the rate is
		// 0, keeping the feature off when the operator disables it.
		kv := statekv.NewRateLimitedStore(statekv.NewSQLiteStore(st), cfg.WasmStateKVWritesPerSec, cfg.WasmStateKVBurst)
		driver.SetStateKV(kv)
	}
	svc.SetWasmRuntime(driver)
	svc.SetWasmModuleResolver(resolver)

	if eng := strings.TrimSpace(cfg.WasmEngine); eng != "" && eng != "wazero" {
		_ = os.Setenv("AEROL_WASM_ENGINE", eng)
	}
	_ = os.Setenv(worker.ListenFallbackEnv, strconv.FormatBool(cfg.WasmWasmtimeListenFallback))
	// The cache root stays root's: each owner's workers get a cache of
	// their own under it (the driver's compileCacheFor), so no tenant's
	// worker writes compiled code another tenant's worker loads. Workers
	// from before (adopted) keep the node-wide cache they were started with.
	if dir := effectiveWasmCompileCacheDir(cfg); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			logger.Warn("wasm compile cache dir not created", "dir", dir, "error", err)
		}
	}

	// The WASM sandboxes the previous sandboxd left running. After the
	// worker environment above (a restore spawns workers) and before the
	// warm pool and the resident prewarm below: the prewarm would start a
	// second host on a socket an adopted one serves, and the first
	// reconcile would mark every sandbox it does not know stopped.
	adoptRunningWasm(ctx, driver, svc, logger)

	var pool *wasmpool.Pool
	if warmPoolEffectivelyEnabled(cfg) {
		pool = wasmpool.New(cfg.WasmRunDir, logger)
		if hosts != nil {
			// Each slot's worker is a WASM worker host of the helper's,
			// named by the slot's id, on the socket the helper serves it on
			// (splitWasmLauncher); the slot's folder stays sandboxd's.
			pool.SetSocketFor(splitSlotSocket(cfg.RootdWasmSocketDir))
		}
		pool.SetDefaultDepth(cfg.WasmPoolDepthDefault)
		pool.SetDefaultMemoryMB(cfg.WasmDefaultMemoryMB)
		spawner := wasmpool.NewSupervisorSpawner(supervisor)
		spawner.MemoryMB = cfg.WasmDefaultMemoryMB
		spawner.CompileCache = driver.SlotCompileCache
		driver.SetWarmPool(pool)
		// Registration-time NoteModule (the API twin of seedStandardModules
		// below): POST /v1/wasm-modules marks the resolved digest as a refill
		// target on this node, so the pool pre-compiles before the module's
		// first create instead of learning it lazily inside Acquire.
		svc.SetWasmWarmPool(pool)
		refillCfg := wasmpool.RefillConfig{
			RefillInterval: cfg.WasmPoolRefillInterval,
			SpawnTimeout:   30 * time.Second,
		}
		go wasmpool.RunRefill(ctx, pool, refillCfg, spawner, logger)
		// Pre-seed the warm pool with the standard modules so the first tenant
		// create against "python" et al. hits a warm slot instead of paying cold
		// worker boot. Without this, a reserved keyword is only NoteModule'd
		// lazily on its first create — exactly the latency we staged the module
		// fleet-wide to avoid. Done in the background (resolution hashes up to a
		// 256MiB file) so it never blocks daemon startup (hard rule 2).
		go seedStandardModules(ctx, resolver, pool, cfg.WasmStandardModules, logger)
		logger.Info("wasm warm pool enabled",
			"depth_default", cfg.WasmPoolDepthDefault,
			"refill_interval", cfg.WasmPoolRefillInterval)
	} else if cfg.WasmPoolEnabled {
		// Resident host on: it serves every non-listen create, so the warm pool
		// would only pre-spawn redundant per-sandbox workers for the same modules
		// (double the resident memory — starved a t3.medium in the 2026-07-17
		// bench). Skip it. Public-expose creates take the cold path either way
		// (migrate-on-expose already pays that compile). See
		// plans/wasm-resident-module-host.md Validation.
		logger.Info("wasm warm pool skipped: resident host enabled (would only pre-spawn redundant workers for resident-served modules)")
	}

	// Boot-time resident-host pre-warm: bring up + compile the standard-module
	// resident hosts ahead of demand so the first create is an Instantiate, not a
	// cold compile. Backgrounded (compiling ~25MB modules is slow) so it never
	// blocks daemon boot (hard rule 2 / pr-review.md §2). No-op unless the flag
	// is set and a resident supervisor was wired above.
	standardRefs := make([]string, 0, len(cfg.WasmStandardModules))
	for alias := range cfg.WasmStandardModules {
		standardRefs = append(standardRefs, alias)
	}
	// Each standard module goes into the shared compile cache (a trusted
	// compile, in the background, skipped when the sandboxd before a
	// restart did it), so the prewarm and every owner's first create read
	// it back instead of compiling it; its resident host comes up right
	// after its own compile, not after every module's.
	go driver.PrepareStandardModules(ctx, standardRefs, cfg.WasmResidentHostEnabled)
	if cfg.WasmResidentHostEnabled {
		refs := standardRefs
		logger.Info("wasm resident host prewarm scheduled", "modules", len(refs))
		// Idle-TTL reaper: reclaim a resident host's RAM once it has held zero
		// instances for the TTL (pre-warmed standard-module hosts are pinned and
		// never reaped). Stops when ctx is cancelled on shutdown. No-op if the TTL
		// is 0. See plans/wasm-resident-module-host.md PR-C.
		go driver.RunResidentReaper(ctx, cfg.WasmResidentHostIdleTTL)
		logger.Info("wasm resident host reaper scheduled", "idle_ttl", cfg.WasmResidentHostIdleTTL)
		// Observability for the conservative capacity stance (PR-C): the admitter
		// cannot see a resident host process's own RAM (shared compiled module +
		// runtime), so expose the host footprint here and let operators reserve
		// headroom via MemoryFloorRatio/MemoryReservationRatio. Guard the publish
		// so a second wiring in-process (tests) doesn't panic on a duplicate name.
		if expvar.Get("aerolvm_wasm_resident_hosts") == nil {
			expvar.Publish("aerolvm_wasm_resident_hosts", expvar.Func(func() any {
				return driver.ResidentHostStats()
			}))
		}
	}

	logger.Info("wasm runtime enabled",
		"run_dir", cfg.WasmRunDir,
		"modules_dir", cfg.WasmModulesDir,
		"engine", cfg.WasmEngine,
		"pool_enabled", cfg.WasmPoolEnabled,
	)
	if wasmWiringTestHook != nil {
		wasmWiringTestHook(resolver)
	}
	if wasmDriverTestHook != nil {
		wasmDriverTestHook(driver)
	}
	return pool
}

// wasmWorkerCgroup is the cgroup, under the cgroup v2 root, every WASM
// worker runs in.
const wasmWorkerCgroup = "aerolvm-wasm"

// wasmBootAdopter is what boot adoption needs from the WASM driver.
type wasmBootAdopter interface {
	AdoptWorkers(ctx context.Context) wasmruntime.AdoptReport
	RunAuditCapabilityRefresh(ctx context.Context)
}

// wasmAuditCapabilities is what the egress audit capability wiring needs
// from the WASM driver.
type wasmAuditCapabilities interface {
	SetAuditCapabilityIssuer(func(sandboxID string, ttl time.Duration) (string, string, error))
	AuditCapabilityCounts() (expiring, legacy int)
}

// wireWasmAuditCapabilities hands the driver the capability mint. Each
// worker's egress audit capability is bound to its sandbox and signed by
// the node's ingest key, which survives a restart (beside the state DB, or
// SB_AUDIT_INGEST_TOKEN). The driver picks its lifetime, 30 days, and
// hands running sandboxes a new one before it runs out and after the key
// changes (internal/runtime/wasm audit_refresh.go, #2059).
func wireWasmAuditCapabilities(driver wasmAuditCapabilities, svc *service.Service) {
	driver.SetAuditCapabilityIssuer(svc.IssueEgressAuditCapabilityForSandbox)
	if expvar.Get("aerolvm_wasm_audit_capability_expiring") == nil {
		// Running sandboxes whose capability runs out within a week (the
		// daily refresh has failed for a week), or that hold none this
		// sandboxd handed them after its first pass (an adopted sandbox
		// whose hand-over keeps failing). SandboxdWasmAuditCapabilityExpiring.
		expvar.Publish("aerolvm_wasm_audit_capability_expiring", expvar.Func(func() any {
			expiring, _ := driver.AuditCapabilityCounts()
			return expiring
		}))
		// Running sandboxes on workers from before set_audit_binding.
		expvar.Publish("aerolvm_wasm_audit_capability_legacy_workers", expvar.Func(func() any {
			_, legacy := driver.AuditCapabilityCounts()
			return legacy
		}))
	}
}

// adoptRunningWasm takes over the workers left in the workers' cgroup, then
// the started sandboxes they hold (service.AdoptWasmSandboxes). Time on the
// boot path: one cgroup read, one local RPC per surviving worker and per
// running WASM sandbox; a restore (worker gone, /work kept) costs one
// instantiate. A worker no sandbox claimed is stopped (up to 3 s each);
// one not on a sandbox's own socket (a warm slot) is first asked which
// sandbox it held, for its mark (#2382), in at most 500 ms.
func adoptRunningWasm(ctx context.Context, driver wasmBootAdopter, svc *service.Service, logger *slog.Logger) {
	start := time.Now()
	workers := driver.AdoptWorkers(ctx)
	sandboxes := svc.AdoptWasmSandboxes(ctx)
	if workers != (wasmruntime.AdoptReport{}) || sandboxes != (service.WasmAdoptReport{}) {
		logger.Info("wasm: running sandboxes taken over from the previous sandboxd",
			"resident_hosts", workers.ResidentHosts, "workers", workers.Workers,
			"adopted", sandboxes.Adopted, "restored", sandboxes.Restored, "lost", sandboxes.Lost,
			"took", time.Since(start).String())
	}
	// After adoption: the first pass hands each adopted sandbox a capability
	// of the current ingest key and lifetime, and learns which workers
	// predate set_audit_binding (#2059). In the background, so boot does
	// not wait on workers; nothing the pass does restarts a guest.
	go driver.RunAuditCapabilityRefresh(ctx)
}

// warmPoolEffectivelyEnabled reports whether the per-sandbox WASM warm pool
// should actually be wired. It is enabled only when the operator asked for it
// AND the resident host is off: with the resident host on, every non-listen
// create instantiates into a shared resident host and never consults the warm
// pool, so pre-spawning warm workers just doubles the resident memory footprint
// (2026-07-17 bench finding). The two are redundant; resident wins.
func warmPoolEffectivelyEnabled(cfg config.Config) bool {
	return cfg.WasmPoolEnabled && !cfg.WasmResidentHostEnabled
}

// effectiveWasmCompileCacheDir returns the wazero compile cache path. When
// SB_WASM_COMPILE_CACHE_DIR is unset, default to <cache>/wazero-compile; when
// explicitly set to empty, disable the cache.
func effectiveWasmCompileCacheDir(cfg config.Config) string {
	if _, set := os.LookupEnv("SB_WASM_COMPILE_CACHE_DIR"); set {
		return strings.TrimSpace(cfg.WasmCompileCacheDir)
	}
	cacheDir := cfg.WasmCacheDir
	if cacheDir == "" {
		cacheDir = filepath.Join(cfg.WasmModulesDir, "cache")
	}
	return filepath.Join(cacheDir, "wazero-compile")
}

// wasmWiringTestHook is invoked at the end of wireWasmRuntime so tests can
// exercise the wired resolver without exporting it from service.
var wasmWiringTestHook func(*wasmmod.ModuleResolver)

// wasmGapMarksAtClose writes the marks the driver still owes, in durable
// batches (service.Service.NoteWasmWorkerGaps). A var so a test can see the
// close hook run: nothing else would notice the hook gone, as only the
// marks owed at the close would be lost.
var wasmGapMarksAtClose = func(svc *service.Service, driver *wasmruntime.Driver) {
	svc.NoteWasmWorkerGaps(driver.TakeWorkerGapMarks())
}

// wasmDriverTestHook is invoked with the wired driver, so a test can check
// what only this wiring sets: where a worker's undrained end is marked
// (#2335). Nothing else would notice that line gone.
var wasmDriverTestHook func(*wasmruntime.Driver)

// seedStandardModules resolves each reserved keyword to its content digest +
// path and registers it as a warm-pool refill target, so the standard runtimes
// are pre-warmed before any tenant references them. Best-effort: a missing or
// invalid staged module is logged and skipped (the keyword still resolves on
// create, it just won't be pre-warmed) rather than failing daemon boot.
func seedStandardModules(ctx context.Context, resolver *wasmmod.ModuleResolver, pool *wasmpool.Pool, reserved map[string]string, logger *slog.Logger) {
	if resolver == nil || pool == nil {
		return
	}
	for alias := range reserved {
		if ctx.Err() != nil {
			return
		}
		resolved, err := resolver.Resolve(ctx, alias)
		if err != nil {
			logger.Warn("wasm warm pool seed skipped: standard module did not resolve",
				"alias", alias, "error", err)
			continue
		}
		pool.NoteModule(resolved.Digest, resolved.Path)
		logger.Info("wasm warm pool seeded standard module", "alias", alias, "digest", resolved.Digest)
	}
}

// logWasmWorkerConfinement says once at boot how WASM workers run: dropped
// to their own uid, or as sandboxd, and why.
func logWasmWorkerConfinement(logger *slog.Logger, cfg config.Config, c worker.Confinement) {
	switch {
	case c.Enabled():
		logger.Info("wasm workers drop privileges before running a module",
			"uid", c.UID, "gid", c.GID, "no_new_privs", true, "seccomp", true, "own_pid_namespace", true)
	case !cfg.WasmWorkerDropPrivs:
		logger.Warn("wasm workers run with sandboxd's privileges: SB_WASM_WORKER_DROP_PRIVS=false")
	default:
		logger.Info("wasm workers run with sandboxd's privileges: sandboxd is not root on Linux, so there are none to drop")
	}
}
