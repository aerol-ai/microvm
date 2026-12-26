package daemon

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	isolatepool "github.com/aerol-ai/microvm/internal/pool/isolate"
	isolateruntime "github.com/aerol-ai/microvm/internal/runtime/isolate"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/hostproc"
	pkgisolate "github.com/aerol-ai/microvm/pkg/isolate"
	"github.com/aerol-ai/microvm/pkg/jsbundle"
)

// isolateDropSafe is hostproc.CheckDropSafe; tests stand it in.
var isolateDropSafe = hostproc.CheckDropSafe

// wireIsolateRuntime constructs the V8-isolate driver, its bundle resolver
// (pkg/jsbundle content-addressed store), its workerd group supervisor
// (pkg/isolate), the blank-host warm pool, idle-TTL reaper, and bundle GC
// (plans/isolate-runtime.md Phase 2 leftovers + Phase 3).
//
// hosts is the root helper in privilege mode split, nil in single: there
// the helper builds every group's jail and runs its workerd
// (splitWorkerdLauncher), and this sandboxd, which has no rights, never
// does.
func wireIsolateRuntime(ctx context.Context, cfg config.Config, logger *slog.Logger, svc *service.Service, hosts hostHelper) (*isolateruntime.Driver, error) {
	isoCfg := isolateruntime.FromDaemonConfig(cfg)
	// A jailed workerd is not dumpable only while fs.suid_dumpable is 0 or
	// 2: its binary is execute-only, so exec takes dumpability from the
	// sysctl (pkg/isolate, jailWorkerdMode). With 1, every process of the
	// jail user could open each group's /proc/<pid>/fd and environ, so a
	// jail fails boot here, not on the first create. Split mode always
	// jails (the helper refuses an unjailed group), and the sysctl is the
	// host's, so this sandboxd reads it for the helper too. A later change
	// is caught at each group start (pkg/isolate jailDropSafe, the root
	// helper's workerd hosts), which reads it again; this read is so a node
	// set wrong does not boot.
	if cfg.IsolateUseJail || hosts != nil {
		if err := isolateDropSafe(); err != nil {
			return nil, fmt.Errorf("isolate jail: %w", err)
		}
	}
	if hosts != nil {
		// The helper builds the jail's base tree on its first group, from
		// its own settings, and refuses an unjailed group.
		isoCfg.Launcher = newSplitWorkerdLauncher(hosts, cfg.IsolateJitless, logger)
	} else if cfg.IsolateUseJail {
		// Bootstrap belongs at daemon start: a jail that cannot be realized
		// here must fail boot, not the first tenant's create. The base tree
		// (workerd + its shared libraries + /dev nodes) is built once and
		// every group chroot is hard-linked from it.
		shim, err := isolateShimPath()
		if err != nil {
			return nil, fmt.Errorf("isolate jail: locate daemon binary for the jail shim: %w", err)
		}
		isoCfg.ShimPath = shim
		if !pkgisolate.JailRealizable() {
			return nil, fmt.Errorf("isolate jail: SB_ISOLATE_USE_JAIL=true but this host cannot realize a jail (Linux root required); set SB_ISOLATE_USE_JAIL=false to run unconfined, accepting the risk")
		}
		if err := pkgisolate.PrepareJailBase(cfg.IsolateJailChrootBase, cfg.IsolateWorkerdPath); err != nil {
			return nil, fmt.Errorf("isolate jail: prepare chroot base: %w", err)
		}
	}
	driver := isolateruntime.New(isoCfg, logger)

	store, err := jsbundle.NewStore(jsbundle.StoreConfig{
		Dir: filepath.Join(cfg.IsolateRunDir, "bundles"),
	})
	if err != nil {
		return nil, fmt.Errorf("isolate bundle store: %w", err)
	}
	driver.SetBundleResolver(isolateruntime.NewBundleResolver(jsbundle.NewResolver(store)))
	supervisor := isolateruntime.NewHostSupervisorWithLogger(isoCfg, logger)
	// E3a: host-mediated egress destinations → audit JSONL (async, dial path).
	if cfg.EgressAttributionEnabled {
		if setter, ok := supervisor.(interface {
			SetEgressObserver(pkgisolate.EgressObserver)
		}); ok {
			setter.SetEgressObserver(svc.EgressAuditObserver())
		}
	}
	// H5: denials are counted even with attribution off; the observer
	// skips the audit write itself in that case.
	if setter, ok := supervisor.(interface {
		SetEgressDenialObserver(pkgisolate.EgressDenialObserver)
	}); ok {
		setter.SetEgressDenialObserver(svc.EgressDenialObserver())
	}
	driver.SetHostSupervisor(supervisor)
	svc.SetIsolateBundleStore(store)
	svc.SetIsolateRuntime(driver)

	// The isolate sandboxes the previous sandboxd left: the running ones,
	// whose workerd outlived it (pkg/isolate, adopt.go), and the stopped
	// ones. Before the warm pool fills and before the first reconcile,
	// which deleted every isolate row the driver did not know.
	if report := svc.AdoptIsolateSandboxes(ctx); report != (isolateruntime.AdoptReport{}) {
		logger.Info("isolate: sandboxes taken over from the previous sandboxd",
			"groups", report.Groups, "adopted", report.Adopted, "reloading", report.Reloading, "stopped", report.Stopped)
	}

	if cfg.IsolatePoolEnabled {
		pool := isolatepool.New(logger)
		pool.SetDepth(cfg.IsolatePoolDepthDefault)
		pool.SetSpawner(&poolSpawner{supervisor: supervisor, cfg: isoCfg, boot: time.Now().Unix()})
		driver.SetWarmPool(pool)
		// Boot prewarm + refill: fill blank hosts before the first create
		// (the wasm prewarm lesson — ticker-only leaves the first creates cold).
		// Runs on the daemon ctx so the refill loop stops on shutdown (matching
		// the idle-reaper / bundle-GC loops), rather than leaking on
		// context.Background() until process exit.
		go func() {
			for i := 0; i < cfg.IsolatePoolDepthDefault; i++ {
				if ctx.Err() != nil {
					return
				}
				if err := pool.WarmOne(ctx); err != nil {
					logger.Warn("isolate warm pool boot fill failed", "error", err)
					break
				}
			}
			pool.RunRefill(ctx, cfg.IsolatePoolRefillInterval)
		}()
	}

	// Honest jail reporting: distinguish "jail requested" (config) from "jail
	// realizable here" (platform). When jail is requested but not realizable,
	// isolate creates FAIL CLOSED — say so loudly rather than logging a bare
	// jail=true that implies confinement the host can't provide.
	jailRealizable := pkgisolate.JailRealizable() || hosts != nil
	if cfg.IsolateUseJail && !jailRealizable {
		logger.Warn("isolate jail requested but not realizable on this host; isolate creates will FAIL CLOSED — set SB_ISOLATE_USE_JAIL=false to run unconfined (accepting the risk) or deploy on Linux",
			"platform_can_jail", jailRealizable,
		)
	}
	logger.Info("isolate runtime enabled",
		"workerd_path", cfg.IsolateWorkerdPath,
		"run_dir", cfg.IsolateRunDir,
		"group_granularity", cfg.IsolateGroupGranularity,
		"jail_requested", cfg.IsolateUseJail,
		"jail_realizable", jailRealizable,
		"jail_by_root_helper", hosts != nil,
		"jail_chroot_base", cfg.IsolateJailChrootBase,
		"jail_cgroup_root", cfg.IsolateJailCgroupRoot,
		"seccomp_mode", cfg.IsolateSeccompMode,
		"jitless", cfg.IsolateJitless,
		"idle_ttl", cfg.IsolateGroupIdleTTL,
		"pool", cfg.IsolatePoolEnabled,
	)
	if cfg.IsolateJitless {
		logJitless(ctx, logger, cfg.IsolateWorkerdPath)
	}
	return driver, nil
}

// isolateWorkerdVersion reads workerd's release date; tests stand it in.
var isolateWorkerdVersion = pkgisolate.WorkerdVersion

// logJitless says once, at boot, what SB_ISOLATE_JITLESS does to every V8
// group, so an operator can tell why a Worker that uses WebAssembly fails,
// and whether this workerd can run jitless at all (#2358): one older than
// pkgisolate.JitlessMinWorkerd aborts at every group start. The agent and
// the root helper run the same workerd (one install, or one image), so the
// agent's binary answers for split too. One workerd --version, at boot and
// only in jitless mode; no create pays for it.
func logJitless(ctx context.Context, logger *slog.Logger, workerdPath string) {
	vctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	date, err := isolateWorkerdVersion(vctx, workerdPath)
	switch {
	case err != nil:
		logger.Warn("isolate jitless mode is on (SB_ISOLATE_JITLESS): V8 runs with --jitless, so Workers have no WebAssembly. "+
			"The workerd version could not be read; a workerd older than "+pkgisolate.JitlessMinWorkerd+" fails every V8 group at start in this mode",
			"workerd_path", workerdPath, "error", err)
	case !pkgisolate.WorkerdRunsJitless(date):
		logger.Error("isolate jitless mode is on (SB_ISOLATE_JITLESS), but this workerd cannot run it: every V8 group will fail at start (it fails closed). "+
			"Jitless needs workerd "+pkgisolate.JitlessMinWorkerd+" or newer; upgrade workerd, or set SB_ISOLATE_JITLESS=false",
			"workerd_path", workerdPath, "workerd_version", date, "jitless_needs", pkgisolate.JitlessMinWorkerd)
	default:
		logger.Info("isolate jitless mode is on (SB_ISOLATE_JITLESS): V8 runs with --jitless, so it never makes memory executable. "+
			"Workers have no WebAssembly, and JavaScript runs in V8's interpreter only, slower than with the JIT",
			"workerd_path", workerdPath, "workerd_version", date)
	}
}

// startIsolateBackground starts the idle-TTL reaper and bundle GC loops.
func startIsolateBackground(ctx context.Context, cfg config.Config, driver *isolateruntime.Driver, svc *service.Service) {
	if driver != nil {
		go driver.RunIdleReaper(ctx)
	}
	if svc != nil {
		go svc.RunJSBundleGCLoop(ctx, cfg.IsolateBundleGCInterval)
	}
}

// poolSpawner adapts HostSupervisor into the warm-pool Spawner seam: each
// warm slot is a real blank group host under a synthetic pool key.
type poolSpawner struct {
	supervisor isolateruntime.HostSupervisor
	cfg        isolateruntime.Config
	// boot makes this sandboxd's warm keys its own. A warm host a tenant
	// claimed keeps its key (its chroot, cgroup and run dir), and it now
	// outlives sandboxd: a plain warm-<n> from the next boot could name the
	// same key and spawn into a live tenant's chroot.
	boot int64
	n    atomic.Int64
}

func (s *poolSpawner) Spawn(ctx context.Context) (isolateruntime.GroupHost, error) {
	n := s.n.Add(1)
	key := fmt.Sprintf("warm-%x-%d", s.boot, n)
	// A warm blank is jailed exactly like a tenant group — same chroot shape,
	// same uid, same filter — with unlimited caps until a tenant claims it
	// (the router then applies theirs). Anything less would hand a tenant an
	// unconfined process whenever the pool had one ready.
	spec, err := isolateruntime.BuildJailSpec(s.cfg, key, 0, 0)
	if err != nil {
		if !s.cfg.UseJail {
			// Unjailed pools never needed a valid jail identity; keep the
			// run-dir-only spec they always had. Jitless still applies: it
			// is a V8 flag, and a tenant that claims this blank must get
			// the engine every other group of this node has.
			return s.supervisor.SpawnGroup(ctx, isolateruntime.JailSpec{GroupKey: key, Jitless: s.cfg.Jitless})
		}
		return nil, fmt.Errorf("isolate warm pool: jail spec for %s: %w", key, err)
	}
	return s.supervisor.SpawnGroup(ctx, spec)
}

// isolateShimPath is the daemon binary re-exec'd as the jail shim; tests
// replace it.
var isolateShimPath = func() (string, error) {
	return os.Executable()
}
