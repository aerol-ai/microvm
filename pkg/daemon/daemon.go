// Package daemon holds the full sandboxd boot sequence as a single reusable
// entrypoint, Run. The open-source cmd/sandboxd calls Run with a no-op control
// plane (controlplane.Noop()); a managed build calls the same Run with a
// provider backed by the private fleet client. Keeping boot in one exported
// function is what lets the managed binary reuse the entire daemon without
// forking main().
package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/network/tap"
	"github.com/aerol-ai/microvm/internal/nodeops"
	"github.com/aerol-ai/microvm/internal/observability"
	vmmpool "github.com/aerol-ai/microvm/internal/pool/vmm"
	"github.com/aerol-ai/microvm/internal/privmode"
	cntr "github.com/aerol-ai/microvm/internal/runtime/containerd"
	fcruntime "github.com/aerol-ai/microvm/internal/runtime/firecracker"
	isolateruntime "github.com/aerol-ai/microvm/internal/runtime/isolate"
	"github.com/aerol-ai/microvm/internal/runtime/resolvconf"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/internal/version"
	api "github.com/aerol-ai/microvm/pkg/api"
	"github.com/aerol-ai/microvm/pkg/api/ingressproxy"
	"github.com/aerol-ai/microvm/pkg/auditexport"
	"github.com/aerol-ai/microvm/pkg/auditwitness"
	"github.com/aerol-ai/microvm/pkg/backupcrypt"
	"github.com/aerol-ai/microvm/pkg/caddy"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/docker/netrules"
	"github.com/aerol-ai/microvm/pkg/edgedns"
	fcapi "github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/hostproc"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/oci"
	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aerol-ai/microvm/pkg/sshgateway"
	"github.com/aerol-ai/microvm/pkg/toolboxhttp"
	"github.com/aerol-ai/microvm/pkg/volumes"
)

// FleetConfig is the subset of daemon configuration a control-plane provider
// needs, projected out of the internal config so a managed build can construct
// its provider without importing internal/config (which Go forbids across
// modules). It mirrors the SB_FLEET_* settings.
type FleetConfig struct {
	Enabled         bool
	Endpoint        string
	Token           string
	ContractRefresh time.Duration
}

// ProviderFactory builds the control-plane provider from the resolved fleet
// config. The managed build supplies one (wiring the private avmctl client);
// the open-source build passes nil, which yields controlplane.Noop(). It
// receives ctx so a provider can start background work (e.g. contract refresh)
// bound to the daemon lifecycle.
type ProviderFactory func(ctx context.Context, fc FleetConfig) (controlplane.Provider, error)

// Run loads configuration and executes the full daemon boot sequence, blocking
// until ctx is cancelled (SIGINT/SIGTERM in the standard wrapper), then performs
// graceful shutdown. Every fatal boot failure is returned as a wrapped error
// rather than calling os.Exit; the thin main() wrapper turns a non-nil return
// into the exit(1) the historical main() did, so observable behavior is
// unchanged (process dies on boot failure) while the boot-failure paths stay
// testable. Returning also lets the deferred cleanup (store/mount/otel
// shutdown) run on failure, which os.Exit skipped. The returned error covers
// every boot phase; it is nil at graceful shutdown.
//
// makeProvider supplies the control-plane capabilities. nil (the open-source
// default) means controlplane.Noop(): every non-PAT token rejected, every usage
// report a no-op, every create admitted, no enforcement loop.
func Run(ctx context.Context, logger *slog.Logger, makeProvider ProviderFactory) (err error) {
	// stop is the caller's context: cancelled only when the daemon is asked
	// to stop (SIGTERM/SIGINT in the standard wrapper). Run derives its own
	// cancellable child below, which a failed listener also cancels.
	stop := ctx
	defer func() { err = bootStopped(stop, err, logger) }()
	// First: a log line to a stdout or stderr someone shut (journald's
	// stream, which a process sandboxd started may share) must fail, not
	// stop the daemon.
	hostproc.CatchSIGPIPE()

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	dropAuditIngestKeysFromEnv()
	// SB_BACKUP_RECIPIENTS with the operator's KMS key needs AWS credentials
	// on every backup (#2667): checked here, so a server without them does
	// not start and then fail each backup. One bounded check, only when a
	// KMS key is named; nothing on the sandbox boot path.
	if err := backupcrypt.CheckAWS(ctx, cfg.BackupRecipients); err != nil {
		return fmt.Errorf("SB_BACKUP_RECIPIENTS: %w", err)
	}
	// Before the first line that may be DEBUG (log_level.go).
	applyLogLevel(cfg.LogLevel, logger)
	// Before the API serves (node_self_calls_wiring.go).
	applyNodeSelfCalls(cfg, logger)
	// First, before any slow boot step: the watchdog reads "booting" from
	// here on instead of "connection refused" (liveness.go).
	live := startLiveness(cfg.LivenessSocket, logger)
	defer live.stop()
	// Before anything reads a binary or the database: a node never boots
	// on a half-swapped set of binaries (upgrade_recovery.go).
	if err := recoverInterruptedUpgrade(ctx, cfg, logger); err != nil {
		return err
	}
	// Nor on half a restore: `sandboxd restore --bootstrap` holds this
	// until its last step, and a pod killed part way runs it again. The
	// bootstrap keeps it in the folder of the backed-up node's SB_DB_PATH,
	// which is this node's: it refuses a backup of another layout.
	if err := nodeops.BootstrapInProgress(filepath.Dir(cfg.DBPath)); err != nil {
		return err
	}

	cp := controlplane.Noop()
	if makeProvider != nil {
		cp, err = makeProvider(ctx, FleetConfig{
			Enabled:         cfg.FleetControlPlaneEnabled,
			Endpoint:        cfg.FleetControlPlaneEndpoint,
			Token:           cfg.FleetControlPlaneToken,
			ContractRefresh: cfg.FleetControlPlaneContractRefresh,
		})
		if err != nil {
			return fmt.Errorf("build control plane provider: %w", err)
		}
	}
	cp = cp.WithDefaults()
	if err := identityBootGuard(cfg, cp); err != nil {
		return err
	}
	if err := checkHostProcessesOutliveAgent(cfg); err != nil {
		return err
	}
	if err := checkPrivilegeMode(cfg); err != nil {
		return err
	}
	mountsOff := mountsOffFor(cfg)
	if mountsOff != "" {
		logger.Info("external storage is refused on this node: a create with mounts answers 501 mounts_unavailable", "reason", mountsOff)
	}

	// Derive a cancellable child so a fatal failure in a background server
	// goroutine (HTTP/ingress ListenAndServe) can trigger graceful shutdown by
	// unblocking the <-ctx.Done() wait below — exactly as the old main() did
	// with the cancel from signal.NotifyContext.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// sandboxd may also stop on its own, to be started again: Run then
	// returns why, whichever path it leaves by (selfRestart).
	restart := &selfRestart{cancel: cancel}
	defer func() {
		if r := restart.reason(); r != nil {
			err = r
		}
	}()
	logger.Info("starting sandboxd", "version", version.Version, "addr", cfg.ListenAddr())
	warnSharedRingLab(logger, cfg)
	warnNoRolePinsLab(logger, cfg)
	warnEdgeHostZones(logger, cfg)
	configureHostMediatedNodeGuard(cfg, logger)
	configureEgressRanges(cfg, logger)
	// Before anything dials a toolbox: every toolbox connection is
	// dialed with this bound.
	toolboxhttp.SetDeadPeerTimeout(cfg.ToolboxDeadPeerTimeout)

	otelTracesShutdown, err := observability.StartOTELTraces(ctx, logger, observability.OTELTracesConfig{
		Enabled:     cfg.OTELTracesEnabled,
		Endpoint:    cfg.OTELTracesEndpoint,
		SampleRatio: cfg.OTELTracesSampleRatio,
		ServiceName: cfg.OTELServiceName,
		NodeID:      cfg.NodeID,
		NodeRole:    cfg.NodeRole,
	})
	if err != nil {
		logger.Warn("failed to start otel trace exporter", "error", err)
	} else if otelTracesShutdown != nil {
		defer func() {
			shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer shutdownCancel()
			if err := otelTracesShutdown(shutdownCtx); err != nil {
				logger.Warn("otel trace shutdown failed", "error", err)
			}
		}()
	}

	otelShutdown, err := observability.StartOTELMetrics(ctx, logger, observability.OTELMetricsConfig{
		Enabled:     cfg.OTELMetricsEnabled,
		Endpoint:    cfg.OTELMetricsEndpoint,
		Interval:    cfg.OTELMetricsInterval,
		ServiceName: cfg.OTELServiceName,
		NodeID:      cfg.NodeID,
		NodeRole:    cfg.NodeRole,
	})
	if err != nil {
		logger.Warn("failed to start otel metrics exporter", "error", err)
	} else if otelShutdown != nil {
		defer func() {
			shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer shutdownCancel()
			if err := otelShutdown(shutdownCtx); err != nil {
				logger.Warn("otel metrics shutdown failed", "error", err)
			}
		}()
	}

	// Initialize the cipher before opening the database. Store startup may need
	// it to transactionally seal plaintext env/toolbox values left by a
	// pre-hardening release before any service begins reading the database.
	// With wrapped custody the server key comes from the customer's key
	// store, so its client (and the PKCS#11 helper) start first
	// (plans/customer-key-custody.md §3).
	keys, err := startKeyStore(ctx, cfg, logger)
	if err != nil {
		return err
	}
	defer keys.stop()
	cipher, err := openServerKey(ctx, cfg, keys.wrapper, logger)
	if err != nil {
		return fmt.Errorf("initialize credential cipher: %w", err)
	}

	// The store seals only the customer's data, so a split cell's control
	// node opens it with no ring at all (internal/service key_rings.go).
	db, err := store.OpenWithSecretCipher(cfg.DBPath, service.DataRingFor(cfg, cipher), storeOptions(cfg, logger)...)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer db.Close()
	if err := runStandaloneOneWayMigrations(ctx, cfg, db); err != nil {
		return err
	}
	// Open and migrate are done, and nothing past them (reconcile, the
	// secret outbox, any loop) has run: the upgrader restores its database
	// backup only when a new binary never got here.
	markStoreOpened(cfg, logger)

	// The dockerd driver ALWAYS drives DOCKER-USER, independent of the host
	// engine choice. On a node flipped to containerd, pre-flip engine=docker
	// sandboxes still route to this driver; if it shared a single AEROLVM-USER
	// manager with the containerd driver, their cleanup/heal would read+write
	// the wrong chain and leak stale DOCKER-USER rules. The containerd driver
	// gets its own AEROLVM-USER manager in wireContainerEngine.
	//
	// Privilege mode split runs no Docker sandboxes (checkPrivilegeMode),
	// and sandboxd has no rights to change the kernel's rules: the root
	// helper keeps the containerd firewall, and this manager stays off.
	split := cfg.PrivilegeMode == privmode.Split
	rules, err := netrules.NewWithOptions(cfg.EnableNetworkRules && !split, cfg.NetrulesBackend, netrules.ChainDockerUser)
	if err != nil {
		return fmt.Errorf("create netrules manager: %w", err)
	}
	if rules.Enabled() {
		netrules.WarnIfLegacyIptables(cfg.NetrulesBackend, logger)
	}
	logNetworkPolicyEnforcement(logger, cfg, rules.Enabled() || (split && cfg.EnableNetworkRules))
	logSandboxDNS(logger, resolvconf.HostSources)
	if prepareBlockSets(rules, netrules.ChainDockerUser, logger) {
		defer startBlockSetReassert(ctx, rules, logger)()
	}

	dockerClient, err := docker.New(logger, cfg, rules)
	if err != nil {
		return fmt.Errorf("create docker client: %w", err)
	}
	if cfg.DockerReadySocketEffective() {
		readyDir := cfg.DockerReadySocketDir()
		if err := docker.EnsureReadyDir(readyDir); err != nil {
			return fmt.Errorf("ready socket dir: %w", err)
		}
		// The sweep asks Docker which sockets its containers still use;
		// without Docker (C2) there is nothing to ask.
		if !cfg.DockerDisabled {
			if err := dockerClient.SweepOrphanReadySockets(ctx); err != nil {
				logger.Warn("ready socket sweep failed", "error", err)
			}
		}
	}
	configureMirror(logger, cfg, dockerClient)
	configureAOCRPullAuth(logger, cfg, models.ContainerEngineDocker, dockerClient)

	caddyClient := caddy.New(cfg)
	// Closed once boot has tried to put in the edge's :443 listener (the
	// EnsureLayer4Ready below); the watch reads the served certificate
	// through it only from then on.
	edgeListenerBooted := make(chan struct{})
	if cfg.EnableCaddy && cfg.TLSCertWatchFile != "" {
		go watchTLSCertificate(ctx, cfg.TLSCertWatchFile, cfg.Domain, caddyClient.ReloadCertificates, edgeCertSource(cfg), edgeListenerBooted, logger)
	}

	// Mount helpers start where the sandboxes sandboxd runs itself do (in a
	// worker pod, the runtime container's group, so an agent restart leaves
	// them serving); in a split pod each mount is checked visible to the
	// runtime before a create answers, and a pod set up without external
	// storage refuses it (F13). In privilege mode split the root helper
	// mounts, and this manager sends it each call (splitMountManager).
	mountManager, setMountHelper, err := newMountManager(cfg, logger, mountsOff)
	if err != nil {
		return fmt.Errorf("initialize mount manager: %w", err)
	}
	defer mountManager.Close()

	host, err := capacity.DetectHost()
	if err != nil {
		// Detection failure is non-fatal — operator can override via env. We
		// log the cause so this isn't silent.
		logger.Warn("host capacity detection failed; using overrides if set",
			"error", err,
		)
	}
	// Keep the detected disk total separate from the admission budget so we
	// can log it for observability without changing placement behavior on
	// deployments that never configured SB_HOST_DISK_GB. Disk admission stays
	// opt-in: DiskTotalGB only carries the operator's declared budget.
	detectedDiskTotalGB := host.DiskTotalGB
	host, memProbe, err := capacityFromCgroupParent(cfg, logger, host, capacity.NewProcMeminfoProbe())
	if err != nil {
		return err
	}
	host = withHostOverrides(cfg, host)
	host.DiskTotalGB = max(cfg.HostDiskGB, 0)
	host.GPUCount = cfg.HostGPUCount
	host.GPUVendor = cfg.HostGPUVendor
	warnSwitchedOffRuntimes(logger, advertiseHost(cfg, &host))
	// Phase 5: the per-VMM RSS sampler is constructed up front when
	// firecracker is enabled so admission can be wired against it from
	// the start (capacity holds the RSSSource by reference, not value).
	// The sampler's Run goroutine is started later inside the
	// EnableFirecracker block, after the driver is constructed —
	// keeping the goroutine lifecycle next to the rest of the
	// firecracker boot block. On docker-only hosts the sampler is nil
	// and capacity falls back to nominal accounting (the watermark
	// check is gated on rss != nil).
	//
	// rssSource is a typed nil-safe wrapper: if we passed the
	// *RSSSampler directly into the interface arg, a nil pointer would
	// satisfy the interface (non-nil interface, nil value) and the
	// admitter's `rss != nil` guard would lie — a watermark check
	// would then dereference the nil pointer and panic. Materialising
	// the interface as a true nil keeps that gate honest.
	var (
		rssSampler *fcruntime.RSSSampler
		rssSource  capacity.RSSSource
	)
	if cfg.EnableFirecracker {
		rssSampler = fcruntime.NewRSSSampler(logger)
		rssSource = rssSampler
	}
	limits := capacity.Limits{
		CPUReservationRatio:       cfg.CPUReservationRatio,
		MemoryReservationRatio:    cfg.MemoryReservationRatio,
		DiskReservationRatio:      cfg.DiskReservationRatio,
		DiskFloorRatio:            cfg.DiskFloorRatio,
		MemoryFloorRatio:          cfg.MemoryFloorRatio,
		CPUOverProvisionFactor:    cfg.CPUOverProvisionFactor,
		MemoryOverProvisionFactor: cfg.MemoryOverProvisionFactor,
		RSSWatermarkRatio:         cfg.FirecrackerRSSWatermarkRatio,
	}
	// Pod mode: what the worker may place (its quota), never its own
	// machine's free memory or disk (kubepod_capacity.go).
	host, limits, memProbe = podModeCapacity(cfg, logger, host, limits, memProbe)
	admitter := capacity.NewWithRSSSource(host, limits, memProbe, rssSource)
	// A cluster server or gateway keeps an admitter (gossip and /v1/capacity
	// read it) but turns every create away: it publishes can_admit 0.
	admitter.SetOwnsSandboxes(cfg.OwnsSandboxes())
	logger.Info("capacity admission configured",
		"host_cpu_cores", host.CPUCores,
		"host_memory_mb", host.MemoryTotalMB,
		"host_disk_gb", host.DiskTotalGB,
		"host_disk_detected_gb", detectedDiskTotalGB,
		"host_disk_free_gb", host.DiskFreeGB,
		"host_gpu_count", host.GPUCount,
		"host_gpu_vendor", host.GPUVendor,
		"host_supported_runtimes", host.SupportedRuntimes,
		"node_labels", host.Labels,
		// The limits in force: a pod-mode worker's differ from the
		// configured ones (kubepod_capacity.go).
		"cpu_reservation_ratio", limits.CPUReservationRatio,
		"memory_reservation_ratio", limits.MemoryReservationRatio,
		"disk_reservation_ratio", limits.DiskReservationRatio,
		"memory_floor_ratio", limits.MemoryFloorRatio,
		"cpu_overprovision_factor", limits.CPUOverProvisionFactor,
		"memory_overprovision_factor", limits.MemoryOverProvisionFactor,
		"rss_watermark_ratio", limits.RSSWatermarkRatio,
	)
	// A pod-mode worker's state volume holds no sandbox's disk: no floor.
	if !cfg.PodMode() {
		if err := wireDiskFloor(logger, cfg, admitter, capacity.NewStatfsDiskProbe); err != nil {
			return err
		}
	}
	// The docker engine's sandbox bridge holds 1,023 ports; count them as a
	// slot pool before any create or reservation replay can fill it.
	wireDockerBridgeSlots(ctx, cfg, logger, dockerClient, admitter)

	// dockerClient is passed twice: as the runtime.Runtime driver (the
	// abstraction service uses for sandbox lifecycle) and as the concrete
	// *docker.Client used for the daemon /events stream. They point at the
	// same instance today; the split exists so a future non-Docker runtime
	// can replace the first without touching the second.
	svc := service.New(cfg, logger, db, dockerClient, dockerClient, caddyClient, cipher, mountManager, admitter)
	// An online backup cut short by a stop left a partial copy of the
	// database and the keys next to the database. No backup runs yet.
	svc.RemoveOnlineBackupLeftovers()
	// Close the audit sink on any return path (boot failure after New, or
	// graceful shutdown) so the writer goroutine and witness loop do not leak.
	defer svc.CloseSecretAuditSink()
	if err := svc.ValidateSecretAuditSink(); err != nil {
		return err
	}
	if err := svc.StartAuditIngestServer(ctx); err != nil {
		return fmt.Errorf("start audit ingest: %w", err)
	}
	defer svc.StopAuditIngestServer()
	// The open-source build's own witness (plans/open-audit-witness.md):
	// SB_AUDIT_WITNESS_BACKEND fills the witness only when the provider
	// brought none, the same precedence as the audit exporter below. It
	// opens before the gate, so enterprise mode can be satisfied by the free
	// download; with the setting unset nothing here talks to S3, and Open's
	// boot checks refuse a bucket that would not really protect a head.
	if !cp.HasExternalWitness() && cfg.AuditWitnessBackend != "" {
		w, err := auditwitness.Open(ctx, cfg.AuditWitnessConfig())
		if err != nil {
			return fmt.Errorf("open audit witness: %w", err)
		}
		cp.Witness = w
	}
	if cfg.SecretAuditExternalWitness && !cp.HasExternalWitness() {
		return errors.New("SB_SECRET_AUDIT_EXTERNAL_WITNESS=true requires a non-noop controlplane.Witness (tamper-evidence cannot be claimed from local JSONL alone)")
	}
	keys.handTo(svc)
	if err := svc.ConfigureSecretProvider(ctx); err != nil {
		return fmt.Errorf("configure secret provider: %w", err)
	}
	svc.RecordKeyCustody()
	service.PublishKeyCustody(cfg, keys.custodyFacts())
	svc.SetDockerAuxClient(dockerClient)
	// Privilege mode split: the root helper does the root work (nil in
	// single mode, which takes none of the branches below).
	helper := newRootHelper(cfg, svc, func(err error) {
		// The runtime container started again: its cgroup, and the
		// sandboxes' parent in it, are new, and every sandbox it held
		// ended with it. sandboxd reads the parent once, at start.
		logger.Error("privilege mode split: the root helper holds sandboxes to a new cgroup parent; sandboxd stops to start again with it",
			"error", err)
		restart.request(err)
	})
	var engineHelper rootHelper
	if helper != nil {
		defer func() { _ = helper.Close() }()
		engineHelper = helper
	}
	setMountHelper(helper)
	if cfg.ContainerEngine == models.ContainerEngineContainerd {
		var subnet string
		var err error
		if helper != nil {
			subnet, err = resolveSplitBridgeSubnet(ctx, cfg, helper, logger)
		} else {
			subnet, err = resolveContainerdBridgeSubnet(cfg, logger)
		}
		if err != nil {
			return err
		}
		cfg.ContainerdBridgeSubnet = subnet
	}
	var ctdWiring *containerdEngineWiring
	if ctd, err := wireContainerEngineWith(ctx, cfg, logger, svc, db, dockerClient, rules, admitter, engineHelper); err != nil {
		return fmt.Errorf("wire container engine: %w", err)
	} else if ctd != nil {
		ctdWiring = ctd
		defer ctd.Stop()
		// Privilege mode single on Kubernetes: a restart of the runtime
		// container alone moves the sandboxes' cgroup parent.
		followCgroupParent(cfg, ctd.driver, logger, restart.request)
		if ctd.warm != nil {
			// API warm-pool entries (W1) configure this pool per image;
			// StartWarmPoolSync below applies them.
			svc.RegisterWarmPool(ctd.warm, cfg.Runtime)
		}
	}
	// Pod mode (SB_CONTAINER_ENGINE=kubepod): sandboxes are Kubernetes
	// pods. A no-op for every other engine.
	if _, err := wireKubepod(ctx, cfg, logger, svc, admitter); err != nil {
		return fmt.Errorf("wire pod mode: %w", err)
	}
	// Wire the control-plane usage reporter into the service's background loops
	// (reconcile / event monitor / netstats / live sampler). Under
	// controlplane.Noop() this is the no-op reporter, so the open-source build
	// emits nothing and pays no cost.
	svc.SetUsageReporter(cp.Reporter)
	svc.SetWitness(cp.Witness)
	// Audit export connectors (plans/audit-export-connectors.md): a managed
	// build's injected exporter wins; otherwise SB_AUDIT_EXPORT_BACKEND selects
	// a connector behind the same tailer. Raft never carries this history.
	if cp.HasAuditExporter() {
		svc.SetAuditExporter(cp.AuditExporter)
	} else if err := svc.ConfigureAuditExporter(); err != nil {
		return fmt.Errorf("configure audit export connector: %w", err)
	}
	// "Enabled" is not the bar: stdout and file are enabled backends that
	// never leave the node, so disk loss still takes the reconstructable
	// history with it. Require a backend that ships somewhere this node
	// cannot silently rewrite, or a programmatic exporter.
	if cfg.EnterpriseMode && !cp.HasAuditExporter() && !auditexport.IsOffNodeBackend(cfg.ResolvedAuditExportBackend()) {
		return fmt.Errorf("enterprise mode requires an off-node audit exporter: SB_AUDIT_EXPORT_BACKEND=%q keeps evidence on this node; set webhook|s3|bus (or SB_SECRET_AUDIT_EXPORT_URL) or wire controlplane.AuditExporter", cfg.ResolvedAuditExportBackend())
	}
	// Witness is installed after the sink opens; re-validate so enterprise +
	// external witness fail closed at boot when the chain/receipts disagree.
	if err := svc.ValidateSecretAuditWitness(); err != nil {
		return err
	}
	// Wire the managed create-gate. Under Noop() this is the allow-all admitter,
	// so the open-source build never gates a create.
	svc.SetFleetAdmitter(cp.Admitter)
	// The enrollment credential's renewal seam (#2300). Under Noop() it
	// allows every renewal.
	svc.SetCredentialRenewal(cp.CredentialRenewal)
	dockerWarmPool := wireDockerWarmPool(ctx, cfg, logger, dockerClient, admitter)
	if dockerWarmPool != nil {
		defer func() { drainDockerWarmPool(dockerWarmPool, logger) }()
		// Keys carry cfg.Runtime, as the SB_DOCKER_POOL_IMAGES pins do, so
		// an entry's slots match a create that names only the image.
		svc.RegisterWarmPool(dockerWarmPool, cfg.Runtime)
	}
	netnsPool := wireDockerNetnsPool(ctx, cfg, logger, dockerClient)
	if netnsPool != nil {
		defer netnsPool.Stop(context.WithoutCancel(ctx))
	}
	wireDockerOwnPause(ctx, cfg, dockerClient, rules.Enabled(), netnsPool != nil, time.Now())
	// Start the standing-driven enforcement loop. EnforcementFor binds the loop
	// to the service as its FleetController; under Noop() the factory yields a
	// no-op whose Start does nothing. Runs on the daemon's cancellable ctx so it
	// stops on shutdown. Started here (right after the service exists) rather than
	// alongside the other reconcilers because the FleetController it drives is the
	// service itself.
	cp.EnforcementFor(svc).Start(ctx)

	// Native Firecracker runtime is opt-in per host. When enabled, we
	// seed the per-host network slot pool from
	// SB_FIRECRACKER_TAP_BASE_CIDR / SB_FIRECRACKER_TAP_POOL_SIZE and
	// register the driver with the service. Seed is idempotent; a warm
	// restart preserves existing slot↔sandbox assignments. Errors here
	// are fatal at boot — the config validator already required the
	// fields, so any failure is operational (CIDR doesn't fit the pool,
	// SQLite write failed) and worth crashing for rather than swallowing.
	if cfg.EnableFirecracker {
		// Before anything Firecracker starts or reads cfg.JailerUID: the
		// user every VM runs as.
		if err := ensureFirecrackerJailerUser(ctx, &cfg, helper != nil, logger); err != nil {
			return err
		}
		pool := tap.New(db)
		if err := pool.Seed(context.Background(), tap.SeedConfig{
			BaseCIDR: cfg.FirecrackerTapBaseCIDR,
			PoolSize: cfg.FirecrackerTapPoolSize,
		}, time.Now()); err != nil {
			return fmt.Errorf("firecracker tap pool seed: %w", err)
		}
		// OCI rootfs builder: depends on skopeo, umoci, mkfs.ext4 being
		// installed and on $PATH. The validator already required these
		// binary paths when EnableFirecracker=true; pkg/oci.New stat-
		// checks them again at construction so a typo'd path crashes
		// the daemon at boot rather than on first Create.
		var fcDriver *fcruntime.Driver
		ociCfg := oci.Config{
			SkopeoBin: cfg.FirecrackerSkopeoBin,
			UmociBin:  cfg.FirecrackerUmociBin,
			Mkfs4Bin:  cfg.FirecrackerMkfs4Bin,
			WorkDir:   filepath.Join(cfg.FirecrackerRunDir, "oci-work"),
		}
		if helper != nil {
			// Privilege mode split (M1 PR 9b): the root helper makes the
			// VM's root disk, as sandboxd's own user seen as root.
			ociCfg.Mkfs = func(ctx context.Context, src, out string, sizeMiB int) error {
				return fcDriver.SplitMkfs(ctx, src, out, sizeMiB)
			}
		}
		ociBuilder, err := oci.New(ociCfg)
		if err != nil {
			return fmt.Errorf("firecracker oci builder init: %w", err)
		}
		// Phase 5: start the per-VMM RSS sampler now that we know
		// firecracker is on. Run is a blocking ticker loop, so it goes in
		// a goroutine; ctx cancellation (SIGINT/SIGTERM at top of main)
		// stops it. Interval ≤ 0 makes Run return immediately, which is
		// the safe behaviour if an operator zeroes the env var — the
		// sampler then never flips Ready() and admission stays on
		// nominal accounting.
		go rssSampler.Run(ctx, cfg.FirecrackerRSSSamplerInterval)
		logger.Info("firecracker rss sampler started",
			"interval", cfg.FirecrackerRSSSamplerInterval,
			"watermark_ratio", cfg.FirecrackerRSSWatermarkRatio)
		fcDriver = fcruntime.New(fcruntime.FromDaemonConfig(cfg), logger)
		fcDriver.SetPool(&firecrackerPoolAdapter{inner: pool})
		fcDriver.SetRootfsBuilder(&firecrackerRootfsAdapter{inner: ociBuilder})
		fcDriver.SetTapHost(&firecrackerTapHostAdapter{inner: firecrackerTapHost(cfg)})
		fcDriver.SetVsockDialer(fcruntime.NewLinuxVsockDialer())
		// Snapshots (CreateSnapshot) go into the node's container engine,
		// and a cold boot pulls a snapshot another node pushed with the
		// cluster PAT, the same credential the engines use.
		if store := newFirecrackerImageStore(cfg, dockerClient, ctdWiring); store != nil {
			fcDriver.SetImageStore(store)
		}
		configureAOCRPullAuth(logger, cfg, "firecracker", fcDriver)
		if helper != nil {
			// Privilege mode split (M1 PR 9b): the root helper runs the
			// jailer, makes each VM's jail, TAP and filesystems, and puts
			// in the guests' NAT and isolation at the first TAP. With
			// network rules on it keeps the guests' firewall too (M1 PR
			// 14): their chain, block sets, floor and node guard on its
			// TAP base, and each guest's rules. Without them the guests
			// get NAT and isolation alone, as in single mode.
			fcDriver.SetSplit(splitFirecracker{h: helper})
			if cfg.EnableNetworkRules {
				rules, tapSubnet, err := bootSplitGuestFirewall(ctx, cfg, helper)
				if err != nil {
					return err
				}
				fcDriver.SetNetRules(rules)
				fcDriver.SetTapSubnet(tapSubnet)
			}
			logger.Info("firecracker VMs run through the root helper (privilege mode split)",
				"chroot_base", cfg.JailerChrootBase, "jailer_uid", cfg.JailerUID, "guest_firewall", cfg.EnableNetworkRules)
		} else if stopFCEgress, err := wireFirecrackerEgress(ctx, cfg, logger, fcDriver); err != nil {
			// Not fatal: a node that booted before this keeps booting.
			// Without it the guests have no NAT and the driver no firewall,
			// so the service keeps refusing their egress options (501).
			logger.Error("firecracker egress: guests get no NAT or egress policies", "error", err)
		} else {
			defer stopFCEgress()
		}
		// Phase 5: hand the sampler to the driver so Create / WarmSpawn
		// / tryAcquireWarm / Destroy can Register/Unregister per-VMM
		// pids. Without this call the sampler stays empty and the
		// effective-memory admission axis would always read 0 RSS —
		// the same "no data, allow" cold-start behaviour the watermark
		// check already protects against.
		fcDriver.SetRSSSampler(rssSampler)
		// The binary's version and the snapshot format it writes, asked
		// once, before the warm pool spawns or the API serves: every VM
		// then records the format its stop snapshot will be in, and the
		// create path only reads the answer (plans/firecracker-v1.18-kvm.md
		// §4.1). A failure is logged, not fatal: creates go on as before.
		probeFirecrackerAtBoot(fcDriver, ctx)
		// The VMs a previous sandboxd left running (a restart or upgrade
		// does not stop them). Before the warm pool fills and before the
		// first reconcile, which reaps a started sandbox whose VM the
		// driver does not know.
		if n := fcDriver.AdoptRunningVMs(ctx, firecrackerVMKeeper(db)); n > 0 {
			logger.Info("firecracker: running VMs taken over from the previous sandboxd", "vms", n)
		}
		// After the adoption, which kills a snapshot's helper VM a crash
		// left running, so its dir can go.
		fcDriver.SweepSnapshotExports()
		// Nitro nodes: the parked pool (eng review D21). Also after the
		// adoption, which kills the parked VMs an earlier sandboxd left.
		// It boots no VM before svc reports the egress floor and node
		// guard installed, which happens further down (wireNitroParkedPool).
		stopParked, err := wireNitroParkedPool(ctx, cfg, logger, fcDriver, svc)
		if err != nil {
			return err
		}
		defer stopParked()
		// Phase 6 PR-A: warm-spawn corruption notifier. WarmSpawn runs
		// outside any service-side call, so the runtime needs a back-
		// channel to flip a corrupt template to unhealthy + kick rebuild.
		// *Service satisfies firecracker.TemplateHealthNotifier
		// structurally (one method, MarkSnapshotCorrupt). Wiring is
		// unconditional when firecracker is enabled — the cold-load path
		// has its own service-side intercept and doesn't depend on this.
		fcDriver.SetTemplateHealthNotifier(svc)
		// M3: each confidential boot's attestation check goes into the
		// audit log (a guest_attestation record). *Service satisfies
		// firecracker.GuestAttestationRecorder; only a confidential Nitro
		// node ever calls it.
		fcDriver.SetGuestAttestationRecorder(svc)
		// A confidential guest whose disk key comes from KMS gets its
		// sandbox's token from a server, after the server checks its
		// attestation (internal/service confidential_release.go). Only a
		// node with SB_CONFIDENTIAL_KMS_KEY_ARN ever calls it.
		fcDriver.SetGuestReleaser(svc)
		// Template pipeline (plans/snapshot-clone-fast-boot.md Phase 2):
		// templateBuilderAdapter reuses the same *oci.Builder the per-
		// create path uses, so a template build and a non-template
		// CreateSandbox share OCI binaries, workdir, and validation
		// constraints. templateResolverAdapter lets the driver look up
		// the template's rootfs path through the service layer without
		// the runtime package importing internal/service.
		templates := &templateBuilderAdapter{inner: ociBuilder, toolboxBinaryPath: cfg.ToolboxBinaryPath}
		if helper != nil {
			// Privilege mode split (M1 PR 14b): the root helper makes a
			// filesystem only in a VM's stage folder.
			templates.split = fcDriver
		}
		svc.SetTemplateBuilder(templates)
		fcDriver.SetTemplateResolver(&templateResolverAdapter{svc: svc,
			vcpu: cfg.FirecrackerTemplateVCPU, memoryMB: cfg.FirecrackerTemplateMemoryMB})
		// Phase 3 snapshot pipeline: the snapshotter is the driver
		// itself (it owns the transient VMM seams); the CID allocator
		// wraps the same TAP pool used for per-sandbox slots, keyed by
		// "template:<id>" so the pool's per-id PK gives idempotent
		// reservation across daemon restarts. Wiring both unlocks the
		// transition into status=snapshotting and the eventual ready
		// terminal state; leaving either nil keeps templates at
		// ready_no_snapshot (cold-boot only).
		svc.SetTemplateSnapshotter(&firecrackerTemplateSnapshotterAdapter{driver: fcDriver})
		// Template snapshot formats (plans/firecracker-v1.18-kvm.md §4.4):
		// the start sweep and PullOnce describe a snapshot saved with no
		// recorded format, and a create that meets one this binary cannot
		// load asks the service to save it again.
		svc.SetTemplateSnapshotFormats(fcDriver)
		fcDriver.SetTemplateFormatNotifier(svc)
		svc.SetTemplateCIDAllocator(&firecrackerCIDAllocatorAdapter{pool: pool})
		registerFirecrackerRuntime(svc, fcDriver)
		logger.Info("firecracker runtime enabled",
			"tap_base_cidr", cfg.FirecrackerTapBaseCIDR,
			"tap_pool_size", cfg.FirecrackerTapPoolSize,
			"use_jailer", cfg.UseJailer)
		// Each template sandbox's fresh-boot facts, written down while its
		// template's row still tells them (plans/firecracker-v1.18-kvm.md
		// D12). Here: after the driver is wired and its running VMs are
		// adopted, and before anything that can save a template again runs
		// (the warm pool below, the template sweeps, push, pull and
		// rotation loops in the worker block, and the API). Each template's
		// sandboxes are also done under its snapshot lock.
		backfillFreshBootFactsAtBoot(svc, ctx)

		// Phase 4 warm-VMM pool wiring. Gated on FirecrackerVMMPoolEnabled
		// so a daemon rebuilt from this branch with the flag unset behaves
		// identically to today — every snapshot-load Create still pays the
		// spawn + LoadSnapshot wall-clock. With the flag on, the refill
		// goroutine keeps DepthDefault paused-and-loaded VMMs per
		// warmable template, and Driver.Create's tryAcquireWarm consumes
		// them ahead of the cold-spawn fallback.
		//
		// Three adapters bridge the import-cycle wall:
		//
		//   - PoolSpawner satisfies vmmpool.Spawner against the driver's
		//     WarmSpawn (firecracker package depends on vmmpool, not vice
		//     versa).
		//
		//   - vmmTemplateListerAdapter satisfies vmmpool.TemplateLister by
		//     reading the service's template list and projecting only the
		//     fields the refill loop needs.
		//
		//   - fcDriver.SetWarmPool wires the runtime's Acquire path
		//     against the same Pool.
		//
		// The refill goroutine runs for the lifetime of the daemon; ctx
		// cancellation from the SIGINT/SIGTERM handler at the top of main
		// is what stops it. vmmPool.Close on graceful shutdown drains any
		// still-warm handles so the host doesn't get orphan firecracker
		// processes.
		if cfg.FirecrackerVMMPoolEnabled {
			vmmPool := vmmpool.New(db, logger)
			warmDepth, capped := firecrackerWarmPoolDepth(cfg.FirecrackerVMMPoolDepthDefault, cfg.FirecrackerTapPoolSize)
			if capped {
				logger.Warn("firecracker vmm pool depth capped by TAP pool budget",
					"configured_depth", cfg.FirecrackerVMMPoolDepthDefault,
					"effective_depth", warmDepth,
					"tap_pool_size", cfg.FirecrackerTapPoolSize)
			}
			vmmPool.SetDefaultDepth(warmDepth)
			fcDriver.SetWarmPool(vmmPool)
			lister := &vmmTemplateListerAdapter{svc: svc, nestedVirt: cfg.FirecrackerNestedVirt, binary: fcDriver,
				checkNestedVirt: fcapi.NestedVirtApplies(goruntime.GOARCH)}
			spawner := fcruntime.NewPoolSpawner(fcDriver)
			// The same adapter tears down a released slot the pool has no
			// handle for (every slot a restart left behind), so the reap
			// never deletes the last record of its run dir and TAP device.
			vmmPool.SetOrphanCleaner(spawner)
			refillCfg := vmmpool.RefillConfig{
				RefillInterval: cfg.FirecrackerVMMPoolRefillInterval,
				GCInterval:     cfg.FirecrackerVMMPoolGCInterval,
				GCTTL:          cfg.FirecrackerVMMPoolGCTTL,
				SpawnTimeout:   30 * time.Second,
			}
			go vmmPool.Run(ctx, refillCfg, lister, spawner)
			defer func() {
				shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer shutdownCancel()
				if drained := vmmPool.Close(shutdownCtx, 5*time.Second); drained > 0 {
					logger.Info("firecracker vmm pool drained on shutdown", "handles", drained)
				}
			}()
			logger.Info("firecracker vmm pool enabled",
				"depth_default", warmDepth,
				"refill_interval", cfg.FirecrackerVMMPoolRefillInterval,
				"gc_interval", cfg.FirecrackerVMMPoolGCInterval,
				"gc_ttl", cfg.FirecrackerVMMPoolGCTTL)
		}
	}

	if cfg.EnableWasm && cfg.IsWorker() {
		var hosts hostHelper
		if helper != nil {
			hosts = helper
		}
		wasmPool := wireWasmRuntime(ctx, cfg, logger, svc, db, hosts)
		if wasmPool != nil {
			defer func() {
				if drained := wasmPool.Close(); drained > 0 {
					logger.Info("wasm warm pool drained on shutdown", "slots", drained)
				}
			}()
		}
	} else if cfg.EnableWasm {
		logger.Info("wasm runtime skipped on non-worker node", "node_role", cfg.NodeRole)
	}

	var isolateDriver *isolateruntime.Driver
	if cfg.EnableIsolate && cfg.IsWorker() {
		var err error
		var hosts hostHelper
		if helper != nil {
			hosts = helper
		}
		isolateDriver, err = wireIsolateRuntime(ctx, cfg, logger, svc, hosts)
		if err != nil {
			return fmt.Errorf("wire isolate runtime: %w", err)
		}
		startIsolateBackground(ctx, cfg, isolateDriver, svc)
	} else if cfg.EnableIsolate {
		logger.Info("isolate runtime skipped on non-worker node", "node_role", cfg.NodeRole)
	}

	// Cluster startup. Server-role nodes host Raft/FSM. Worker/ingress-only
	// nodes start a lightweight agent: gossip + owner-forward receiver +
	// control-plane RPC, but no Raft transport and no placement FSM copy.
	var clusterShutdown cluster.ShutdownPreparer
	if cfg.EnableCluster {
		var (
			clusterClient cluster.Client
			err           error
		)
		if cfg.IsServer() {
			clusterClient, err = cluster.New(cfg, logger, admitter, cluster.WithCellGenerationStore(cellGenerationStore{db: db}))
		} else {
			clusterClient, err = cluster.NewAgent(cfg, logger, admitter, cluster.WithCellGenerationStore(cellGenerationStore{db: db}))
		}
		if err != nil {
			return fmt.Errorf("start cluster mode: %w", err)
		}
		defer func() {
			if err := clusterClient.Close(); err != nil {
				logger.Warn("cluster shutdown returned error", "error", err)
			}
		}()
		clusterShutdown, _ = clusterClient.(cluster.ShutdownPreparer)
		svc.AttachCluster(clusterClient)
		// Fail closed on oversized ingress tiers without an explicit
		// shard-aware router opt-in. Enterprise boots refuse to start;
		// open-source warns and skips marking ingress reconcile ready.
		if topoErr := svc.ClusterTopologyError(); topoErr != nil {
			if cfg.EnterpriseMode {
				return fmt.Errorf("cluster topology: %w (set SB_CLUSTER_SHARD_AWARE_INGRESS=true only when the upstream router shards via /v1/cluster/ingress-route/{id})", topoErr)
			}
			logger.Error("cluster topology violation; refusing to mark ingress ready",
				"error", topoErr,
				"hint", "set SB_CLUSTER_SHARD_AWARE_INGRESS=true when the upstream router is shard-aware",
			)
		}
		// The owner watcher needs a hook back into the service to recreate
		// sandboxes whose placements were reassigned to this node after a
		// dead-owner eviction. Wired here (after both objects exist) to keep
		// the cluster→service direction one-way through the SandboxRecreator
		// interface, avoiding an import cycle.
		//
		// Both *Cluster and *Agent implement it: a dedicated worker owns
		// sandboxes too, and when only *Cluster did, this probe silently
		// skipped every worker-role node and its reassigned placements were
		// never materialized. A miss is now loud rather than invisible.
		attachOneWayMigrator(ctx, clusterClient, db)
		if withRecreator, ok := clusterClient.(interface {
			AttachRecreator(cluster.SandboxRecreator)
		}); ok {
			withRecreator.AttachRecreator(svc)
		} else {
			logger.Error("cluster: client exposes no AttachRecreator; failover recreation is disabled on this node",
				"node_role", cfg.NodeRole)
		}
		// A server that also runs sandboxes (mixed role) is its own
		// decommission source or target (C9); a worker agent serves the
		// leader's move route straight from the service.
		if withMoves, ok := clusterClient.(interface{ AttachMoveHandler(cluster.MoveHandler) }); ok {
			withMoves.AttachMoveHandler(svc)
		}
		// The same for the admin's keep and delete of a copy a mixed-role
		// server holds after a restore; a worker serves the leader's
		// restore-hold route straight from the service.
		if withHolds, ok := clusterClient.(interface {
			AttachRestoreHoldHandler(cluster.RestoreHoldHandler)
		}); ok {
			withHolds.AttachRestoreHoldHandler(svc)
		}
		// Phase 6 PR-D: template-aware placement. The capacity lease
		// cache asks the service for the local "ready" template
		// inventory at every heartbeat tick; the result is overlaid
		// onto the snapshot peers gossip. Single-node mode and
		// non-Firecracker nodes naturally degrade — the callback
		// stays nil and placement's unknown-allow rule does the rest.
		// When the callback reports known=true with an empty slice,
		// peers treat that as an authoritative "no local templates"
		// rather than legacy unknown. Gated on EnableFirecracker so
		// nodes that never serve templates don't pay the (cached)
		// SQLite read.
		if cfg.EnableFirecracker {
			if withTemplates, ok := clusterClient.(interface {
				SetLocalTemplateIDsProvider(func() ([]string, bool))
			}); ok {
				withTemplates.SetLocalTemplateIDsProvider(func() ([]string, bool) {
					return svc.LocalReadyTemplateInventory(context.Background())
				})
			}
			if withTemplateCatalog, ok := clusterClient.(interface {
				SetLocalTemplateCatalogProvider(func() ([]string, bool))
			}); ok {
				withTemplateCatalog.SetLocalTemplateCatalogProvider(func() ([]string, bool) {
					return svc.LocalTemplateCatalogInventory(context.Background())
				})
			}
		}
		// Capability-aware placement (plans/egress-domain-filtering.md CEO
		// D20): our own lease advertises whether hostname-filtered creates
		// can be attached here. Always registered; false while the gateway
		// is off, down or not yet synced.
		if withEgress, ok := clusterClient.(interface {
			SetEgressGatewayReadyProvider(func() bool)
		}); ok {
			withEgress.SetEgressGatewayReadyProvider(svc.EgressGatewayReady)
		}
		registerSlotPoolsProvider(cfg, clusterClient, svc.LocalSlotPools)
		registerSnapshotFormatProvider(cfg, clusterClient, svc.FirecrackerSnapshotFormat)
		registerCapacityPushSource(cfg, clusterClient, svc.Capacity)
		if cfg.EnableWasm && cfg.IsWorker() {
			if withModules, ok := clusterClient.(interface {
				SetLocalWasmModuleIDsProvider(func() ([]string, bool))
			}); ok {
				withModules.SetLocalWasmModuleIDsProvider(func() ([]string, bool) {
					return svc.LocalReadyWasmModuleInventory(context.Background())
				})
			}
		}
		logger.Info("cluster mode enabled",
			"node_id", clusterClient.SelfNodeID(),
			"api_url", clusterClient.SelfAPIURL(),
			"node_role", cfg.NodeRole,
			"control_plane_server", cfg.IsServer(),
			"gossip_bind", cfg.GossipBindAddr,
			"bootstrap", cfg.ClusterBootstrap,
			"peers", cfg.BootstrapPeers,
		)
	}

	// The IPv6 fence (internal/network/ipv6fence): synced once here, before
	// the API serves, so no container or Firecracker sandbox is created
	// without it; while it is not installed those creates are refused.
	if ctdWiring != nil && ctdWiring.fence != nil {
		// Privilege mode split: the helper keeps the fence on its bridge.
		ctdWiring.fence.wire(ctx, svc, ipv6FenceTick)
	} else {
		wireIPv6Fence(ctx, cfg, svc, dockerBridgeSource(cfg, dockerClient), logger)
	}

	// Bootstrap caddy-l4 at boot so the first L4 exposure isn't paying for
	// it. Best-effort by design: a cold-started caddy may still be coming
	// up, in which case the next ExposePort(tcp|tls) will retry under the
	// service's single-flight latch. Logging rather than exiting keeps the
	// daemon serving HTTP exposures even when L4 is misconfigured.
	//
	// Ingress nodes run caddy-l4 for SNI passthrough and raw TCP ingress;
	// worker/mixed nodes run it as the L4 termination side of the owner-local
	// path. Pure server nodes never serve sandbox traffic, so the L4 listener
	// would be wasted bind() syscalls.
	if cfg.IsWorker() || cfg.IsIngress() {
		if err := svc.EnsureLayer4Ready(ctx); err != nil {
			logger.Warn("failed to ensure caddy layer4 app at startup; will retry on first L4 exposure", "error", err)
		}
		// Puts back what boot installs in the edge when the edge restarts
		// alone (#1967): the latch above stays set, and nothing else would.
		svc.StartEdgeAudit(ctx)
	}
	// Also when the boot attempt failed: an edge with no listener then is
	// down, and the watch must say so.
	close(edgeListenerBooted)

	// Ingress proxy routing (plans/ingress-proxy-routing.md §5): engage (or
	// roll back) BEFORE the boot reconciles below, so they fill the
	// in-memory route tables instead of writing Caddy. The Caddy side (one
	// load) is committed once the router is serving.
	hostPortForwarder := hostPortForwarderFor(ctx, cfg, helper, logger)
	routingBoot := startIngressRouting(ctx, cfg, svc, hostPortForwarder, logger)
	wireEgressOperator(ctx, cfg, svc, logger)
	wireEgressFloorFile(ctx, cfg, svc, logger)
	wireCreatePolicy(ctx, cfg, svc, logger)
	if cfg.EgressBlockPrivateByDefault {
		svc.EnableBlockPrivateByDefault()
	}
	var gatewayHelper egressHelper
	if helper != nil {
		gatewayHelper = helper
	}
	wireEgressGateway(ctx, cfg, svc, dockerBridgeSource(cfg, dockerClient), logger, gatewayHelper)
	// After the gateway is wired: whether its ports are open depends on it.
	wireNodeGuard(ctx, cfg, svc)
	wireEgressProfiles(ctx, cfg, svc)
	wireCloudIdentity(ctx, cfg, svc, logger)
	// A remote cell's signer gateway signs sandbox tokens with the state in
	// its Secret; the upkeep below runs its pass.
	if err := wireGatewaySigner(cfg, svc); err != nil {
		return err
	}
	// Servers keep the cluster's server-only signing record (a no-op on
	// any other node and outside a cluster); a remote cell's gateways and
	// workers keep the gateways' signed keys.
	svc.StartServerSigningUpkeep(ctx)
	// A remote cell's gateways copy Aerol's action log from the cell into
	// the customer's audit export (a no-op on any other node). After the
	// audit export is configured above: it writes to that backend.
	svc.StartActionLogExport(ctx)
	// A remote cell's workers and gateways check the commands the cell sent
	// them against that log (a no-op on any other node).
	svc.StartActionLogCommandCheck(ctx)
	ownerReasserted := !cfg.IsWorker()
	// Bootstrap the netstats poller at boot so the first /network/usage call
	// doesn't pay for it. Best-effort by design — failure here just means
	// counters stay at zero until the next attempt at lazy bootstrap.
	// Worker-only: pure ingress/server nodes own no sandboxes, so per-sandbox
	// netstats numbers would always be zero.
	if cfg.IsWorker() {
		if err := svc.EnsureNetstatsReady(ctx); err != nil {
			logger.Warn("failed to start netstats poller at startup", "error", err)
		}
		svc.ReplayReservations(ctx)
	}

	// Cluster ownership replay. After local reservations are restored, tell
	// the cluster which sandboxes this node owns so the FSM stays consistent
	// across restarts. Best-effort: a missing leader on cold start is retried
	// in the background. Only worker (and mixed) nodes can own sandboxes —
	// pure server/ingress nodes have nothing to assert.
	if cfg.EnableCluster {
		if cfg.IsWorker() {
			if !replayClusterOwnership(ctx, svc, logger) {
				startClusterOwnershipReplayRetry(ctx, svc, logger)
			}
			// Rebuild secret holder counts + re-push multi-recipient blobs so
			// failover_ready is not stuck false after a restart (holders are
			// in-memory only). Best-effort; fan-out continues async.
			if err := svc.ReFanoutClusterSecrets(ctx); err != nil {
				switch bootRefanoutDisposition(err, cfg.EnterpriseMode) {
				// Leadership being momentarily unsettled is the normal state
				// of a cluster that is starting up, and says nothing about
				// whether the durable secrets are valid. Exiting on it turned
				// a routine election into a node that never came back: the
				// re-fanout needs one leader RPC, a restarting node found no
				// leader seated, and enterprise mode made that fatal —
				// whereupon systemd's restart limit made it permanent.
				//
				//   cluster: validate/re-fanout durable secrets at boot:
				//     authoritative cluster placement snapshot during secret
				//     re-fanout: cluster: not raft leader
				//   sandboxd.service: Start request repeated too quickly.
				//
				// Observed on a live 3-node enterprise cluster (S4): the seed
				// stayed down for the rest of the run. Retry it in the
				// background, exactly as ownership replay directly above
				// already does for the same condition.
				case refanoutRetry:
					logger.Warn("cluster: secret re-fanout at boot deferred, no leader yet", "error", err)
					startClusterSecretRefanoutRetry(ctx, svc, logger)
				case refanoutFatal:
					// Anything else still fails closed: under enterprise a
					// node that cannot validate its durable secrets must not
					// serve.
					return fmt.Errorf("cluster: validate/re-fanout durable secrets at boot: %w", err)
				default:
					logger.Warn("cluster: secret re-fanout at boot failed", "error", err)
				}
			}
			if err := svc.ReconcileSecretDeleteOutbox(ctx); err != nil {
				logger.Warn("cluster: secret delete-outbox reconcile at boot failed", "error", err)
			}
			if err := svc.ReconcileSecretPutOutbox(ctx); err != nil {
				logger.Warn("cluster: secret put-outbox reconcile at boot failed", "error", err)
			}
			svc.StartSecretDeleteOutboxReconcile(ctx)
		}
		if cfg.IsIngress() {
			if topoErr := svc.ClusterTopologyError(); topoErr != nil && !cfg.ClusterShardAwareIngress {
				logger.Error("skipping cluster ingress reconcile until shard-aware ingress is configured",
					"error", topoErr)
			} else {
				svc.StartClusterIngressReconcile(ctx)
			}
		}
	} else {
		// Standalone. The secret-lifecycle tables (sealed rows, tombstones,
		// both peer outboxes) exist regardless of mode, and a node that left a
		// cluster still holds rows it can never act on — peer PUTs and DELETEs
		// with no transport, ciphertext for sandboxes that are not here. The
		// same reconciler runs here; with no peers it retires those after
		// SB_SECRET_OUTBOX_STANDALONE_GRACE and prunes tombstones on retention,
		// so a cluster→single-node downgrade does not leak them forever.
		if err := svc.ReconcileSecretDeleteOutbox(ctx); err != nil {
			logger.Warn("standalone: secret lifecycle reconcile at boot failed", "error", err)
		}
		svc.StartSecretDeleteOutboxReconcile(ctx)
	}

	// Bypass-flip rollback marker (D5 of plans/warm-direct-route-bypass.md).
	// HTTP routes installed under SB_HTTP_WAKE_DIRECT_BYPASS_ENABLED=true point
	// straight at the container IP. Toggling the flag back to false does not
	// rewrite those routes on its own — a running serverless sandbox would
	// keep bypassing the wake-aware ingress proxy forever, defeating the
	// rollback. The marker file at ${dir(DBPath)}/bypass_last_enabled records
	// what the previous run used; if that says true and we now see false,
	// force one pass that republishes every serverless HTTP route through
	// installHTTPPortRoute (which reads the new cfg value via chooseRouteShape).
	// Worker-only: pure ingress/server nodes own no caddy routes for sandboxes.
	if cfg.IsWorker() {
		markerPath := filepath.Join(filepath.Dir(cfg.DBPath), "bypass_last_enabled")
		prevEnabled := readBypassMarker(markerPath)
		if prevEnabled && !cfg.HTTPWakeDirectBypassEnabled {
			logger.Info("bypass rollback detected; forcing http wake-shape reconcile",
				"marker_path", markerPath,
			)
			if err := svc.ForceReconcileHTTPWakeShape(ctx); err != nil {
				logger.Warn("force reconcile http wake shape failed", "error", err)
			}
		}
		if err := writeBypassMarker(markerPath, cfg.HTTPWakeDirectBypassEnabled); err != nil {
			logger.Warn("write bypass marker failed; rollback detection may misfire next boot",
				"marker_path", markerPath, "error", err)
		}
	}

	// Start the Caddy admin write coalescer on worker nodes so
	// installHTTPPortRoute's Flush path has the periodic-drain safety
	// net for any stranded ops (Flush callers whose ctx cancelled
	// before drain finished). Worker-only: non-worker nodes don't
	// install per-sandbox Caddy routes. See
	// plans/warm-direct-route-bypass.md D6/D12.
	if cfg.IsWorker() {
		svc.StartCaddyCoalescer(ctx)
	}

	// AutoReconcile / lifecycle sweep / event monitor / built-image GC are all
	// worker-side concerns — they reach into Docker, sandbox rows, and
	// per-container caddy routes. Pure server/ingress nodes have neither
	// docker nor sandbox state to reconcile.
	if cfg.IsWorker() {
		if cfg.AutoReconcile {
			if err := svc.Reconcile(ctx); err != nil {
				logger.Warn("initial reconcile failed", "error", err)
			} else {
				ownerReasserted = true
			}
			svc.StartReconcileLoop(ctx)
		}
		svc.StartLifecycleSweep(ctx)
		// Pauses this worker's failover.policy=recreate sandboxes when it
		// cannot confirm it still owns them (ownership_lease.go). A no-op
		// outside cluster mode.
		svc.StartOwnershipLease(ctx)
		// Stops this worker's sandboxes and refuses new ones once the
		// cell deleted the node (self_delete_fence.go, #2010). A no-op
		// outside cluster mode.
		svc.StartSelfDeleteFence(ctx)
		// Ends the restore holds a reset of the cell id put on this
		// worker's sandboxes, once the restored cell is proved to still
		// place each one here (restore_holds.go). A no-op outside cluster
		// mode.
		svc.StartRestoreHoldRelease(ctx)
		// Run states for the agent-sandbox API (run_state_report.go). A
		// no-op unless SB_AGENT_SANDBOX_API and cluster mode.
		svc.StartRunStateReports(ctx)
		svc.StartDiskLimitWatch(ctx)
		svc.StartEventMonitor(ctx)
		svc.StartBuiltImageGC(ctx)
		// Opt-in live CPU/memory sampler. No-op unless a usage reporter is wired
		// (managed build) and SB_FLEET_LIVE_SAMPLE_INTERVAL > 0; the reserved
		// axes are emitted from the reconcile/event/netstats loops regardless.
		svc.StartLiveUsageSampler(ctx)
		// Per-owner usage counters on /v1/metrics (C20). No-op unless
		// SB_USAGE_METRICS_ENABLED; sends nothing anywhere either way.
		svc.StartUsageMetrics(ctx)
		// Firecracker template janitor (plans/snapshot-clone-fast-boot.md
		// Phase 2). No-op when SB_ENABLE_FIRECRACKER=false or the GC
		// enable knob is off; per-tick cancellation is wired off ctx like
		// the other long-running sweeps above.
		svc.StartTemplateGC(ctx)
		if cfg.EnableWasm {
			svc.StartWasmModuleGC(ctx)
			svc.StartWasmPeriodicCheckpoint(ctx)
			svc.StartWasmDurablePushSweep(ctx)
		}
		svc.StartPendingImageGC(ctx)
		// Backend-reclaim janitor for deleted platform volumes. No-op unless
		// platform volumes are enabled; deletes the S3 prefix / NFS directory
		// recorded in the pending_volume_deletions ledger.
		if cfg.PlatformVolumes.Enabled {
			pv := cfg.PlatformVolumes
			// The NFS reclaimer creates transient mounts under ReclaimMountRoot;
			// ensure it exists (root-owned) so the first reclaim doesn't fail on a
			// missing scratch dir. Best-effort: a failure here only disables NFS
			// byte reclaim, not the metadata delete path.
			if pv.Backend == config.PlatformVolumesBackendNFS && pv.ReclaimMountRoot != "" && cfg.PrivilegeMode != privmode.Split {
				if err := os.MkdirAll(pv.ReclaimMountRoot, 0o700); err != nil {
					logger.Warn("platform volume reclaim scratch dir create failed",
						"path", pv.ReclaimMountRoot, "error", err)
				}
			}
			svc.SetVolumeReclaimer(volumeReclaimerFor(cfg, volumes.NewReclaimer(volumes.Backend{
				Kind:              pv.Backend,
				S3Bucket:          pv.S3Bucket,
				S3Prefix:          pv.S3Prefix,
				S3Region:          pv.S3Region,
				S3Endpoint:        pv.S3Endpoint,
				S3AccessKeyID:     pv.S3AccessKeyID,
				S3SecretAccessKey: pv.S3SecretAccessKey,
				NFSServer:         pv.NFSServer,
				NFSExport:         pv.NFSExport,
				NFSOptions:        pv.NFSOptions,
			}, pv.ReclaimMountRoot, volumes.ExecRunner), helper))
			svc.StartVolumeReclaim(ctx)
		}
		startAutoImportReconciler(ctx, logger, cfg, db, svc)
		startSnapshotPushReconciler(ctx, logger, cfg, db, svc, dockerClient, ctdWiring)
		startTemplateArtifactPushReconciler(ctx, logger, cfg, db, svc, dockerClient)
		// Phase 6 PR 6-B.2: consumer-side puller. Symmetric with the
		// pusher above — once attached, EnsureTemplateLocal in the
		// resolver fetches missing artifacts from AOCR before a clone
		// boots. Gated on EnableFirecracker (templates only exist on
		// Firecracker nodes); does NOT require SnapshotPushEnabled
		// because a node may be configured to consume cluster artifacts
		// without producing any.
		attachTemplateArtifactPuller(logger, cfg, svc, dockerClient)
		// Template rotation. No-op unless both
		// FirecrackerTemplateRotationInterval and FirecrackerTemplateMaxAge
		// are set: sandboxd's default leaves it off, and install.sh sets
		// both on a node's first Firecracker install only (#148). Stale
		// templates are saved again one at a time and stay ready.
		startTemplateRotationReconciler(ctx, logger, cfg, db, svc)
		// Phase 6 PR-A scanner: close the crash-mid-rebuild gap.
		// MarkSnapshotCorrupt flips a row to unhealthy and kicks an
		// async rebuild; if sandboxd died between the flip and the
		// rebuild completing, the row would be stuck unhealthy forever.
		// Gated on EnableFirecracker so non-Firecracker deployments
		// don't pay the (cheap) scan. Called after the snapshotter +
		// CID allocator wiring above (line ~290) so the rekicked
		// rebuilds find a working snapshot pipeline.
		if cfg.EnableFirecracker {
			templateSweepsAtBoot(svc, ctx)
		}
		if cfg.AutoImportEnabled {
			// Wire the post-pull trigger: when the docker client finishes a
			// successful pull that BOTH used the mirror AND carried private
			// creds, the observer flips the sandbox row's auto_import_pending
			// flag. The reconciler then picks it up on its next sweep, calls
			// AOCR ImportAPI, and clears the flag on success. Worker-only:
			// non-worker nodes never pull sandbox images.
			dockerClient.SetPullObserver(func(_ context.Context, sandboxID string) {
				flagSandboxAutoImportPending(db, logger, sandboxID)
			})
		}
	}

	if shouldStartSSHGateway(cfg) {
		sshCfg := sshgateway.Config{
			ListenAddr:      cfg.SSHListenAddr,
			HostKeyPath:     cfg.SSHHostKeyPath,
			ToolboxPort:     cfg.ToolboxPort,
			ContainerEngine: cfg.ContainerEngine,
		}
		// In cluster mode an SSH connection can land on a node that does not own
		// the target sandbox. Point the gateway at this node's own v1 API
		// (loopback) so the cross-node session is bridged via clusterForwardWrap
		// to the owner. Empty in single-node mode → the remote path is never
		// taken and behaviour is unchanged.
		if cfg.EnableCluster {
			sshCfg.RemoteAPIBaseURL = loopbackAPIBaseURL(cfg.ListenAddr())
			if cfg.PATLocalOnly() {
				// Its token works only on the admin token's listener.
				sshCfg.RemoteAPIBaseURL = "http://" + cfg.PATLocalListen
			}
			sshCfg.RemoteAPIToken = cfg.PATToken
		}
		gw, err := sshgateway.New(logger, sshCfg, svc, dockerClient)
		if err != nil {
			return fmt.Errorf("create ssh gateway: %w", err)
		}
		// A key revoke ends every SSH session: each holds a toolbox token
		// opened before it (plans/customer-key-custody.md §10).
		svc.OnKeyRevoked(gw.CloseAll)
		go func() {
			if err := gw.Start(ctx); err != nil {
				logger.Warn("ssh gateway stopped", "error", err)
			}
		}()
	}

	// On the containerd engine, image builds run through buildkitd (buildctl)
	// instead of the dockerd builder. Wire the composite builder so
	// /images/build + snapshot-from-Dockerfile work; the dockerd path passes
	// nil and NewServer falls back to the docker client.
	var apiBuilder *cntr.ImageBuilder
	if ctdWiring != nil {
		build := buildKitBuilderFor(cfg, ctdWiring.driver, logger)
		if build.ImportsArchives() {
			logger.Info("image builds use rootless BuildKit; sandboxd imports each build's OCI archive",
				"buildkit_addr", cfg.ContainerdBuildKitAddr, "max_image_bytes", cfg.ContainerdBuildMaxImageBytes)
		}
		// Logs, here at start, what would otherwise fail every build later,
		// and clears build folders a previous run left (in the background).
		// Both are root work: in privilege mode split sandboxd is not root,
		// so it unpacks build contexts in process, as itself.
		if cfg.PrivilegeMode != privmode.Split {
			_ = build.CheckContextUnpacker()
			_ = build.SweepBuildDirs()
		}
		apiBuilder = cntr.NewImageBuilder(ctdWiring.driver, build)
	}
	// cp.Validator is the second-token (non-PAT) validation path. Under
	// controlplane.Noop() it rejects every non-PAT token, so the server
	// behaves exactly as the PAT-only build did before this seam existed.
	builder := imageBuilderFor(apiBuilder)
	// Scoped API tokens (plans/identity-and-access.md §5.4). With identity
	// off this does nothing and NewServer drops the authenticator, so the
	// server is byte for byte the PAT-only one (L8). With it on: a single
	// node loads its tokens into memory, a Raft server reads its FSM, and
	// any other cluster node starts its token mirror.
	if err := svc.StartAPITokens(ctx); err != nil {
		return err
	}
	// API warm-pool entries (plans/agent-sandbox-feature-parity.md W1).
	// After AttachCluster, so a cluster node reads the replicated entries
	// rather than its own store. A node with no warm pool starts nothing.
	svc.StartWarmPoolSync(ctx)
	// The chain runs the avm_ token authenticator before the OIDC verifier
	// (§5.2). The verifier and the sign-in discovery issuers are wired only
	// when an identity file is configured (SB_IDENTITY_FILE).
	serverOpts := []api.ServerOption{
		api.WithCredentialAuthenticator(controlplane.PrincipalToken, tokenAuthenticator(svc.APITokenLookup(), logger)),
	}
	serverOpts = append(serverOpts, wireIdentityFile(ctx, cfg, svc, logger)...)
	server := api.NewServer(logger, svc, dockerClient, builder, cfg, cfg.PATToken, cp.Validator, serverOpts...)
	logger.Info("dashboard available", "url", "http://"+cfg.ListenAddr()+"/ui")
	// Mount the same API handler onto the cluster-internal mTLS listener so
	// peers can reverse-proxy owner API calls over the cert-pinned channel
	// (not just leader-forwarded raft applies). Noop and TLS-disabled
	// Cluster instances drop the handler on the floor — the public path
	// keeps working unchanged.
	if cfg.EnableCluster {
		svc.Cluster().AttachInternalHandler(server.Handler())
	}
	// The agent-sandbox API (C17): ingress nodes with SB_AGENT_SANDBOX_API
	// serve it on their own TLS listener. It is opt-in and off the node's
	// main job, so a failure to start is logged, not fatal; the APIService
	// then shows it unavailable.
	if _, err := startAgentSandboxAPI(ctx, cfg, svc.Cluster(), server.KubeBackend(), logger); err != nil {
		logger.Error("agent-sandbox API not started", "error", err)
	}
	logPATBootSettings(logger, cfg)
	// SB_PAT_SCOPE=host: Caddy's own listener, where every request is public
	// (plans/identity-and-access.md §5.11). Opened before the API listener
	// so a socket that cannot be made with its owners and modes fails the
	// boot cleanly. Off (the default), nothing is opened.
	var publicServer *http.Server
	var publicLn net.Listener
	if cfg.PATScopeHostOnly() {
		publicLn, err = listenPublicAPISocket(cfg.PublicAPISocket, cfg.PublicAPISocketGroup)
		if err != nil {
			return err
		}
		publicServer = newPublicAPIServer(server.PublicHandler())
	}
	// SB_PAT_LOCAL_LISTEN: the admin token's own loopback listener, and the
	// API port then counts no caller as this host (a mesh sidecar delivers
	// outside callers to it from loopback). Opened before the API listener,
	// so a port in use fails the boot.
	apiHandler := server.Handler()
	var localServer *http.Server
	var localLn net.Listener
	if cfg.PATLocalOnly() {
		localLn, err = net.Listen("tcp", cfg.PATLocalListen)
		if err != nil {
			return fmt.Errorf("admin token listener %s (SB_PAT_LOCAL_LISTEN): %w", cfg.PATLocalListen, err)
		}
		localServer = newPublicAPIServer(server.Handler())
		apiHandler = server.RemoteHandler()
	}
	httpServer := &http.Server{
		Addr:              cfg.ListenAddr(),
		Handler:           apiHandler,
		ReadHeaderTimeout: 10 * time.Second,
		// No ReadTimeout/WriteTimeout: exec/log streams and WebSocket
		// attaches are long-lived by design. IdleTimeout only reaps
		// keep-alive connections sitting between requests, so it can't
		// kill an in-flight stream but does bound idle-connection buildup.
		IdleTimeout: 2 * time.Minute,
		Protocols:   apiListenerProtocols(),
	}

	// The API server's own background work (the auth_denied flush) runs
	// from here to StopBackground at shutdown; nothing when api records
	// are off.
	server.StartBackground(ctx)
	go func() {
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("sandboxd stopped unexpectedly", "error", err)
			cancel()
		}
	}()
	// The revoke re-check (wrapped custody only) starts once the API is up;
	// it runs on the key store's background budget, never a create's.
	svc.StartKeyCustody(ctx)
	live.setPhase(livenessPhaseServing)
	if localServer != nil {
		logger.Info("admin token listener: the operator token works here only, from this pod", "addr", cfg.PATLocalListen)
		go func() {
			if err := localServer.Serve(localLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("admin token listener stopped unexpectedly", "error", err)
				cancel()
			}
		}()
	}
	if publicServer != nil {
		logger.Info("public API socket listening", "path", cfg.PublicAPISocket)
		go func() {
			if err := publicServer.Serve(publicLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("public API socket stopped unexpectedly", "error", err)
				cancel()
			}
		}()
	}

	// Wake-aware HTTP ingress proxy: a loopback-only listener Caddy
	// dials when forwarding a wake-aware port route. Stood up when
	// serverless OR custom-domains is enabled (and Caddy is in front —
	// without Caddy nothing routes to this listener). Both features
	// share the same mux so they share one loopback listener.
	var ingressServer *http.Server
	if (cfg.EnableServerless || cfg.EnableCustomDomains || routingBoot.engaged()) && cfg.EnableCaddy {
		ingressMux := http.NewServeMux()
		if cfg.EnableServerless || routingBoot.engaged() {
			ingressproxy.RegisterRoutes(ingressMux, ingressproxy.Deps{
				Resolver:             svc,
				Logger:               logger,
				MaxBufferBytes:       cfg.HTTPWakeMaxBuffer,
				UpstreamReadyTimeout: cfg.HTTPWakeUpstreamReadyTimeout,
				MaxPendingPerSandbox: cfg.HTTPWakeMaxPendingPerSandbox,
				MaxPendingGlobal:     cfg.HTTPWakeMaxPendingGlobal,
				MaxBufferBytesGlobal: cfg.HTTPWakeMaxBufferBytesGlobal,
				// The static routes' fallback (NXDOMAIN): wake, 503, 421,
				// mediators. nil unless ingress proxy routing is engaged.
				Hosts: routingBoot.hostRoutes(),
				// Token-gated ports (A2): checked with the server key, no
				// store read.
				Tokens: svc,
			})
		}
		// Caddy on-demand TLS ask callback (plans/custom-domains.md).
		// db.ResolveCustomDomain is a PK lookup; the LRU negative cache
		// in the handler keeps SNI floods from hitting SQLite per packet.
		// Boot-time EnsureOnDemandTLS is best-effort — if Caddy is not
		// yet reachable we log and continue; the next AddCustomDomain
		// call surface still works because the handler is mounted, and
		// an operator-driven reconcile can re-install the policy later.
		if cfg.EnableCustomDomains {
			// Cluster-aware resolver: try the in-process FSM hostname index
			// first (PK lookup, no I/O) and fall back to the SQLite store on
			// miss. Under Noop the cluster lookup always returns ("", false)
			// so single-node mode keeps the existing PK-lookup behavior.
			// Under Cluster/Agent a hit short-circuits the disk read and
			// keeps the on-demand TLS ask path fully in-memory across the
			// cluster.
			// Daemon-wide ACME budget (OV5A): a per-node sliding window
			// over Let's Encrypt's per-account new-orders limit (300 / 3h
			// by default). One misconfigured tenant adding 100 custom
			// domains can drain the LE window for the whole cluster, so
			// every TLSAsk that would trigger a new issuance passes
			// through Reserve; a nil budget is allowed but disables the
			// brake — we wire one whenever custom domains are on.
			acmeBudget := service.NewACMEBudget(service.ACMEBudgetConfig{
				Capacity: cfg.ACMEDaemonBudgetCapacity,
				Window:   cfg.ACMEDaemonBudgetWindow,
				Fraction: cfg.ACMEDaemonBudgetFraction,
				Logger:   logger,
			})
			askHandler := ingressproxy.NewTLSAskHandler(tlsAskDeps(cfg, svc.Cluster(), db, logger, acmeBudget, svc.CustomDomainIssuanceObserver()))
			ingressproxy.RegisterTLSAsk(ingressMux, askHandler)
			svc.AttachCustomDomainCacheEvicter(askHandler)
			askURL := "http://" + cfg.InternalIngressAddr + ingressproxy.TLSAskPath
			if onDemandTLSOnThisNode(cfg) {
				// Before the policy: the first attempt's failure needs
				// the subscription in place when it happens (#132).
				svc.EnsureCustomDomainCertEvents(ctx)
			}
			if !onDemandTLSOnThisNode(cfg) {
				logger.Info("caddy on-demand TLS policy skipped: ingress-only node under SB_INGRESS_PROXY_ROUTING (owners terminate custom domains)")
			} else if err := caddyClient.EnsureOnDemandTLS(ctx, askURL, cfg.TLSOnDemandBurst, cfg.TLSOnDemandInterval); err != nil {
				// Nothing retries it: this boot call is the only one. Say so,
				// so an operator knows custom domains get no certificates
				// until the cause is fixed and sandboxd restarts.
				logger.Warn("failed to install caddy on-demand TLS policy; custom domains get no new certificates until sandboxd restarts",
					"error", err, "ask_url", askURL)
			} else {
				logger.Info("caddy on-demand TLS policy installed", "ask_url", askURL)
			}
			if onDemandTLSOnThisNode(cfg) {
				startCustomDomainCertSweep(ctx, svc)
			}
		}
		ingressServer = &http.Server{
			Addr:              cfg.InternalIngressAddr,
			Handler:           ingressMux,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       2 * time.Minute,
		}
		logger.Info("ingress proxy listening",
			"addr", cfg.InternalIngressAddr,
			"serverless", cfg.EnableServerless,
			"custom_domains", cfg.EnableCustomDomains,
			"ingress_proxy_routing", routingBoot.engaged())
		ingressLn, err := net.Listen("tcp", cfg.InternalIngressAddr)
		if err != nil {
			logger.Error("ingress proxy failed to listen", "addr", cfg.InternalIngressAddr, "error", err)
			cancel()
		} else {
			go func() {
				if err := ingressServer.Serve(ingressLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
					logger.Error("ingress proxy stopped unexpectedly", "error", err)
					cancel()
				}
			}()
			// The router is accepting now (listen succeeded), so the static
			// routes' fallback is live before the per-sandbox routes go.
			routingBoot.commit(ctx, svc, ownerReasserted)
		}
		if cfg.EnableServerless {
			if err := svc.StartL4WakeProxy(ctx); err != nil {
				logger.Error("l4 wake proxy failed to start", "error", err)
				cancel()
			} else {
				logger.Info("wake-aware l4 proxy listening", "addr", cfg.InternalL4WakeAddr, "socket_dir", cfg.InternalL4WakeDir)
			}
		}
	}

	<-ctx.Done()
	live.setPhase(livenessPhaseStopping)
	logger.Info("shutting down sandboxd")
	// First, while the listeners still serve: hand off Raft leadership and
	// announce the restart (C8), so placement stops choosing this node
	// during the drain below and the leader waits the restart window.
	prepareClusterShutdown(clusterShutdown)

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer shutdownCancel()
	// An upgrade pre-step still running stops before its next sandbox; the
	// one it started is stopped again before sandboxd goes.
	svc.StopUpgradePrepare(shutdownCtx)
	if cfg.EnableWasm && cfg.IsWorker() {
		if err := svc.DrainWasmSandboxes(shutdownCtx); err != nil {
			logger.Warn("wasm drain checkpoint failed", "error", err)
		}
	}
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		logger.Warn("graceful shutdown failed", "error", err)
	}
	if publicServer != nil {
		if err := publicServer.Shutdown(shutdownCtx); err != nil {
			logger.Warn("public API socket graceful shutdown failed", "error", err)
		}
	}
	if localServer != nil {
		if err := localServer.Shutdown(shutdownCtx); err != nil {
			logger.Warn("admin token listener graceful shutdown failed", "error", err)
		}
	}
	if ingressServer != nil {
		if err := ingressServer.Shutdown(shutdownCtx); err != nil {
			logger.Warn("ingress proxy graceful shutdown failed", "error", err)
		}
	}
	// The API listeners are drained: write the auth_denied records still
	// owed for folded 401s (those of the drain included) before the audit
	// writer closes.
	server.StopBackground()
	// Drain any pending Caddy admin writes before the process exits so
	// the last batch of route changes is not silently dropped. No-op on
	// nodes that never started the coalescer.
	svc.StopCaddyCoalescer()
	// The audit ingest goes before the writer: its in-flight posts finish
	// their durable writes, and no post meets a shut sink. A worker that
	// posts later gets no answer and spills, as during any restart.
	// Idempotent with the deferred stop.
	svc.StopAuditIngestServer()
	// Flush/stop the secret-audit writer after HTTP is down so in-flight
	// request Emits have finished. Idempotent with the deferred close.
	svc.CloseSecretAuditSink()
	return nil
}

func replayClusterOwnership(ctx context.Context, svc *service.Service, logger *slog.Logger) bool {
	count, err := svc.ReplayClusterOwnership(ctx)
	if err != nil {
		logger.Warn("cluster: ownership replay failed; will retry", "error", err)
		return false
	}
	if count > 0 {
		logger.Info("cluster: ownership replay completed", "sandboxes", count)
	}
	return true
}

// clusterOwnershipReplayTick is the retry interval for ownership replay.
// Tests shrink it so the goroutine body is exercised without a 10s wait.
var clusterOwnershipReplayTick = 10 * time.Second

// probeFirecrackerAtBoot asks the Firecracker binary for its version and
// snapshot format, once, on a Firecracker node. A variable so a test can
// see that Run calls it there and nowhere else.
var probeFirecrackerAtBoot = (*fcruntime.Driver).ProbeFirecracker

// backfillFreshBootFactsAtBoot writes down each template sandbox's
// fresh-boot facts, once per start, on a Firecracker node. A variable so a
// test can see that Run calls it, and before templateSweepsAtBoot.
var backfillFreshBootFactsAtBoot = func(svc *service.Service, ctx context.Context) {
	svc.BackfillFreshBootFactsAtStart(ctx)
}

// templateSweepsAtBoot are the start's template sweeps on a Firecracker
// worker: the unhealthy rekick, then the re-saves (nested virtualization,
// pre-overlay, snapshot format), then the warning for each template whose
// sandboxes may have no DNS until an operator creates it again (it only
// reads). After the rekick, so no template is kicked twice: the re-save
// moves only ready rows. A variable so a test can see that the fresh-boot
// back-fill ran before it.
var templateSweepsAtBoot = func(svc *service.Service, ctx context.Context) {
	svc.RekickUnhealthyTemplatesAtStart(ctx)
	svc.ResaveTemplateSnapshotsForNestedVirtAtStart(ctx)
	svc.FlagTemplatesNeedingRecreateAtStart(ctx)
}

func startClusterOwnershipReplayRetry(ctx context.Context, svc *service.Service, logger *slog.Logger) {
	logger.Warn("cluster: scheduling ownership replay retry")
	interval := clusterOwnershipReplayTick
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				replayCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
				ok := replayClusterOwnership(replayCtx, svc, logger)
				cancel()
				if ok {
					return
				}
			}
		}
	}()
}

// bootRefanoutOutcome is what the daemon does about a failed boot re-fanout.
type bootRefanoutOutcome int

const (
	// refanoutWarn: log and carry on. The non-enterprise default.
	refanoutWarn bootRefanoutOutcome = iota
	// refanoutRetry: defer to a background retry. Leadership was not
	// reachable, which says nothing about the secrets.
	refanoutRetry
	// refanoutFatal: refuse to serve. Enterprise, and a real failure.
	refanoutFatal
)

// bootRefanoutDisposition decides whether a boot re-fanout failure should
// end the process.
//
// Control-plane-unavailable (no leader, or the server not yet seeing this
// node in gossip) is checked BEFORE the enterprise branch, and that order
// is the entire fix. Enterprise mode is meant to fail closed on secrets it
// cannot validate; it is not meant to fail closed because an election was in
// flight. Getting that backwards took a live 3-node cluster's seed down
// permanently — one leader RPC found no leader, enterprise made it fatal,
// and systemd's restart limit made it final.
func bootRefanoutDisposition(err error, enterprise bool) bootRefanoutOutcome {
	switch {
	case err == nil:
		return refanoutWarn
	case cluster.IsControlPlaneUnavailable(err):
		return refanoutRetry
	case enterprise:
		return refanoutFatal
	default:
		return refanoutWarn
	}
}

// startClusterSecretRefanoutRetry re-runs the boot secret re-fanout until it
// succeeds, for the case where it failed only because the control plane could
// not serve this node yet (no leader seated, or its rejoin not yet gossiped).
//
// Mirrors startClusterOwnershipReplayRetry: same tick, same ctx-cancellation,
// same "stop on first success". Under enterprise the node is serving while
// this is outstanding, which is the deliberate trade — the alternative it
// replaces was not serving AT ALL, permanently, over a condition that clears
// itself in seconds.
func startClusterSecretRefanoutRetry(ctx context.Context, svc *service.Service, logger *slog.Logger) {
	logger.Warn("cluster: scheduling secret re-fanout retry")
	go func() {
		t := time.NewTicker(clusterOwnershipReplayTick)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				retryCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
				err := svc.ReFanoutClusterSecrets(retryCtx)
				cancel()
				if err == nil {
					logger.Info("cluster: secret re-fanout completed on retry")
					return
				}
				if !cluster.IsLeaderUnavailable(err) {
					// A real failure, not a missing leader. Keep saying so
					// rather than looping silently on a condition that will
					// not clear by waiting.
					logger.Warn("cluster: secret re-fanout retry failed", "error", err)
				}
			}
		}
	}()
}

// configureMirror loads the upstream wrap-key ring (if a path is set) and
// hands a built MirrorConfig to the docker client. Disabled-by-default:
// MirrorHost empty or upstream list empty means rewriting stays off and the
// docker client pulls from upstream registries directly.
//
// Wrap-key absence is a soft failure: we log a clear warning and configure
// the mirror without a ring. Public images still mirror cleanly (anonymous
// auth); private images will 401 against the mirror until the operator
// installs the key. This keeps the node bootable on a misconfigured wrap
// path rather than gating all pulls behind one secret.
func configureMirror(logger *slog.Logger, cfg config.Config, c *docker.Client) {
	if strings.TrimSpace(cfg.MirrorHost) == "" || len(cfg.MirrorUpstreams) == 0 {
		return
	}
	upstreams := make([]docker.MirrorUpstream, 0, len(cfg.MirrorUpstreams))
	for _, m := range cfg.MirrorUpstreams {
		upstreams = append(upstreams, docker.MirrorUpstream{Host: m.Host, Shortname: m.Shortname})
	}
	mcfg := docker.MirrorConfig{
		Host:      cfg.MirrorHost,
		PushHost:  cfg.MirrorPushHost,
		Upstreams: upstreams,
	}

	var ring *secrets.UpstreamWrapKeyRing
	if cfg.UpstreamWrapKeyPath != "" {
		r, err := secrets.LoadUpstreamWrapKeyRing(cfg.UpstreamWrapKeyPath)
		if err != nil {
			logger.Warn("mirror: upstream wrap key unavailable; private images via the mirror will 401 until the key is installed",
				"path", cfg.UpstreamWrapKeyPath, "error", err)
		} else {
			ring = r
		}
	} else {
		logger.Info("mirror: no upstream wrap key path configured; private-image pulls via the mirror are not supported on this node",
			"hint", "set SB_UPSTREAM_WRAP_KEY_PATH to enable wrapped-credential auth")
	}

	c.ConfigureMirror(mcfg, ring)
	logger.Info("mirror configured",
		"host", mcfg.Host,
		"push_host", mcfg.PushHost,
		"upstreams", len(mcfg.Upstreams),
		"wrap_key_loaded", ring != nil,
	)
}

// aocrPullAuthConfigurer is the one method both container engines expose for
// the node-local AOCR pull credential: *docker.Client (dockerd) and the native
// containerd driver. Taking the interface keeps a single wiring helper, so the
// two engines can never be configured from different host/cluster/PAT inputs.
type aocrPullAuthConfigurer interface {
	ConfigureAOCRPullAuth(hosts []string, clusterID, patPath string)
}

// configureAOCRPullAuth installs the cluster-PAT credential a container engine
// uses to pull cluster-owned artifacts (snapshots + Firecracker templates) from
// AOCR's `cluster/<id>/*` namespace. It reuses the same host/cluster/PAT config
// as the producer-side snapshot and template pushers, so one credential covers
// push and pull symmetrically. engine only labels the boot log line.
//
// Called twice on a containerd node: once for the docker client (it still
// serves Firecracker template pulls and pre-flip engine=docker sandboxes) and
// once for the containerd driver, from wireContainerEngine. Missing the second
// call is the bug that made cross-node create-from-snapshot 401 on containerd.
//
// Deliberately independent of SnapshotPushEnabled: a consume-only node (one that
// never produces artifacts but must pull snapshots/templates on failover or
// cross-node placement) still needs the pull credential. ConfigureAOCRPullAuth
// is a no-op when cluster_id or the PAT path is unset, so a node with no AOCR
// wiring keeps pulling anonymously exactly as before.
//
// This call itself runs once at boot and adds nothing to the create path. The
// only per-create cost it introduces lands later, in docker.AOCRPullAuth.Resolve:
// a single node-local PAT file read, and only on a cache-miss pull of an AOCR
// `cluster/...` ref (warm pulls, non-AOCR refs, and caller-supplied creds all
// skip it). The fresh read is deliberate — it makes PAT rotation a file write.
func configureAOCRPullAuth(logger *slog.Logger, cfg config.Config, engine string, c aocrPullAuthConfigurer) {
	clusterID := strings.TrimSpace(cfg.AutoImportClusterID)
	patPath := strings.TrimSpace(cfg.AutoImportClusterPATPath)
	if clusterID == "" || patPath == "" {
		return
	}
	// Cluster artifact refs target the AOCR push vhost (MirrorPushHost), with
	// ImageDistributionAOCRHost as the fallback both pushers also use. Pass both
	// so a ref under either host is recognized; ConfigureAOCRPullAuth dedups and
	// drops empties.
	hosts := []string{cfg.MirrorPushHost, cfg.ImageDistributionAOCRHost}
	c.ConfigureAOCRPullAuth(hosts, clusterID, patPath)
	logger.Info("aocr pull auth configured",
		"engine", engine,
		"cluster_id", clusterID,
		"hosts", strings.Join(nonEmptyHosts(hosts), ","),
	)
}

// nonEmptyHosts is a tiny log helper: it filters blank host entries so the
// boot log line shows only the hosts actually in play.
func nonEmptyHosts(hosts []string) []string {
	out := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if strings.TrimSpace(h) != "" {
			out = append(out, h)
		}
	}
	return out
}

// startAutoImportReconciler builds the F21 auto-import importer + reconciler
// and starts a ticker goroutine if the feature is enabled. When disabled (or
// when the importer fails to build) we log and return without scheduling
// anything — the rest of the daemon runs unchanged. The reconciler depends on
// the cluster client for replicated CreateSandboxRequest lookup; in
// standalone mode the noop cluster returns nil for every spec and the
// reconciler's `retryOne` will clear the flag with reason `no spec`. That's
// the right behavior: without a replicated spec there's no recreate path that
// could benefit from the import anyway.
// flagSandboxAutoImportPending marks a sandbox for AOCR import after a
// mirrored private pull. Extracted so tests can cover the SQLite failure
// path without driving a real docker pull through Run.
func flagSandboxAutoImportPending(db *store.Store, logger *slog.Logger, sandboxID string) {
	// Use a fresh short-deadline context: the pull's ctx may be cancelled
	// before this fires (Docker ack races container start), and a SQLite
	// UPDATE is local and quick.
	flagCtx, flagCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer flagCancel()
	if err := db.SetAutoImportPending(flagCtx, sandboxID, true); err != nil {
		logger.Warn("auto-import: flag pending failed; reconciler will not retry",
			"sandbox_id", sandboxID, "error", err)
	}
}

func startAutoImportReconciler(ctx context.Context, logger *slog.Logger, cfg config.Config, db *store.Store, svc *service.Service) {
	if !cfg.AutoImportEnabled {
		return
	}
	pat, err := os.ReadFile(cfg.AutoImportClusterPATPath)
	if err != nil {
		logger.Warn("auto-import: PAT file unreadable; feature stays off until next restart",
			"path", cfg.AutoImportClusterPATPath, "error", err)
		return
	}
	importer, err := service.NewAutoImporter(service.AutoImportConfig{
		Enabled:      true,
		HooksBaseURL: cfg.AutoImportHooksBaseURL,
		ClusterID:    cfg.AutoImportClusterID,
		// The host snapshots are pushed to. Load refuses auto-import
		// without one; a Config built in code fails the importer's check.
		RegistryHost:    cfg.AOCRRegistryHost(),
		ClusterPAT:      string(bytesTrimSpace(pat)),
		RetentionSuffix: cfg.AutoImportRetentionSuffix,
		RequestTimeout:  cfg.AutoImportRequestTimeout,
	})
	if err != nil {
		logger.Warn("auto-import: importer build failed; feature stays off",
			"error", err)
		return
	}
	resolver := autoImportSpecResolver{svc: svc}
	r := service.NewAutoImportReconciler(importer, db, resolver, logger, cfg.AutoImportMaxInFlight)
	if r == nil {
		// Should not happen when importer is non-nil, but defensive: don't
		// start a goroutine that has nothing to do.
		return
	}
	// Wire the spec write-back so successful imports flip the replicated
	// CreateSandboxRequest to ImageDistributionAOCRImported and point
	// ImageRegistryRef at the new cluster-side ref. No recreate pulls that
	// ref yet: it still pulls the spec's Image (see service.AutoImportResult).
	r.SetSpecMutator(svc)
	logger.Info("auto-import reconciler started",
		"hooks_url", importer.Endpoint(),
		"registry_host", importer.RegistryHost(),
		"interval", cfg.AutoImportReconcileInterval,
		"max_in_flight", cfg.AutoImportMaxInFlight,
	)
	go runAutoImportSweeps(ctx, logger, r, cfg.AutoImportReconcileInterval, rand.Int64N)
}

// autoImportSweeper is the part of the reconciler the sweep loop drives.
type autoImportSweeper interface {
	RunOnce(ctx context.Context) (service.AutoImportReconcileStats, error)
}

// runAutoImportSweeps sweeps once after a random delay within one interval,
// then every interval, until ctx ends. A fleet restarted together (2000
// nodes after an upgrade) would otherwise sweep all at once one interval
// later, and so call AOCR and write specs all at once, every interval. The
// delay spreads the first sweeps over one interval, and each node's ticker
// keeps its place from then on. randN is the random source
// (rand.Int64N; tests pass a fixed one).
func runAutoImportSweeps(ctx context.Context, logger *slog.Logger, r autoImportSweeper, interval time.Duration, randN func(int64) int64) {
	first := time.NewTimer(firstSweepDelay(interval, randN))
	defer first.Stop()
	select {
	case <-ctx.Done():
		return
	case <-first.C:
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		stats, err := r.RunOnce(ctx)
		switch {
		case err != nil:
			logger.Warn("auto-import reconcile sweep failed", "error", err)
		case stats.Scanned > 0:
			logger.Info("auto-import reconcile sweep",
				"scanned", stats.Scanned,
				"succeeded", stats.Succeeded,
				"failed", stats.Failed,
				"skipped", stats.Skipped,
			)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// firstSweepDelay is a random delay in [0, interval) from randN, which
// takes n and returns a number in [0, n), like rand.Int64N. interval is
// always > 0: Load refuses any other SB_AUTO_IMPORT_RECONCILE_INTERVAL, and
// the sweep's time.NewTicker could not take one either.
func firstSweepDelay(interval time.Duration, randN func(int64) int64) time.Duration {
	return time.Duration(randN(int64(interval)))
}

// startSnapshotPushReconciler builds the optional AOCR snapshot pusher +
// reconciler and starts a ticker goroutine if the feature is enabled. When
// disabled (or when the pusher fails to build) we log and return without
// scheduling anything — the snapshot path runs unchanged.
//
// The push host is cfg.AOCRRegistryHost. Auth reuses the auto-import cluster
// PAT path (re-read on every push so rotation works without a restart).
func startSnapshotPushReconciler(ctx context.Context, logger *slog.Logger, cfg config.Config, db *store.Store, svc *service.Service, dockerClient *docker.Client, ctd *containerdEngineWiring) {
	if !cfg.SnapshotPushEnabled {
		return
	}
	host := cfg.AOCRRegistryHost()
	// Snapshots created under the containerd engine live in the aerolvm
	// namespace — dockerd cannot push them. Prefer the containerd registry
	// pusher when that engine owns the host (plans/containerd-engine.md §3).
	var pushBackend service.SnapshotPushDocker = dockerClient
	if cfg.ContainerEngine == models.ContainerEngineContainerd && ctd != nil && ctd.driver != nil {
		pushBackend = cntr.NewRegistryPusher(ctd.driver)
		logger.Info("snapshot push using containerd registry pusher")
	}
	pusher, err := service.NewSnapshotPusher(service.SnapshotPushConfig{
		Enabled:   true,
		Host:      host,
		ClusterID: cfg.AutoImportClusterID,
		PATPath:   cfg.AutoImportClusterPATPath,
		TagSuffix: cfg.SnapshotPushTagSuffix,
	}, pushBackend, logger)
	if err != nil {
		logger.Warn("snapshot push: pusher build failed; feature stays off",
			"error", err)
		return
	}
	r := service.NewSnapshotPushReconciler(pusher, db, logger, cfg.SnapshotPushMaxInFlight)
	if r == nil {
		return
	}
	svc.AttachSnapshotPusher(pusher, r)
	wasmPusher, err := service.NewWasmCheckpointPusher(service.SnapshotPushConfig{
		Enabled:   true,
		Host:      host,
		ClusterID: cfg.AutoImportClusterID,
		PATPath:   cfg.AutoImportClusterPATPath,
	}, logger)
	if err != nil {
		logger.Warn("wasm checkpoint push: pusher build failed; feature stays off",
			"error", err)
	} else {
		svc.AttachWasmCheckpointPusher(wasmPusher)
		logger.Info("wasm checkpoint push enabled", "host", host, "cluster_id", cfg.AutoImportClusterID)
	}
	logger.Info("snapshot push reconciler started",
		"host", host,
		"cluster_id", cfg.AutoImportClusterID,
		"interval", cfg.SnapshotPushReconcileInterval,
		"max_in_flight", cfg.SnapshotPushMaxInFlight,
	)
	// The node's one snapshot push worker: the ticker and every create's
	// Kick both feed it, and it never runs two sweeps at once.
	go r.Run(ctx, cfg.SnapshotPushReconcileInterval, func(stats service.SnapshotPushReconcileStats, err error) {
		logSnapshotPushSweep(logger, stats, err)
	})
}

func logSnapshotPushSweep(logger *slog.Logger, stats service.SnapshotPushReconcileStats, err error) {
	if err != nil {
		logger.Warn("snapshot push reconcile sweep failed", "error", err)
		return
	}
	if stats.Scanned == 0 && stats.Retired == 0 && stats.RetireFailed == 0 {
		return
	}
	logger.Info("snapshot push reconcile sweep",
		"scanned", stats.Scanned,
		"succeeded", stats.Succeeded,
		"failed", stats.Failed,
		"skipped", stats.Skipped,
		"retired", stats.Retired,
		"retire_failed", stats.RetireFailed,
	)
}

// startTemplateRotationReconciler kicks off the Phase 6 PR-E rotation
// ticker. Opt-in: gated on EnableFirecracker AND a non-zero rotation
// interval AND a non-zero max-age. When either knob is zero we log and
// return — a "rotation interval set but max-age zero" config would
// scan every tick and find nothing, which is operator confusion we
// don't want to silently absorb.
//
// Mirrors startTemplateArtifactPushReconciler in shape so a single
// mental model covers both reconcilers: build → AttachX → goroutine
// driving RunOnce off a ticker.
func startTemplateRotationReconciler(ctx context.Context, logger *slog.Logger, cfg config.Config, db *store.Store, svc *service.Service) {
	if !cfg.EnableFirecracker {
		return
	}
	rotCfg := service.TemplateRotationConfig{
		Interval: cfg.FirecrackerTemplateRotationInterval,
		MaxAge:   cfg.FirecrackerTemplateMaxAge,
	}
	if cfg.FirecrackerTemplateRotationInterval > 0 && cfg.FirecrackerTemplateMaxAge == 0 {
		logger.Warn("template rotation: interval set but max-age is zero; rotation will not run",
			"interval", cfg.FirecrackerTemplateRotationInterval)
		return
	}
	if !rotCfg.IsEnabled() {
		return
	}
	// Guard before wrapping: a nil *Store inside TemplateRotationStoreAdapter
	// is a non-nil interface value, so NewTemplateRotationReconciler's
	// store==nil check would miss it and panic on the first RunOnce.
	if db == nil || svc == nil {
		logger.Warn("template rotation: store and service are required; feature stays off")
		return
	}
	adapter := &service.TemplateRotationStoreAdapter{Store: db}
	r, err := service.NewTemplateRotationReconciler(rotCfg, adapter, svc, logger)
	if err != nil {
		logger.Warn("template rotation: reconciler build failed; feature stays off",
			"error", err)
		return
	}
	if r == nil {
		return
	}
	logger.Info("template rotation reconciler started",
		"interval", rotCfg.Interval, "max_age", rotCfg.MaxAge)
	go func() {
		t := time.NewTicker(rotCfg.Interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				stats, err := r.RunOnce(ctx)
				if err != nil {
					logger.Warn("template rotation sweep failed", "error", err)
					continue
				}
				if stats.Scanned == 0 {
					continue
				}
				logger.Info("template rotation sweep",
					"scanned", stats.Scanned,
					"marked", stats.Marked,
					"skipped", stats.Skipped,
				)
			}
		}
	}()
}

// attachTemplateArtifactPuller wires the Phase 6 PR 6-B.2 consumer-side
// puller. No ticker — the puller fires on-demand from the resolver's
// EnsureTemplateLocal call. Returns early when Firecracker is off (no
// templates to pull) or when the templates dir is unset (the puller
// constructor would refuse anyway).
//
// Templates dir is the only producer-side config the puller actually
// needs: there's no PAT or cluster_id, because the puller uses whatever
// auth the daemon already has configured for the AOCR host (the same
// flow the AOCR-imported image distribution mode uses). This keeps
// pull-only nodes deployable without a sandboxd cluster PAT.
func attachTemplateArtifactPuller(logger *slog.Logger, cfg config.Config, svc *service.Service, dockerClient *docker.Client) {
	if !cfg.EnableFirecracker {
		return
	}
	if strings.TrimSpace(cfg.FirecrackerTemplatesDir) == "" {
		return
	}
	adapter := service.NewTemplateArtifactPullDockerAdapter(dockerClient)
	puller, err := service.NewTemplateArtifactPuller(adapter, cfg.FirecrackerTemplatesDir, logger)
	if err != nil {
		logger.Warn("template pull: puller build failed; feature stays off",
			"error", err)
		return
	}
	svc.AttachTemplateArtifactPuller(puller)
	logger.Info("template pull adapter attached",
		"templates_dir", cfg.FirecrackerTemplatesDir)
}

// startTemplateArtifactPushReconciler builds the optional AOCR template
// artifact pusher + reconciler (Phase 6 PR 6-B.1) and starts a ticker
// goroutine if the feature is enabled. Gated on EnableFirecracker AND
// SnapshotPushEnabled — templates only exist on Firecracker nodes, and
// the push pipeline reuses the snapshot-push auth/host/cluster config
// (no new config surface). When either gate is off we log and return;
// the template build path stays byte-identical to today.
//
// Reuses SnapshotPushReconcileInterval and SnapshotPushMaxInFlight as
// the cadence and fanout knobs — operator-tunable template-specific
// cadence is out of scope for this PR. A separate ticker keeps the
// two reconcilers independent so a stuck template push can't starve
// snapshot pushes.
func startTemplateArtifactPushReconciler(ctx context.Context, logger *slog.Logger, cfg config.Config, db *store.Store, svc *service.Service, dockerClient *docker.Client) {
	if !cfg.EnableFirecracker || !cfg.SnapshotPushEnabled {
		return
	}
	host := cfg.AOCRRegistryHost()
	pusher, err := service.NewTemplateArtifactPusher(service.SnapshotPushConfig{
		Enabled:   true,
		Host:      host,
		ClusterID: cfg.AutoImportClusterID,
		PATPath:   cfg.AutoImportClusterPATPath,
	}, dockerClient, cfg.FirecrackerTemplatesDir, logger)
	if err != nil {
		logger.Warn("template push: pusher build failed; feature stays off",
			"error", err)
		return
	}
	// Through the service's seam, so a push that changes the row's registry
	// ref or push state also invalidates the replicated artifact catalogue.
	r := service.NewTemplateArtifactPushReconciler(pusher, svc.TemplatePushStore(db), logger, cfg.SnapshotPushMaxInFlight)
	if r == nil {
		return
	}
	svc.AttachTemplateArtifactPusher(pusher, r)
	logger.Info("template push reconciler started",
		"host", host,
		"cluster_id", cfg.AutoImportClusterID,
		"interval", cfg.SnapshotPushReconcileInterval,
		"max_in_flight", cfg.SnapshotPushMaxInFlight,
	)
	go r.Run(ctx, cfg.SnapshotPushReconcileInterval, func(stats service.TemplateArtifactPushStats, err error) {
		logTemplatePushSweep(logger, stats, err)
	})
}

func logTemplatePushSweep(logger *slog.Logger, stats service.TemplateArtifactPushStats, err error) {
	if err != nil {
		logger.Warn("template push reconcile sweep failed", "error", err)
		return
	}
	if stats.Scanned == 0 {
		return
	}
	logger.Info("template push reconcile sweep",
		"scanned", stats.Scanned,
		"succeeded", stats.Succeeded,
		"failed", stats.Failed,
		"skipped", stats.Skipped,
	)
}

// autoImportSpecResolver adapts the service+cluster surface to the
// AutoImportSpecResolver interface. The replicated CreateSandboxRequest lives
// in the cluster FSM; svc.LookupReplicatedSpec reads it under both Noop
// (standalone) and Cluster/Agent modes, and returns a failed read as an
// error rather than as no spec.
type autoImportSpecResolver struct {
	svc *service.Service
}

func (r autoImportSpecResolver) GetSandboxSpec(ctx context.Context, sandboxID string) (*models.CreateSandboxRequest, bool, error) {
	spec, err := r.svc.LookupReplicatedSpec(ctx, sandboxID)
	return spec, spec != nil, err
}

// clusterAwareDomainResolver answers TLS-ask lookups from the cluster FSM
// first and falls back to the local store on miss. The cluster path is an
// in-memory map lookup (placementFSM.customHostnameIndex) so the hot path
// for an SNI flood does not hit SQLite once the FSM is populated. The
// store fallback covers two cases: (a) Noop / single-node mode where the
// cluster always reports miss, and (b) the brief window after a leader
// change before the local FSM has caught up on a fresh peer.
//
// We return store.ErrNotFound on miss so the handler's existing branching
// (negative-cache + 403) treats both backends identically. A nil cluster
// can't happen in practice (svc.Cluster() always returns at least Noop),
// but we null-check defensively rather than panic from the ask path.
type clusterAwareDomainResolver struct {
	cluster cluster.Client
	store   *store.Store
}

func (r clusterAwareDomainResolver) ResolveCustomDomain(ctx context.Context, hostname string) (string, error) {
	if r.cluster != nil {
		if id, ok := r.cluster.ResolveCustomDomain(hostname); ok {
			return id, nil
		}
	}
	return r.store.ResolveCustomDomain(ctx, hostname)
}

// issuanceObservers hands the TLS ask's "issuance allowed" to each
// observer: the aerolvm_acme_lock_held_seconds gauge and the custom-domain
// status sweep.
type issuanceObservers []ingressproxy.IssuanceObserver

func (o issuanceObservers) Started(hostname string) {
	for _, obs := range o {
		obs.Started(hostname)
	}
}

// bytesTrimSpace is a tiny helper so we don't pull `strings` for one call —
// PAT files commonly include a trailing newline.
func bytesTrimSpace(b []byte) []byte {
	start, end := 0, len(b)
	for start < end && isSpace(b[start]) {
		start++
	}
	for end > start && isSpace(b[end-1]) {
		end--
	}
	return b[start:end]
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}

// readBypassMarker returns true iff the marker file exists AND its content
// is "true". A missing or unreadable marker reads as false — first boot
// after a daemon upgrade looks identical to "previous run had bypass off",
// which is the safer default (no force-reconcile, no surprise route
// churn). The marker is plain text, not JSON or expvar, so an operator
// can `cat` it during incident response without booting the daemon.
func readBypassMarker(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return string(bytesTrimSpace(data)) == "true"
}

// shouldStartSSHGateway decides whether this node binds the per-sandbox SSH
// gateway. The rule lives on config.Config.RunsSSHGateway so /health probes
// the gateway on exactly the nodes that start it.
func shouldStartSSHGateway(cfg config.Config) bool {
	return cfg.RunsSSHGateway()
}

// registerSlotPoolsProvider overlays this node's network-slot pools
// (containerd netns, docker bridge, Firecracker TAP, capped WASM instances)
// onto its own capacity lease, matching what peers read from /v1/capacity,
// so placement skips the node for a runtime whose pool is full. Only a node
// that can own sandboxes has pools; a client without the hook (the Agent,
// Noop) is left alone.
func registerSlotPoolsProvider(cfg config.Config, client any, pools func(context.Context) []capacity.SlotPool) {
	if !cfg.IsWorker() || pools == nil {
		return
	}
	withSlots, ok := client.(interface {
		SetLocalSlotPoolsProvider(func() []capacity.SlotPool)
	})
	if !ok {
		return
	}
	withSlots.SetLocalSlotPoolsProvider(func() []capacity.SlotPool {
		return pools(context.Background())
	})
}

// registerSnapshotFormatProvider overlays the snapshot format this node's
// Firecracker writes onto its own capacity lease, matching what peers read
// from /v1/capacity, so a leader that is a snapshot move's source or target
// judges itself as its peers do (plans/firecracker-v1.18-kvm.md §4.5).
// Only a worker with Firecracker on has one; a client without the hook (the
// Agent, Noop) is left alone.
func registerSnapshotFormatProvider(cfg config.Config, client any, format func() string) {
	if !cfg.EnableFirecracker || !cfg.IsWorker() || format == nil {
		return
	}
	withFormat, ok := client.(interface {
		SetLocalSnapshotFormatProvider(func() string)
	})
	if !ok {
		return
	}
	withFormat.SetLocalSnapshotFormatProvider(format)
}

// registerCapacityPushSource gives a worker behind the link
// (SB_CLUSTER_ORCHESTRATOR=remote) what it pushes to the orchestrator: the
// snapshot its /v1/capacity gives a server, which the orchestrator pulls
// from every other node (internal/cluster/capacity_push.go). A client
// without the hook (Cluster, Noop) is left alone.
func registerCapacityPushSource(cfg config.Config, client any, snapshot func() capacity.Snapshot) {
	if !cfg.OrchestratorRemote() || !cfg.IsWorker() || snapshot == nil {
		return
	}
	withPush, ok := client.(interface {
		SetCapacityPushSource(func() capacity.Snapshot)
	})
	if !ok {
		return
	}
	withPush.SetCapacityPushSource(snapshot)
}

// warnSwitchedOffRuntimes logs, once at start, the SB_HOST_RUNTIMES names
// this node does not advertise because their switch is off.
func warnSwitchedOffRuntimes(logger *slog.Logger, switchedOff []string) {
	if logger == nil || len(switchedOff) == 0 {
		return
	}
	logger.Warn("SB_HOST_RUNTIMES lists runtimes this node cannot run, so it does not advertise them: turn on SB_ENABLE_FIRECRACKER, SB_ENABLE_WASM or SB_ENABLE_ISOLATE (WASM and isolate run only on a worker; firecracker-nitro only with SB_FIRECRACKER_BACKEND=nitro, firecracker only without it), or remove them from SB_HOST_RUNTIMES",
		"runtimes", strings.Join(switchedOff, ","))
}

// warnSharedRingLab says, at start, that this orchestrator node keeps one
// shared key ring on the lab opt-out (plans/managed-sandbox-plane.md 4a):
// with it the node could open the data plane's sealed data, which a
// customer's cell must never allow. /health shows it too (key_ring).
func warnSharedRingLab(logger *slog.Logger, cfg config.Config) {
	if logger == nil || !cfg.SharedRingLab() {
		return
	}
	logger.Warn("LAB ONLY: SB_CLUSTER_INSECURE_SHARED_RING=true: this orchestrator node keeps ONE SHARED KEY RING instead of the control ring alone, so it could open the data plane's sealed data; never run a customer's cell like this",
		"key_ring", service.KeyRingInsecureShared)
}

// warnNoRolePinsLab says, at start, that this remote gateway or worker runs
// with no role pins on the lab switch: it trusts any gateway or worker the
// orchestrator's CA signs, so the orchestrator could add one of its own
// to the data plane. /health shows it too (role_pins).
func warnNoRolePinsLab(logger *slog.Logger, cfg config.Config) {
	if logger == nil || !cfg.NoRolePinsLab() {
		return
	}
	logger.Warn("LAB ONLY: SB_CLUSTER_INSECURE_NO_ROLE_PINS=true: this node has NO ROLE PINS, so it trusts any gateway or worker the orchestrator's CA signs, and the orchestrator could add one of its own to this data plane; never run a customer's cell like this",
		"role_pins", service.RolePinsInsecureNone)
}

// warnEdgeHostZones says, at start, which of the zones an edge report's
// host names may be under rest on the deny list alone (#2207): a zone a
// cloud runs for all its customers, taken on the opt-in, holds other
// tenants' load balancers and Aerol's own; a customer's own zone can
// point a name somewhere else after the check. Config refused every other
// zone before this runs.
func warnEdgeHostZones(logger *slog.Logger, cfg config.Config) {
	if logger == nil {
		return
	}
	shared, own := edgedns.SplitHostZones(cfg.ClusterEdgeHostZones)
	if len(shared) > 0 {
		logger.Warn("SB_CLUSTER_EDGE_ALLOW_SHARED_CLOUD_ZONE=true: an edge report may name a load balancer in a zone a cloud runs for all its customers; other tenants' load balancers and Aerol's own are there too, and the deny list (SB_CLUSTER_EDGE_DENY) is the only guard against them",
			"zones", strings.Join(shared, ","))
	}
	if len(own) > 0 {
		logger.Warn("SB_CLUSTER_EDGE_HOST_ZONES lists zones whose owner answers their DNS: a name there can be pointed somewhere else after the check, and the deny list sees only the name",
			"zones", strings.Join(own, ","))
	}
}

// writeBypassMarker persists the current bypass flag for the next boot's
// rollback check. Uses a tmp-then-rename so a daemon crash mid-write
// cannot leave a truncated marker that would later be misread as
// `false` (and silently mask a true→false flip on the next boot).
func writeBypassMarker(path string, enabled bool) error {
	value := "false"
	if enabled {
		value = "true"
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(value+"\n"), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// firecrackerPoolAdapter wraps a *tap.Pool so it satisfies the
// fcruntime.TapPool interface. The interface and the concrete pool are
// in different packages on purpose (the firecracker runtime test binary
// stays light — it doesn't need a real SQLite store), and this thin
// adapter is the single conversion point between the two Slot shapes.
// Adding/renaming a Slot field requires touching both ends; the linter
// will catch a mismatch at compile time.
type firecrackerPoolAdapter struct {
	inner *tap.Pool
}

func (a *firecrackerPoolAdapter) Allocate(ctx context.Context, sandboxID string, now time.Time) (*fcruntime.TapSlot, error) {
	s, err := a.inner.Allocate(ctx, sandboxID, now)
	if err != nil {
		return nil, err
	}
	return adaptTapSlot(s), nil
}

func firecrackerWarmPoolDepth(configuredDepth, tapPoolSize int) (int, bool) {
	if configuredDepth < 0 {
		configuredDepth = 0
	}
	maxDepth := tapPoolSize / 8
	if maxDepth < 0 {
		maxDepth = 0
	}
	if configuredDepth > maxDepth {
		return maxDepth, true
	}
	return configuredDepth, false
}

func (a *firecrackerPoolAdapter) Transfer(ctx context.Context, fromID, toID string, now time.Time) (*fcruntime.TapSlot, error) {
	s, err := a.inner.Transfer(ctx, fromID, toID, now)
	if err != nil {
		return nil, err
	}
	return adaptTapSlot(s), nil
}

func (a *firecrackerPoolAdapter) Release(ctx context.Context, sandboxID string) error {
	return a.inner.Release(ctx, sandboxID)
}

// ListOwnerPrefix lists the Nitro parked pool's leftover slots at boot, by
// owner, for the sweep to free one by one (fcruntime.Driver
// SweepNitroParked).
func (a *firecrackerPoolAdapter) ListOwnerPrefix(ctx context.Context, prefix string) (map[string]*fcruntime.TapSlot, error) {
	slots, err := a.inner.ListOwnerPrefix(ctx, prefix)
	if err != nil {
		return nil, err
	}
	out := make(map[string]*fcruntime.TapSlot, len(slots))
	for owner, s := range slots {
		out[owner] = adaptTapSlot(s)
	}
	return out, nil
}

// ReleaseIfOwned is the sweep's free: only while owner still holds that
// TAP (tap.Pool ReleaseIfOwned).
func (a *firecrackerPoolAdapter) ReleaseIfOwned(ctx context.Context, owner, tapName string) (bool, error) {
	return a.inner.ReleaseIfOwned(ctx, owner, tapName)
}

func (a *firecrackerPoolAdapter) Get(ctx context.Context, sandboxID string) (*fcruntime.TapSlot, error) {
	s, err := a.inner.Get(ctx, sandboxID)
	if err != nil || s == nil {
		return nil, err
	}
	return adaptTapSlot(s), nil
}

// firecrackerRootfsAdapter wraps *pkg/oci.Builder so it satisfies the
// fcruntime.RootfsBuilder interface. Same import-cycle isolation
// reason as firecrackerPoolAdapter: the runtime test binary stays
// independent of pkg/oci's subprocess machinery.
type firecrackerRootfsAdapter struct {
	inner *oci.Builder
}

// ociInjectFiles converts the driver's inject files for the OCI builder.
// One copy for both adapters: a field one of them forgot would be dropped
// on that path alone (ReplaceExisting, and with it a template's DNS, #1792).
func ociInjectFiles(files []fcruntime.InjectFile) []oci.InjectFile {
	if len(files) == 0 {
		return nil
	}
	out := make([]oci.InjectFile, len(files))
	for i, f := range files {
		out[i] = oci.InjectFile{
			HostPath:        f.HostPath,
			Content:         f.Content,
			GuestPath:       f.GuestPath,
			Mode:            f.Mode,
			ReplaceExisting: f.ReplaceExisting,
		}
	}
	return out
}

func (a *firecrackerRootfsAdapter) Build(ctx context.Context, req fcruntime.RootfsBuildRequest) (*fcruntime.RootfsResult, error) {
	res, err := a.inner.Build(ctx, oci.BuildRequest{
		ImageRef:    req.ImageRef,
		Auth:        req.Auth,
		OutPath:     req.OutPath,
		MinSizeMiB:  req.MinSizeMiB,
		Tag:         req.Tag,
		InjectFiles: ociInjectFiles(req.InjectFiles),
	})
	if err != nil {
		return nil, err
	}
	return fcruntime.NewRootfsResult(res.RootfsPath, res.StagingDir, res.SizeBytes, res.CleanupDir), nil
}

// BuildImageDrive is the confidential VM's image drive
// (fcruntime.ImageDriveBuilder): the OCI builder pulls the image by digest
// and writes it with the agent as one tar.
func (a *firecrackerRootfsAdapter) BuildImageDrive(ctx context.Context, req fcruntime.ImageDriveRequest) (*fcruntime.ImageDrive, error) {
	d, err := a.inner.BuildImageDrive(ctx, oci.ImageDriveRequest{
		ImageRef: req.ImageRef, Digest: req.Digest, Auth: req.Auth, AgentPath: req.AgentPath, OutPath: req.OutPath,
	})
	if err != nil {
		return nil, err
	}
	return &fcruntime.ImageDrive{SizeBytes: d.SizeBytes, Agent: d.Agent}, nil
}

// firecrackerTapHostAdapter wraps *tap.Host so it satisfies
// fcruntime.TapHost. Translates between the package-local Slot and
// the runtime-package mirror. Same shape as firecrackerPoolAdapter.
type firecrackerTapHostAdapter struct {
	inner *tap.Host
}

func (a *firecrackerTapHostAdapter) Ensure(ctx context.Context, slot fcruntime.TapSlot) error {
	return a.inner.Ensure(ctx, hostTapSlot(slot))
}

// hostTapSlot is the driver's slot as tap.Host takes it, every field
// carried: a restore's HostMAC dropped here would make its TAP with a new
// MAC its guest does not know (taphost.Slot.HostMAC).
func hostTapSlot(slot fcruntime.TapSlot) tap.Slot {
	return tap.Slot{
		TapName:  slot.TapName,
		CIDR:     slot.CIDR,
		HostIP:   slot.HostIP,
		GuestIP:  slot.GuestIP,
		VsockCID: slot.VsockCID,
		GuestMAC: slot.GuestMAC,
		HostMAC:  slot.HostMAC,
	}
}

func (a *firecrackerTapHostAdapter) Remove(ctx context.Context, tapName string) error {
	return a.inner.Remove(ctx, tapName)
}

func adaptTapSlot(s *tap.Slot) *fcruntime.TapSlot {
	if s == nil {
		return nil
	}
	return &fcruntime.TapSlot{
		TapName:  s.TapName,
		CIDR:     s.CIDR,
		HostIP:   s.HostIP,
		GuestIP:  s.GuestIP,
		VsockCID: s.VsockCID,
		GuestMAC: s.GuestMAC,
	}
}

// templateBuilderAdapter wraps *pkg/oci.Builder so it satisfies
// service.TemplateBuilder. Same import-cycle isolation reason as the
// rootfs adapter above — internal/service does not import pkg/oci, so
// the translation lives at the wiring layer where both packages are
// already in scope.
type templateBuilderAdapter struct {
	inner             *oci.Builder
	toolboxBinaryPath string
	// split builds through the root helper (privilege mode split); nil in
	// single.
	split templateDiskBuilder
}

// templateDiskBuilder is the Firecracker driver's split-mode template disk
// build (fcruntime.Driver.SplitTemplateDisk).
type templateDiskBuilder interface {
	SplitTemplateDisk(ctx context.Context, templateID, out string, build func(stageOut string) error) error
}

func (a *templateBuilderAdapter) Build(ctx context.Context, req service.TemplateBuildRequest) (*service.TemplateBuildResult, error) {
	if a.split != nil {
		// The disk is built in the template's own jail and moved to the
		// template's folder (req.OutPath is <templates>/<id>/rootfs.ext4).
		var res *service.TemplateBuildResult
		err := a.split.SplitTemplateDisk(ctx, filepath.Base(filepath.Dir(req.OutPath)), req.OutPath, func(stageOut string) error {
			in := req
			in.OutPath = stageOut
			var err error
			res, err = a.build(ctx, in)
			return err
		})
		if err != nil {
			return nil, err
		}
		res.RootfsPath = req.OutPath
		return res, nil
	}
	return a.build(ctx, req)
}

func (a *templateBuilderAdapter) build(ctx context.Context, req service.TemplateBuildRequest) (*service.TemplateBuildResult, error) {
	// No token, on purpose: the template's disk and snapshot are shared by
	// every sandbox booted from it, so its agent boots token-less, serves
	// nothing, and is adopted per sandbox over vsock (the driver's adopt op).
	files := fcruntime.ColdBootInjectFiles(a.toolboxBinaryPath, "", nil)
	res, err := a.inner.Build(ctx, oci.BuildRequest{
		ImageRef:    req.ImageRef,
		OutPath:     req.OutPath,
		MinSizeMiB:  req.MinSizeMiB,
		Tag:         req.Tag,
		InjectFiles: ociInjectFiles(files),
	})
	if err != nil {
		return nil, err
	}
	return &service.TemplateBuildResult{
		RootfsPath: res.RootfsPath,
		StagingDir: res.StagingDir,
		SizeBytes:  res.SizeBytes,
		ResolvConf: fcruntime.InjectsResolvConf(files),
	}, nil
}

// templateResolverAdapter satisfies fcruntime.TemplateResolver by
// looking up the template row through the service layer. The runtime
// driver can't import internal/service directly (cycle: service depends
// on the runtime package), so the daemon-level wiring layer brokers the
// call. A template that hasn't reached READY is rejected here rather
// than at the driver so the driver returns a structured error to the
// API caller instead of staging a half-built rootfs.
type templateResolverAdapter struct {
	svc *service.Service
	// vcpu and memoryMB are the size this node saves template snapshots
	// with (SB_FIRECRACKER_TEMPLATE_VCPU / _MEMORY_MB): what a clone gets.
	// A create that boots a template's disks because its snapshot's format
	// does not load here boots with it.
	vcpu, memoryMB int
}

func (a *templateResolverAdapter) Resolve(ctx context.Context, id string) (*fcruntime.TemplateResolution, error) {
	t, err := a.usableTemplate(ctx, id)
	if err != nil {
		return nil, err
	}
	// Phase 6 PR 6-B.2: if the row was pushed from another node and our
	// local files are missing, fetch+extract from AOCR under a per-
	// template single-flight before handing the paths to the driver.
	// EnsureTemplateLocal is a fast no-op when the puller is not
	// attached (single-node mode), when registry_ref is blank (this
	// node was the producer), or when the files are already on disk.
	// Boot-path call-out: on the first miss for a template this blocks
	// on docker pull of the template OCI image (rootfs.ext4 layer is
	// the bulk — bounded by image size + link speed). The atomic.Bool
	// latch makes every subsequent create against the same template a
	// single load.
	if err := a.svc.EnsureTemplateLocal(ctx, t); err != nil {
		return nil, fmt.Errorf("template %q: ensure local: %w", id, err)
	}
	return a.resolution(t), nil
}

// ResolveRecord is Resolve without fetching the template's files: the row
// alone, for a fresh boot of a stopped sandbox (which boots its own kept
// disks) and the start-time back-fill of its facts, which must not pull
// from a registry before sandboxd serves. A row that is not there is
// (nil, nil), the driver's "gone": the driver cannot tell the store's
// not-found (whose text names a sandbox) from any other error, and a
// moved stop on a node without the template's row is the common case.
func (a *templateResolverAdapter) ResolveRecord(ctx context.Context, id string) (*fcruntime.TemplateResolution, error) {
	t, err := a.usableTemplate(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return a.resolution(t), nil
}

// usableTemplate is id's row when it has a rootfs a VM can boot.
func (a *templateResolverAdapter) usableTemplate(ctx context.Context, id string) (*models.Template, error) {
	t, err := a.svc.GetTemplate(ctx, id)
	if err != nil {
		return nil, err
	}
	// ready and ready_no_snapshot expose a usable rootfs; only the
	// former carries snapshot artifacts. A template being rebuilt
	// (unhealthy, or snapshotting with ready_at set, #2537) has its rootfs
	// too, and has_snapshot is cleared by MarkTemplateUnhealthy, so the
	// driver cold-boots until the rebuild restores status=ready. Anything
	// else (pending/building/a first build's snapshotting/failed) has no
	// rootfs the driver can boot from yet. store.TemplateBootable is the
	// rule the placement inventory uses too.
	if bootable, _ := store.TemplateBootable(t); !bootable {
		return nil, fmt.Errorf("template %q is %s, not ready", id, t.Status)
	}
	if t.RootfsPath == "" {
		return nil, fmt.Errorf("template %q is %s but has no rootfs path", id, t.Status)
	}
	return t, nil
}

// resolution is what the driver reads of t. Unhealthy is set for every
// template being rebuilt (store.TemplateBootable), snapshotting included: a
// kept boot must not trust a template whose snapshot is being replaced.
func (a *templateResolverAdapter) resolution(t *models.Template) *fcruntime.TemplateResolution {
	_, rebuilding := store.TemplateBootable(t)
	return &fcruntime.TemplateResolution{
		TemplateID:         t.ID,
		RootfsPath:         t.RootfsPath,
		HasSnapshot:        t.HasSnapshot,
		HasOverlay:         t.HasOverlay,
		SnapshotMemoryPath: t.SnapshotMemoryPath,
		SnapshotStatePath:  t.SnapshotStatePath,
		SnapshotChecksum:   t.SnapshotChecksum,
		SnapshotVsockCID:   t.SnapshotVsockCID,
		SnapshotNestedVirt: fcapi.NestedVirt(t.SnapshotNestedVirt),
		// Set only when the snapshot's guest has a writable root: then
		// each clone's overlay disk starts as a copy of this image.
		SnapshotOverlayPath: service.TemplateSnapshotOverlayPath(t),
		ReadyAt:             templateReadyAt(t),
		SnapshotSavedAt:     service.TemplateSnapshotSavedAt(t),
		Unhealthy:           rebuilding,
		SnapshotFormat:      fcapi.SnapshotFormat(t.SnapshotFormat),
		VCPU:                a.vcpu,
		MemoryMB:            a.memoryMB,
	}
}

// templateReadyAt is when t last became ready; zero when it never did.
func templateReadyAt(t *models.Template) time.Time {
	if t.ReadyAt == nil {
		return time.Time{}
	}
	return *t.ReadyAt
}

// firecrackerTemplateSnapshotterAdapter satisfies
// service.TemplateSnapshotter by forwarding to *fcruntime.Driver. The
// snapshotter and the runtime driver share the same VMM/network seams,
// so it's the natural home for the transient-VMM lifecycle that snapshot
// capture needs; the adapter exists only so the service package never
// imports the runtime package directly (which would be a cycle through
// service.SetFirecrackerRuntime).
type firecrackerTemplateSnapshotterAdapter struct {
	driver *fcruntime.Driver
}

func (a *firecrackerTemplateSnapshotterAdapter) SnapshotTemplate(ctx context.Context, req service.TemplateSnapshotRequest) (*service.TemplateSnapshotResult, error) {
	res, err := a.driver.SnapshotTemplate(ctx, fcruntime.TemplateSnapshotRequest{
		TemplateID:     req.TemplateID,
		RootfsPath:     req.RootfsPath,
		OutMemoryPath:  req.OutMemoryPath,
		OutStatePath:   req.OutStatePath,
		OutOverlayPath: req.OutOverlayPath,
		GuestCID:       req.GuestCID,
		MemoryMB:       req.MemoryMB,
		VCPU:           req.VCPU,
	})
	if err != nil {
		return nil, err
	}
	return &service.TemplateSnapshotResult{
		MemorySizeBytes: res.MemorySizeBytes,
		StateSizeBytes:  res.StateSizeBytes,
		Checksum:        res.Checksum,
		NestedVirt:      res.NestedVirt,
		RootOverlay:     res.RootOverlay,
		SnapshotFormat:  string(res.SnapshotFormat),
	}, nil
}

// firecrackerCIDAllocatorAdapter satisfies service.TemplateCIDAllocator
// by reusing the per-sandbox TAP pool with a synthetic "template:<id>"
// sandbox key. The pool's per-id PK gives idempotent reservation: a
// second AllocateForTemplate on the same id returns the same CID rather
// than burning a slot. PR-A's "one clone per template per host" limit
// is what makes this safe — a future per-template CID pool lands in
// Phase 4 alongside the warm pool.
type firecrackerCIDAllocatorAdapter struct {
	pool *tap.Pool
}

func (a *firecrackerCIDAllocatorAdapter) AllocateForTemplate(ctx context.Context, templateID string) (uint32, error) {
	slot, err := a.pool.Allocate(ctx, "template:"+templateID, time.Now())
	if err != nil {
		return 0, err
	}
	return slot.VsockCID, nil
}

func (a *firecrackerCIDAllocatorAdapter) ReleaseForTemplate(ctx context.Context, templateID string) error {
	return a.pool.Release(ctx, "template:"+templateID)
}

// vmmTemplateListerAdapter satisfies vmmpool.TemplateLister by walking
// the service's template list and projecting only the snapshot
// artifacts the refill goroutine needs. Filters to templates whose
// snapshot is actually loadable (status=ready AND HasSnapshot AND
// non-empty artifact paths) so the refill loop never wastes a Spawn
// on a row the runtime would reject.
//
// The vmmpool package can't import internal/service (cycle: service
// would then import vmmpool through the runtime adapter), so this
// daemon-level adapter brokers the call.
type vmmTemplateListerAdapter struct {
	svc *service.Service
	// nestedVirt is SB_FIRECRACKER_NESTED_VIRT: a template saved under the
	// other setting is not warmed (its snapshot would hand each clone that
	// setting's CPU) until the service saves it again. checkNestedVirt is
	// false where nothing is hidden (fcapi.NestedVirtApplies).
	nestedVirt      bool
	checkNestedVirt bool
	// binary is the driver's latched snapshot format: a template whose
	// snapshot it cannot load is not warmed (each warm load would fail)
	// until the service saves it again. nil checks nothing.
	binary interface{ BinarySnapshotFormat() string }
}

func (a *vmmTemplateListerAdapter) ListWarmableTemplates(ctx context.Context) ([]vmmpool.TemplateWarmInput, error) {
	templates, err := a.svc.ListTemplates(ctx)
	if err != nil {
		return nil, err
	}
	// Read once per listing, on the refill goroutine: never on a claim.
	binaryFormat := fcapi.SnapshotFormatUnknown
	if a.binary != nil {
		binaryFormat = fcapi.SnapshotFormat(a.binary.BinarySnapshotFormat())
	}
	out := make([]vmmpool.TemplateWarmInput, 0, len(templates))
	for _, t := range templates {
		if t.Status != models.TemplateStatusReady || !t.HasSnapshot {
			continue
		}
		// The rootfs is a load input too: the snapshot's root drive is
		// backed by it. templateResolverAdapter rejects a row without one.
		if t.SnapshotMemoryPath == "" || t.SnapshotStatePath == "" || t.RootfsPath == "" {
			continue
		}
		if a.checkNestedVirt && !fcapi.NestedVirt(t.SnapshotNestedVirt).Matches(a.nestedVirt) {
			continue
		}
		if binaryFormat.CannotLoad(fcapi.SnapshotFormat(t.SnapshotFormat)) {
			continue
		}
		// A snapshot from before the overlay placeholder holds the root
		// drive read-write, and template rootfs files are staged read-only:
		// it would not load. The service saves it again at start.
		if !t.HasOverlay {
			continue
		}
		out = append(out, vmmpool.TemplateWarmInput{
			TemplateID:         t.ID,
			RootfsPath:         t.RootfsPath,
			SnapshotMemoryPath: t.SnapshotMemoryPath,
			SnapshotStatePath:  t.SnapshotStatePath,
			SnapshotChecksum:   t.SnapshotChecksum,
			VsockCID:           t.SnapshotVsockCID,
			HasOverlay:         t.HasOverlay,
			// A writable-root snapshot's slots each get their own copy of
			// its overlay image at refill.
			SnapshotOverlayPath: service.TemplateSnapshotOverlayPath(t),
		})
	}
	return out, nil
}

// loopbackAPIBaseURL turns the daemon's listen address (e.g. "0.0.0.0:8080",
// ":8080", or "127.0.0.1:8080") into a loopback base URL the in-process SSH
// gateway can call its own v1 API on. The gateway uses this only in cluster
// mode to bridge cross-node SSH sessions through clusterForwardWrap.
func loopbackAPIBaseURL(listenAddr string) string {
	port := listenAddr
	if i := strings.LastIndex(listenAddr, ":"); i >= 0 {
		port = listenAddr[i+1:]
	}
	return "http://127.0.0.1:" + port
}

// firecrackerTapHost makes the VMs' TAPs. With the jailer on, each is made
// for the jailer's user and group: the jailed VM runs as that user, which
// may attach only to a TAP it owns (F33).
func firecrackerTapHost(cfg config.Config) *tap.Host {
	h := tap.NewHost(cfg.FirecrackerIPBinary)
	if cfg.UseJailer {
		h.Owner = &tap.Owner{UID: cfg.JailerUID, GID: cfg.JailerGID}
	}
	return h
}

// hostLabels are the labels this node's capacity reports: its placement
// labels, and on a worker that moves gVisor sandboxes with their memory
// (C21), the label the decommission leader looks for on both ends of such
// a move.
func hostLabels(cfg config.Config) map[string]string {
	if !cfg.GvisorCheckpointMoves || cfg.ContainerEngine != models.ContainerEngineContainerd {
		return cfg.NodeLabels
	}
	out := make(map[string]string, len(cfg.NodeLabels)+1)
	for k, v := range cfg.NodeLabels {
		out[k] = v
	}
	// Its value is the privilege mode: a gVisor sandbox moves only between
	// workers of one mode (cluster.CheckpointMovesLabel).
	out[cluster.CheckpointMovesLabel] = cluster.CheckpointMovesSingle
	if cfg.PrivilegeMode == privmode.Split {
		out[cluster.CheckpointMovesLabel] = cluster.CheckpointMovesSplit
	}
	return out
}

// advertiseHost fills what this node's capacity tells the cluster about it,
// beyond its size: the runtimes it offers, the default a create that names
// none gets here, its confidential guests, its privilege mode and its
// labels. It returns the SB_HOST_RUNTIMES names dropped because their
// switch is off, which the daemon logs once. Static: set once at start,
// before the admitter is made from host.
//
// The default (SB_CONTAINER_RUNTIME, as the operator or chart stamped it)
// rides the heartbeat because this node, not the router, fills it in:
// cluster placement sends a create that names no runtime only to a node
// whose own default it offers and that meets the placing node's default.
func advertiseHost(cfg config.Config, host *capacity.HostInfo) (switchedOff []string) {
	host.SupportedRuntimes, switchedOff = cfg.AdvertisedRuntimes()
	host.DefaultRuntime = cfg.Runtime
	// A server records the Firecracker sandboxes it places here as
	// confidential (internal/cluster fsm_confidential.go).
	host.ConfidentialGuests, host.ConfidentialProfile, host.ConfidentialKMS = confidentialHost(cfg, host.SupportedRuntimes)
	host.SealedEnv, host.ConfidentialEnvKey = sealedEnvHost(cfg, host.ConfidentialGuests)
	host.PrivilegeMode = hostPrivilegeMode(cfg)
	host.Labels = hostLabels(cfg)
	return switchedOff
}

// hostPrivilegeMode is the privilege mode this node's capacity reports, for
// `aerolvm get nodes` (plan §11). A pod-mode worker is "pod" whatever
// SB_PRIVILEGE_MODE says: its sandboxd has no rights at all, and the chart
// does not set the mode there. `aerolvm k8s verify` names the three the
// same way (k8sPrivilegeMode).
func hostPrivilegeMode(cfg config.Config) string {
	if cfg.ContainerEngine == models.ContainerEngineKubepod {
		return "pod"
	}
	if cfg.PrivilegeMode == "" {
		// A Config that did not come through Load (privmode.Parse reads
		// absent as single).
		return string(privmode.Single)
	}
	return string(cfg.PrivilegeMode)
}

// confidentialHost is what this node's capacity says about confidential
// guests. guests: its Firecracker sandboxes run as confidential Nitro
// guests, so a server records the ones it places here as confidential
// (internal/cluster fsm_confidential.go). profile: the profile they run,
// which also tells placement this build takes a create's confidential
// field; empty on any other node. kms: the fingerprint of the KMS key and
// issuer their disk keys are wrapped for, so a leader moves a KMS
// sandbox's disk only to a node whose start takes it; empty without a
// KMS key, and on any other node.
func confidentialHost(cfg config.Config, advertised []string) (guests bool, profile, kms string) {
	if !slices.Contains(advertised, models.RuntimeFirecrackerNitro) || !cfg.FirecrackerConfidential() {
		return false, "", ""
	}
	return true, cfg.FirecrackerNitroProfile, capacity.ConfidentialKMSFingerprint(cfg.ConfidentialKMSKeyARN, cfg.IdentityIssuerURL)
}

// sealedEnvHost reports whether this node's confidential guests open a
// create's sealed env (confidential.OpensSealedEnv), and the fingerprint
// of the env key they open it with. Placement sends a create with a
// sealed env only to such a node, of its box's key.
func sealedEnvHost(cfg config.Config, guests bool) (opens bool, envKey string) {
	if !guests || !confidential.OpensSealedEnv(cfg.ConfidentialKMSKeyARN, cfg.ConfidentialEnvKeyARN, cfg.FirecrackerNitroProfile) {
		return false, ""
	}
	// Trimmed as the create's check reads it (Service.checkSealedEnvKey):
	// the box's header names the ARN exactly.
	return true, capacity.ConfidentialEnvKeyFingerprint(strings.TrimSpace(cfg.ConfidentialEnvKeyARN))
}
