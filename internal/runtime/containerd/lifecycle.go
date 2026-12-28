package containerd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	cntr "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/leases"
	"github.com/containerd/containerd/v2/core/remotes/docker"
	"github.com/containerd/containerd/v2/pkg/cio"
	"github.com/containerd/containerd/v2/pkg/oci"
	"github.com/containerd/errdefs"
	refdocker "github.com/distribution/reference"
	"github.com/opencontainers/runtime-spec/specs-go"

	"github.com/aerol-ai/microvm/internal/pool/containerdpool"
	"github.com/aerol-ai/microvm/internal/rootd/rootdpb"
	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/createtiming"
	dockerpkg "github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/gvisorpids"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
)

// Create provisions and starts a managed task in the aerolvm namespace.
// Every successful create records what its toolboxd's port list is
// (allowed_ports.go): one map write under its own lock, no I/O.
func (d *Driver) Create(ctx context.Context, req models.CreateSandboxRequest, sandboxID, toolboxToken string, hostMounts []mounts.ContainerBind) (*models.SandboxRuntimeState, error) {
	state, err := d.create(ctx, req, sandboxID, toolboxToken, hostMounts)
	if err == nil {
		d.noteCreated(ctx, state, toolboxToken)
	}
	return state, err
}

// create is Create's work, on every path (cold, warm pool, restore).
func (d *Driver) create(ctx context.Context, req models.CreateSandboxRequest, sandboxID, toolboxToken string, hostMounts []mounts.ContainerBind) (*models.SandboxRuntimeState, error) {
	sandboxID = strings.TrimSpace(sandboxID)
	// Validate the ID charset BEFORE it is used to build host filesystem
	// paths (host files dir, task log). The ID can arrive attacker-controlled
	// via the X-Cluster-Create-ID header; without this a "../"-laden ID would
	// traverse out of RunDir/LogDir on write, and the failure-path RemoveAll
	// would delete an attacker-chosen host directory. Mirrors the docker and
	// firecracker drivers' defense-in-depth check.
	if err := validateSandboxID(sandboxID); err != nil {
		return nil, err
	}
	if d.helper != nil {
		// Privilege mode split: what the helper does not do yet fails
		// here, before any of it is tried (privilege_split.go).
		if err := d.splitCreateGaps(req); err != nil {
			return nil, err
		}
	}
	if err := d.ensureToolboxBinary(); err != nil {
		return nil, err
	}
	client, err := d.ensureClient()
	if err != nil {
		return nil, err
	}

	effectiveRuntime := strings.TrimSpace(req.Runtime)
	if effectiveRuntime == "" {
		effectiveRuntime = d.cfg.DefaultRuntime
	}
	logf := func(msg string, args ...any) { d.logger.Warn(msg, args...) }
	// ValidateRuntimeRequest logs only its "gVisor ignores DiskGB" warning,
	// which is not true here with the disk limit on: the gVisor file store
	// sits in the limited writable layer (spike S8).
	validateLogf := logf
	if d.cfg.DiskQuota {
		validateLogf = nil
	}
	if err := models.ValidateRuntimeRequest(req, effectiveRuntime, d.cfg.Privileged, validateLogf); err != nil {
		return nil, err
	}
	// DiskGB: enforced only with SB_CONTAINERD_DISK_QUOTA (limitWritableLayer,
	// below); otherwise soft-ignored, as overlayfs alone has no limit
	// (plans/containerd-engine-phase0-decisions.md DiskGB row).
	if req.DiskGB > 0 && !d.cfg.DiskQuota && !models.DiskGBEnforced(models.ContainerEngineContainerd, effectiveRuntime) {
		logf("ignoring disk quota: containerd overlayfs DiskGB not enforced yet", "disk_gb", req.DiskGB)
	}
	ociRuntime, err := models.ResolveOCIRuntime(effectiveRuntime)
	if err != nil {
		return nil, err
	}
	// A move's recreate resumes a gVisor sandbox from the checkpoint staged
	// here (gvisor_move.go; the helper's in privilege mode split,
	// split_moves.go), never from the warm pool.
	restore := sbruntime.RestoreRequested(ctx)
	var restoreOpt oci.SpecOpts
	if restore {
		if ociRuntime != "runsc" {
			return nil, errNotStaged(sandboxID)
		}
		if restoreOpt, err = d.restoreSpec(ctx, sandboxID); err != nil {
			return nil, err
		}
	}

	if d.warmPool != nil && !restore {
		if warm, warmErr := d.tryWarmAdopt(ctx, req, sandboxID, toolboxToken, hostMounts, effectiveRuntime); warmErr == nil {
			return warm, nil
		} else if errors.Is(warmErr, dockerpkg.ErrSandboxContainerExists) || errors.Is(warmErr, errClaimLeftover) {
			// errClaimLeftover: the failed claim's container still runs
			// in the namespace this sandbox id holds; a cold create would
			// be handed it (discardClaimedSlot).
			return nil, warmErr
		} else if !errors.Is(warmErr, containerdpool.ErrNoSlot) {
			d.logger.Warn("containerd warm adopt failed; falling back to cold create",
				"sandbox_id", sandboxID, "error", warmErr)
		}
	}
	// An earlier claim for this id failed twice, and its container may
	// still run in the namespace the id holds, which the netns step below
	// would hand this create. Refused until the pool's retry has removed
	// that container (claim_leftovers.go). One atomic load when no claim
	// has failed that way.
	if d.refusesClaimLeftover(sandboxID) {
		return nil, errClaimLeftover
	}

	var (
		netnsPath        string
		prepaidIP        string
		netnsProvisioned bool
		// earlyRules: the request's network rules may be on prepaidIP, put
		// there before the workload started; addressReported: the create
		// was told prepaidIP (runtime.AddressObserver). Both drive the
		// failure cleanup below.
		earlyRules, addressReported bool
		// lateRulesIP: with no prepaid address, the address the started
		// task reported, which the request's rules went on (or began to).
		lateRulesIP string
	)
	// builtRules: the namespace build put the request's rules on
	// prepaidIP already (privilege mode split, a cold create: one helper
	// call for both; BuildRules).
	var builtRules *BuildRules
	if d.cfg.NativeNetnsPool && d.netns != nil {
		pctx, rules := d.buildRulesFor(ctx, req)
		netnsPath, prepaidIP, err = d.netns.Provision(pctx, sandboxID)
		if err != nil {
			return nil, fmt.Errorf("provision netns: %w", err)
		}
		netnsProvisioned = true
		if rules.Applied() {
			builtRules, earlyRules = rules, true
		}
		// The containerd_netns stage is the handoff's to record: only it
		// knows a warm claim (hit) from an inline build (miss), and it times
		// both (netns.RuntimeHandoff.Provision). This used to record a fixed
		// 0 here, which the docs then published as "Network setup 0 ms".
	}

	committed := false
	// lostRace is set only when NewContainer returns AlreadyExists — i.e. this
	// call lost a concurrent-duplicate/retry race to a winner that already owns
	// the container. The winner owns the shared, sandboxID-keyed artifacts (host
	// files, ready socket, netns slot, image lease), so the loser must NOT tear
	// any of them down. A genuine solo failure (lostRace stays false) DOES clean
	// up its own artifacts — leaning on boot reconcile for routine cleanup is the
	// pr-review §4 anti-pattern. (The prior gate keyed teardown on
	// createdContainer, which wrongly leaked host files / ready socket / netns
	// slot / lease on any failure BEFORE NewContainer.)
	lostRace := false
	// snapshotLeft is set when NewContainer failed for any reason but
	// AlreadyExists: it may have prepared the sandbox's snapshot and not
	// written the container (see removeOrphanSnapshot).
	snapshotLeft := false
	var (
		container cntr.Container
		task      cntr.Task
		logPath   string
		logCloser func()
		hostFiles *sandboxHostFiles
		leaseID   string
		// split is what a split create's one helper call made
		// (split_create.go); nil in single mode.
		split *splitCreate
	)
	defer func() {
		if logCloser != nil {
			logCloser()
		}
		if committed || lostRace {
			return
		}
		ctx, cancel := undoContext(ctx)
		defer cancel()
		// Undo in the order that keeps the sandbox shut and its address
		// clean: the workload dies first; then whatever the create keyed by
		// the address (the egress gateway attach) is told and lets go; then
		// the address's rules go, while this call still holds the slot (a
		// rule cleared after the slot is free could be the next owner's);
		// and the slot goes back to the pool last.
		d.lifoTeardown(ctx, client, container, task, logPath, hostFiles)
		if split != nil {
			// Split mode: the helper's files for the container go too.
			d.releaseHelperFiles(ctx, sandboxID)
		}
		if snapshotLeft {
			if err := d.removeOrphanSnapshot(ctx, client, sandboxID); err != nil {
				d.logger.Warn("containerd: failed create's snapshot not removed; the next create of the id removes it as a leftover",
					"sandbox_id", sandboxID, "error", err)
			}
		}
		var clear func(string)
		if earlyRules || lateRulesIP != "" {
			clear = func(addr string) { d.clearCreateNetRules(addr, req) }
		}
		if !netnsProvisioned || d.netns == nil {
			// No netns pool: the address was the task's and went with it.
			// What the late install put on it, all or part (F8: a rule
			// the firewall did not take), is cleared as Destroy clears a
			// sandbox with no slot, or the next sandbox given the address
			// would start with it.
			if lateRulesIP != "" {
				_, _ = d.giveBack(ctx, giveBackReq{owner: sandboxID, known: lateRulesIP, notInPool: true, clear: clear})
			}
			return
		}
		if addressReported {
			sbruntime.NotifyReleasingAddress(ctx, prepaidIP)
		}
		_, _ = d.giveBack(ctx, giveBackReq{owner: sandboxID, known: prepaidIP, clear: clear})
	}()
	defer func() {
		// The image lease is created (with a random id) before NewContainer; on
		// success it rides on the container labels and Destroy releases it. On any
		// non-committed exit — including the AlreadyExists loser, whose lease id
		// differs from the winner's — it is an orphan this call must delete, or GC
		// can never reclaim the pinned layers.
		if committed || leaseID == "" {
			return
		}
		ctx, cancel := undoContext(ctx)
		defer cancel()
		d.releaseImageLease(ctx, client, map[string]string{imageLeaseLabelKey: leaseID})
	}()

	imageStart := time.Now()
	image, err := d.ensureImage(ctx, client, req.Image, req.Registry)
	if err != nil {
		return nil, err
	}
	createtiming.From(ctx).RecordStageDesc("containerd_image", time.Since(imageStart), "resolved")
	// containerd_spec: everything between the image and the image lease
	// (the image's user and command, the host files, the env, the OCI spec
	// options and the ready socket). Boot-path (pr-review §2): this and the
	// stages below add timer reads and RecordStage calls only.
	specStart := time.Now()
	// The operator create policy's require_non_root rule: the image config is
	// the first place the user is known, before any host file or container.
	if req.RequireNonRootUser {
		user, err := imageUser(ctx, client, image)
		if err != nil {
			return nil, fmt.Errorf("read image user: %w", err)
		}
		if err := models.CheckImageUserNonRoot(req.Image, user); err != nil {
			return nil, err
		}
	}

	var readyListener *dockerpkg.ReadyListener
	var readySocketCreated bool
	var keepReadySocket bool
	defer func() {
		if readyListener != nil {
			_ = readyListener.Close()
		}
		// Only reap the ready socket when this call owns it: on success we keep
		// it, and on the AlreadyExists loser path (lostRace) it belongs to the
		// winner — RemoveReadySocketsForSandbox is keyed by sandboxID and would
		// nuke the winner's socket too. A genuine solo failure still reaps.
		if readySocketCreated && !keepReadySocket && !lostRace {
			dockerpkg.RemoveReadySocketsForSandbox(d.cfg.ReadyDir, sandboxID)
		}
	}()

	if d.helper != nil {
		// Privilege mode split: the image lease first, and the snapshot
		// prepared under it, so the snapshot needs no lease of its own: one
		// lease made and deleted fewer per create, each a containerd
		// metadata write through the gate. The lease already outlives the
		// container (Destroy releases it), and the container holds the
		// snapshot from NewContainer on. Its time is containerd_lease's, so
		// containerd_spec keeps its meaning.
		leaseStart := time.Now()
		leaseID, err = d.pinImageLease(ctx, client, image)
		if err != nil {
			return nil, err
		}
		leaseTook := time.Since(leaseStart)
		createtiming.From(ctx).RecordStage("containerd_lease", leaseTook)
		specStart = specStart.Add(leaseTook)
		pctx := ctx
		if leaseID != "" {
			pctx = leases.WithLease(ctx, leaseID)
		}
		// The container's snapshot, its files, its disk limit and the
		// image's user, in one helper call (split_create.go). From here a
		// failure removes the snapshot.
		parts := createParts{OCIRuntime: ociRuntime, Restore: restore}
		if d.cfg.DiskQuota && req.DiskGB > 0 {
			parts.DiskBytes = uint64(req.DiskGB) << 30
		}
		prepStart := time.Now()
		split, err = d.prepareSplitCreate(pctx, client, image, sandboxID, toolboxToken, parts)
		createtiming.From(ctx).RecordStage("containerd_split_prepare", time.Since(prepStart))
		if errors.Is(err, errSplitSnapshotExists) {
			lostRace = true
			return nil, fmt.Errorf("%w: sandbox container already exists", dockerpkg.ErrSandboxContainerExists)
		}
		if err != nil {
			return nil, err
		}
		defer split.release(ctx)
		snapshotLeft = true
		readyListener, readySocketCreated = split.ready, split.ready != nil
		hostFiles = helperHostFiles(split.files)
	} else {
		hostFiles, err = prepareSandboxHostFiles(d.cfg.RunDir, sandboxID)
		if err != nil {
			return nil, err
		}
	}

	envValues := buildEnv(req, sandboxID, toolboxToken, d.cfg.ToolboxPort)
	userCommand := req.ContainerCommand
	if len(userCommand) == 0 && split != nil {
		userCommand = imageCommandOf(split.config)
	} else if len(userCommand) == 0 {
		userCommand, err = imageDefaultCommand(ctx, client, image)
		if err != nil {
			return nil, fmt.Errorf("read image command: %w", err)
		}
	}

	// Assemble the COMPLETE spec-opts slice before handing it to
	// cntr.WithNewSpec. A variadic spread captures the slice at the call site;
	// appending security/resource/ready opts afterward would silently drop
	// them (append reallocates, leaving the WithNewSpec closure bound to the
	// old backing array) — every non-privileged sandbox would then run with no
	// seccomp, no NoNewPrivileges, no cap trim, and no cgroup limits.
	imageConfig := oci.WithImageConfig(image)
	if split != nil {
		imageConfig = withImageConfigAnswer(split.config, split.user)
	}
	specOpts := []oci.SpecOpts{
		imageConfig,
		oci.WithProcessArgs(append([]string{d.cfg.ToolboxMountPath}, userCommand...)...),
		oci.WithHostname(sandboxID),
	}
	if !d.cfg.Privileged {
		specOpts = append(specOpts, securitySpecOpts()...)
	}
	if !d.cfg.ResourceLimitsOff {
		hostPids, pidsEnv := gvisorpids.ForRuntime(ociRuntime, d.cfg.PidsLimit, req.MemoryMB)
		envValues = append(envValues, pidsEnv...)
		specOpts = append(specOpts, resourceSpecOpts(req, hostPids)...)
	}
	if netnsPath != "" {
		specOpts = append(specOpts, withNetworkNamespace(netnsPath))
	}
	specOpts = append(specOpts, withSandboxIPv6Off())
	specOpts = append(specOpts, d.cgroupSpecOpts(sandboxID)...)
	mountCfg := d.cfg
	if split != nil {
		// The toolbox binary the helper answered: root's own copy, or the
		// operator's (rootd toolbox.go).
		mountCfg.ToolboxBinaryPath = split.files.GetToolboxPath()
	}
	mountSpecs := buildMounts(mountCfg, hostFiles, hostMounts)
	if ociRuntime == "runsc" {
		specOpts = append(specOpts, runscSandboxAnnotationOpt())
		mountSpecs = append(mountSpecs, runscCgroupMount())
		if restore {
			specOpts = append(specOpts, restoreOpt)
		}
	}

	if split != nil && readyListener != nil {
		// Bound before the helper's call, which named it in its folder.
		envValues = append(envValues, readyListener.EnvVars()...)
		mountSpecs = append(mountSpecs, readyMount(split.files.GetReadySocketPath()))
	} else if d.cfg.ReadyEnabled && split == nil {
		readyListener, err = d.setupReadySocket(&envValues, &mountSpecs, sandboxID, toolboxToken)
		if err != nil {
			return nil, err
		}
		readySocketCreated = true
	}
	// Env and mounts are finalized here (setupReadySocket may have appended to
	// both), then applied last so nothing is lost to slice capture.
	sort.Strings(envValues)
	specOpts = append(specOpts, oci.WithEnv(envValues), oci.WithMounts(mountSpecs))

	containerLabels := map[string]string{
		managedLabelKey:   "true",
		sandboxIDLabelKey: sandboxID,
	}
	if ip := strings.TrimSpace(prepaidIP); ip != "" {
		containerLabels[containerIPLabelKey] = ip
	}
	createtiming.From(ctx).RecordStage("containerd_spec", time.Since(specStart))
	if split == nil {
		// Split mode pinned it before its snapshot (above).
		leaseStart := time.Now()
		leaseID, err = d.pinImageLease(ctx, client, image)
		if err != nil {
			return nil, err
		}
		createtiming.From(ctx).RecordStage("containerd_lease", time.Since(leaseStart))
	}
	if leaseID != "" {
		containerLabels[imageLeaseLabelKey] = leaseID
	}

	snapshotOpt := cntr.WithNewSnapshot(sandboxID, image)
	createCtx := ctx
	if split != nil {
		// The snapshot is there, under the image lease (or, with no lease
		// manager, a lease of its own).
		snapshotOpt, createCtx = withPreparedSnapshot(sandboxID), split.leaseCtx
	}
	containerOpts := []cntr.NewContainerOpts{
		cntr.WithImage(image),
		snapshotOpt,
		withNewSpec(specOpts...),
		cntr.WithContainerLabels(containerLabels),
	}
	if ociRuntime != "" && split != nil {
		if opt := runtimeContainerOptAt(ociRuntime, split.files.GetRunscConfigPath()); opt != nil {
			containerOpts = append(containerOpts, opt)
		}
	} else if ociRuntime != "" {
		opt, err := d.runtimeContainerOptFor(ociRuntime, restore)
		if err != nil {
			return nil, err
		}
		if opt != nil {
			containerOpts = append(containerOpts, opt)
		}
	}

	createStart := time.Now()
	container, err = client.NewContainer(createCtx, sandboxID, containerOpts...)
	if err != nil {
		if errdefs.IsAlreadyExists(err) && split == nil {
			lostRace = true
			return nil, fmt.Errorf("%w: sandbox container already exists", dockerpkg.ErrSandboxContainerExists)
		}
		snapshotLeft = true
		return nil, fmt.Errorf("create container: %w", err)
	}
	// The first run's start (SandboxRuntimeState.StartedAt): read once the
	// container exists, so after any earlier container of this ID was
	// removed and its exit and removal stamped, and before the task, so
	// before anything this run can report. On the host clock the shims and
	// containerd stamp events with; the service tells an earlier lifetime's
	// late event by it (internal/service/run_starts.go).
	startedAt := time.Now().UTC()
	// The container holds the snapshot now.
	snapshotLeft = false
	split.release(ctx)
	// containerd_create keeps its old span (NewContainer through NewTask), so
	// it compares with every report before it; containerd_container and
	// containerd_task are its two parts.
	createtiming.From(ctx).RecordStage("containerd_container", time.Since(createStart))
	// The disk limit goes on the empty writable layer before anything runs
	// in it. A failure is the create's: the container (and with it the
	// snapshot) goes in the rollback above.
	// Split mode set it in the helper's call, on the empty snapshot.
	if d.cfg.DiskQuota && req.DiskGB > 0 && split == nil {
		quotaStart := time.Now()
		if err := d.limitWritableLayer(ctx, client, sandboxID, req.DiskGB); err != nil {
			return nil, err
		}
		createtiming.From(ctx).RecordStage("containerd_disk_quota", time.Since(quotaStart))
	}
	// The prepaid address is this sandbox's from here (a duplicate create
	// stopped at NewContainer above), and the workload hasn't started: put
	// the request's rules on it now, so the workload never runs without
	// them (a hostname-filtered create's block-all included), and report
	// it, so the create's egress gateway attach overlaps the task start and
	// the readiness wait. The container exists, so a crash from here leaves
	// an orphan whose Destroy clears these rules.
	if ip := strings.TrimSpace(prepaidIP); ip != "" {
		earlyRules = true
		if builtRules == nil {
			netrulesStart := time.Now()
			if err := d.applyCreateNetRules(ctx, netnsPath, ip, req); err != nil {
				return nil, err
			}
			if hasCreateNetRules(req) {
				createtiming.From(ctx).RecordStage("containerd_netrules", time.Since(netrulesStart))
			}
		}
		addressReported = true
		sbruntime.NotifyAddressKnown(ctx, ip)
	}

	taskStart := time.Now()
	logPath, err = d.taskLogPath(sandboxID)
	if err != nil {
		return nil, err
	}
	var logIO cio.Creator
	var closeLog func()
	if split != nil {
		logIO, closeLog, err = d.taskLogIOAt(logPath, split.files)
	} else {
		logIO, closeLog, err = d.taskLogIO(logPath)
	}
	if err != nil {
		return nil, err
	}
	logCloser = closeLog

	// containerd_new_task: the task's create alone (containerd, the shim and
	// the runtime's create; in split mode the gate's check too), without
	// the task log's setup that containerd_task also holds.
	newTaskStart := time.Now()
	task, err = container.NewTask(ctx, logIO)
	if err != nil {
		return nil, fmt.Errorf("create task: %w", err)
	}
	createtiming.From(ctx).RecordStage("containerd_new_task", time.Since(newTaskStart))
	createtiming.From(ctx).RecordStage("containerd_task", time.Since(taskStart))
	createtiming.From(ctx).RecordStage("containerd_create", time.Since(createStart))

	startStart := time.Now()
	if err := task.Start(ctx); err != nil {
		return nil, fmt.Errorf("start task: %w", err)
	}
	if d.cfg.CgroupParent != "" {
		// containerd_oom_mark: F10's mark, this process's own writes in
		// single mode, the helper's call in split; containerd_start holds it.
		markStart := time.Now()
		if err := d.MarkOOMVictim(ctx, d.sandboxCgroupPath(sandboxID)); err != nil {
			return nil, err
		}
		createtiming.From(ctx).RecordStage("containerd_oom_mark", time.Since(markStart))
	}
	createtiming.From(ctx).RecordStage("containerd_start", time.Since(startStart))

	// containerd_address: reading the started task's IPv4 back (the netns
	// probe; for gVisor, the fallback to the prepaid address or label).
	addressStart := time.Now()
	state, err := d.runtimeStateAfterStart(ctx, container, task, sandboxID, prepaidIP)
	if err != nil {
		return nil, err
	}
	createtiming.From(ctx).RecordStage("containerd_address", time.Since(addressStart))

	// Attribute the readiness wait for Server-Timing (parity with the docker
	// driver): the ready socket is the fast path ("socket"); the HTTP health
	// poll is the fallback ("health"). Without this the create Server-Timing
	// header carries no readiness source on containerd hosts (UC-11).
	readyStart := time.Now()
	readinessSource := "health"
	if restore {
		// The restored toolbox said its hello at its first boot; it
		// answers health, at the address it has here.
		if err := d.waitToolboxHTTP(ctx, state.ContainerIP, toolboxToken); err != nil {
			return nil, err
		}
		keepReadySocket = readySocketCreated
	} else if d.cfg.ReadyEnabled && readyListener != nil {
		readinessSource = "socket"
		if err := createReadyWaitFn(ctx, readyListener); err != nil {
			// The push channel failing does not mean the sandbox did: a
			// process in it can send bad pushes until the listener gives up,
			// or accept can fail. Ask the toolbox itself before failing the
			// create, as the docker driver's health arm does. Past the
			// create's deadline there is nothing left to ask with.
			if ctx.Err() != nil {
				return nil, fmt.Errorf("ready socket: %w", err)
			}
			if herr := d.waitToolboxHTTP(ctx, state.ContainerIP, toolboxToken); herr != nil {
				return nil, fmt.Errorf("ready socket: %v; health: %w", err, herr)
			}
			n, reason := readyListener.InvalidAttempts()
			d.logger.Warn("containerd: ready socket failed; the toolbox answered health",
				"sandbox_id", sandboxID, "socket_err", err,
				"invalid_pushes", n, "last_reason", reason)
			readinessSource = "health"
		}
		keepReadySocket = true
	} else if err := d.waitToolboxHTTP(ctx, state.ContainerIP, toolboxToken); err != nil {
		return nil, err
	}
	createtiming.From(ctx).RecordReadinessWaits(0, time.Since(readyStart), readinessSource)
	// Again, now that the sandbox answers: gVisor starts some of its
	// processes after task.Start returns, and the pass above can miss them
	// (4 of 7,021 gvisor_sentry processes in a 1,000-sandbox run).
	if d.cfg.CgroupParent != "" {
		if err := d.MarkOOMVictim(ctx, d.sandboxCgroupPath(sandboxID)); err != nil {
			return nil, err
		}
	}

	switch {
	case earlyRules && state.ContainerIP != strings.TrimSpace(prepaidIP):
		// The rules, and any attach the create started, are on the prepaid
		// address: a sandbox at another one would run without them.
		return nil, fmt.Errorf("containerd: sandbox came up at %q, not at its prepaid address %q", state.ContainerIP, prepaidIP)
	case earlyRules:
	default:
		// No address before the workload (no netns pool): the rules go on
		// the one the started task reports, and a failed create's cleanup
		// clears them there (lateRulesIP). A failure is the node's, marked
		// models.ErrHostFirewallUnavailable (a retryable 503).
		if hasCreateNetRules(req) {
			lateRulesIP = state.ContainerIP
		}
		if req.NetworkBlockAll && state.ContainerIP != "" {
			netrulesStart := time.Now()
			if err := d.ApplyNetworkBlockAll(state.ContainerIP); err != nil {
				return nil, fmt.Errorf("apply network block: %w", models.HostFirewallFailure(err))
			}
			createtiming.From(ctx).RecordStage("containerd_netrules", time.Since(netrulesStart))
		}
		if len(req.NetworkAllowOut) > 0 || len(req.NetworkDenyOut) > 0 {
			if err := d.ApplyEgressPolicy(state.ContainerIP, req.NetworkAllowOut, req.NetworkDenyOut); err != nil {
				return nil, fmt.Errorf("apply egress policy: %w", models.HostFirewallFailure(err))
			}
		}
	}

	if restore {
		// Used: a later start of this container boots it, and the wrapper
		// then passes the start through.
		if d.helper != nil {
			d.splitDropMove(ctx, sandboxID, rootdpb.MoveSide_MOVE_SIDE_IN)
		} else if dir, err := d.moveDir(moveIn, sandboxID); err == nil {
			_ = os.RemoveAll(dir)
		}
	}
	state.StartedAt = startedAt
	committed = true
	return state, nil
}

// Start starts a stopped sandbox's container again. A container adopted from
// the warm pool cannot be started this way: its spec still carries the
// pool's env, so its toolboxd would boot parked and serve nothing; the
// service starts every containerd sandbox through StartWithIdentity.
func (d *Driver) Start(ctx context.Context, containerRef string) (*models.SandboxRuntimeState, error) {
	return d.startTask(ctx, containerRef, "", "", nil)
}

// StartWithIdentity implements runtime.IdentityStarter. A container adopted
// from the warm pool keeps the pool's env for life (SB_POOL_PARKED=1, its
// slot's bootstrap token and park nonce, the bind of its slot's park socket)
// because adoption relabels the container and leaves its spec alone. Every
// start re-creates the task from that spec, so its toolboxd boots parked,
// holds the user's command back and answers only /health until it is
// adopted again. This listens on the slot's socket before the task starts,
// takes the parked hello and adopts it with the sandbox's own ID and token,
// exactly as the create did. Any other container starts as Start does.
// A container adopted with env can't be started this way: it needs
// StartWithIdentityEnv, which re-sends the env.
func (d *Driver) StartWithIdentity(ctx context.Context, containerRef, sandboxID, toolboxToken string) (*models.SandboxRuntimeState, error) {
	return d.startTask(ctx, containerRef, sandboxID, toolboxToken, nil)
}

// StartWithIdentityEnv implements runtime.EnvIdentityStarter: StartWithIdentity
// for a pool container whose create carried env. That env reached the
// toolbox in the adopt frame and is in no spec, so the re-adopt must carry
// it again, as a cold container's start re-reads its env from its spec.
// loadEnv is called only for a container adopted with env (adoptEnvLabelKey),
// and before the task is created, so a start that cannot have the env
// starts nothing.
func (d *Driver) StartWithIdentityEnv(ctx context.Context, containerRef, sandboxID, toolboxToken string, loadEnv sbruntime.AdoptEnvLoader) (*models.SandboxRuntimeState, error) {
	return d.startTask(ctx, containerRef, sandboxID, toolboxToken, loadEnv)
}

// readoptParkedFn waits for a restarted pool container's parked hello and
// adopts it with env. Tests stub it to drive the handshake without a guest
// toolbox.
var readoptParkedFn = func(ctx context.Context, pl *dockerpkg.ParkedListener, sandboxID, toolboxToken string, env map[string]string) error {
	if err := pl.WaitParked(ctx); err != nil {
		return err
	}
	nonce, err := dockerpkg.MintReadyNonce()
	if err != nil {
		return err
	}
	return pl.AdoptWithEnv(ctx, sandboxID, toolboxToken, nonce, env)
}

// readoptEnv is the env a start re-adopts a pool container with: none for
// one adopted without env, else loadEnv's answer from the sealed row. A
// container adopted with env whose start has no loader, or whose env loads
// empty, is refused: starting it would serve the sandbox without its env.
// No error here quotes the env.
func readoptEnv(ctx context.Context, container cntr.Container, loadEnv sbruntime.AdoptEnvLoader) (map[string]string, error) {
	labels, err := container.Labels(ctx)
	if err != nil {
		return nil, fmt.Errorf("load container labels: %w", err)
	}
	if labels[adoptEnvLabelKey] != adoptEnvLabelValue {
		return nil, nil
	}
	if loadEnv == nil {
		return nil, errors.New("warm-pool container was adopted with env: a start needs the sandbox's env to adopt it again")
	}
	env, err := loadEnv(ctx)
	if err != nil {
		return nil, fmt.Errorf("load the sandbox env to adopt it again: %w", err)
	}
	if len(env) == 0 {
		return nil, errors.New("warm-pool container was adopted with env, but the sandbox's env loaded empty")
	}
	return env, nil
}

func (d *Driver) startTask(ctx context.Context, containerRef, sandboxID, toolboxToken string, loadEnv sbruntime.AdoptEnvLoader) (*models.SandboxRuntimeState, error) {
	if d.helper != nil {
		if err := d.splitStartGaps(); err != nil {
			return nil, err
		}
	}
	client, err := d.ensureClient()
	if err != nil {
		return nil, err
	}
	// A duplicate concurrent start waits here, then finds the task running
	// and returns its state.
	unlock := d.lockStart(containerRef)
	defer unlock()
	container, err := client.LoadContainer(ctx, containerRef)
	if err != nil {
		return nil, fmt.Errorf("load container: %w", err)
	}
	// A move's checkpoint of this sandbox is stale once it runs here again.
	// In privilege mode split it is the helper's, and only a gVisor
	// container has one: LoadContainer has just read the record, so its
	// runtime costs no trip through the gate (splitStaleCheckpoint).
	if d.helper != nil {
		d.splitStaleCheckpoint(ctx, container)
	} else if dir, err := d.moveDir(moveOut, containerRef); err == nil {
		_ = os.RemoveAll(dir)
	}
	task, err := container.Task(ctx, nil)
	if err == nil {
		status, statusErr := task.Status(ctx)
		if statusErr == nil && status.Status == cntr.Running {
			return d.runtimeStateAfterStart(ctx, container, task, containerRef, "")
		}
		_, _ = task.Delete(ctx, cntr.WithProcessKill)
	}
	spec, err := container.Spec(ctx)
	if err != nil {
		return nil, fmt.Errorf("load container spec: %w", err)
	}
	// The task about to be created bind-mounts every host file the spec
	// names; one that went missing would fail it in runc. In split mode
	// they are the helper's, which the start's files call makes sure of
	// (splitStartFiles).
	if d.helper == nil {
		if err := d.ensureSpecHostFiles(spec, sandboxID); err != nil {
			return nil, fmt.Errorf("container host files: %w", err)
		}
	}
	// The same for the namespace the spec joins: a restart takes it.
	ipHint, err := d.renewNetns(ctx, container, spec)
	if err != nil {
		return nil, err
	}
	parked, err := d.parkedRestartListener(spec, containerRef, sandboxID, toolboxToken)
	if err != nil {
		return nil, err
	}
	var adoptEnv map[string]string
	if parked != nil {
		defer func() { _ = parked.Close() }()
		if adoptEnv, err = readoptEnv(ctx, container, loadEnv); err != nil {
			return nil, err
		}
	}
	logPath, err := d.taskLogPath(containerRef)
	if err != nil {
		return nil, err
	}
	// Use the size-capped writer, not cio.LogFile: containerd never rotates task
	// IO, so an uncapped resume log grows for the life of the task and can fill
	// the host disk — the exact hazard Create's taskLogIO guards against.
	// Released on return like Create's: once the task's IO exists, its copy
	// goroutines keep the file and close it when the task goes.
	var (
		logIO    cio.Creator
		closeLog func()
	)
	if d.helper != nil {
		// Privilege mode split: the helper makes the container's files
		// again (split_files.go): fresh FIFOs, the ready socket's new name,
		// and the host files and toolbox, left as they are when unchanged.
		// An adopted warm-pool container's ready socket is its park
		// socket, which parked bound again above (split_park.go).
		var files *rootdpb.SandboxFilePaths
		var ferr error
		if parked != nil {
			files, ferr = d.splitParkFiles(ctx, containerRef, specReadySource(spec))
		} else {
			rl, nonce := d.splitReadyResume(spec)
			if rl != nil {
				defer func() { _ = rl.Close() }()
			}
			files, ferr = d.helperFiles(ctx, containerRef, nonce, rootdpb.RunscConfig_RUNSC_CONFIG_UNSPECIFIED)
		}
		if ferr != nil {
			return nil, ferr
		}
		logIO, closeLog, err = d.taskLogIOAt(logPath, files)
	} else {
		logIO, closeLog, err = d.taskLogIO(logPath)
	}
	if err != nil {
		return nil, err
	}
	defer closeLog()
	// Resume re-creates the task from the stored spec, which bind-mounts the
	// create-time ready socket. That socket was closed+unlinked after Create, so
	// runc's mount fails ("open .../ready/<id>.<nonce>.sock: no such file"). Recreate
	// the exact socket (nonce from the spec mount path, token from the spec env)
	// so the mount succeeds and the restarted toolbox can re-signal readiness.
	// A pool container's park socket is the parked listener above.
	// The stored spec decides, not today's ReadyEnabled: a sandbox created
	// while the socket was on still bind-mounts it after an operator turns
	// the socket (or the warm pool that widens it) off, and without the file
	// runc refuses the task. recreateResumeReadySocket is a no-op for a spec
	// with no ready mount.
	if parked == nil && d.helper == nil {
		if rl := d.recreateResumeReadySocket(spec); rl != nil {
			defer func() { _ = rl.Close() }()
		}
	}
	// The new run's start time (SandboxRuntimeState.StartedAt): taken after
	// the old task was deleted, so after its exit, and before the new task
	// exists, so before anything it can report. The shims stamp exits on
	// this same host clock.
	startedAt := time.Now().UTC()
	// The old task's toolboxd, and the list it held, are gone: forget it
	// now, before the new one runs, so a start that fails after this point
	// leaves the sandbox unknown (the next sync pushes) rather than matched
	// against a list the new toolboxd never got (allowed_ports.go). The
	// address may change on a restart, so by the sandbox's token too.
	d.allowed.ForgetToken(toolboxToken)
	if ipHint != "" {
		d.allowed.Forget(ipHint)
	}
	task, err = container.NewTask(ctx, logIO)
	if err != nil {
		return nil, fmt.Errorf("create task: %w", err)
	}
	if err := task.Start(ctx); err != nil {
		return nil, fmt.Errorf("start task: %w", err)
	}
	// A restart makes the task's cgroup anew; mark it again (F10).
	if spec != nil && spec.Linux != nil {
		if err := d.MarkOOMVictim(ctx, spec.Linux.CgroupsPath); err != nil {
			_ = task.Kill(ctx, syscall.SIGKILL)
			_, _ = task.Delete(ctx, cntr.WithProcessKill)
			return nil, err
		}
	}
	if parked != nil {
		waitCtx, cancel := context.WithTimeout(ctx, d.cfg.ToolboxWaitTimeout)
		err := readoptParkedFn(waitCtx, parked, sandboxID, toolboxToken, adoptEnv)
		cancel()
		if err != nil {
			// A container that was not adopted serves nothing: don't leave it
			// running parked behind a start that reports failure.
			_ = task.Kill(ctx, syscall.SIGKILL)
			_, _ = task.Delete(ctx, cntr.WithProcessKill)
			return nil, fmt.Errorf("re-adopt warm-pool container: %w", err)
		}
	}
	state, err := d.runtimeStateAfterStart(ctx, container, task, containerRef, ipHint)
	if err != nil {
		return nil, err
	}
	// Again, for processes gVisor started after task.Start returned.
	if spec != nil && spec.Linux != nil {
		if err := d.MarkOOMVictim(ctx, spec.Linux.CgroupsPath); err != nil {
			_ = task.Kill(ctx, syscall.SIGKILL)
			_, _ = task.Delete(ctx, cntr.WithProcessKill)
			return nil, err
		}
	}
	state.StartedAt = startedAt
	// The new task runs a new toolboxd, which holds no port list.
	d.allowed.Fresh(state.ContainerIP, toolboxToken)
	return state, nil
}

// parkedRestartListener returns the listener a start of a warm-pool
// container must adopt its toolboxd over, or nil for any other container.
// The hello must carry the bootstrap token and park nonce in the spec's env,
// and it arrives on the host socket the spec's ready mount names, which must
// be a park socket directly in the ready dir: the listener unlinks whatever
// is at that path before it binds. In privilege mode split the spec binds
// the helper's name for the slot's park socket instead, <helper ready>/
// <slot>/ready.sock (split_park.go), and the listener binds the slot's
// socket in the ready dir, which the start's files call names again. The
// slot must be the container itself (containerRef): the helper names only
// the socket of the container it is asked for.
func (d *Driver) parkedRestartListener(spec *specs.Spec, containerRef, sandboxID, toolboxToken string) (*dockerpkg.ParkedListener, error) {
	if spec == nil || spec.Process == nil {
		return nil, nil
	}
	bootstrapToken, parkNonce, parked := dockerpkg.ParkedEnvCredentials(spec.Process.Env)
	if !parked {
		return nil, nil
	}
	if strings.TrimSpace(sandboxID) == "" || strings.TrimSpace(toolboxToken) == "" {
		return nil, errors.New("warm-pool container: a start needs the sandbox's identity to adopt it again")
	}
	source := specReadySource(spec)
	readyDir := filepath.Clean(strings.TrimSpace(d.cfg.ReadyDir))
	if d.helper != nil {
		slotID := splitParkSlot(source)
		if slotID == "" || slotID != containerRef || strings.TrimSpace(d.cfg.ReadyDir) == "" {
			return nil, fmt.Errorf("warm-pool container %s has no park socket of its own in the root helper's folder to be adopted over (mount %q)", containerRef, source)
		}
		return dockerpkg.NewParkedListener(readyDir, slotID, bootstrapToken, parkNonce)
	}
	slotID := strings.TrimSuffix(filepath.Base(source), ".sock")
	if source == "" || source == "." || strings.TrimSpace(d.cfg.ReadyDir) == "" || filepath.Dir(source) != readyDir ||
		!IsParkedSandboxID(slotID) || validateSandboxID(slotID) != nil {
		return nil, fmt.Errorf("warm-pool container has no park socket under %s to be adopted over (mount %q)", d.cfg.ReadyDir, source)
	}
	return dockerpkg.NewParkedListener(readyDir, slotID, bootstrapToken, parkNonce)
}

// stopGraceTimeout and stopPollInterval are test seams for Stop's SIGTERM→SIGKILL path.
// stopDeleteTimeout bounds deleteExitedTask's retries.
var (
	stopGraceTimeout  = 10 * time.Second
	stopPollInterval  = 100 * time.Millisecond
	stopDeleteTimeout = 5 * time.Second
)

func (d *Driver) Stop(ctx context.Context, containerRef string) error {
	client, err := d.ensureClient()
	if err != nil {
		return err
	}
	container, err := client.LoadContainer(ctx, containerRef)
	if err != nil {
		return fmt.Errorf("load container: %w", err)
	}
	task, err := container.Task(ctx, nil)
	checkpoint := sbruntime.CheckpointRequested(ctx)
	if err != nil {
		if checkpoint {
			return errNotCheckpointable
		}
		return nil
	}
	if checkpoint {
		if err := d.checkpointForMove(ctx, client, container, task); err != nil {
			return err
		}
		// runsc ended the sandbox once it was saved: reap the task as a
		// stop does.
		return deleteExitedTask(ctx, task)
	}
	_ = task.Kill(ctx, syscall.SIGTERM)
	deadline := time.Now().Add(stopGraceTimeout)
	for time.Now().Before(deadline) {
		status, statusErr := task.Status(ctx)
		if statusErr == nil && status.Status != cntr.Running {
			return deleteExitedTask(ctx, task)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(stopPollInterval):
		}
	}
	_ = task.Kill(ctx, syscall.SIGKILL)
	_, err = task.Delete(ctx, cntr.WithProcessKill)
	return err
}

// deleteExitedTask deletes a task whose status already left Running. Under
// gVisor that status can come before runsc has torn the sandbox down, and a
// delete in between fails with "cannot delete a running container" (Phase 3
// disk-full drill on EKS: a gVisor sandbox that had just written 3.6 GB). A
// stop that answers that error fails although its SIGTERM worked: the
// service then dropped the stop's reason, and the exit that followed was
// recorded as the sandbox's own (program_exited instead of disk_limit). So
// the delete is tried again until stopDeleteTimeout, a task already gone
// counts as deleted, and the last try kills what is left.
func deleteExitedTask(ctx context.Context, task cntr.Task) error {
	deadline := time.Now().Add(stopDeleteTimeout)
	for {
		_, err := task.Delete(ctx)
		if err == nil || errdefs.IsNotFound(err) {
			return nil
		}
		if !time.Now().Before(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(stopPollInterval):
		}
	}
	_, err := task.Delete(ctx, cntr.WithProcessKill)
	if errdefs.IsNotFound(err) {
		return nil
	}
	return err
}

// Destroy removes the sandbox in the order that keeps it shut and its
// address clean: the workload is killed first; then the destroy's
// runtime.AddressObserver (the egress gateway detach) is told; then the
// address's rules are cleared, while the netns slot is still held (a rule
// cleared after the slot is free could be the next owner's); and the slot
// goes back to the pool last. It used to clear the rules and free the slot
// first and kill the task last, so a destroyed sandbox briefly ran without
// its rules and its address could be handed on while the gateway still held
// state for it. A failed container removal still lets the address go (the
// netns teardown cuts the workload's network) and is returned.
func (d *Driver) Destroy(ctx context.Context, sandbox *models.Sandbox) error {
	if sandbox == nil {
		return nil
	}
	destroyErr := d.destroyContainer(ctx, sandbox)
	// Its toolboxd's port list goes with it (allowed_ports.go).
	d.allowed.Forget(sandbox.ContainerIP)
	// The address goes back whatever the removal's outcome (giveBack): a
	// sandbox's own lists are cleared, or, for a failed warm claim's
	// leftover (claim_leftovers.go), removed by a retried create (service
	// create_leftover.go), the whole address, since no row ever held its
	// lists. A leftover's removal that names no address is told the one
	// the id holds, for the observer below; the clear itself always takes
	// the slot's own address. Only a removal that worked, with no
	// container of the id left, ends the refusal. One atomic load for
	// every other destroy.
	ip := sandbox.ContainerIP
	leftover := d.claimLeftovers.holds(sandbox.ID)
	if leftover && strings.TrimSpace(ip) == "" {
		ip = d.claimLeftoverAddress(ctx, sandbox.ID)
	}
	sbruntime.NotifyReleasingAddress(ctx, ip)
	clear := func(addr string) {
		_ = d.ClearNetworkRules(addr)
		_ = d.ClearEgressPolicy(addr, sandbox.NetworkAllowOut, sandbox.NetworkDenyOut)
	}
	if leftover {
		clear = d.wholeAddress
	}
	_, _ = d.giveBack(ctx, giveBackReq{owner: sandbox.ID, known: ip, notInPool: !leftover, clear: clear})
	if leftover && destroyErr == nil {
		d.forgetClaimLeftoverIfGone(ctx, sandbox.ID)
	}
	dockerpkg.RemoveReadySocketsForSandbox(d.cfg.ReadyDir, sandbox.ID)
	// A warm-adopted sandbox's container keeps its park id, and so do its
	// host files, task log and park socket; a cold one's container id is
	// the sandbox id. Both keys are cleared: the sandbox id also covers
	// host files an older build renamed to it on adopt. In split mode the
	// helper removes what it made, by the same keys.
	d.removeContainerFiles(sandbox.ID)
	d.releaseHelperFiles(ctx, sandbox.ID)
	// And, in split mode, a gVisor sandbox's move checkpoints, which are
	// the helper's too (split_moves.go).
	if d.helper != nil && sandbox.Runtime == models.RuntimeGvisor {
		d.splitDropMove(ctx, sandbox.ID, rootdpb.MoveSide_MOVE_SIDE_OUT, rootdpb.MoveSide_MOVE_SIDE_IN)
	}
	if ref := strings.TrimSpace(sandbox.ContainerID); ref != "" && ref != sandbox.ID {
		d.removeContainerFiles(ref)
		d.releaseHelperFiles(ctx, ref)
	}
	return destroyErr
}

// destroyContainer kills the sandbox's task and deletes its container with
// its snapshot. A container containerd doesn't have is gone, but the snapshot
// named after it can still be there (removeOrphanSnapshot), so that goes too.
func (d *Driver) destroyContainer(ctx context.Context, sandbox *models.Sandbox) error {
	client, err := d.ensureClient()
	if err != nil {
		return err
	}
	ref := strings.TrimSpace(sandbox.ContainerID)
	if ref == "" {
		ref = sandbox.ID
	}
	container, err := client.LoadContainer(ctx, ref)
	if err != nil {
		if errdefs.IsNotFound(err) {
			return removeSnapshot(ctx, client, ref)
		}
		return err
	}
	if labels, lerr := container.Labels(ctx); lerr == nil {
		d.releaseImageLease(ctx, client, labels)
	}
	if task, taskErr := container.Task(ctx, nil); taskErr == nil {
		_ = task.Kill(ctx, syscall.SIGKILL)
		_, _ = task.Delete(ctx, cntr.WithProcessKill)
	}
	return container.Delete(ctx, cntr.WithSnapshotCleanup)
}

// removeOrphanSnapshot removes the snapshot named id when containerd says no
// container holds id.
//
// NewContainer prepares a container's snapshot (cntr.WithNewSnapshot, keyed by
// the container's own id, here the sandbox ID) before it writes the
// container. A NewContainer that fails in between leaves the snapshot with no
// container, most often a create whose client hung up (an SDK timeout): its
// context is cancelled, the container write fails, and so does the delete of
// NewContainer's own lease, which keeps the snapshot pinned for a day. The
// next create of the ID, an Idempotency-Key retry, fails its prepare with
// AlreadyExists, and the service answered 409 "sandbox already exists"
// (UC-450 live, 2026-11-08).
//
// A snapshot whose container exists is that container's rootfs, and
// containerd's Remove does not check for one, so the container is looked up
// first and a lookup that fails leaves the snapshot. Nothing else can hold a
// snapshot under a sandbox ID with no container: the service runs one create
// of an ID at a time (its create lease), and every other snapshot this driver
// makes is named after a warm-pool slot.
func (d *Driver) removeOrphanSnapshot(ctx context.Context, client *Client, id string) error {
	if _, err := client.LoadContainer(ctx, id); !errdefs.IsNotFound(err) {
		return err
	}
	return removeSnapshot(ctx, client, id)
}

// removeSnapshot removes the snapshot named key from the default snapshotter;
// one that is not there is already gone.
func removeSnapshot(ctx context.Context, client *Client, key string) error {
	s := snapshotsFn(client)
	if s == nil {
		return nil
	}
	if err := s.Remove(client.withNS(ctx), key); err != nil && !errdefs.IsNotFound(err) {
		return fmt.Errorf("remove snapshot %q: %w", key, err)
	}
	return nil
}

// snapshotRemover is the containerd snapshotter surface the orphan-snapshot
// cleanup needs. Tests inject a fake so the path is covered offline.
type snapshotRemover interface {
	Remove(ctx context.Context, key string) error
}

// snapshotsFn resolves the default snapshotter, the one cntr.WithNewSnapshot
// prepares every sandbox's snapshot on (Create names none). Production uses
// client.Raw(); tests override.
var snapshotsFn = func(client *Client) snapshotRemover {
	if client == nil || client.Raw() == nil {
		return nil
	}
	if s := client.Raw().SnapshotService(""); s != nil {
		return s
	}
	return nil
}

// Inspect reports what containerd knows about one container. An error
// wrapping sbruntime.ErrInstanceNotFound means containerd answered NotFound
// for the container; reconcile deletes the sandbox's row on that and only
// that. Any other error means containerd could not answer, and says nothing
// about the sandbox.
//
// A container that exists always yields a state. Stopped when it has no task
// or its task has exited — a task that died and is still there (runsc crashed
// under a fork bomb: exit status unavailable) is a stopped sandbox, not a
// missing one. Started when its task runs, with the address sandboxAddress
// finds: the netns probe, else the address recorded at create. A running
// gVisor sandbox always needs the record (its probe can't succeed), and one
// created before the record existed, or whose netns is gone, has neither:
// it is still Started, with ContainerIP empty. An unreadable address used to
// fail Inspect, ListManaged then skipped the container, and reconcile deleted
// the live sandbox's row and cluster placement. Callers that need the
// address check for an empty one: Create and Start keep requiring it
// (runtimeStateAfterStart), the start event and runningAt treat empty as
// "no change", and reconcile keeps the row's address.
func (d *Driver) Inspect(ctx context.Context, containerRef string) (*models.SandboxRuntimeState, error) {
	client, err := d.ensureClient()
	if err != nil {
		return nil, err
	}
	// By id, then by sandbox-id label: a warm-adopted sandbox keeps its park
	// container's id, so a sandbox id alone misses it. Gone means neither.
	container, err := d.loadContainerForRef(ctx, client, containerRef)
	if err != nil {
		if errdefs.IsNotFound(err) {
			return nil, fmt.Errorf("load container %q: %w: %w", containerRef, sbruntime.ErrInstanceNotFound, err)
		}
		return nil, fmt.Errorf("load container %q: %w", containerRef, err)
	}
	sandboxID := d.sandboxIDFromContainer(ctx, container)
	stopped := &models.SandboxRuntimeState{
		SandboxID:   sandboxID,
		ContainerID: container.ID(),
		Status:      models.SandboxStatusStopped,
	}
	task, err := container.Task(ctx, nil)
	if err != nil {
		if errdefs.IsNotFound(err) {
			return stopped, nil
		}
		return nil, fmt.Errorf("load task of %q: %w", containerRef, err)
	}
	status, err := task.Status(ctx)
	if err != nil {
		if errdefs.IsNotFound(err) {
			return stopped, nil
		}
		return nil, fmt.Errorf("task status of %q: %w", containerRef, err)
	}
	switch status.Status {
	case cntr.Running, cntr.Paused, cntr.Pausing:
		// Paused is a snapshot commit in progress: the sandbox still owns
		// its address and must not be reported stopped.
	case cntr.Stopped, cntr.Created:
		// Created is a task that never started (an interrupted create or
		// start); Start deletes and recreates it, as it does a stopped one.
		return stopped, nil
	default:
		return nil, fmt.Errorf("task of %q is in state %q", containerRef, status.Status)
	}
	state := &models.SandboxRuntimeState{
		SandboxID:   sandboxID,
		ContainerID: container.ID(),
		Status:      models.SandboxStatusStarted,
	}
	ip, err := d.sandboxAddress(ctx, container, task, "")
	if err != nil {
		inspectIPUnavailableTotal.Add(1)
		if d.logger != nil {
			d.logger.Warn("containerd inspect: running task's address unreadable; reporting it started without one",
				"sandbox_id", sandboxID, "container_id", container.ID(), "error", err)
		}
		return state, nil
	}
	state.ContainerIP = ip
	return state, nil
}

// sandboxAddress resolves a running task's IPv4. The netns probe answers for
// runc. It cannot answer for a running gVisor sandbox: runsc takes eth0's
// address out of the pinned netns when the sentry starts, and the task's pid
// sits in the host netns, which the probe refuses to report. So when the
// probe fails, the address the netns slot was given stands in: hint (the
// create path's prepaid address), then the container's containerIPLabelKey
// label. The slot keeps that address for the sandbox's life. The label is
// read only after a failed probe, so a runc sandbox pays nothing extra.
func (d *Driver) sandboxAddress(ctx context.Context, container cntr.Container, task cntr.Task, hint string) (string, error) {
	if h := strings.TrimSpace(hint); h != "" && d.helper != nil {
		// Privilege mode split: the hint is the address the root helper
		// gave the slot (RealizeNetns's answer, or the pool's record of
		// it, which the boot reconcile checks against the kernel through
		// the helper), and the task joined that slot's namespace. Reading
		// it back would be one more helper call on every create for an
		// answer the helper has just given.
		return h, nil
	}
	ip, err := d.taskAddress(ctx, task)
	if err == nil {
		return ip, nil
	}
	if h := strings.TrimSpace(hint); h != "" {
		return h, nil
	}
	if container != nil {
		if labels, lerr := container.Labels(ctx); lerr == nil {
			if recorded := strings.TrimSpace(labels[containerIPLabelKey]); recorded != "" {
				return recorded, nil
			}
		}
	}
	return "", err
}

func (d *Driver) sandboxIDFromContainer(ctx context.Context, container cntr.Container) string {
	if container == nil {
		return ""
	}
	id := container.ID()
	labels, err := container.Labels(ctx)
	if err == nil {
		if sid := strings.TrimSpace(labels[sandboxIDLabelKey]); sid != "" {
			return sid
		}
	}
	return id
}

func (d *Driver) ListManaged(ctx context.Context) (map[string]*models.SandboxRuntimeState, error) {
	client, err := d.ensureClient()
	if err != nil {
		return nil, err
	}
	containers, err := client.ListContainers(ctx, "labels."+managedLabelKey)
	if err != nil {
		return nil, err
	}
	out := make(map[string]*models.SandboxRuntimeState, len(containers))
	for _, container := range containers {
		labels, lerr := container.Labels(ctx)
		if lerr != nil || IsParkedContainerLabels(labels) {
			continue
		}
		id := container.ID()
		state, err := d.Inspect(ctx, id)
		if err != nil {
			continue
		}
		if state.SandboxID == "" || IsParkedSandboxID(state.SandboxID) {
			continue
		}
		if state.Status == models.SandboxStatusStarted {
			// The boot reconcile lists every sandbox, so after a restart
			// this is where a running task gets a reader again.
			d.ensureTaskDrain(ctx, container)
		}
		out[state.SandboxID] = state
	}
	return out, nil
}

func (d *Driver) Resize(ctx context.Context, containerRef string, req models.ResizeSandboxRequest) error {
	if d.cfg.ResourceLimitsOff {
		return nil
	}
	client, err := d.ensureClient()
	if err != nil {
		return err
	}
	container, err := client.LoadContainer(ctx, containerRef)
	if err != nil {
		return fmt.Errorf("load container: %w", err)
	}
	// The disk limit is on the snapshot, not the task, so it changes
	// whether the sandbox runs or not.
	if d.cfg.DiskQuota && req.DiskGB > 0 {
		info, err := container.Info(client.withNS(ctx))
		if err != nil {
			return fmt.Errorf("resize disk: %w", err)
		}
		if d.helper != nil {
			if err := d.splitResizeDisk(ctx, container, info.SnapshotKey, req.DiskGB); err != nil {
				return err
			}
		} else if err := d.limitWritableLayer(ctx, client, info.SnapshotKey, req.DiskGB); err != nil {
			return err
		}
	}
	task, err := container.Task(ctx, nil)
	if err != nil {
		// Stopped sandbox: the store holds the new size and it takes effect via
		// the spec on next start; there is no live cgroup to update.
		if errdefs.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("resize task: %w", err)
	}
	res := &specs.LinuxResources{}
	if req.MemoryMB > 0 {
		limit := int64(req.MemoryMB) * 1024 * 1024
		res.Memory = &specs.LinuxMemory{Limit: &limit}
	}
	if req.CPU > 0 {
		// Fractional CPU is a CFS quota/period (mirrors resourceSpecOpts + dockerd
		// --cpus), not a cpuset.
		const cpuPeriod uint64 = 100000
		quota := int64(req.CPU * float64(cpuPeriod))
		if quota < 1000 {
			quota = 1000
		}
		period := cpuPeriod
		res.CPU = &specs.LinuxCPU{Quota: &quota, Period: &period}
	}
	if res.Memory == nil && res.CPU == nil {
		return nil
	}
	// DiskGB was handled above, on the snapshot.
	return task.Update(ctx, cntr.WithResources(res))
}

func (d *Driver) RemoveImage(ctx context.Context, imageRef string) error {
	client, err := d.ensureClient()
	if err != nil {
		return err
	}
	imageRef = strings.TrimSpace(imageRef)
	if imageRef == "" {
		return nil
	}
	return removeImageFn(ctx, client, imageRef)
}

// ImageExists reports whether imageRef resolves to a local image in the
// containerd store WITHOUT pulling. Used by the build handlers' cache
// short-circuit (a freshly built tag) and mirrors ensureImage's local-ref
// resolution (exact ref first, then :latest for a tagless local ref) so a
// tag committed as "name:latest" is recognised when referenced as "name".
func (d *Driver) ImageExists(ctx context.Context, imageRef string) (bool, error) {
	client, err := d.ensureClient()
	if err != nil {
		return false, err
	}
	imageRef = strings.TrimSpace(imageRef)
	if imageRef == "" {
		return false, nil
	}
	if _, err := client.GetImage(ctx, imageRef); err == nil {
		return true, nil
	}
	if !refHasTag(imageRef) {
		if _, err := client.GetImage(ctx, imageRef+":latest"); err == nil {
			return true, nil
		}
	}
	return false, nil
}

// removeImageFn deletes an image from the containerd image store. Tests stub it.
var removeImageFn = func(ctx context.Context, client *Client, imageRef string) error {
	raw := client.Raw()
	if raw == nil {
		return errors.New("containerd RemoveImage requires live containerd")
	}
	ctx = client.withNS(ctx)
	if err := raw.ImageService().Delete(ctx, imageRef); err != nil && !errdefs.IsNotFound(err) {
		return err
	}
	return nil
}

func buildEnv(req models.CreateSandboxRequest, sandboxID, toolboxToken string, toolboxPort int) []string {
	envValues := []string{
		fmt.Sprintf("SB_TOOLBOX_PORT=%d", toolboxPort),
		"SB_TOOLBOX_TOKEN=" + toolboxToken,
		"SB_SANDBOX_ID=" + sandboxID,
		// A snapshot taken of a Docker warm-pool container carries its parked
		// flag in the image config; without this a sandbox created from it
		// boots parked and never serves.
		"SB_POOL_PARKED=",
	}
	for key, value := range req.Env {
		if key == gvisorpids.EnvVar {
			// The driver sets the gVisor task cap; a create's env must not
			// shadow it (toolboxd reads the first value of a key).
			continue
		}
		envValues = append(envValues, key+"="+value)
	}
	sort.Strings(envValues)
	return envValues
}

func buildMounts(cfg Config, hostFiles *sandboxHostFiles, hostMounts []mounts.ContainerBind) []specs.Mount {
	mountsOut := []specs.Mount{
		{Type: "bind", Source: cfg.ToolboxBinaryPath, Destination: cfg.ToolboxMountPath, Options: []string{"rbind", "ro"}},
		{Type: "bind", Source: hostFiles.ResolvConf, Destination: "/etc/resolv.conf", Options: []string{"rbind", "ro"}},
		{Type: "bind", Source: hostFiles.Hosts, Destination: "/etc/hosts", Options: []string{"rbind", "ro"}},
		{Type: "bind", Source: hostFiles.Hostname, Destination: "/etc/hostname", Options: []string{"rbind", "ro"}},
	}
	for _, m := range hostMounts {
		if m.Tmpfs {
			mountsOut = append(mountsOut, specs.Mount{Type: "tmpfs", Source: "tmpfs", Destination: m.ContainerPath, Options: m.TmpfsOptions()})
			continue
		}
		opt := []string{"rbind"}
		if m.ReadOnly {
			opt = append(opt, "ro")
		}
		mountsOut = append(mountsOut, specs.Mount{
			Type:        "bind",
			Source:      m.HostPath,
			Destination: m.ContainerPath,
			Options:     opt,
		})
	}
	return mountsOut
}

func (d *Driver) ensureImage(ctx context.Context, client *Client, ref string, auth *models.RegistryAuth) (cntr.Image, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, errors.New("image reference is required")
	}
	// Local images (committed snapshots, custom-named builds) are stored under
	// the EXACT ref given — look that up FIRST. Normalizing a bare local name
	// like "myapp-snap:latest" to docker.io/library/myapp-snap:latest would miss
	// the local image and try to pull it from Docker Hub (the UC-21
	// create-from-snapshot failure).
	if image, err := client.GetImage(ctx, ref); err == nil {
		return image, nil
	}
	// A tagless local ref (e.g. a committed snapshot "myapp-snap", stored by the
	// driver as "myapp-snap:latest") needs an exact tag for containerd's
	// GetImage. Try :latest locally before the registry-normalized pull, or a
	// snapshot referenced without a tag is mistaken for a Docker Hub image.
	if !refHasTag(ref) {
		if image, err := client.GetImage(ctx, ref+":latest"); err == nil {
			return image, nil
		}
	}
	// Normalize for the registry pull path, exactly as `ctr` does: containerd's
	// resolver cannot parse a bare "alpine:3.20" — it reads it as host "alpine"
	// with an invalid port ":3.20" ("dummy://alpine:3.20"). ParseDockerRef →
	// docker.io/library/alpine:3.20.
	if named, nerr := refdocker.ParseDockerRef(ref); nerr == nil {
		ref = named.String()
	}
	if image, err := client.GetImage(ctx, ref); err == nil {
		return image, nil
	}
	// From here on this is a registry pull request, reported under the same
	// aerolvm_image_pull_* names as the dockerd engine's (pkg/docker): the
	// image-pull alerts and the image-pull-storm runbook read nothing else.
	finishMetric := dockerpkg.BeginImagePullMetric()
	image, err := d.pullImage(ctx, client, ref, auth)
	finishMetric(err)
	// A registry failure that passes is a 503 with Retry-After for the
	// caller, not the catch-all 400. Retry-After is the backoff this
	// failure started, which may be far below the limit.
	if err != nil {
		err = dockerpkg.TransientPullError(err, d.pullRetryAfter(ref, time.Now()))
	}
	return image, err
}

// pullImage is ensureImage's registry half: the image is not in the local
// store under ref.
func (d *Driver) pullImage(ctx context.Context, client *Client, ref string, auth *models.RegistryAuth) (cntr.Image, error) {
	// Recent-failure backoff: don't hammer a registry that just rejected us on
	// a burst of cold creates for the same missing/erroring ref.
	if fail, ok := d.pullFailureOf(ref, time.Now()); ok {
		dockerpkg.RecordImagePullBackoffReject()
		// Typed, with whether its cause passes: a backoff of a missing
		// tag stays the 400 the tag itself was (docker.TransientPullError).
		return nil, &dockerpkg.PullBackoffError{Image: ref, Until: fail.until, Cause: fail.cause, Transient: fail.transient}
	}
	// Single-flight: N concurrent cold creates of the same missing image
	// collapse to one registry pull. Concurrency across distinct refs is
	// capped by the pull semaphore. Only the flight's leader runs the func,
	// so a caller that never ran it was answered by another's pull.
	led := false
	res, err, _ := d.pullGroup.Do(ref, func() (any, error) {
		led = true
		if d.pullSem != nil {
			select {
			case d.pullSem <- struct{}{}:
			default:
				// Every slot is busy: this pull waits in the queue the
				// SandboxdImagePullQueueBacklog alert watches.
				doneQueued := dockerpkg.BeginImagePullQueued()
				select {
				case d.pullSem <- struct{}{}:
					doneQueued()
				case <-ctx.Done():
					doneQueued()
					return nil, ctx.Err()
				}
			}
			doneInflight := dockerpkg.BeginImagePullInflight()
			defer func() {
				<-d.pullSem
				doneInflight()
			}()
		}
		// Re-check inside the flight: a sibling create may have unpacked it.
		if image, getErr := client.GetImage(ctx, ref); getErr == nil {
			return image, nil
		}
		// WithPullUnpack is mandatory: cntr.WithNewSnapshot expects the image
		// layers unpacked into the snapshotter, and a bare Pull does not unpack.
		opts := []cntr.RemoteOpt{cntr.WithPullUnpack}
		// Resolved inside the flight, after the local re-check, so a warm
		// image never reads the PAT file and N concurrent cold creates of
		// one cross-node snapshot read it once.
		pullAuth, patErr := d.pullAuthFor(ref, auth)
		if a := pullAuth; a != nil && a.Username != "" {
			opts = append(opts, cntr.WithResolver(docker.NewResolver(docker.ResolverOptions{
				Authorizer: docker.NewDockerAuthorizer(docker.WithAuthCreds(scopedRegistryCreds(registryHost(ref), a))),
			})))
		}
		image, pullErr := client.PullImage(ctx, ref, opts...)
		if pullErr != nil && patErr != nil {
			// The anonymous fallback against a `cluster/` ref fails with an
			// opaque "failed to fetch anonymous token: 401"; name the real
			// cause (the unreadable PAT file) in the error the create returns.
			return nil, fmt.Errorf("%w (AOCR cluster pull auth unavailable, pulled anonymously: %w)", pullErr, patErr)
		}
		return image, pullErr
	})
	if !led {
		dockerpkg.RecordImagePullDedupWaiter()
	}
	if err != nil {
		// Only the registry's failure starts the backoff, once per flight
		// (by its leader, whose ctx the pull ran on). A caller that left,
		// cancelled or out of its own deadline, says nothing about the
		// registry; the backoff would refuse every create of a healthy
		// image after it, as a 400 since a cancel is not transient. The
		// ctx tells, the error cannot: the registry's response-header
		// timeout is a context.DeadlineExceeded too, and that one is the
		// registry's (dockerd skips both, its errors arrive as text).
		if led && ctx.Err() == nil {
			d.recordPullFailure(ref, err, time.Now())
		}
		return nil, err
	}
	if led {
		// A pull that worked ends the streak (dockerpkg.NextPullStreak).
		d.clearPullFailure(ref)
	}
	return res.(cntr.Image), nil
}

// pullFailure is why a ref is in its backoff and until when. The cause is
// short text, capped (docker.FlattenPullCause): it is kept for the whole
// backoff, and the registry's error can carry up to 64 KB of response body.
// transient is docker.TransientPullFailure of the failure, decided when it
// failed: the backoff's refusals are a 503 only if it is. streak counts
// the failures in a row it ends (docker.NextPullStreak): the entry outlives
// its backoff so the next failure can read it.
type pullFailure struct {
	until     time.Time
	cause     string
	transient bool
	streak    int
}

// pullFailureOf is ref's backoff, if it still runs at now.
func (d *Driver) pullFailureOf(ref string, now time.Time) (pullFailure, bool) {
	if d.cfg.PullFailureBackoff <= 0 {
		return pullFailure{}, false
	}
	d.pullFailMu.Lock()
	defer d.pullFailMu.Unlock()
	fail, ok := d.pullFails[ref]
	if !ok {
		return pullFailure{}, false
	}
	if now.Before(fail.until) {
		return fail, true
	}
	// Run out, but kept for its streak until it is forgotten.
	if dockerpkg.PullFailureForgotten(fail.until, now, d.cfg.PullFailureBackoff) {
		delete(d.pullFails, ref)
	}
	return pullFailure{}, false
}

// pullRetryAfter is the Retry-After of a pull of ref that just failed:
// what is left of the backoff it started, else the limit.
func (d *Driver) pullRetryAfter(ref string, now time.Time) time.Duration {
	d.pullFailMu.Lock()
	defer d.pullFailMu.Unlock()
	if fail, ok := d.pullFails[ref]; ok && now.Before(fail.until) {
		return fail.until.Sub(now)
	}
	return d.cfg.PullFailureBackoff
}

// recordPullFailure starts ref's backoff: short for the first failure of
// the transport, longer for each one in a row after it, and the whole limit
// for a rate limit or a failure that will not pass (docker.PullBackoff). It
// drops every entry that no longer counts toward a streak: failures are
// rare enough for the walk, and a ref that failed once and is never asked
// for again would otherwise stay.
func (d *Driver) recordPullFailure(ref string, err error, now time.Time) {
	limit := d.cfg.PullFailureBackoff
	if limit <= 0 {
		return
	}
	transient := dockerpkg.TransientPullFailure(err)
	d.pullFailMu.Lock()
	defer d.pullFailMu.Unlock()
	if d.pullFails == nil {
		d.pullFails = make(map[string]pullFailure)
	}
	prev, ok := d.pullFails[ref]
	streak := dockerpkg.NextPullStreak(prev.streak, prev.until, ok, now, limit)
	for k, f := range d.pullFails {
		if dockerpkg.PullFailureForgotten(f.until, now, limit) {
			delete(d.pullFails, k)
		}
	}
	d.pullFails[ref] = pullFailure{until: now.Add(dockerpkg.PullBackoff(limit, streak, dockerpkg.PullBackoffStartsShort(err))),
		cause: dockerpkg.FlattenPullCause(err), transient: transient, streak: streak}
}

// clearPullFailure drops ref's entry after a pull that worked.
func (d *Driver) clearPullFailure(ref string) {
	d.pullFailMu.Lock()
	defer d.pullFailMu.Unlock()
	delete(d.pullFails, ref)
}

// refHasTag reports whether the ref's final path component carries a :tag or
// @digest (a host:port prefix does not count as a tag).
func refHasTag(ref string) bool {
	last := ref
	if i := strings.LastIndex(ref, "/"); i >= 0 {
		last = ref[i+1:]
	}
	return strings.ContainsAny(last, ":@")
}

// registryHost extracts the registry hostname from an image ref, as
// written; "" for a Docker Hub short ref (no host component). It reads the
// host the way the cluster pull credential does (dockerpkg.ParseRegistryRepo,
// distribution/reference's rule), so a ref the credential is presented for
// always has the host the credential is scoped to here.
func registryHost(ref string) string {
	repo, ok := dockerpkg.ParseRegistryRepo(ref)
	if !ok {
		return ""
	}
	return repo.Host
}

// scopedRegistryCreds is a pull's or push's credential callback: a's
// credential for refHost alone. Returning it for every host would send it
// to foreign-layer or redirect hosts the manifest resolution touches, so a
// ref that names no host (one the resolver could not have parsed either)
// gets none at all. Hosts compare without case, as DNS names do.
func scopedRegistryCreds(refHost string, a *models.RegistryAuth) func(host string) (string, string, error) {
	return func(host string) (string, string, error) {
		if refHost == "" || !(strings.EqualFold(host, refHost) || isDockerHubHost(refHost) && isDockerHubHost(host)) {
			return "", "", nil
		}
		return a.Username, a.Password, nil
	}
}

// isDockerHubHost reports a name of Docker Hub's registry. A Docker Hub ref
// names docker.io (or index.docker.io), but containerd's resolver sends the
// pull to registry-1.docker.io (docker.DefaultHost) and asks the callback
// about that host, so an exact match would never send a Docker Hub login.
// auth.docker.io is left out: the authorizer asks about the registry host,
// never the token realm.
func isDockerHubHost(h string) bool {
	return strings.EqualFold(h, "docker.io") || strings.EqualFold(h, "index.docker.io") || strings.EqualFold(h, "registry-1.docker.io")
}

func (d *Driver) ensureToolboxBinary() error {
	if strings.TrimSpace(d.cfg.ToolboxBinaryPath) == "" {
		return errors.New("SB_TOOLBOX_BINARY_PATH is required")
	}
	if _, err := os.Stat(d.cfg.ToolboxBinaryPath); err != nil {
		return fmt.Errorf("toolbox binary: %w", err)
	}
	return nil
}

// setupReadySocket mints the per-create readiness listener and appends its env
// vars and the guest bind mount to the caller's slices. Both are applied to
// the OCI spec by the caller AFTER this returns, so nothing is lost to slice
// capture.
func (d *Driver) setupReadySocket(env *[]string, mountSpecs *[]specs.Mount, sandboxID, toolboxToken string) (*dockerpkg.ReadyListener, error) {
	if err := dockerpkg.EnsureReadyDir(d.cfg.ReadyDir); err != nil {
		return nil, err
	}
	nonce, err := dockerpkg.MintReadyNonce()
	if err != nil {
		return nil, err
	}
	readyListener, err := dockerpkg.NewReadyListener(d.cfg.ReadyDir, sandboxID, toolboxToken, nonce)
	if err != nil {
		return nil, err
	}
	*env = append(*env, readyListener.EnvVars()...)
	*mountSpecs = append(*mountSpecs, specs.Mount{
		Type: "bind", Source: readyListener.HostSocketPath(), Destination: dockerpkg.GuestReadySocketPath, Options: []string{"rbind"},
	})
	return readyListener, nil
}

// recreateResumeReadySocket recreates the create-time ready socket that a
// stored spec bind-mounts, so a resumed task's runc mount does not fail on the
// unlinked socket. The socket path encodes <sandboxID>.<nonce>; the token comes
// from the spec env. Returns nil (caller proceeds without it) when the spec has
// no ready mount or the token/nonce can't be recovered.
func (d *Driver) recreateResumeReadySocket(spec *specs.Spec) *dockerpkg.ReadyListener {
	if spec == nil || spec.Process == nil {
		return nil
	}
	var source string
	for _, m := range spec.Mounts {
		if m.Destination == dockerpkg.GuestReadySocketPath {
			source = m.Source
			break
		}
	}
	if source == "" {
		return nil
	}
	// source is <ReadyDir>/<sandboxID>.<nonce>.sock
	name := strings.TrimSuffix(filepath.Base(source), ".sock")
	dot := strings.LastIndex(name, ".")
	if dot <= 0 {
		return nil
	}
	sandboxID, nonce := name[:dot], name[dot+1:]
	var token string
	for _, e := range spec.Process.Env {
		if v, ok := strings.CutPrefix(e, "SB_TOOLBOX_TOKEN="); ok {
			token = v
			break
		}
	}
	if token == "" || nonce == "" {
		return nil
	}
	rl, err := dockerpkg.NewReadyListener(d.cfg.ReadyDir, sandboxID, token, nonce)
	if err != nil {
		return nil
	}
	return rl
}

// createUndoTimeout bounds the undo of a failed create, as the service bounds
// its own create rollback, so a containerd that stops answering cannot hold
// the create, and the service's create lease of the ID around it, forever.
const createUndoTimeout = 30 * time.Second

// undoContext is the context a failed create undoes itself on: ctx's values
// (the address observer the egress attach listens on) without its
// cancellation. The request that failed is often the reason it failed: a
// client that hangs up mid-create (an SDK timeout, a closed proxy connection)
// cancels ctx, and the create stops at its next containerd call. An undo on
// that same ctx failed every call at once and left the container, its
// snapshot, its task, the netns slot and the image lease under the sandbox
// ID, so the client's retry of its Idempotency-Key, which derives the same
// ID, met the container as AlreadyExists and was answered 409 "sandbox
// already exists" (UC-450). The docker driver removes a failed create's
// workload the same way (removeWorkload).
func undoContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), createUndoTimeout)
}

func (d *Driver) lifoTeardown(ctx context.Context, client *Client, container cntr.Container, task cntr.Task, logPath string, hostFiles *sandboxHostFiles) {
	if task != nil {
		_ = task.Kill(ctx, syscall.SIGKILL)
		_, _ = task.Delete(ctx, cntr.WithProcessKill)
	}
	if container != nil {
		_ = container.Delete(ctx, cntr.WithSnapshotCleanup)
	}
	if logPath != "" {
		_ = os.Remove(logPath)
	}
	if hostFiles != nil {
		_ = os.RemoveAll(hostFiles.Dir)
	}
}

func (d *Driver) runtimeStateAfterStart(ctx context.Context, container cntr.Container, task cntr.Task, sandboxID, ipHint string) (*models.SandboxRuntimeState, error) {
	ip, err := d.sandboxAddress(ctx, container, task, ipHint)
	if err != nil {
		return nil, err
	}
	containerID := sandboxID
	if container != nil {
		containerID = container.ID()
	}
	return &models.SandboxRuntimeState{
		SandboxID:   sandboxID,
		ContainerID: containerID,
		ContainerIP: ip,
		Status:      models.SandboxStatusStarted,
	}, nil
}

// defaultCreateReadyWait waits for toolbox readiness on the create-time socket.
func defaultCreateReadyWait(ctx context.Context, rl *dockerpkg.ReadyListener) error {
	if rl == nil {
		return nil
	}
	return rl.Wait(ctx)
}

// createReadyWaitFn waits for toolbox readiness on the create-time socket.
// Tests stub it to avoid a live handshake (mirrors parkReadyWaitFn).
var createReadyWaitFn = defaultCreateReadyWait

func (d *Driver) waitToolboxHTTP(ctx context.Context, containerIP, toolboxToken string) error {
	_ = toolboxToken
	if containerIP == "" {
		return errors.New("container IP is not available for toolbox probe")
	}
	deadline := time.Now().Add(d.cfg.ToolboxWaitTimeout)
	interval := d.cfg.ReadinessPollInit
	if interval <= 0 {
		interval = 50 * time.Millisecond
	}
	maxInterval := d.cfg.ReadinessPollMax
	if maxInterval <= 0 {
		maxInterval = time.Second
	}
	for time.Now().Before(deadline) {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Health poll is implemented in pkg/docker; containerd reuses the same toolbox port contract.
		if err := pollToolboxHealthFn(ctx, containerIP, d.cfg.ToolboxPort); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
		if interval < maxInterval {
			interval *= 2
			if interval > maxInterval {
				interval = maxInterval
			}
		}
	}
	return fmt.Errorf("toolbox did not become ready within %s", d.cfg.ToolboxWaitTimeout)
}

func (d *Driver) taskLogPath(sandboxID string) (string, error) {
	dir := strings.TrimSpace(d.cfg.LogDir)
	if dir == "" {
		return "", errors.New("containerd log dir is not configured")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return filepath.Join(dir, sandboxID+".log"), nil
}

func (d *Driver) removeTaskLog(sandboxID string) error {
	path, err := d.taskLogPath(sandboxID)
	if err != nil {
		return nil
	}
	return os.Remove(path)
}

func (d *Driver) removeHostFiles(sandboxID string) error {
	return os.RemoveAll(hostFilesDir(d.cfg.RunDir, sandboxID))
}

// removeContainerFiles removes the files a container's spec and task keep on
// the host under its id: host files, task log, and (for a pool container)
// its park socket. A key that isn't a valid id builds no path, so a
// malformed store row can't point the RemoveAll anywhere else.
func (d *Driver) removeContainerFiles(key string) {
	key = strings.TrimSpace(key)
	if validateSandboxID(key) != nil {
		return
	}
	_ = d.removeHostFiles(key)
	_ = d.removeTaskLog(key)
	d.removeMoveFiles(key)
	if IsParkedSandboxID(key) && strings.TrimSpace(d.cfg.ReadyDir) != "" {
		dockerpkg.RemoveParkSocket(filepath.Join(d.cfg.ReadyDir, key+".sock"))
	}
}

func resourceSpecOpts(req models.CreateSandboxRequest, pidsLimit int64) []oci.SpecOpts {
	var out []oci.SpecOpts
	if pidsLimit > 0 {
		// A fork bomb stops here instead of exhausting the node.
		out = append(out, oci.WithPidsLimit(pidsLimit))
	}
	if req.MemoryMB > 0 {
		out = append(out, oci.WithMemoryLimit(uint64(req.MemoryMB)*1024*1024))
	}
	if req.CPU > 0 {
		// Fractional CPU is a CFS quota/period, NOT a cpuset. oci.WithCPUs sets
		// Linux.Resources.CPU.Cpus (cpuset pinning), so "0.500" would be an
		// invalid cpuset and runc would reject it. Mirror dockerd's --cpus:
		// quota = cpus * period, period = 100ms.
		const cpuPeriod uint64 = 100000
		quota := int64(req.CPU * float64(cpuPeriod))
		if quota < 1000 {
			quota = 1000
		}
		out = append(out, oci.WithCPUCFS(quota, cpuPeriod))
	}
	return out
}

// WritableLayerBytes implements runtime.WritableLayerSizer: the size of the
// container's active snapshot (its writable layer) as the snapshotter
// reports it.
func (d *Driver) WritableLayerBytes(ctx context.Context, containerRef string) (int64, error) {
	if d.client == nil || d.client.Raw() == nil {
		return 0, errors.New("containerd: client not connected")
	}
	container, err := d.client.LoadContainer(ctx, containerRef)
	if err != nil {
		return 0, err
	}
	ctx = d.client.withNS(ctx)
	info, err := container.Info(ctx)
	if err != nil {
		return 0, err
	}
	if info.SnapshotKey == "" {
		return 0, nil
	}
	usage, err := d.client.Raw().SnapshotService(info.Snapshotter).Usage(ctx, info.SnapshotKey)
	if err != nil {
		return 0, err
	}
	return usage.Size, nil
}
