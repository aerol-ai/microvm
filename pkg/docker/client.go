package docker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/pool/dockerpool"
	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/internal/runtime/allowedports"
	"github.com/aerol-ai/microvm/internal/runtime/resolvconf"
	"github.com/aerol-ai/microvm/pkg/docker/netrules"
	"github.com/aerol-ai/microvm/pkg/gvisorpids"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
	"github.com/aerol-ai/microvm/pkg/secrets"

	"github.com/distribution/reference"
)

// managedLabelKey is the Docker label every sandbox container we create
// carries (value "true"). It is the ownership boundary between sandboxd-
// managed containers and any other Docker workloads sharing the same
// daemon: ListManaged filters on this label, and the Docker /events stream
// is subscribed with the same label filter (see pkg/docker/events.go), so
// reconcile and the event monitor are guaranteed never to see — let alone
// stop, destroy, or modify — a container we did not create. Do not relax
// either filter without first reasoning through the multi-tenant case;
// without the gate, a `docker run` started by an unrelated process on the
// host would be picked up as an "orphan" and force-removed.
const managedLabelKey = "aerolvm.managed"

// SandboxRuntime is the Docker-layer alias of the canonical
// models.SandboxRuntimeState type. The alias keeps every existing reference
// in pkg/docker compiling unchanged while letting non-Docker runtime
// implementations import only pkg/models.
type SandboxRuntime = models.SandboxRuntimeState

type Client struct {
	logger             *slog.Logger
	socketPath         string
	network            string
	toolboxBinaryPath  string
	toolboxMountPath   string
	toolboxPort        int
	toolboxLoopback    bool
	privileged         bool
	resourceLimitsOff  bool
	pidsLimit          int64
	defaultRuntime     string
	httpClient         *http.Client
	streamClient       *http.Client
	toolboxClient      *http.Client
	networkRules       *netrules.Manager
	waitTimeout        time.Duration
	toolboxWaitTimeout time.Duration
	toolboxPublishWait time.Duration // toolboxPublishWaitLimit
	readyEnabled       bool
	readyDir           string
	readinessPollInit  time.Duration
	readinessPollMax   time.Duration
	pullMu             sync.Mutex
	pulls              map[string]*imagePull
	pullSlots          chan struct{}
	pullBackoff        time.Duration
	pullFailures       map[string]imagePullFailure
	warmPool           *dockerpool.Pool
	netnsPool          *NetnsPool
	// coldCreates counts the creates on this node past the warm pool, so a
	// create can tell whether it runs alone (netnsPoolBusy).
	coldCreates atomic.Int64
	// pauseImage is the image of the pause container a restricted create
	// starts for itself when the pool has no slot for it
	// (netns_pause_on_demand.go).
	pauseImage string
	// dns is the DNS servers a container that owns a sandbox's network
	// namespace gets on a user-defined SB_DOCKER_NETWORK (sandbox_dns.go).
	dns        sandboxDNS
	parkDiskGB int
	imageIDs   *imageIDCache
	// Mirror configuration: zero value disables rewriting and the pull
	// path behaves exactly as it did before AOCR mirror support landed.
	// Set via ConfigureMirror after construction; main() is responsible
	// for loading the key ring once and handing it in.
	mirrorCfg    MirrorConfig
	wrapKeyRing  *secrets.UpstreamWrapKeyRing
	pullObserver PullObserver
	// aocrPullAuth is the node-local cluster PAT used to pull cluster-owned
	// artifacts (snapshots + Firecracker templates) from AOCR. nil disables it
	// (anonymous pulls). Set via ConfigureAOCRPullAuth after construction. See
	// aocr_pull_auth.go.
	aocrPullAuth *AOCRPullAuth
}

type imagePull struct {
	done chan struct{}
	err  error
}

type imagePullFailure struct {
	err       error
	retryAt   time.Time
	createdAt time.Time
	// transient is TransientPullFailure(err), decided when it failed: a
	// refusal in the backoff is a 503 only if this is.
	transient bool
	// streak counts the failures in a row this one ends (NextPullStreak):
	// the entry outlives its backoff so the next failure can read it.
	streak int
}

func New(logger *slog.Logger, cfg config.Config, rules *netrules.Manager) (*Client, error) {
	if cfg.ToolboxBinaryPath == "" {
		return nil, errors.New("SB_TOOLBOX_BINARY_PATH is required")
	}

	socketPath := "/var/run/docker.sock"
	if rawDockerHost := strings.TrimSpace(os.Getenv("DOCKER_HOST")); strings.HasPrefix(rawDockerHost, "unix://") {
		socketPath = strings.TrimPrefix(rawDockerHost, "unix://")
	}

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
		},
	}

	var pullSlots chan struct{}
	if cfg.ImagePullMaxConcurrent > 0 {
		pullSlots = make(chan struct{}, cfg.ImagePullMaxConcurrent)
	}
	return &Client{
		logger:             logger,
		socketPath:         socketPath,
		network:            cfg.DockerNetwork,
		toolboxBinaryPath:  cfg.ToolboxBinaryPath,
		toolboxMountPath:   cfg.ToolboxMountPath,
		toolboxPort:        cfg.ToolboxPort,
		toolboxLoopback:    cfg.DockerToolboxLoopback,
		privileged:         cfg.ContainerPrivileged,
		resourceLimitsOff:  cfg.ResourceLimitsOff,
		pidsLimit:          int64(cfg.SandboxPidsLimit),
		defaultRuntime:     cfg.Runtime,
		httpClient:         &http.Client{Timeout: cfg.HTTPClientTimeout, Transport: transport},
		streamClient:       &http.Client{Transport: transport},
		toolboxClient:      &http.Client{Timeout: cfg.HTTPClientTimeout},
		networkRules:       rules,
		waitTimeout:        cfg.DockerRuntimeWaitTimeout,
		toolboxWaitTimeout: cfg.ToolboxWaitTimeout,
		readyEnabled:       cfg.DockerReadySocketEffective(),
		readyDir:           cfg.DockerReadySocketDir(),
		readinessPollInit:  cfg.DockerReadinessPollInitial,
		readinessPollMax:   cfg.DockerReadinessPollMax,
		pulls:              make(map[string]*imagePull),
		pullSlots:          pullSlots,
		pullBackoff:        cfg.ImagePullFailureBackoff,
		pullFailures:       make(map[string]imagePullFailure),
		parkDiskGB:         models.DefaultDiskGB,
		imageIDs:           newImageIDCache(imageIDCacheTTL),
		dns:                newSandboxDNS(logger, cfg.DockerNetwork, dockerDaemonConfigPath, resolvconf.HostSources),
	}, nil
}

// ConfigureMirror installs the AOCR mirror policy onto an existing Client.
// Both arguments are optional: a zero MirrorConfig disables rewriting, and
// a nil key ring disables identity-token wrapping (the pull falls back to
// raw username/password in X-Registry-Auth). main() is expected to load the
// wrap key ring exactly once at startup and hand it in here.
func (c *Client) ConfigureMirror(cfg MirrorConfig, ring *secrets.UpstreamWrapKeyRing) {
	c.mirrorCfg = cfg
	c.wrapKeyRing = ring
}

// PullObserver is invoked exactly once per successful pull that BOTH went
// through a mirror rewrite AND used non-anonymous upstream credentials —
// the precondition for the F21 auto-import flow. The sandboxID is whatever
// the caller stashed on the context with WithSandboxID; empty IDs skip the
// observer call (no row to flag).
//
// Errors inside the observer are the caller's problem: pullImage does not
// surface them, so the observer must not panic and should handle its own
// retry/logging. The observer runs synchronously on the pull goroutine; keep
// it fast.
type PullObserver func(ctx context.Context, sandboxID string)

// SetPullObserver installs a single observer. Calling again replaces the
// previous one. Pass nil to disable. main() is expected to set this once at
// startup to wire the post-pull AutoImportPending flag.
func (c *Client) SetPullObserver(obs PullObserver) {
	c.pullObserver = obs
}

// sandboxIDCtxKey is the unexported type used to stash the sandbox ID on the
// pull context so pullImage can pass it to the PullObserver without us
// having to grow signatures across the (already wide) pull stack.
type sandboxIDCtxKey struct{}

// WithSandboxID returns a context derived from parent that carries the
// sandbox identifier the pull is being executed on behalf of. Used by the
// Create path so the PullObserver fired after a successful private mirror
// pull can flag the correct row. Empty IDs are ignored.
func WithSandboxID(parent context.Context, sandboxID string) context.Context {
	if strings.TrimSpace(sandboxID) == "" {
		return parent
	}
	return context.WithValue(parent, sandboxIDCtxKey{}, sandboxID)
}

// sandboxIDFromContext is the readback half of WithSandboxID. Returns "" if
// no ID was stashed — callers must treat empty as "no observer call".
func sandboxIDFromContext(ctx context.Context) string {
	v, _ := ctx.Value(sandboxIDCtxKey{}).(string)
	return v
}

// ClearNetworkRules releases any per-IP network rules previously attached to a
// sandbox. Used by the event-driven path when a container exits or is destroyed
// out-of-band, since Destroy() handles this for us during normal teardown.
// Clears both egress (NetworkBlockAll / quota egress) and ingress (quota
// ingress) rules — once the IP is gone there is nothing left to firewall on.
func (c *Client) ClearNetworkRules(containerIP string) error {
	if containerIP == "" {
		return nil
	}
	if err := c.networkRules.ClearBlockAllEgress(containerIP); err != nil {
		return err
	}
	return c.networkRules.ClearBlockAllIngress(containerIP)
}

// ApplyNetworkBlockAll installs the per-IP egress DROP rule. Idempotent —
// the underlying rule manager checks for an existing match before inserting.
// Called on Create (initial install), StartSandbox (after a Stop+Start cycle
// drops the rule on the stop event), and reconcile (to heal after host-side
// state loss).
func (c *Client) ApplyNetworkBlockAll(containerIP string) error {
	_, err := c.ApplyNetworkBlockAllReport(containerIP)
	return err
}

// ApplyNetworkBlockAllReport implements runtime.NetworkBlockReporter. inserted
// is true only when the rule was found missing — reconcile uses that to count
// isolation drift without paying an extra iptables probe per pass.
func (c *Client) ApplyNetworkBlockAllReport(containerIP string) (bool, error) {
	if containerIP == "" {
		return false, nil
	}
	return c.networkRules.BlockAllEgressReport(containerIP)
}

// ContainerPID returns the host PID of a running container's init process.
// The PID is the entry point into the container's network namespace —
// /proc/<pid>/net/dev is per-netns, so the netstats poller reads byte
// counters straight from there with no nsenter / veth-iflink dance. Returns
// 0 when the container is not running (Docker reports Pid:0 in that case).
func (c *Client) ContainerPID(ctx context.Context, containerRef string) (int, error) {
	inspect, err := c.inspectContainer(ctx, containerRef)
	if err != nil {
		return 0, err
	}
	if inspect.State == nil {
		return 0, nil
	}
	return inspect.State.Pid, nil
}

// ApplyNetworkBlockIngress installs the per-IP ingress DROP rule used by the
// network-quota enforcer when net_bytes_in_limit is crossed. Idempotent.
func (c *Client) ApplyNetworkBlockIngress(containerIP string) error {
	if containerIP == "" {
		return nil
	}
	return c.networkRules.BlockAllIngress(containerIP)
}

// ClearNetworkBlockIngress removes the per-IP ingress DROP rule. Service layer
// only calls this when the inbound limit is raised above current usage.
func (c *Client) ClearNetworkBlockIngress(containerIP string) error {
	if containerIP == "" {
		return nil
	}
	return c.networkRules.ClearBlockAllIngress(containerIP)
}

// ClearNetworkBlockEgress removes the per-IP egress DROP rule. Symmetric to
// ApplyNetworkBlockAll. The underlying rule is shared with NetworkBlockAll, so
// the service must consult sandbox.NetworkBlockAll before invoking this on a
// quota-clear path — otherwise it would silently undo the operator's egress
// block.
func (c *Client) ClearNetworkBlockEgress(containerIP string) error {
	if containerIP == "" {
		return nil
	}
	// The sandbox keeps its address: lift, don't forget (netrules
	// LiftBlockAllEgress; on the block sets, one element add).
	return c.networkRules.LiftBlockAllEgress(containerIP)
}

// hasCreateNetRules reports whether a create asks for host firewall rules.
func hasCreateNetRules(req models.CreateSandboxRequest) bool {
	return req.NetworkBlockAll || len(req.NetworkAllowOut) > 0 || len(req.NetworkDenyOut) > 0
}

// applyCreateNetRules installs a create's rules on ip before its workload
// starts: block-all (a hostname-filtered create arrives as one), or the
// CIDR lists. A failure is the node's, marked
// models.ErrHostFirewallUnavailable (a retryable 503).
func (c *Client) applyCreateNetRules(ip string, req models.CreateSandboxRequest) error {
	if req.NetworkBlockAll {
		if err := c.networkRules.BlockAllEgress(ip); err != nil {
			return fmt.Errorf("apply network block: %w", models.HostFirewallFailure(err))
		}
	}
	if len(req.NetworkAllowOut) > 0 || len(req.NetworkDenyOut) > 0 {
		if err := c.networkRules.ApplyEgressPolicy(ip, req.NetworkAllowOut, req.NetworkDenyOut); err != nil {
			return fmt.Errorf("apply egress policy: %w", models.HostFirewallFailure(err))
		}
	}
	return nil
}

// clearCreateNetRules removes what applyCreateNetRules may have installed
// on ip, a partial install included.
func (c *Client) clearCreateNetRules(ip string, req models.CreateSandboxRequest) {
	if !hasCreateNetRules(req) {
		return
	}
	_ = c.networkRules.ClearBlockAllEgress(ip)
	_ = c.networkRules.ClearBlockAllIngress(ip)
	if len(req.NetworkAllowOut) > 0 || len(req.NetworkDenyOut) > 0 {
		_ = c.networkRules.ClearEgressPolicy(ip, req.NetworkAllowOut, req.NetworkDenyOut)
	}
}

// ApplyEgressPolicy installs the selective-egress CIDR policy. Idempotent —
// called on Create (initial install), StartSandbox (after a Stop+Start cycle
// drops the rules on the stop event), and reconcile (to heal host-side state
// loss). A no-op when no policy is set or network rules are disabled.
func (c *Client) ApplyEgressPolicy(containerIP string, allowCIDRs, denyCIDRs []string) error {
	if containerIP == "" {
		return nil
	}
	return c.networkRules.ApplyEgressPolicy(containerIP, allowCIDRs, denyCIDRs)
}

// ClearEgressPolicy removes the selective-egress rules for the IP. Called on
// stop/destroy before Docker recycles the IP — a stale ACCEPT/DROP would
// otherwise re-attach to whoever next gets this IP from the IPAM pool.
func (c *Client) ClearEgressPolicy(containerIP string, allowCIDRs, denyCIDRs []string) error {
	if containerIP == "" {
		return nil
	}
	return c.networkRules.ClearEgressPolicy(containerIP, allowCIDRs, denyCIDRs)
}

func (c *Client) Ping(ctx context.Context) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/_ping", nil)
	if err != nil {
		return err
	}
	response, err := c.httpClient.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode >= 400 {
		return fmt.Errorf("docker ping failed with status %d", response.StatusCode)
	}
	return nil
}

// Create provisions and starts a managed container. The caller chooses the
// sandbox ID up-front; we set it as the container's Docker name so the name
// is the canonical sandbox identifier end-to-end (the container ID is an
// internal detail). Host-side mounts are passed as bind sources prepared by
// the mounts manager; sandboxd never writes a mounts.json into the container.
func (c *Client) Create(ctx context.Context, req models.CreateSandboxRequest, sandboxID string, toolboxToken string, hostMounts []mounts.ContainerBind) (*SandboxRuntime, error) {
	sandboxID = strings.TrimSpace(sandboxID)
	if sandboxID == "" {
		return nil, errors.New("sandbox ID is required")
	}
	if err := c.ensureToolboxBinary(); err != nil {
		return nil, err
	}

	// Resolve the effective user-facing runtime: per-sandbox override wins
	// over the host default. The service layer is expected to substitute the
	// host default into req.Runtime before calling Create, but we re-resolve
	// here as a safety net so direct use of the docker client (e.g. tests)
	// still works.
	effectiveRuntime := strings.TrimSpace(req.Runtime)
	if effectiveRuntime == "" {
		effectiveRuntime = c.defaultRuntime
	}
	// gVisor refuses privileged containers — its userspace kernel cannot
	// safely grant the host capabilities --privileged implies. Catch the
	// conflict here, before pulling the image and 30s into a doomed start.
	logf := func(msg string, args ...any) { c.logger.Warn(msg, args...) }
	if err := models.ValidateRuntimeRequest(req, effectiveRuntime, c.privileged, logf); err != nil {
		return nil, err
	}
	// Translate user-facing name to the OCI runtime binary Docker actually
	// looks up in /etc/docker/daemon.json. ResolveOCIRuntime returns "" for
	// "docker" (let Docker use its compiled-in default) and "runsc" for
	// "gvisor". "kata" returns ErrRuntimeNotImplemented; the service layer
	// rejects those requests upfront, but we double-check here as a safety
	// net for direct callers.
	ociRuntime, err := models.ResolveOCIRuntime(effectiveRuntime)
	if err != nil {
		return nil, err
	}
	if c.warmPool != nil {
		if warm, warmErr := c.tryWarmAdopt(ctx, req, sandboxID, toolboxToken, hostMounts, effectiveRuntime); warmErr == nil {
			return warm, nil
		} else if errors.Is(warmErr, ErrSandboxContainerExists) {
			return nil, warmErr
		} else if !errors.Is(warmErr, dockerpool.ErrNoSlot) {
			// A non-miss failure means a parked slot was acquired and then
			// burned mid-adopt. The cold fallback below masks it from the
			// caller, so this WARN is the only place the error surfaces —
			// swallowing it silently is how a 100% adopt-failure rate went
			// unnoticed while every create quietly paid rename+destroy on
			// top of the full cold path.
			c.logger.Warn("docker warm adopt failed; falling back to cold create",
				"sandbox_id", sandboxID, "error", warmErr)
		}
	}

	c.coldCreates.Add(1)
	defer c.endColdCreate()

	// Locally-built images (BuildImage tags them with content-addressed
	// names that don't exist on any registry) must skip the pull, otherwise
	// the daemon would 401/404 trying to fetch them from Docker Hub. We
	// can't decide that purely from the name though — a real registry image
	// could legitimately use a name in BuiltImageNamespace. Inspect first;
	// if the image is already local, the pull is unnecessary regardless of
	// where it came from. If the inspect fails (image missing) we fall
	// through to a normal pull attempt and let that surface the registry
	// error.
	imageStart := time.Now()
	imageSource := "local"
	imageInspect, err := c.inspectImage(ctx, req.Image)
	if err != nil {
		if IsLocalOnlyImageRef(req.Image) || req.ImageDistributionMode == models.ImageDistributionLocalOnly {
			return nil, fmt.Errorf("image %q is local-only and is not present on this node; push/register it to a registry or pre-distribute it before failover recreate", req.Image)
		}
		// Stash the sandbox ID on the pull context so the PullObserver can
		// route the post-pull AutoImportPending flag to the right row when
		// the pull qualifies (mirror rewrite + private creds).
		pullCtx := WithSandboxID(ctx, sandboxID)
		if pullErr := c.pullImageDedup(pullCtx, req.Image, req.Registry); pullErr != nil {
			return nil, pullErr
		}
		imageSource = "pulled"
		imageInspect, err = c.inspectImage(ctx, req.Image)
		if err != nil {
			return nil, fmt.Errorf("inspect image: %w", err)
		}
	} else if req.VerifyRegistryAccess && registryRefNeedsTenantAuth(req) {
		// The image is already cached, but an owner-scoped caller must prove it
		// may pull this (private) registry image — otherwise a tenant could
		// start another tenant's image straight from the shared local cache
		// with no credentials. A pull of a cached image contacts the registry
		// for the manifest and authorizes there, reusing cached layers, so this
		// is a manifest round-trip rather than a re-download. A private image
		// without valid creds 401s here and the create fails; a public image
		// authorizes anonymously. Boot-path cost: one manifest round-trip on a
		// tenant create of a cached plain-registry image (pr-review §2).
		pullCtx := WithSandboxID(ctx, sandboxID)
		if pullErr := c.pullImageDedup(pullCtx, req.Image, req.Registry); pullErr != nil {
			return nil, fmt.Errorf("verify image access: %w", pullErr)
		}
		imageSource = "verified"
	}
	CreateTimingFrom(ctx).RecordStageDesc("docker_image", time.Since(imageStart), imageSource)
	// The operator create policy's require_non_root rule: the image config is
	// the first place the user is known, and nothing exists yet to undo.
	if req.RequireNonRootUser {
		if err := models.CheckImageUserNonRoot(req.Image, imageInspect.Config.User); err != nil {
			return nil, err
		}
	}

	workingDir := strings.TrimSpace(imageInspect.Config.WorkingDir)
	if workingDir == "" {
		workingDir = "/"
	}

	envValues := make([]string, 0, len(req.Env)+5)
	envValues = append(envValues,
		fmt.Sprintf("SB_TOOLBOX_PORT=%d", c.toolboxPort),
		"SB_TOOLBOX_TOKEN="+toolboxToken,
		"SB_SANDBOX_ID="+sandboxID,
		// A snapshot of a warm-pool container carries its parked flag in the
		// image config; a sandbox created from it would boot parked and wait
		// forever for an adopt. Docker lets the container's env win.
		poolParkedEnv+"=",
	)
	for key, value := range req.Env {
		if key == gvisorpids.EnvVar {
			// The driver sets the gVisor task cap; a create's env must not
			// shadow it (toolboxd reads the first value of a key).
			continue
		}
		envValues = append(envValues, key+"="+value)
	}
	hostPids, pidsEnv := gvisorpids.ForRuntime(ociRuntime, c.pidsLimit, req.MemoryMB)
	if !c.resourceLimitsOff {
		envValues = append(envValues, pidsEnv...)
	}
	sort.Strings(envValues)

	labels := map[string]string{
		managedLabelKey: "true",
	}

	userCommand := req.ContainerCommand
	if len(userCommand) == 0 {
		userCommand = append(append([]string{}, imageInspect.Config.Entrypoint...), imageInspect.Config.Cmd...)
	}

	createRequest := map[string]any{
		"Image":      c.imageNameOnNode(req.Image),
		"WorkingDir": workingDir,
		"Entrypoint": []string{c.toolboxMountPath},
		"Cmd":        userCommand,
		"Env":        envValues,
		"Labels":     labels,
	}

	binds := []string{
		fmt.Sprintf("%s:%s:ro", c.toolboxBinaryPath, c.toolboxMountPath),
	}

	var readyListener *ReadyListener
	var readyListenerClosed bool
	var readySocketCreated bool
	var keepReadySocket bool
	defer func() {
		if readyListener != nil && !readyListenerClosed {
			_ = readyListener.Close()
		}
		if readySocketCreated && !keepReadySocket {
			RemoveReadySocketsForSandbox(c.readyDir, sandboxID)
		}
	}()

	if c.readyEnabled {
		readyNonce, err := mintReadyNonce()
		if err != nil {
			return nil, fmt.Errorf("mint ready nonce: %w", err)
		}
		readyListener, err = NewReadyListener(c.readyDir, sandboxID, toolboxToken, readyNonce)
		if err != nil {
			return nil, fmt.Errorf("ready listener: %w", err)
		}
		readySocketCreated = true
		binds = append(binds, readyListener.BindSpec())
		envValues = append(envValues, readyListener.EnvVars()...)
		sort.Strings(envValues)
		// envValues was sized to len(req.Env)+4, so appending the two ready
		// vars reallocates the backing array — the slice already stored under
		// createRequest["Env"] still points at the pre-append array. Re-store
		// the grown slice or toolboxd never sees SB_READY_SOCKET/NONCE and the
		// push silently degrades to health-poll on every create.
		createRequest["Env"] = envValues
	}

	var tmpfs map[string]string
	for _, m := range hostMounts {
		if m.Tmpfs {
			if tmpfs == nil {
				tmpfs = map[string]string{}
			}
			tmpfs[m.ContainerPath] = strings.Join(m.TmpfsOptions(), ",")
			continue
		}
		entry := fmt.Sprintf("%s:%s", m.HostPath, m.ContainerPath)
		if m.ReadOnly {
			entry += ":ro"
		}
		binds = append(binds, entry)
	}
	// AMD ROCm exposes render nodes as a directory (/dev/dri). Bind-mount it
	// before hostConfig captures the slice; /dev/kfd is added via Devices later.
	if req.GPUs != nil && req.GPUs.Vendor == models.GPUVendorAMD {
		binds = append(binds, "/dev/dri:/dev/dri")
	}

	// Pause-netns adopt: join a prepaid network namespace instead of paying
	// dockerd's veth/bridge/IPAM/iptables setup on the boot path. Works for
	// any image (the pause slot carries only the netns). Gated to the plain
	// docker runtime: gVisor's runsc manages its own network sandboxing and
	// joining a foreign netns is not a supported shape there.
	var adoptedNetns netnsSlot
	var netnsAdopted, keepNetnsPause bool
	// earlyRules: the request's rules may be on the pause slot's address,
	// put there before the workload started; addressReported: the create
	// was told that address (runtime.AddressObserver).
	var earlyRules, addressReported bool
	// workloadLeft: a failed create's workload container could not be
	// removed and may run. What keeps it shut then stays: its rules, its
	// pause and the address the create was told. The orphan sweep destroys
	// it later, in Destroy's order.
	var workloadLeft bool
	removeWorkload := func(id string) {
		// Not the create's context: a cancelled create must still take its
		// workload down before anything that keeps it shut goes.
		if err := c.removeContainer(context.WithoutCancel(ctx), id, true); err != nil {
			workloadLeft = true
			c.logger.Warn("failed create: workload container not removed; its rules and pause stay until it is",
				"sandbox_id", sandboxID, "container_id", id, "error", err)
		}
	}
	if c.netnsPool != nil && effectiveRuntime == models.RuntimeDocker {
		netnsStart := time.Now()
		desc := "miss"
		if c.netnsPoolBusy(req, effectiveRuntime) {
			desc = "busy"
			netnsPoolBusySkips.Add(1)
		} else if adoptedNetns, netnsAdopted = c.netnsPool.Adopt(ctx, sandboxID); netnsAdopted {
			desc = "hit"
		}
		CreateTimingFrom(ctx).RecordStageDesc("docker_netns", time.Since(netnsStart), desc)
	}
	// No slot for a create with network rules: it starts a pause container
	// of its own and goes on as with a slot, so its rules are on before its
	// workload runs (netns_pause_on_demand.go). Without rules, Docker's own
	// path, unchanged.
	var own *ownPause
	var ownCreate time.Duration
	ownDesc := "on_demand"
	if !netnsAdopted && c.needsOwnPause(req, effectiveRuntime) {
		pauseStart := time.Now()
		p, pulled, err := c.startSandboxPause(ctx, sandboxID)
		if pulled {
			ownDesc = "on_demand_pulled"
		}
		ownCreate = time.Since(pauseStart)
		if err != nil {
			CreateTimingFrom(ctx).RecordStageDesc("docker_pause", ownCreate, ownDesc)
			return nil, fmt.Errorf("pause container for the sandbox's network rules: %w", err)
		}
		// Its address is read once it runs, after the workload's create.
		own, adoptedNetns, netnsAdopted = p, netnsSlot{containerID: p.id}, true
	}
	defer func() {
		// The slot (adopted, or the create's own pause) carries this
		// sandbox's name, so on any failure below it must be removed, not
		// returned to the pool: a rename back would race a concurrent
		// duplicate create.
		if netnsAdopted && !keepNetnsPause && !workloadLeft {
			// A pause still starting is not removed under its start.
			_, _ = own.wait()
			// Every failure below has removed the workload container by
			// now, so nothing sends from the address: the create lets go of
			// what it keyed by it, then its rules go while the pause
			// container still holds it, and the address goes last.
			if addressReported {
				sbruntime.NotifyReleasingAddress(ctx, adoptedNetns.ip)
			}
			if earlyRules {
				c.clearCreateNetRules(adoptedNetns.ip, req)
			}
			c.releaseSandboxPause(ctx, adoptedNetns)
		}
	}()

	hostConfig := sandboxHostConfig(c.privileged, binds)
	if tmpfs != nil {
		hostConfig["Tmpfs"] = tmpfs
	}

	if netnsAdopted {
		hostConfig["NetworkMode"] = "container:" + adoptedNetns.containerID
	} else if c.network != "" && c.network != "bridge" {
		hostConfig["NetworkMode"] = c.network
	}
	if !netnsAdopted {
		c.publishToolboxLoopback(createRequest, hostConfig)
		setSandboxIPv6Off(hostConfig, c.network)
		// Docker refuses Dns on a container: workload; the pause or slot
		// it joins got it (createNetnsPause).
		c.setSandboxDNS(hostConfig)
	}

	// Only set HostConfig.Runtime when we actually need to override the
	// daemon's default. ResolveOCIRuntime returns "" for the "docker"
	// identifier so we leave the field unset — safer on hosts that haven't
	// explicitly registered "runc" in /etc/docker/daemon.json, since Docker
	// then falls back to its compiled-in default runtime.
	if ociRuntime != "" {
		hostConfig["Runtime"] = ociRuntime
	}

	if !c.resourceLimitsOff {
		resources := map[string]any{}
		if req.CPU > 0 {
			// CpuPeriod 100ms + CpuQuota = CPU*100000μs gives fractional cores
			// (e.g. 0.5 CPU → 50000μs quota per 100ms period).
			resources["CpuPeriod"] = int64(100000)
			resources["CpuQuota"] = int64(req.CPU * 100000)
		}
		if req.MemoryMB > 0 {
			resources["Memory"] = int64(req.MemoryMB) * 1024 * 1024
			resources["MemorySwap"] = int64(req.MemoryMB) * 1024 * 1024
		}
		if hostPids > 0 {
			// A fork bomb stops here instead of exhausting the node. For
			// gVisor this is the sentry's host budget; the sandbox's own
			// cap is the env toolboxd applies (pkg/gvisorpids).
			resources["PidsLimit"] = hostPids
		}
		if req.DiskGB > 0 {
			// gVisor does not honor StorageOpt size — silently applying it
			// would mislead operators into thinking quota is enforced. Drop
			// the field with a warning when gvisor is in use.
			if effectiveRuntime == models.RuntimeGvisor {
				c.logger.Warn("ignoring disk quota: gvisor does not support StorageOpt size",
					"sandbox_id", sandboxID, "disk_gb", req.DiskGB)
			} else {
				hostConfig["StorageOpt"] = map[string]string{"size": fmt.Sprintf("%dG", req.DiskGB)}
			}
		}
		// The Docker API embeds Resources fields INLINE in HostConfig (the
		// Go struct embeds container.Resources without a JSON tag). A nested
		// "Resources" key is an unknown field dockerd silently drops — that
		// exact shape shipped from the first version of this client and no
		// sandbox ever actually received cpu/memory limits.
		maps.Copy(hostConfig, resources)
	}

	if req.GPUs != nil {
		count := req.GPUs.Count
		if count == 0 {
			count = 1
		}
		switch req.GPUs.Vendor {
		case models.GPUVendorNVIDIA:
			// Standard Docker GPU interface for NVIDIA. Requires
			// nvidia-container-toolkit on the host.
			hostConfig["DeviceRequests"] = []map[string]any{{
				"Driver":       "nvidia",
				"Count":        count,
				"DeviceIDs":    req.GPUs.DeviceIDs,
				"Capabilities": [][]string{{"gpu"}},
				"Options":      map[string]string{},
			}}
		case models.GPUVendorAMD:
			// AMD ROCm: /dev/kfd is the compute driver added as a cgroup device
			// so Docker sets the correct cgroup permissions. /dev/dri (render
			// nodes) is already in Binds above. Non-privileged containers also
			// need the container user in the "video" and "render" groups.
			hostConfig["Devices"] = []map[string]any{{
				"PathOnHost":        "/dev/kfd",
				"PathInContainer":   "/dev/kfd",
				"CgroupPermissions": "mrw",
			}}
		case models.GPUVendorApple:
			// Apple Metal GPU via Docker Desktop's experimental Metal support.
			// Only functional on macOS with Docker Desktop; a Linux Docker host
			// will receive a daemon error at container creation time.
			hostConfig["DeviceRequests"] = []map[string]any{{
				"Driver":       "apple",
				"Count":        count,
				"Capabilities": [][]string{{"gpu"}},
				"Options":      map[string]string{},
			}}
		}
	}

	createRequest["HostConfig"] = hostConfig

	var created struct {
		ID string `json:"Id"`
	}
	createQuery := url.Values{}
	createQuery.Set("name", sandboxID)
	createStart := time.Now()
	err = c.doJSON(ctx, http.MethodPost, "/containers/create", createQuery, createRequest, nil, &created)
	CreateTimingFrom(ctx).RecordStage("docker_create", time.Since(createStart))
	if err != nil {
		return nil, fmt.Errorf("create container: %w", nameConflictAsExists(err))
	}
	if own != nil {
		// The pause started alongside the workload's create; only what that
		// didn't cover is the create's cost (docker_pause).
		joinStart := time.Now()
		slot, err := own.wait()
		CreateTimingFrom(ctx).RecordStageDesc("docker_pause", ownCreate+time.Since(joinStart), ownDesc)
		if err != nil {
			removeWorkload(created.ID)
			return nil, fmt.Errorf("pause container for the sandbox's network rules: %w", err)
		}
		adoptedNetns = slot
	}
	// The pause slot fixed the address before the workload exists, and a
	// duplicate create stopped at the name conflict above: put the
	// request's rules on the address before the workload starts, so it
	// never runs without them (a hostname-filtered create's block-all
	// included), and report it, so the create's egress gateway attach
	// overlaps the start and the readiness wait.
	if ip := strings.TrimSpace(adoptedNetns.ip); netnsAdopted && ip != "" {
		earlyRules = true
		netrulesStart := time.Now()
		if err := c.applyCreateNetRules(ip, req); err != nil {
			removeWorkload(created.ID)
			return nil, err
		}
		if hasCreateNetRules(req) {
			CreateTimingFrom(ctx).RecordStage("docker_netrules", time.Since(netrulesStart))
		}
		addressReported = true
		sbruntime.NotifyAddressKnown(ctx, ip)
	}

	startStart := time.Now()
	if err := c.doJSON(ctx, http.MethodPost, "/containers/"+url.PathEscape(created.ID)+"/start", nil, nil, nil, nil); err != nil {
		removeWorkload(created.ID)
		return nil, fmt.Errorf("start container: %w", err)
	}
	CreateTimingFrom(ctx).RecordStage("docker_start", time.Since(startStart))

	runtimeWaitStart := time.Now()
	containerIP, inspect, err := c.waitForContainerRunning(ctx, created.ID)
	runtimeWait := time.Since(runtimeWaitStart)
	if err != nil {
		removeWorkload(created.ID)
		return nil, err
	}

	toolboxAddr, err := c.toolboxAddr(ctx, created.ID, inspect, containerIP)
	if err != nil {
		removeWorkload(created.ID)
		return nil, err
	}
	toolboxWaitStart := time.Now()
	toolboxSource, err := c.waitForToolboxReadyAt(ctx, toolboxAddr, readyListener)
	toolboxWait := time.Since(toolboxWaitStart)
	if timing := CreateTimingFrom(ctx); timing != nil {
		timing.RecordDockerWaits(runtimeWait, toolboxWait, toolboxSource)
	}
	if err != nil {
		removeWorkload(created.ID)
		return nil, err
	}
	if readyListener != nil {
		readyListenerClosed = true
		_ = readyListener.Close()
		if err := readyListener.ParkBindSource(); err != nil {
			c.logger.Warn("park ready socket bind source failed", "sandbox_id", sandboxID, "error", err)
		}
		readyListener = nil
	}

	runtime := &SandboxRuntime{
		SandboxID:   sandboxIDFromContainerName(inspect.Name),
		ContainerID: inspect.ID,
		ContainerIP: containerIP,
		Status:      models.SandboxStatusStarted,
		// The first run's start, from the inspect already in hand: the
		// service tells a late event of an earlier container of this name
		// by it (internal/service/run_starts.go).
		StartedAt: runStartedAt(inspect),
	}

	if earlyRules && runtime.ContainerIP != strings.TrimSpace(adoptedNetns.ip) {
		// The rules, and any attach the create started, are on the pause
		// slot's address: a workload at another one would run without them.
		removeWorkload(created.ID)
		return nil, fmt.Errorf("docker: sandbox came up at %q, not at its pause slot's address %q", runtime.ContainerIP, adoptedNetns.ip)
	}
	netrulesStart := time.Now()
	if req.NetworkBlockAll && !earlyRules {
		if err := c.networkRules.BlockAllEgress(runtime.ContainerIP); err != nil {
			// Fail closed: the user opted into network isolation, so a sandbox
			// that came up without the DROP rule must not be left running.
			// Clear any partial state and tear the container down before
			// returning the error.
			_ = c.networkRules.ClearBlockAllEgress(runtime.ContainerIP)
			removeWorkload(created.ID)
			return nil, fmt.Errorf("apply network block: %w", models.HostFirewallFailure(err))
		}
	}

	if (len(req.NetworkAllowOut) > 0 || len(req.NetworkDenyOut) > 0) && !earlyRules {
		if err := c.networkRules.ApplyEgressPolicy(runtime.ContainerIP, req.NetworkAllowOut, req.NetworkDenyOut); err != nil {
			// Fail closed, same rationale as NetworkBlockAll: the user opted
			// into a restricted egress policy, so a sandbox that came up with
			// only a partial rule set must not be left running. Roll the
			// partial policy back and tear the container down.
			_ = c.networkRules.ClearEgressPolicy(runtime.ContainerIP, req.NetworkAllowOut, req.NetworkDenyOut)
			removeWorkload(created.ID)
			return nil, fmt.Errorf("apply egress policy: %w", models.HostFirewallFailure(err))
		}
	}
	if hasCreateNetRules(req) && !earlyRules {
		CreateTimingFrom(ctx).RecordStage("docker_netrules", time.Since(netrulesStart))
	}

	runtime.SandboxID = sandboxID
	keepReadySocket = true
	keepNetnsPause = true
	return runtime, nil
}

func (c *Client) Start(ctx context.Context, containerRef string) (*SandboxRuntime, error) {
	if err := c.doJSON(ctx, http.MethodPost, "/containers/"+url.PathEscape(containerRef)+"/start", nil, nil, nil, nil); err != nil {
		return nil, fmt.Errorf("start container: %w", err)
	}
	return c.waitForRuntime(ctx, containerRef)
}

// StartWithIdentity starts a stopped sandbox's container. One adopted from
// the warm pool still carries the pool's env (SB_POOL_PARKED=1, its slot's
// bootstrap token and park nonce, the bind to its slot's park socket), since
// Docker keeps a container's env across stop and start. Its toolboxd boots
// parked, holds the user's command back and answers nothing but /health, so
// a plain Start would pass its health poll and hand out a sandbox whose every
// call is 503 "sandbox not adopted". It is adopted again over its slot's
// socket with the sandbox's own identity, exactly as at create.
func (c *Client) StartWithIdentity(ctx context.Context, containerRef, sandboxID, toolboxToken string) (*SandboxRuntime, error) {
	inspect, err := c.inspectContainer(ctx, containerRef)
	if err != nil {
		return nil, fmt.Errorf("inspect container: %w", err)
	}
	pl, err := c.parkedResumeListener(inspect)
	if err != nil {
		return nil, err
	}
	if pl == nil {
		return c.Start(ctx, containerRef)
	}
	defer func() { _ = pl.Close() }()
	if err := c.doJSON(ctx, http.MethodPost, "/containers/"+url.PathEscape(containerRef)+"/start", nil, nil, nil, nil); err != nil {
		return nil, fmt.Errorf("start container: %w", err)
	}
	if err := c.readopt(ctx, pl, sandboxID, toolboxToken); err != nil {
		// A container that can't be adopted serves nothing; don't leave it
		// running parked behind a start that reported failure.
		_ = c.Stop(ctx, containerRef)
		return nil, fmt.Errorf("re-adopt warm-pool container: %w", err)
	}
	return c.waitForRuntime(ctx, containerRef)
}

func (c *Client) readopt(ctx context.Context, pl *ParkedListener, sandboxID, toolboxToken string) error {
	waitCtx, cancel := context.WithTimeout(ctx, c.toolboxWaitTimeout)
	defer cancel()
	if err := pl.WaitParked(waitCtx); err != nil {
		return err
	}
	nonce, err := mintReadyNonce()
	if err != nil {
		return err
	}
	return pl.Adopt(waitCtx, sandboxID, toolboxToken, nonce)
}

// parkedResumeListener returns a listener for the parked hello of a container
// adopted from the warm pool, or nil for any other container. The hello must
// carry the bootstrap token and park nonce in the container's env, and it
// arrives on whatever host socket the container's ready-socket bind names,
// which has to be one of ours.
func (c *Client) parkedResumeListener(inspect containerInspect) (*ParkedListener, error) {
	env := map[string]string{}
	for _, kv := range inspect.Config.Env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	if env[poolParkedEnv] != "1" {
		return nil, nil
	}
	source := ""
	for _, bind := range inspect.HostConfig.Binds {
		if src, ok := readySocketSourceFromBind(bind); ok {
			source = src
			break
		}
	}
	if source == "" || !c.readySocketPathOwnedByDir(source) {
		return nil, fmt.Errorf("warm-pool container %s has no park socket under %s to be adopted over", inspect.ID, c.readyDir)
	}
	slotID := strings.TrimSuffix(filepath.Base(source), ".sock")
	return NewParkedListener(filepath.Dir(source), slotID, env["SB_TOOLBOX_TOKEN"], env[readyNonceEnv])
}

func (c *Client) Stop(ctx context.Context, containerRef string) error {
	return c.doJSON(ctx, http.MethodPost, "/containers/"+url.PathEscape(containerRef)+"/stop", queryValues(map[string]string{"t": "10"}), nil, nil, nil)
}

func (c *Client) Destroy(ctx context.Context, sandbox *models.Sandbox) error {
	if sandbox != nil && c.pausesPossible() {
		if onPause, err := c.hasNetnsPause(ctx, sandbox.ID); err == nil && onPause {
			return c.destroyOnPause(ctx, sandbox)
		}
	}
	if sandbox != nil {
		// Clear both directions: a stale ingress DROP would re-attach to whoever
		// next gets this IP from Docker's IPAM pool.
		_ = c.ClearNetworkRules(sandbox.ContainerIP)
		// The selective-egress rules are comment-tagged and keyed by allow/deny
		// CIDR, so the blanket clear above does not touch them — clear them
		// explicitly from the persisted policy before the IP is recycled.
		_ = c.ClearEgressPolicy(sandbox.ContainerIP, sandbox.NetworkAllowOut, sandbox.NetworkDenyOut)
	}
	if sandbox == nil {
		return nil
	}
	RemoveReadySocketsForSandbox(c.readyDir, sandbox.ID)
	// Unconditional (not gated on the pool being enabled) so pause slots
	// adopted before a config flip still get cleaned up; a sandbox that
	// never had one is a swallowed 404.
	c.removeNetnsPauseForSandbox(ctx, sandbox.ID)
	containerRef := strings.TrimSpace(sandbox.ContainerID)
	if containerRef == "" {
		return errors.New("sandbox container ID is not available")
	}
	return c.removeContainer(ctx, containerRef, true)
}

// hasNetnsPause reports whether the sandbox runs in a pause container's
// network namespace (a pool slot, or its own).
func (c *Client) hasNetnsPause(ctx context.Context, sandboxID string) (bool, error) {
	if _, err := c.inspectContainer(ctx, netnsAdoptedName(sandboxID)); err != nil {
		if isContainerNotFoundError(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// destroyOnPause removes a sandbox whose address its pause container holds.
// That address outlives the workload container, so the order can keep the
// sandbox shut and its address clean: the workload goes first; then the
// destroy's runtime.AddressObserver (the egress gateway detach) is told;
// then the address's rules go while the pause container still holds it;
// and the pause container, with the address, goes last. A workload that
// couldn't be removed keeps everything for the retry. (A plain container's
// address is Docker's and goes with the container, so Destroy keeps its
// rules-first order there.)
func (c *Client) destroyOnPause(ctx context.Context, sandbox *models.Sandbox) error {
	RemoveReadySocketsForSandbox(c.readyDir, sandbox.ID)
	ref := strings.TrimSpace(sandbox.ContainerID)
	if ref == "" {
		return errors.New("sandbox container ID is not available")
	}
	if err := c.removeContainer(ctx, ref, true); err != nil {
		return err
	}
	sbruntime.NotifyReleasingAddress(ctx, sandbox.ContainerIP)
	_ = c.ClearNetworkRules(sandbox.ContainerIP)
	_ = c.ClearEgressPolicy(sandbox.ContainerIP, sandbox.NetworkAllowOut, sandbox.NetworkDenyOut)
	c.removeNetnsPauseForSandbox(ctx, sandbox.ID)
	return nil
}

// SweepOrphanReadySockets removes ready sockets not referenced by existing
// managed Docker containers. Docker persists bind mounts across stop/start, so
// deleting a stopped container's ready-socket source would make docker start
// fail before toolboxd can boot.
func (c *Client) SweepOrphanReadySockets(ctx context.Context) error {
	if strings.TrimSpace(c.readyDir) == "" {
		return nil
	}
	keep, err := c.readySocketBindSources(ctx)
	if err != nil {
		return err
	}
	return SweepOrphanReadySocketsExcept(c.readyDir, keep)
}

func (c *Client) readySocketBindSources(ctx context.Context) (map[string]struct{}, error) {
	query := queryValues(map[string]string{"all": "1"})
	var containers []containerSummary
	if err := c.doJSON(ctx, http.MethodGet, "/containers/json", query, nil, nil, &containers); err != nil {
		return nil, fmt.Errorf("list managed containers for ready sockets: %w", err)
	}
	keep := map[string]struct{}{}
	for _, summary := range containers {
		if summary.Labels[managedLabelKey] != "true" {
			continue
		}
		inspect, err := c.inspectContainer(ctx, summary.ID)
		if err != nil {
			return nil, fmt.Errorf("inspect managed container %s for ready sockets: %w", summary.ID, err)
		}
		for _, src := range readySocketBindSourcesFromInspect(inspect) {
			if c.readySocketPathOwnedByDir(src) {
				keep[src] = struct{}{}
			}
		}
	}
	return keep, nil
}

func (c *Client) readySocketPathOwnedByDir(path string) bool {
	dir := filepath.Clean(strings.TrimSpace(c.readyDir))
	path = filepath.Clean(strings.TrimSpace(path))
	if dir == "." || path == "." {
		return false
	}
	rel, err := filepath.Rel(dir, path)
	if err != nil {
		return false
	}
	return rel == "." || (rel != "" && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func readySocketBindSourcesFromInspect(inspect containerInspect) []string {
	var out []string
	for _, bind := range inspect.HostConfig.Binds {
		if src, ok := readySocketSourceFromBind(bind); ok {
			out = append(out, src)
		}
	}
	for _, mount := range inspect.Mounts {
		if mount.Destination == GuestReadySocketPath && strings.TrimSpace(mount.Source) != "" {
			out = append(out, strings.TrimSpace(mount.Source))
		}
	}
	return out
}

func readySocketSourceFromBind(bind string) (string, bool) {
	parts := strings.Split(bind, ":")
	if len(parts) < 2 || parts[1] != GuestReadySocketPath {
		return "", false
	}
	src := strings.TrimSpace(parts[0])
	if src == "" {
		return "", false
	}
	return src, true
}

func (c *Client) Resize(ctx context.Context, containerRef string, req models.ResizeSandboxRequest) error {
	if c.resourceLimitsOff {
		return nil
	}

	updateRequest := map[string]any{}
	if req.CPU > 0 {
		updateRequest["CpuPeriod"] = int64(100000)
		updateRequest["CpuQuota"] = int64(req.CPU * 100000)
	}
	if req.MemoryMB > 0 {
		updateRequest["Memory"] = int64(req.MemoryMB) * 1024 * 1024
		updateRequest["MemorySwap"] = int64(req.MemoryMB) * 1024 * 1024
	}

	if err := c.doJSON(ctx, http.MethodPost, "/containers/"+url.PathEscape(containerRef)+"/update", nil, updateRequest, nil, nil); err != nil {
		return fmt.Errorf("resize container: %w", err)
	}
	return nil
}

// PushAllowedPorts updates the toolbox's in-memory allowlist of ports that
// /proxy/<port>/... is permitted to reach. The list should match the sandbox's
// currently exposed ports. Best-effort: callers log on failure. The request
// is the one every runtime sends (allowedports.Push). Docker keeps pushing
// on every sync, as before: it records nothing of what a toolboxd holds.
func (c *Client) PushAllowedPorts(ctx context.Context, containerIP, toolboxToken string, ports []int) error {
	if containerIP == "" {
		return errors.New("container IP is empty")
	}
	toolboxAddr, err := c.toolboxAddrForIP(ctx, containerIP)
	if err != nil {
		return fmt.Errorf("push allowed ports: %w", err)
	}
	return allowedports.Push(ctx, c.toolboxClient, toolboxAddr, toolboxToken, ports)
}

func (c *Client) Inspect(ctx context.Context, containerRef string) (*SandboxRuntime, error) {
	inspect, err := c.inspectContainer(ctx, containerRef)
	if err != nil {
		// Only Docker's 404 says the container is gone; a timeout or a 500
		// says nothing about it, and reconcile deletes the row only on the
		// former (sbruntime.InstanceGone).
		if isContainerNotFoundError(err) {
			return nil, fmt.Errorf("inspect container: %w: %w", sbruntime.ErrInstanceNotFound, err)
		}
		return nil, fmt.Errorf("inspect container: %w", err)
	}
	return &SandboxRuntime{
		SandboxID:   sandboxIDFromContainerName(inspect.Name),
		ContainerID: inspect.ID,
		ContainerIP: c.resolveContainerIP(ctx, inspect),
		Status:      containerStatus(inspect),
	}, nil
}

func (c *Client) ListManaged(ctx context.Context) (map[string]*SandboxRuntime, error) {
	query := queryValues(map[string]string{"all": "1"})
	var containers []containerSummary
	err := c.doJSON(ctx, http.MethodGet, "/containers/json", query, nil, nil, &containers)
	if err != nil {
		return nil, fmt.Errorf("list managed containers: %w", err)
	}

	result := make(map[string]*SandboxRuntime, len(containers))
	for _, summary := range containers {
		if summary.Labels[managedLabelKey] != "true" {
			continue
		}
		// Warm-pool parked containers carry aerolvm.managed=true (so the
		// boot purge / events filter can find them) but they are not
		// sandboxes — they have no DB row. Exclude them here so Reconcile's
		// orphan pass does not destroy live park inventory. Adopted ones keep
		// the label but are sandboxes, so they stay (isParkedContainer).
		if isParkedContainer(summary) {
			continue
		}
		// A snapshot's helper container inherits the managed label from the
		// image it is made from. While its snapshot runs it is no orphan, and
		// reaping it would fail the snapshot (isLiveSnapshotHelper).
		if isLiveSnapshotHelper(summary, time.Now()) {
			continue
		}
		inspect, err := c.inspectContainer(ctx, summary.ID)
		if err != nil {
			continue
		}
		runtime := &SandboxRuntime{
			SandboxID:   sandboxIDFromContainerName(inspect.Name),
			ContainerID: inspect.ID,
			ContainerIP: c.resolveContainerIP(ctx, inspect),
			Status:      containerStatus(inspect),
		}
		if runtime.SandboxID == "" || isParkedSandboxID(runtime.SandboxID) {
			continue
		}
		result[runtime.SandboxID] = runtime
	}

	return result, nil
}

func (c *Client) ensureToolboxBinary() error {
	info, err := os.Stat(c.toolboxBinaryPath)
	if err != nil {
		return fmt.Errorf("toolbox binary not found at %s: %w", c.toolboxBinaryPath, err)
	}
	if info.IsDir() {
		return fmt.Errorf("toolbox binary path is a directory: %s", c.toolboxBinaryPath)
	}
	if !filepath.IsAbs(c.toolboxBinaryPath) {
		return fmt.Errorf("toolbox binary path must be absolute: %s", c.toolboxBinaryPath)
	}
	return nil
}

// withDefaultTag adds ":latest" to a reference with neither a tag nor a
// digest. Docker's POST /images/create pulls EVERY tag of the repository
// when fromImage names none (the docker CLI adds :latest itself; the raw
// API does not), so `--image gcr.io/distroless/static-debian12` pulled
// hundreds of images one by one until the create timed out. A reference
// the parser rejects is left for Docker to report.
func withDefaultTag(imageRef string) string {
	named, err := reference.ParseNormalizedNamed(imageRef)
	if err != nil || !reference.IsNameOnly(named) {
		return imageRef
	}
	return imageRef + ":" + DefaultImageTag
}

func (c *Client) pullImage(ctx context.Context, imageRef string, auth *models.RegistryAuth) error {
	imageRef = withDefaultTag(imageRef)
	// Apply mirror rewrite first so the auth payload we build below can be
	// keyed off the *upstream* host (the AOCR auth service wants the
	// upstream's username/password wrapped inside an identity token, not the
	// mirror vhost as the serveraddress).
	rewrite := RewriteImageRefForMirror(imageRef, c.mirrorCfg)
	pullRef := rewrite.RewrittenRef

	headers := map[string]string{}
	if auth != nil && auth.Username != "" {
		authPayload := map[string]string{
			"username":      auth.Username,
			"password":      auth.Password,
			"serveraddress": auth.Server,
		}
		// When the ref was rewritten and we have a wrap key ring, hand
		// the upstream credentials to AOCR as a wrapped identity token.
		// Docker's auth handling treats `identitytoken` as authoritative
		// and ignores username/password when it's present, which is what
		// we want — the mirror sees only the opaque blob.
		if rewrite.Rewritten && c.wrapKeyRing != nil {
			creds := secrets.UpstreamCredentials{
				UpstreamHost: rewrite.UpstreamHost,
				Username:     auth.Username,
				Password:     auth.Password,
				Scope:        "repository:" + rewrite.UpstreamRepo + ":pull",
			}
			token, err := secrets.WrapUpstreamCreds(c.wrapKeyRing, creds)
			if err != nil {
				return fmt.Errorf("wrap upstream credentials: %w", err)
			}
			// Identity token is authoritative: blank username/password so
			// the mirror never sees the upstream PAT in cleartext, even
			// in error paths.
			authPayload = map[string]string{
				"identitytoken": token,
				"serveraddress": c.mirrorCfg.Host,
			}
		}
		encoded, err := json.Marshal(authPayload)
		if err != nil {
			return fmt.Errorf("marshal registry auth: %w", err)
		}
		headers["X-Registry-Auth"] = base64.StdEncoding.EncodeToString(encoded)
	}

	query := queryValues(map[string]string{"fromImage": pullRef})
	target := "http://docker/images/create?" + query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target, nil)
	if err != nil {
		return fmt.Errorf("pull image: %w", err)
	}
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	// Use streamClient (no timeout) — pulling large images can take minutes and
	// http.Client.Timeout covers the entire response body read.
	response, err := c.streamClient.Do(request)
	if err != nil {
		return fmt.Errorf("pull image: %w", err)
	}
	if response.StatusCode >= 400 {
		defer response.Body.Close()
		data, _ := io.ReadAll(response.Body)
		return fmt.Errorf("docker API POST /images/create failed with status %d: %s", response.StatusCode, strings.TrimSpace(string(data)))
	}
	defer response.Body.Close()

	// Docker's /images/create streams NDJSON progress. Errors are reported in
	// the body (e.g. {"errorDetail":{"message":"manifest unknown"}}) with the
	// HTTP status still 200, so we have to scan the stream.
	decoder := json.NewDecoder(response.Body)
	for {
		var msg struct {
			Error       string `json:"error"`
			ErrorDetail struct {
				Message string `json:"message"`
			} `json:"errorDetail"`
		}
		if err := decoder.Decode(&msg); err != nil {
			if errors.Is(err, io.EOF) {
				if err := c.aliasMirrorPull(ctx, rewrite); err != nil {
					return err
				}
				c.firePullObserver(ctx, rewrite, auth)
				return nil
			}
			return fmt.Errorf("decode pull stream: %w", err)
		}
		if msg.ErrorDetail.Message != "" {
			return fmt.Errorf("pull image %s: %s", imageRef, msg.ErrorDetail.Message)
		}
		if msg.Error != "" {
			return fmt.Errorf("pull image %s: %s", imageRef, msg.Error)
		}
	}
}

// aliasMirrorPull tags a successfully-pulled mirror image under its
// user-visible original ref. Docker stores pulled images keyed by the
// `fromImage` name, so a pull of `mirror.aocr.aerol.ai/aocr/ghcr/foo:v1`
// lands ONLY under that name — subsequent inspect/Create calls keyed off
// the original `ghcr.io/foo:v1` 404. We add the alias here so the rest
// of the pull path (Create's `imageInspect(req.Image)` and `Image:
// req.Image` in the container spec) keeps working unchanged.
//
// Pre-conditions for tagging:
//   - The rewrite actually fired (Rewritten=true). Passthrough pulls
//     (Docker Hub, unknown host, mirror disabled) already land under
//     the original ref — no alias needed.
//   - The original ref is tag-based, not digest-based. dockerd refuses
//     to tag a digest name, so a digest pull is found by its mirror name
//     instead (imageNameOnNode).
func (c *Client) aliasMirrorPull(ctx context.Context, rewrite MirrorRewrite) error {
	if !rewrite.Rewritten {
		return nil
	}
	if strings.Contains(rewrite.OriginalRef, "@") {
		return nil
	}
	repo, tag := splitDestRef(rewrite.OriginalRef)
	if repo == "" {
		return nil
	}
	return c.tagImage(ctx, rewrite.RewrittenRef, repo, tag)
}

// firePullObserver invokes the registered observer iff the pull was a
// private-image pull that went through the mirror — the F21 precondition.
// Anonymous pulls (no auth), pass-through pulls (no rewrite), missing sandbox
// ID, and an unset observer all short-circuit cheaply.
func (c *Client) firePullObserver(ctx context.Context, rewrite MirrorRewrite, auth *models.RegistryAuth) {
	if c.pullObserver == nil || !rewrite.Rewritten {
		return
	}
	if auth == nil || strings.TrimSpace(auth.Username) == "" {
		return
	}
	sandboxID := sandboxIDFromContext(ctx)
	if sandboxID == "" {
		return
	}
	c.pullObserver(ctx, sandboxID)
}

func (c *Client) pullImageDedup(ctx context.Context, imageRef string, auth *models.RegistryAuth) (retErr error) {
	// A registry failure that passes is a 503 with Retry-After for the
	// caller, not the catch-all 400 (TransientPullError). Retry-After is
	// the backoff this failure started, which may be far below the limit.
	var key string
	defer func() {
		if retErr != nil {
			retErr = TransientPullError(retErr, c.pullRetryAfter(key))
		}
	}()
	finishMetric := beginImagePullMetric()
	var resultErr error
	defer func() { finishMetric(resultErr) }()

	// Back-fill the cluster PAT for AOCR `cluster/...` refs when the caller
	// supplied no credentials. This is the single chokepoint for both consumer
	// paths that pull cluster-owned artifacts anonymously today: the create-path
	// snapshot pull (Create) and the Firecracker template puller (PullImage).
	// Resolving here — before the dedup key is computed — keeps the key,
	// backoff, and pull all keyed off the credential that will actually be used.
	// No-op (returns nil) for non-AOCR hosts, non-cluster repos, or when AOCR
	// pull auth was never configured.
	if auth == nil {
		auth = c.resolveAOCRPullAuth(imageRef)
	}

	key = imagePullKey(imageRef, auth)
	c.pullMu.Lock()
	if inFlight := c.pulls[key]; inFlight != nil {
		recordImagePullDedupWaiter()
		c.pullMu.Unlock()
		select {
		case <-ctx.Done():
			resultErr = ctx.Err()
			return resultErr
		case <-inFlight.done:
			resultErr = inFlight.err
			return resultErr
		}
	}
	if failure, blocked := c.pullBackoffFailureLocked(key, time.Now()); blocked {
		recordImagePullBackoffReject()
		c.pullMu.Unlock()
		// The refusal is typed and carries whether its cause passes, so a
		// backoff of a missing tag stays the 400 the tag itself was.
		resultErr = &PullBackoffError{Image: imageRef, Until: failure.retryAt,
			Cause: FlattenPullCause(failure.err), Transient: failure.transient}
		return resultErr
	}
	inFlight := &imagePull{done: make(chan struct{})}
	c.pulls[key] = inFlight
	c.pullMu.Unlock()

	slotAcquired, err := c.acquirePullSlot(ctx)
	if err != nil {
		inFlight.err = err
	} else {
		inFlight.err = c.pullImage(ctx, imageRef, auth)
		if slotAcquired {
			c.releasePullSlot()
		}
	}
	// A successful pull may have moved the tag to a new image ID; drop the
	// cached resolution before dedup waiters are released so no create built
	// after this pull adopts against the pre-pull ID.
	if inFlight.err == nil {
		c.imageIDs.Flush(imageRef)
	}

	c.pullMu.Lock()
	delete(c.pulls, key)
	c.recordPullFailureLocked(key, inFlight.err)
	c.pullMu.Unlock()
	close(inFlight.done)
	resultErr = inFlight.err
	return resultErr
}

func (c *Client) pullBackoffFailureLocked(key string, now time.Time) (imagePullFailure, bool) {
	if c.pullBackoff <= 0 || c.pullFailures == nil {
		return imagePullFailure{}, false
	}
	failure, ok := c.pullFailures[key]
	if !ok {
		return imagePullFailure{}, false
	}
	if now.Before(failure.retryAt) {
		return failure, true
	}
	// Run out, but kept for its streak until it is forgotten.
	if PullFailureForgotten(failure.retryAt, now, c.pullBackoff) {
		delete(c.pullFailures, key)
	}
	return imagePullFailure{}, false
}

// pullRetryAfter is the Retry-After of a pull of key that just failed:
// what is left of the backoff it started, else the limit.
func (c *Client) pullRetryAfter(key string) time.Duration {
	c.pullMu.Lock()
	defer c.pullMu.Unlock()
	if failure, ok := c.pullFailures[key]; ok {
		if left := time.Until(failure.retryAt); left > 0 {
			return left
		}
	}
	return c.pullBackoff
}

func (c *Client) recordPullFailureLocked(key string, err error) {
	if c.pullFailures == nil {
		c.pullFailures = make(map[string]imagePullFailure)
	}
	if err == nil || c.pullBackoff <= 0 {
		// A pull that worked ends the streak.
		delete(c.pullFailures, key)
		return
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		// A caller that left says nothing about the registry: the streak,
		// if any, stays as it was.
		return
	}
	now := time.Now()
	prev, ok := c.pullFailures[key]
	streak := NextPullStreak(prev.streak, prev.retryAt, ok, now, c.pullBackoff)
	transient := TransientPullFailure(err)
	c.pullFailures[key] = imagePullFailure{
		err:       err,
		createdAt: now,
		retryAt:   now.Add(PullBackoff(c.pullBackoff, streak, PullBackoffStartsShort(err))),
		transient: transient,
		streak:    streak,
	}
	// Opportunistically prune entries that no longer count toward a
	// streak: they would normally be deleted lazily on the next pull of the
	// same key, but a unique image/auth combination that fails once and is
	// never retried would otherwise sit in the map forever. We bound the
	// per-call work so the lock stays cheap even with a large map.
	pruneExpiredPullFailuresLocked(c.pullFailures, now, c.pullBackoff, pullFailureMaxPrunePerCall)
}

// pullFailureMaxPrunePerCall caps how many expired entries a single
// recordPullFailureLocked call evicts. The bound keeps the critical section
// short under pull-storm conditions; subsequent calls keep draining the map.
const pullFailureMaxPrunePerCall = 32

func pruneExpiredPullFailuresLocked(failures map[string]imagePullFailure, now time.Time, limit time.Duration, budget int) {
	if budget <= 0 || len(failures) == 0 {
		return
	}
	for key, failure := range failures {
		if budget == 0 {
			return
		}
		if PullFailureForgotten(failure.retryAt, now, limit) {
			delete(failures, key)
			budget--
		}
	}
}

func (c *Client) acquirePullSlot(ctx context.Context) (bool, error) {
	if c.pullSlots == nil {
		return false, nil
	}
	select {
	case c.pullSlots <- struct{}{}:
		imagePullInflight.Add(1)
		return true, nil
	default:
	}
	imagePullQueued.Add(1)
	defer imagePullQueued.Add(-1)
	select {
	case c.pullSlots <- struct{}{}:
		imagePullInflight.Add(1)
		return true, nil
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

func (c *Client) releasePullSlot() {
	if c.pullSlots == nil {
		return
	}
	select {
	case <-c.pullSlots:
		imagePullInflight.Add(-1)
	default:
	}
}

func imagePullKey(imageRef string, auth *models.RegistryAuth) string {
	if auth == nil {
		return strings.TrimSpace(imageRef)
	}
	return strings.TrimSpace(imageRef) + "\x00" + strings.TrimSpace(auth.Server) + "\x00" + strings.TrimSpace(auth.Username)
}

// IsLocalOnlyImageRef reports an image only this node can have: a built
// image, or a snapshot's committed image — including ones committed under a
// "snapshots/..." name before snapshots had tags of their own.
func IsLocalOnlyImageRef(imageRef string) bool {
	imageRef = strings.TrimSpace(imageRef)
	return strings.HasPrefix(imageRef, BuiltImageNamespace+"/") || strings.HasPrefix(imageRef, SnapshotImageNamespace+"/") ||
		strings.HasPrefix(imageRef, "snapshots/")
}

// registryRefNeedsTenantAuth reports whether a cached image should be
// re-authorized against its registry for an owner-scoped caller (the
// VerifyRegistryAccess path). Only plain external-registry refs qualify:
//   - local-only refs (built images, local snapshot commits) have no registry
//     to authorize against;
//   - the LocalOnly distribution mode is node-local by definition;
//   - cluster AOCR refs are pulled with the cluster PAT and are already
//     authorized per-tenant at the service layer (authorizeTenantImageRef),
//     so re-pulling them here would add a round-trip with no security gain.
func registryRefNeedsTenantAuth(req models.CreateSandboxRequest) bool {
	if req.ImageDistributionMode == models.ImageDistributionLocalOnly {
		return false
	}
	image := strings.TrimSpace(req.Image)
	if image == "" || IsLocalOnlyImageRef(image) || IsBuiltImageRef(image) {
		return false
	}
	// A cluster AOCR ref ("[host/]cluster/<id>/...") is authorized elsewhere.
	if repo, ok := ParseRegistryRepo(image); ok && repo.Cluster != nil {
		return false
	}
	return true
}

func (c *Client) waitForRuntime(ctx context.Context, containerRef string) (*SandboxRuntime, error) {
	containerIP, inspect, err := c.waitForContainerRunning(ctx, containerRef)
	if err != nil {
		return nil, err
	}
	toolboxAddr, err := c.toolboxAddr(ctx, containerRef, inspect, containerIP)
	if err != nil {
		return nil, err
	}
	if _, err := c.waitForToolboxReadyAt(ctx, toolboxAddr, nil); err != nil {
		return nil, err
	}
	return &SandboxRuntime{
		SandboxID:   sandboxIDFromContainerName(inspect.Name),
		ContainerID: inspect.ID,
		ContainerIP: containerIP,
		Status:      models.SandboxStatusStarted,
		// The inspect that saw it running: the run this start began, or
		// the one already running when there was nothing to start.
		StartedAt: runStartedAt(inspect),
	}, nil
}

// runStartedAt is the inspected container's run start
// (SandboxRuntimeState.StartedAt), or zero when Docker gives none it can
// read; "0001-01-01T00:00:00Z" (never started) is zero too.
func runStartedAt(inspect containerInspect) time.Time {
	if inspect.State == nil {
		return time.Time{}
	}
	at, err := time.Parse(time.RFC3339Nano, inspect.State.StartedAt)
	if err != nil {
		return time.Time{}
	}
	return at.UTC()
}

func (c *Client) waitForContainerRunning(ctx context.Context, containerRef string) (string, containerInspect, error) {
	deadline := time.Now().Add(c.waitTimeout)
	sleep := c.readinessPollInterval()
	for time.Now().Before(deadline) {
		if err := ctx.Err(); err != nil {
			return "", containerInspect{}, err
		}
		inspect, err := c.inspectContainer(ctx, containerRef)
		if err != nil {
			return "", containerInspect{}, fmt.Errorf("inspect container: %w", err)
		}
		containerIP := c.resolveContainerIP(ctx, inspect)
		if inspect.State != nil && inspect.State.Running && containerIP != "" {
			return containerIP, inspect, nil
		}
		time.Sleep(sleep())
	}
	return "", containerInspect{}, fmt.Errorf("timed out waiting for sandbox runtime: %s", containerRef)
}

func (c *Client) waitForToolboxReady(ctx context.Context, containerIP string, listener *ReadyListener) (string, error) {
	return c.waitForToolboxReadyAt(ctx, c.containerToolboxAddr(containerIP), listener)
}

// raceOverErr is the race context's error once its time is up, and nil
// before. It also reads the clock: the context's own timer goroutine sets
// Err, and a scheduler stall at the deadline can wake the health arm first.
// Err alone would then say the time is not up, and the create would fail
// with the poll's plain error (400) instead of the deadline (504).
func raceOverErr(raceCtx context.Context) error {
	if err := raceCtx.Err(); err != nil {
		return err
	}
	if dl, ok := raceCtx.Deadline(); ok && !time.Now().Before(dl) {
		return context.DeadlineExceeded
	}
	return nil
}

// waitForToolboxReadyAt is waitForToolboxReady against an already-resolved
// toolbox host:port (see toolboxAddr).
func (c *Client) waitForToolboxReadyAt(ctx context.Context, toolboxAddr string, listener *ReadyListener) (string, error) {
	if listener == nil {
		// Push disabled (non-cluster) — plain health poll. Deliberately do not
		// touch readySocketFallbackHealth: there was no socket to fall back
		// from, and counting disabled-path creates here would make the metric
		// useless for spotting real socket losses (old toolbox image, gVisor
		// without host-uds) in cluster mode.
		if err := c.pollToolboxHealthAt(ctx, toolboxAddr); err != nil {
			return "", err
		}
		return "health", nil
	}

	start := time.Now()
	raceCtx, cancel := context.WithTimeout(ctx, c.toolboxWaitTimeout)
	defer cancel()

	type result struct {
		source string
		err    error
	}
	// Room for both results, and each arm sends exactly once, so no send
	// blocks: the loser leaves its result in the buffer and exits. An arm
	// must never skip its send. A select between the send and
	// raceCtx.Done() picks at random once the deadline passes, so both arms
	// could skip and the receive below would block the create forever.
	ch := make(chan result, 2)

	go func() {
		ch <- result{source: "socket", err: listener.Wait(raceCtx)}
	}()

	go func() {
		timer := time.NewTimer(readyHealthPollGrace)
		defer timer.Stop()
		select {
		case <-timer.C:
			err := c.pollToolboxHealthAt(raceCtx, toolboxAddr)
			// The poll's own deadline starts after the grace, so it ends
			// after raceCtx's, and its last sleep does not watch ctx: it
			// can come back with its plain "did not become healthy" error
			// once the race is over. That failure IS the race's deadline;
			// say so, so the create still matches context.DeadlineExceeded
			// (the v1 handler's 504).
			if err != nil {
				if rerr := raceOverErr(raceCtx); rerr != nil {
					err = rerr
				}
			}
			ch <- result{source: "health", err: err}
		case <-raceCtx.Done():
			ch <- result{source: "health", err: raceCtx.Err()}
		}
	}()

	// The first arm to SUCCEED wins. An error from one arm does not end the
	// wait while the other can still succeed, so the health poll backs up a
	// socket that errors, not only a silent one: a process in the sandbox
	// that sends more than maxInvalidReadyAttempts bad pushes, or an accept
	// error, must not fail the create of a healthy sandbox.
	var socketErr, healthErr error
	for range 2 {
		res := <-ch
		if res.err != nil {
			if res.source == "socket" {
				socketErr = res.err
			} else {
				healthErr = res.err
			}
			continue
		}
		cancel()
		waitMS := time.Since(start).Milliseconds()
		if res.source == "socket" {
			recordReadySocketHit(waitMS)
			return res.source, nil
		}
		recordReadySocketFallback(waitMS)
		if n, reason := listener.InvalidAttempts(); n > 0 || socketErr != nil {
			c.logger.Warn("ready socket fell back to health poll",
				"sandbox_id", listener.sandboxID,
				"socket_err", socketErr,
				"invalid_pushes", n,
				"last_reason", reason)
		}
		return res.source, nil
	}
	// Both arms failed. At the deadline the health error is the bare context
	// error, so name the wait and its timeout, and keep both causes, both
	// wrapped: when a process in the sandbox sent bad pushes, only the
	// socket error says so.
	return "", fmt.Errorf("toolbox not ready within %s: health: %w; ready socket: %w",
		c.toolboxWaitTimeout, healthErr, socketErr)
}

func (c *Client) pollToolboxHealth(ctx context.Context, containerIP string) error {
	return c.pollToolboxHealthAt(ctx, c.containerToolboxAddr(containerIP))
}

func (c *Client) pollToolboxHealthAt(ctx context.Context, toolboxAddr string) error {
	target := "http://" + toolboxAddr + "/health"
	deadline := time.Now().Add(c.toolboxWaitTimeout)
	sleep := c.readinessPollInterval()
	for time.Now().Before(deadline) {
		if err := ctx.Err(); err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return err
		}
		resp, err := c.toolboxClient.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		time.Sleep(sleep())
	}
	return fmt.Errorf("toolbox did not become healthy on %s", target)
}

func (c *Client) readinessPollInterval() func() time.Duration {
	initial := c.readinessPollInit
	if initial <= 0 {
		initial = 20 * time.Millisecond
	}
	maximum := c.readinessPollMax
	if maximum < initial {
		maximum = 300 * time.Millisecond
	}
	cur := initial
	return func() time.Duration {
		d := cur
		if cur < maximum {
			cur *= 2
			if cur > maximum {
				cur = maximum
			}
		}
		return d
	}
}

func (c *Client) waitForToolbox(ctx context.Context, containerIP string) error {
	_, err := c.waitForToolboxReady(ctx, containerIP, nil)
	return err
}

func (c *Client) inspectContainer(ctx context.Context, id string) (containerInspect, error) {
	var inspect containerInspect
	err := c.doJSON(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/json", nil, nil, nil, &inspect)
	return inspect, err
}

func (c *Client) inspectImage(ctx context.Context, imageRef string) (imageInspect, error) {
	var inspect imageInspect
	err := c.doJSON(ctx, http.MethodGet, "/images/"+url.PathEscape(c.imageNameOnNode(imageRef))+"/json", nil, nil, nil, &inspect)
	return inspect, err
}

// imageNameOnNode is the name dockerd finds a pulled image under. A pull
// is stored under the name it was pulled by, and aliasMirrorPull tags a
// mirror pull back to the caller's name; but dockerd cannot tag a digest
// name ("refusing to create a tag with a digest reference"), and it finds
// "repo@digest" only under the repository it was pulled from, not by the
// digest alone. So an image pinned by digest that the mirror rewrites is
// found, and started, by its mirror name. Every other name is unchanged.
func (c *Client) imageNameOnNode(imageRef string) string {
	rewrite := RewriteImageRefForMirror(imageRef, c.mirrorCfg)
	if rewrite.Rewritten && strings.Contains(rewrite.OriginalRef, "@") {
		return rewrite.RewrittenRef
	}
	return imageRef
}

func (c *Client) doJSON(ctx context.Context, method, path string, query url.Values, requestBody any, headers map[string]string, responseBody any) error {
	response, err := c.doRequest(ctx, method, path, query, requestBody, headers)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if responseBody == nil || response.StatusCode == http.StatusNoContent {
		_, _ = io.Copy(io.Discard, response.Body)
		return nil
	}
	return json.NewDecoder(response.Body).Decode(responseBody)
}

// ErrClientNotConfigured is returned instead of dereferencing a nil transport.
// Every caller already handles a request error; a nil dereference here does
// not stay local, because several callers run on detached janitor goroutines
// (built-image GC, image GC, the events stream) where a panic takes the whole
// daemon down rather than failing one sweep.
var ErrClientNotConfigured = errors.New("docker: client has no HTTP transport configured")

func (c *Client) doRequest(ctx context.Context, method, path string, query url.Values, requestBody any, headers map[string]string) (*http.Response, error) {
	if c == nil || c.httpClient == nil {
		return nil, ErrClientNotConfigured
	}
	var body io.Reader
	if requestBody != nil {
		encoded, err := json.Marshal(requestBody)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(encoded)
	}

	target := "http://docker" + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}

	request, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, err
	}
	if requestBody != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	for key, value := range headers {
		request.Header.Set(key, value)
	}

	response, err := c.httpClient.Do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode >= 400 {
		defer response.Body.Close()
		data, _ := io.ReadAll(response.Body)
		return nil, fmt.Errorf("docker API %s %s failed with status %d: %s", method, path, response.StatusCode, strings.TrimSpace(string(data)))
	}
	return response, nil
}

// resolveContainerIP returns the sandbox-reachable IP for an inspected
// container, following a container:<ref> NetworkMode to the netns owner
// (an adopted pause slot from the netns pool): a joined container's own
// NetworkSettings are always empty, so its IP lives on the owner.
func (c *Client) resolveContainerIP(ctx context.Context, inspect containerInspect) string {
	if ip := getContainerIP(inspect, c.network); ip != "" {
		return ip
	}
	if ref, ok := strings.CutPrefix(inspect.HostConfig.NetworkMode, "container:"); ok && strings.TrimSpace(ref) != "" {
		owner, err := c.inspectContainer(ctx, strings.TrimSpace(ref))
		if err != nil {
			return ""
		}
		return getContainerIP(owner, c.network)
	}
	return ""
}

func getContainerIP(inspect containerInspect, preferredNetwork string) string {
	if preferredNetwork != "" {
		if endpoint, ok := inspect.NetworkSettings.Networks[preferredNetwork]; ok && endpoint.IPAddress != "" {
			return endpoint.IPAddress
		}
	}

	for _, endpoint := range inspect.NetworkSettings.Networks {
		if endpoint.IPAddress != "" {
			return endpoint.IPAddress
		}
	}

	return ""
}

func containerStatus(inspect containerInspect) models.SandboxStatus {
	if inspect.State == nil {
		return models.SandboxStatusError
	}
	if inspect.State.Running {
		return models.SandboxStatusStarted
	}
	if inspect.State.Status == "exited" || inspect.State.Status == "created" {
		return models.SandboxStatusStopped
	}
	return models.SandboxStatusError
}

type imageInspect struct {
	ID     string `json:"Id"`
	Config struct {
		WorkingDir string   `json:"WorkingDir"`
		Entrypoint []string `json:"Entrypoint"`
		Cmd        []string `json:"Cmd"`
		// User is the image's USER, the user the container runs as (the
		// create body sets none): the create policy's require_non_root rule
		// reads it.
		User string `json:"User"`
	} `json:"Config"`
	Metadata struct {
		// LastTagTime is updated by the daemon every time the image is
		// (re)tagged. We use it as the "freshness" signal for built-image GC
		// because a content-cache-hit build returns an image whose Created
		// timestamp may be days old — but the tag was just written.
		LastTagTime time.Time `json:"LastTagTime"`
	} `json:"Metadata"`
}

type containerInspect struct {
	ID     string `json:"Id"`
	Name   string `json:"Name"`
	Config struct {
		Env []string `json:"Env"`
	} `json:"Config"`
	State *struct {
		Running bool   `json:"Running"`
		Status  string `json:"Status"`
		Pid     int    `json:"Pid"`
		// StartedAt is when the daemon began the current (or last) run,
		// on the clock its events carry (RFC 3339, nanoseconds). A string,
		// so a value nobody expected costs only this field (runStartedAt),
		// never the whole inspect.
		StartedAt string `json:"StartedAt"`
	} `json:"State"`
	NetworkSettings struct {
		Networks map[string]struct {
			IPAddress string `json:"IPAddress"`
		} `json:"Networks"`
		Ports map[string][]portBinding `json:"Ports"`
	} `json:"NetworkSettings"`
	HostConfig struct {
		Binds       []string          `json:"Binds"`
		NetworkMode string            `json:"NetworkMode"`
		Sysctls     map[string]string `json:"Sysctls"`
		// Dns is the server list the create set (setSandboxDNS).
		Dns []string `json:"Dns"`
		// PortBindings is what the create asked Docker to publish; the
		// live host ports are in NetworkSettings.Ports.
		PortBindings map[string][]portBinding `json:"PortBindings"`
	} `json:"HostConfig"`
	Mounts []struct {
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
	} `json:"Mounts"`
}

type containerSummary struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	Labels map[string]string `json:"Labels"`
	// Created is the container's creation time, Unix seconds.
	Created int64 `json:"Created"`
}

func splitSnapshotImageRef(imageRef string) (repo, tag string, err error) {
	trimmed := strings.TrimSpace(imageRef)
	if trimmed == "" {
		return "", "", errors.New("snapshot name is required")
	}
	if strings.Contains(trimmed, "@") {
		return "", "", errors.New("snapshot name must not include a digest")
	}
	lastSlash := strings.LastIndex(trimmed, "/")
	lastColon := strings.LastIndex(trimmed, ":")
	if lastColon > lastSlash {
		repo = trimmed[:lastColon]
		tag = trimmed[lastColon+1:]
		if strings.TrimSpace(repo) == "" || strings.TrimSpace(tag) == "" {
			return "", "", errors.New("snapshot name must be a valid image reference")
		}
		return repo, tag, nil
	}
	return trimmed, "", nil
}

func queryValues(values map[string]string) url.Values {
	if len(values) == 0 {
		return nil
	}
	query := url.Values{}
	for key, value := range values {
		query.Set(key, value)
	}
	return query
}

func (c *Client) removeContainer(ctx context.Context, containerRef string, force bool) error {
	query := url.Values{}
	if force {
		query.Set("force", "1")
	}
	err := c.doJSON(ctx, http.MethodDelete, "/containers/"+url.PathEscape(containerRef), query, nil, nil, nil)
	if err == nil {
		return nil
	}
	// 404 = already gone. The post-condition we want ("container no longer
	// exists") is already satisfied, so swallow it. Without this, a retry of
	// a destroy that partially succeeded — or a destroy that races a
	// `docker rm` / `--rm`-on-exit / lifecycle auto-destroy on the same
	// container — propagates an error up through Service.DestroySandbox,
	// which then skips the post-destroy cleanup the caller relies on (e.g.
	// runLifecycleSweep's else-branch DeletePlacement). The result is a
	// stranded FSM placement pointing at a node with no container.
	// 409 is intentionally NOT benign: with force=true Docker won't return
	// 409 for "container in use", so a 409 here means a real constraint
	// the caller needs to see.
	if isContainerRemoveBenignError(err.Error()) {
		return nil
	}
	return err
}

// isContainerNotFoundError matches the status doRequest reports when Docker
// answers 404 ("No such container") for a container path.
func isContainerNotFoundError(err error) bool {
	return err != nil && strings.Contains(err.Error(), "failed with status 404")
}

// isContainerRemoveBenignError matches the substring doRequest emits for HTTP
// 404 from the Docker daemon when deleting a container. The post-condition of
// removeContainer is "container is gone"; 404 means it already is.
func isContainerRemoveBenignError(message string) bool {
	return strings.Contains(message, "status 404")
}

// RemoveImage deletes an image from the local Docker daemon by reference
// (name:tag or digest). 404 (already gone) and 409 (still in use) are treated
// as success: the goal is "image is no longer occupying disk on our account",
// and a 409 means another container raced ahead and started using the image
// between the caller's eligibility check and this call — leaving it is
// correct, not an error. Other failures are returned for the caller to log.
func (c *Client) RemoveImage(ctx context.Context, imageRef string) error {
	imageRef = strings.TrimSpace(imageRef)
	if imageRef == "" {
		return nil
	}
	// Flush before the delete: even a 404/409 outcome means the cached
	// resolution is no longer trustworthy, and a re-inspect is cheap.
	c.imageIDs.Flush(imageRef)
	// By the name the image is stored under (imageNameOnNode): a digest
	// pulled through the mirror has no other, and deleting the caller's
	// name would 404, read as already gone, and leave it on disk.
	err := c.doJSON(ctx, http.MethodDelete, "/images/"+url.PathEscape(c.imageNameOnNode(imageRef)), nil, nil, nil, nil)
	if err == nil {
		return nil
	}
	if isImageRemoveBenignError(err.Error()) {
		return nil
	}
	return err
}

// isImageRemoveBenignError matches the substrings doRequest emits for HTTP
// 404 and 409 from the Docker daemon. Both are non-failures for image GC:
// 404 = already deleted, 409 = something is referencing it, leave it alone.
func isImageRemoveBenignError(message string) bool {
	return strings.Contains(message, "status 404") || strings.Contains(message, "status 409")
}

// sandboxIDFromContainerName extracts the sandbox ID from Docker's container
// name field. Docker stores names with a leading slash (e.g. "/abc123def456");
// we trim it. The sandbox ID is the canonical identifier we set as the
// container's name at create time.
func sandboxIDFromContainerName(name string) string {
	name = strings.TrimSpace(name)
	name = strings.TrimPrefix(name, "/")
	return name
}

// WritableLayerBytes implements runtime.WritableLayerSizer: the container's
// SizeRw (bytes written to its writable layer), which dockerd computes on a
// size=true inspect.
func (c *Client) WritableLayerBytes(ctx context.Context, containerRef string) (int64, error) {
	var out struct {
		SizeRw *int64 `json:"SizeRw"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/containers/"+url.PathEscape(containerRef)+"/json", url.Values{"size": {"true"}}, nil, nil, &out); err != nil {
		return 0, fmt.Errorf("inspect container size: %w", err)
	}
	if out.SizeRw == nil {
		return 0, nil
	}
	return *out.SizeRw, nil
}
