package containerd

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/runtime/allowedports"
	dockerpkg "github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/docker/netrules"
)

// Config holds containerd-driver settings projected from daemon config.
type Config struct {
	Socket             string
	Namespace          string
	ToolboxBinaryPath  string
	ToolboxMountPath   string
	ToolboxPort        int
	Privileged         bool
	ResourceLimitsOff  bool
	PidsLimit          int64
	DefaultRuntime     string
	WaitTimeout        time.Duration
	ToolboxWaitTimeout time.Duration
	ReadyEnabled       bool
	ReadyDir           string
	ReadinessPollInit  time.Duration
	ReadinessPollMax   time.Duration
	PullMaxConcurrent  int
	PullFailureBackoff time.Duration
	HTTPClientTimeout  time.Duration
	LogDir             string
	RunDir             string
	NativeNetnsPool    bool
	// CgroupParent, when set, puts every sandbox's cgroup at
	// <CgroupParent>/<id> (see cgroup_parent.go).
	CgroupParent string
	// CgroupParentFile is where the runtime container publishes the
	// parent; privilege mode single reads it again on each new
	// connection to containerd (cgroup_parent_moved.go). Empty: no check.
	CgroupParentFile string
	// DiskQuota enforces DiskGB as an XFS project quota on each sandbox's
	// writable layer (disk_quota.go).
	DiskQuota bool
}

// FromDaemonConfig maps internal config into driver-local settings.
func FromDaemonConfig(cfg config.Config) Config {
	// Resolve runDir's fallback FIRST so the log dir derives from the effective
	// run dir — otherwise an empty ContainerdRunDir would place logs at "/logs"
	// (host root) while files land under the real default.
	runDir := cfg.ContainerdRunDir
	if runDir == "" {
		runDir = config.DefaultContainerdRunDir
	}
	logDir := cfg.ContainerdLogDir
	if logDir == "" {
		logDir = runDir + "/logs"
	}
	return Config{
		Socket:             cfg.ContainerdSocket,
		Namespace:          cfg.ContainerdNamespace,
		ToolboxBinaryPath:  cfg.ToolboxBinaryPath,
		ToolboxMountPath:   cfg.ToolboxMountPath,
		ToolboxPort:        cfg.ToolboxPort,
		Privileged:         cfg.ContainerPrivileged,
		ResourceLimitsOff:  cfg.ResourceLimitsOff,
		PidsLimit:          int64(cfg.SandboxPidsLimit),
		DefaultRuntime:     cfg.Runtime,
		WaitTimeout:        cfg.DockerRuntimeWaitTimeout,
		ToolboxWaitTimeout: cfg.ToolboxWaitTimeout,
		ReadyEnabled:       cfg.ContainerdReadySocketEffective(),
		ReadyDir:           cfg.DockerReadySocketDir(),
		ReadinessPollInit:  cfg.DockerReadinessPollInitial,
		ReadinessPollMax:   cfg.DockerReadinessPollMax,
		PullMaxConcurrent:  cfg.ImagePullMaxConcurrent,
		PullFailureBackoff: cfg.ImagePullFailureBackoff,
		HTTPClientTimeout:  cfg.HTTPClientTimeout,
		LogDir:             logDir,
		RunDir:             runDir,
		NativeNetnsPool:    cfg.ContainerdNativeNetnsPoolEnabled,
		CgroupParent:       cfg.ContainerdCgroupParent,
		CgroupParentFile:   cfg.ContainerdCgroupParentFile,
		DiskQuota:          cfg.ContainerdDiskQuota,
	}
}

// Driver implements runtime.ContainerRuntime against a local containerd.
type Driver struct {
	logger *slog.Logger
	cfg    Config
	// networkRules is the host firewall: netrules in process in privilege
	// mode single, the root helper in split (SetHostFirewall). Nil: off.
	networkRules HostFirewall

	// clientMu single-flights lazy connection establishment so a burst of
	// concurrent first-creates dials containerd once instead of racing on the
	// client field and leaking all-but-one gRPC connection.
	clientMu sync.Mutex
	client   *Client
	// parentMoved hears, once, that the runtime container names another
	// cgroup parent (cgroup_parent_moved.go): privilege mode single only.
	parentMoved cgroupParentWatch

	// pullGroup collapses concurrent pulls of the same ref; pullSem caps
	// concurrent pulls of distinct refs; pullFails rate-limits retries of a
	// ref that just failed. Together they replace dockerd's pull dedup.
	pullGroup  singleflight.Group
	pullSem    chan struct{}
	pullFailMu sync.Mutex
	// pullFails is each ref that failed within the backoff (see
	// pullFailure). Expired entries go at every new failure, so refs that
	// fail once and are never asked for again cannot grow it.
	pullFails map[string]pullFailure

	// aocrPullAuth is the node-local cluster PAT presented on a cache-miss pull
	// of an AOCR `cluster/...` ref when the caller supplied no credential (the
	// cross-node create-from-snapshot shape). nil = anonymous pulls. Set once
	// at boot via ConfigureAOCRPullAuth, before any create or warm-pool refill
	// can read it, so it needs no lock. See aocr_pull_auth.go.
	aocrPullAuth *dockerpkg.AOCRPullAuth

	warmPool WarmPool
	netns    NetnsHandoff
	// claimLeftovers holds failed warm claims whose container the pool
	// has not removed yet (claim_leftovers.go).
	claimLeftovers claimLeftovers
	// helper is the root helper in privilege mode split
	// (privilege_split.go); nil in single mode. parts is its container
	// parts (split_files.go), when the helper client has them.
	helper RootHelper
	parts  ContainerParts
	// parkSockets names warm-pool slots' park sockets in the helper's
	// folder (split_park.go).
	parkSockets ParkSockets
	// moves takes gVisor moves' checkpoints through the helper
	// (split_moves.go); nil in single mode and with moves off.
	moves MoveHelper
	// imageUsers caches what the helper resolved images' users to
	// (split_create.go).
	imageUsers imageUserCache
	// imageConfigs caches what split creates use of image configs, bounded
	// in entries and bytes (split_create.go).
	imageConfigs imageConfigCache
	// cgroupMarker marks a started sandbox's group for F10 through the
	// root helper in privilege mode split (SetCgroupMarker); nil in single
	// mode, which writes the group's files itself.
	cgroupMarker CgroupMarker

	// startLocks serializes starts of one container: a start deletes the
	// stopped task, binds the container's park socket and creates a new
	// task, and two at once would unlink each other's socket and race for
	// the one task. Entries live only while a start holds or waits on them.
	startMu    sync.Mutex
	startLocks map[string]*startLock

	// drainedTasks maps a container ID to the *taskLog this process drains
	// its output into (logio.go). A running task missing from it gets
	// re-attached by ListManaged.
	drainedTasks sync.Map

	// diskQuotaReady latches the one-time check that the snapshots'
	// filesystem enforces project quotas; diskQuotaMu single-flights it.
	diskQuotaReady atomic.Bool
	diskQuotaMu    sync.Mutex

	// allowed is the port list each container's toolboxd holds, so a push
	// that changes nothing is skipped (allowed_ports.go). toolboxAddr is
	// where a container's toolboxd answers; nil is ContainerIP:ToolboxPort,
	// and tests point it at a fake toolboxd.
	allowed     allowedports.Known
	toolboxAddr func(containerIP string) string
}

type startLock struct {
	mu   sync.Mutex
	refs int
}

// lockStart takes the start lock of containerRef and returns its release.
func (d *Driver) lockStart(containerRef string) func() {
	d.startMu.Lock()
	if d.startLocks == nil {
		d.startLocks = make(map[string]*startLock)
	}
	l := d.startLocks[containerRef]
	if l == nil {
		l = &startLock{}
		d.startLocks[containerRef] = l
	}
	l.refs++
	d.startMu.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		d.startMu.Lock()
		if l.refs--; l.refs == 0 {
			delete(d.startLocks, containerRef)
		}
		d.startMu.Unlock()
	}
}

// New constructs a Driver. The containerd connection is lazy — Ping and
// Create establish it on first use so unit tests can inject a fake client.
func New(cfg Config, rules *netrules.Manager, logger *slog.Logger) *Driver {
	if logger == nil {
		logger = slog.Default()
	}
	var sem chan struct{}
	if cfg.PullMaxConcurrent > 0 {
		sem = make(chan struct{}, cfg.PullMaxConcurrent)
	}
	d := &Driver{
		logger:    logger,
		cfg:       cfg,
		pullSem:   sem,
		pullFails: make(map[string]pullFailure),
	}
	// A nil *Manager must stay a nil interface: every rule method checks
	// for no firewall with one nil check.
	if rules != nil {
		d.networkRules = rules
	}
	return d
}

// SetNetnsHandoff wires the native netns pool (Phase 2). Nil disables it.
func (d *Driver) SetNetnsHandoff(h NetnsHandoff) {
	d.netns = h
}
func (d *Driver) SetClient(c *Client) {
	d.clientMu.Lock()
	defer d.clientMu.Unlock()
	d.client = c
}

// connectFn dials containerd; tests override to avoid a live socket.
var connectFn = Connect

func (d *Driver) ensureClient() (*Client, error) {
	d.clientMu.Lock()
	defer d.clientMu.Unlock()
	if d.client != nil {
		return d.client, nil
	}
	var c *Client
	var err error
	switch {
	case d.helper != nil:
		c, err = connectHelperFn(d.helper, d.cfg.Namespace)
	case d.cfg.CgroupParentFile != "":
		c, err = connectCheckedFn(d.cfg.Socket, d.cfg.Namespace, d.checkCgroupParent)
	default:
		c, err = connectFn(d.cfg.Socket, d.cfg.Namespace)
	}
	if err != nil {
		return nil, err
	}
	d.client = c
	return c, nil
}

// Ping verifies containerd is reachable.
func (d *Driver) Ping(ctx context.Context) error {
	client, err := d.ensureClient()
	if err != nil {
		return err
	}
	return client.Ping(ctx)
}
