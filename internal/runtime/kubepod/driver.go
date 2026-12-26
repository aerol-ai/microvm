// Package kubepod is the pod-mode runtime driver
// (plans/security-gaps-m1-m4.md M4, §6.2): each sandbox is a Kubernetes pod
// of its own, made with a RuntimeClass (gVisor, Kata, or the cluster's
// own), so the worker that makes them needs no privilege at all. The
// worker's only rights are pods create, delete, get, list and watch in the
// sandbox namespace.
//
// The pod's name is made from the sandbox ID alone (podName: the ID and
// "-0"), so the part before its last "-" is the sandbox's own, which the
// AWS VPC CNI's network policies need (podNameSuffix). The API server
// keeps one object per name, so it refuses a second pod for a sandbox
// while an earlier one still exists, on this worker or any other (plan
// D17). A pod an earlier release made has the ID alone as its name
// (legacyPodName); a create reads that name too before it makes a pod
// (earlierNameTaken), so the fence holds across the upgrade.
//
// Nothing secret goes into a pod spec, which etcd stores in the clear: the
// toolbox token and env reach toolboxd over the worker's pinned mTLS link
// instead (plan D8, podlink.go). In cluster mode a failover.policy=recreate
// sandbox's pod also holds a lease its worker renews over that link, and
// ends itself when the lease runs out (plan D17, lease.go).
package kubepod

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/podtrust"
	"github.com/aerol-ai/microvm/internal/rootpolicy"
	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/internal/runtime/allowedports"
	"github.com/aerol-ai/microvm/pkg/createtiming"
	dockerpkg "github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
)

// Config is the driver's settings.
type Config struct {
	// Namespace holds the sandbox pods, and nothing else of AerolVM's.
	Namespace string
	// WorkerID is this worker's node ID. It labels every pod the worker
	// makes, so the worker lists only its own.
	WorkerID string
	// RuntimeClasses maps an AerolVM runtime name (gvisor, kata, ...) to
	// the RuntimeClass its pods get. A runtime not listed is refused,
	// never run under another class (plan R18).
	RuntimeClasses map[string]string
	// DefaultRuntime is the runtime of a create that names none. Empty is
	// allowed only when RuntimeClasses has one entry, which is then the
	// default.
	DefaultRuntime string
	// ToolboxImage holds toolboxd at ToolboxPath. Its init container
	// copies toolboxd into each sandbox pod.
	ToolboxImage string
	ToolboxPath  string
	// NodeSelector and Tolerations go on every sandbox pod, to keep
	// sandboxes on machines of their own. Nil: any machine.
	NodeSelector map[string]string
	Tolerations  []Toleration
	// ToolboxPort is where toolboxd listens in the pod.
	ToolboxPort int
	// SpecDir keeps each sandbox's pod spec on the worker's state volume
	// (specs.go).
	SpecDir string
	// StartTimeout bounds the wait for a new pod to run with an address:
	// scheduling and the image pull happen inside it.
	StartTimeout time.Duration
	// StopTimeout bounds the wait for a deleted pod to be gone.
	StopTimeout time.Duration
	// StopGrace is the pod's termination grace period: how long a stop
	// gives the sandbox's processes after SIGTERM.
	StopGrace time.Duration
	// WorkerCAConfigMap is the ConfigMap in Namespace that holds the
	// worker CA's certificate under podtrust.WorkerCAFile: what toolboxd
	// checks this worker's certificate against.
	WorkerCAConfigMap string
	// ClientCertificate is this worker's node certificate (signed by that
	// CA, naming WorkerID), asked for on every handshake so a renewed one
	// is used.
	ClientCertificate func() (*tls.Certificate, error)
	// AdoptPort is toolboxd's mTLS port in the pod
	// (podtrust.DefaultAdoptPort when zero).
	AdoptPort int
	// Lease turns the lease fence on (plan D17, lease.go): the most one
	// renewal gives a failover.policy=recreate sandbox's pod, which ends
	// itself when its lease runs out. The cluster's ownership lease in
	// cluster mode. Zero: off, for single-node mode, where no other worker
	// can be handed a sandbox and no pod gets a lease.
	Lease time.Duration
	// LeaseEnd is until when this worker may let a sandbox's pod run: the
	// end of its own ownership lease, on its own clock (internal/service
	// PodLeaseEnd). false: nothing to grant now, and the pod's lease runs
	// down. Required when Lease is set.
	LeaseEnd func(sandboxID string) (time.Time, bool)
	// Egress points every sandbox pod at the egress gateway (egress.go).
	// nil: pods use the cluster's DNS and network as they are, and network
	// rules are refused.
	Egress *EgressConfig
	// Zone is this worker's zone (SB_NODE_ZONE). Set, every sandbox pod is
	// pinned to machines of that zone (the well-known zone label), so a
	// worker and its sandboxes share one failure domain: a zone lost takes
	// both, and the failover moves what can move to a worker elsewhere.
	// Unpinned, a zone's loss could cut a live worker's sandboxes off, or
	// leave sandboxes running whose worker (and egress gateway) is gone.
	// Empty: the pods go wherever the scheduler puts them.
	Zone string
}

// LabelZone is the zone label Kubernetes and every cloud set on a Node.
const LabelZone = "topology.kubernetes.io/zone"

const (
	// defaultToolboxPort is toolboxd's own default (SB_TOOLBOX_PORT).
	defaultToolboxPort  = 2280
	defaultToolboxPath  = "/usr/local/bin/toolboxd"
	defaultStartTimeout = 3 * time.Minute
	defaultStopTimeout  = time.Minute
	defaultStopGrace    = 10 * time.Second
	// destroyGrace is the grace a destroy gives: nothing of the sandbox is
	// kept, so there is nothing to finish. Never zero (Client.DeletePod).
	destroyGrace = time.Second
	// undoTimeout bounds the clean-up of a create or start that failed. It
	// runs on a context of its own: the caller's may be what ran out.
	undoTimeout = 30 * time.Second
)

// ErrOldPodPresent is a create or start that found an earlier pod of the
// same sandbox still there: another worker's, or one still stopping. The
// new pod is made only once that one is gone, so two copies of a sandbox
// never run at once (plan D17). A later try may succeed: it is a
// models.ErrEarlierCopyPresent, which the cluster's owner watcher waits out
// instead of moving the sandbox on.
var ErrOldPodPresent error = oldPodError{}

type oldPodError struct{}

func (oldPodError) Error() string { return "kubepod: an earlier pod of this sandbox still exists" }
func (oldPodError) Unwrap() error { return models.ErrEarlierCopyPresent }

// Driver implements runtime.Runtime with one pod per sandbox. Safe for
// concurrent use; the service serializes calls for one sandbox.
type Driver struct {
	cfg    Config
	client *Client
	specs  *specStore
	logger *slog.Logger
	// cache is the watch's view of this worker's pods (watch.go), used
	// while RunWatch keeps it live.
	cache *podCache
	// pollMin and pollMax bound the backoff of the waits for a pod to run
	// or to go while there is no live watch; retryMin and retryMax, the
	// watch's own retries. Tests shrink them.
	pollMin, pollMax   time.Duration
	retryMin, retryMax time.Duration
	// undoWait bounds a failed create's clean-up (undoTimeout; tests
	// shrink it).
	undoWait time.Duration
	// listenWait bounds the wait for a new pod's toolboxd to listen
	// (linkListenTimeout; tests shrink it).
	listenWait time.Duration
	// shortWatch is the shortWatch constant; tests shrink it.
	shortWatch time.Duration
	// verifier checks a pod's proof of who it is (podidentity.go); links
	// are the pinned channels to pods that passed it (podlink.go).
	verifier *tokenVerifier
	linkMu   sync.Mutex
	links    map[string]*podLink
	// handOverFn is handOver; unit tests that run no toolboxd replace it.
	handOverFn func(ctx context.Context, p *Pod, ip, sandboxID, token string, env map[string]string) error
	// allowed is the port list each pod's toolboxd holds, by pod name, so
	// a push that changes nothing is skipped (allowed_ports.go).
	allowed allowedports.Known
	// renewMu guards renewals, each fenced pod's renewal state (lease.go),
	// and takeovers, the earlier pods of sandboxes this worker is taking
	// over, with when it first met each.
	renewMu   sync.Mutex
	renewals  map[string]*renewal
	takeovers map[string]takeover
	// lastLeased is the fenced pods of the last list that worked, renewed
	// while the API server cannot be listed; listFailing logs that once.
	lastLeased  []*Pod
	listFailing bool
	// renewNow asks RunLease for a pass at once (RenewNow).
	renewNow chan struct{}
	// toolboxVersions is the toolboxd versions other than this worker's
	// that an adopt met, each logged once (noteToolboxVersion).
	toolboxVersions sync.Map

	// The warm pool (warm.go). warmMu guards: warm and parkGW, set once
	// at wiring; parked, the pool pods this process made and has not
	// handed to a create; claims (pool pod -> sandbox) and claimed
	// (sandbox -> pool pod), the pool pods that are sandboxes, read from
	// their kept specs at start. A leaf lock: nothing is called under it.
	warmMu  sync.Mutex
	warm    WarmPool
	parkGW  ParkGateway
	parked  map[string]*parkedPod
	claims  map[string]string
	claimed map[string]string
	// parkProve proves a newly parked pod (link), and claimCheck makes a
	// fresh handshake to a parked pod before a claim reports its address;
	// tests that run no toolboxd replace them.
	parkProve  func(ctx context.Context, name, uid, ip string) error
	claimCheck func(ctx context.Context, name, uid, ip string) error
	// creating is the sandbox IDs a Create of this driver is running for
	// (guarded by warmMu): a second, concurrent create of one ID is a
	// duplicate, whichever path the first took.
	creating map[string]bool
}

var _ sbruntime.Runtime = (*Driver)(nil)

var (
	labelValue = regexp.MustCompile(`^([A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?)$`)
	dnsName    = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
)

// New checks cfg and returns a driver that talks to the API server through
// client.
func New(cfg Config, client *Client, logger *slog.Logger) (*Driver, error) {
	if client == nil {
		return nil, errors.New("kubepod: a Kubernetes client is required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	cfg.Namespace = strings.TrimSpace(cfg.Namespace)
	if len(cfg.Namespace) > 63 || !dnsLabel.MatchString(cfg.Namespace) {
		return nil, fmt.Errorf("kubepod: namespace %q is not a Kubernetes namespace name", cfg.Namespace)
	}
	cfg.WorkerID = strings.TrimSpace(cfg.WorkerID)
	if len(cfg.WorkerID) > 63 || !labelValue.MatchString(cfg.WorkerID) {
		return nil, fmt.Errorf("kubepod: worker ID %q cannot be a label value (63 characters at most: letters, digits, '-', '_', '.')", cfg.WorkerID)
	}
	cfg.Zone = strings.TrimSpace(cfg.Zone)
	if cfg.Zone != "" && (len(cfg.Zone) > 63 || !labelValue.MatchString(cfg.Zone)) {
		return nil, fmt.Errorf("kubepod: zone %q cannot be a label value (63 characters at most: letters, digits, '-', '_', '.')", cfg.Zone)
	}
	if len(cfg.RuntimeClasses) == 0 {
		return nil, errors.New("kubepod: no runtime is offered: map at least one runtime to a RuntimeClass")
	}
	classes := make(map[string]string, len(cfg.RuntimeClasses))
	for rt, class := range cfg.RuntimeClasses {
		rt, class = strings.TrimSpace(rt), strings.TrimSpace(class)
		if rt == "" {
			return nil, errors.New("kubepod: a runtime name in the RuntimeClass map is empty")
		}
		if len(class) > 253 || !dnsName.MatchString(class) {
			return nil, fmt.Errorf("kubepod: runtime %q maps to %q, which is not a RuntimeClass name", rt, class)
		}
		classes[rt] = class
	}
	cfg.RuntimeClasses = classes
	cfg.DefaultRuntime = strings.TrimSpace(cfg.DefaultRuntime)
	if cfg.DefaultRuntime == "" && len(classes) == 1 {
		for rt := range classes {
			cfg.DefaultRuntime = rt
		}
	}
	if _, ok := classes[cfg.DefaultRuntime]; !ok {
		return nil, fmt.Errorf("kubepod: the default runtime %q has no RuntimeClass (offered: %s)", cfg.DefaultRuntime, strings.Join(sortedKeys(classes), ", "))
	}
	if strings.TrimSpace(cfg.ToolboxImage) == "" {
		return nil, errors.New("kubepod: the toolbox image is required")
	}
	if cfg.ToolboxPath == "" {
		cfg.ToolboxPath = defaultToolboxPath
	}
	if !filepath.IsAbs(cfg.ToolboxPath) {
		return nil, fmt.Errorf("kubepod: the toolbox path %q must be absolute", cfg.ToolboxPath)
	}
	if cfg.ToolboxPort == 0 {
		cfg.ToolboxPort = defaultToolboxPort
	}
	if cfg.ToolboxPort < 1 || cfg.ToolboxPort > 65535 {
		return nil, fmt.Errorf("kubepod: toolbox port %d is out of range", cfg.ToolboxPort)
	}
	if cfg.AdoptPort == 0 {
		cfg.AdoptPort = podtrust.DefaultAdoptPort
	}
	if cfg.AdoptPort < 1 || cfg.AdoptPort > 65535 || cfg.AdoptPort == cfg.ToolboxPort {
		return nil, fmt.Errorf("kubepod: adopt port %d is out of range or the toolbox port", cfg.AdoptPort)
	}
	cfg.WorkerCAConfigMap = strings.TrimSpace(cfg.WorkerCAConfigMap)
	if len(cfg.WorkerCAConfigMap) > 253 || !dnsName.MatchString(cfg.WorkerCAConfigMap) {
		return nil, fmt.Errorf("kubepod: the worker CA ConfigMap %q is not a ConfigMap name", cfg.WorkerCAConfigMap)
	}
	if cfg.ClientCertificate == nil {
		return nil, errors.New("kubepod: this worker's node certificate is required: toolboxd adopts only the worker it names")
	}
	switch {
	case cfg.Lease < 0 || cfg.Lease > 0 && cfg.Lease < time.Millisecond || cfg.Lease > podtrust.MaxLease:
		return nil, fmt.Errorf("kubepod: lease %s is out of range (1ms to %s)", cfg.Lease, podtrust.MaxLease)
	case cfg.Lease > 0 && cfg.LeaseEnd == nil:
		return nil, errors.New("kubepod: the lease fence needs this worker's ownership lease end (LeaseEnd)")
	}
	if err := checkEgress(cfg.Egress); err != nil {
		return nil, err
	}
	if cfg.StartTimeout <= 0 {
		cfg.StartTimeout = defaultStartTimeout
	}
	if cfg.StopTimeout <= 0 {
		cfg.StopTimeout = defaultStopTimeout
	}
	if cfg.StopGrace <= 0 {
		cfg.StopGrace = defaultStopGrace
	}
	if cfg.StopGrace < time.Second {
		cfg.StopGrace = time.Second
	}
	specs, err := newSpecStore(cfg.SpecDir)
	if err != nil {
		return nil, err
	}
	d := &Driver{
		cfg:        cfg,
		client:     client,
		specs:      specs,
		logger:     logger,
		cache:      newPodCache(),
		pollMin:    100 * time.Millisecond,
		pollMax:    time.Second,
		retryMin:   watchRetryMin,
		retryMax:   watchRetryMax,
		undoWait:   undoTimeout,
		listenWait: linkListenTimeout,
		shortWatch: shortWatch,
		verifier:   newTokenVerifier(client),
		links:      map[string]*podLink{},
		renewals:   map[string]*renewal{},
		takeovers:  map[string]takeover{},
		renewNow:   make(chan struct{}, 1),
		parked:     map[string]*parkedPod{},
		claims:     map[string]string{},
		claimed:    map[string]string{},
		creating:   map[string]bool{},
	}
	d.handOverFn = d.handOver
	d.parkProve = func(ctx context.Context, name, uid, ip string) error {
		_, err := d.link(ctx, name, uid, ip)
		return err
	}
	d.claimCheck = d.freshHandshake
	// The watch's events name the sandbox a pod serves, and none for a
	// parked pod (warm.go).
	d.cache.idOf = d.sandboxOf
	d.cache.ended = d.parkedGone
	if err := d.loadClaims(); err != nil {
		return nil, err
	}
	return d, nil
}

// notFound is the answer of the watch's view for a pod it does not hold:
// the same as the API server's 404, so callers need not tell them apart.
func notFound(name string) error {
	return &APIError{Method: "GET", Path: "(watch view) " + name, Code: 404, Reason: "NotFound", Message: "not in this worker's pods"}
}

// getPod reads one of this worker's pods: from the watch's view while it
// is live, else from the API server. The view holds only this worker's
// pods, so another worker's pod of the name reads as not found; callers
// treat the two alike.
func (d *Driver) getPod(ctx context.Context, name string) (*Pod, error) {
	if p, found, live := d.cache.lookup(name); live {
		if !found {
			return nil, notFound(name)
		}
		return p, nil
	}
	return d.client.GetPod(ctx, d.cfg.Namespace, name)
}

// pause waits for the next change while the watch is live (wake was taken
// before the read the caller is acting on), else for delay.
func (d *Driver) pause(ctx context.Context, wake <-chan struct{}, live bool, delay time.Duration) error {
	if live {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-wake:
			return nil
		}
	}
	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func (d *Driver) offeredRuntimes() []string { return sortedKeys(d.cfg.RuntimeClasses) }

// selector picks this worker's sandbox pods.
func (d *Driver) selector() string {
	return LabelComponent + "=" + componentSandbox + "," + LabelWorker + "=" + d.cfg.WorkerID
}

// owns reports whether p is a sandbox pod this worker made.
func (d *Driver) owns(p *Pod) bool {
	return p.Metadata.Labels[LabelWorker] == d.cfg.WorkerID &&
		p.Metadata.Labels[LabelComponent] == componentSandbox
}

func sandboxIDOf(p *Pod) string {
	if id := p.Metadata.Annotations[AnnotationSandboxID]; id != "" {
		return id
	}
	return p.Metadata.Name
}

// Create makes the sandbox's pod and waits until it runs with an address.
// The pod's spec is kept first, so a crash after the API call still leaves
// the worker knowing the pod. On a failed start the pod is deleted and its
// spec forgotten.
func (d *Driver) Create(ctx context.Context, req models.CreateSandboxRequest, sandboxID, toolboxToken string, hostMounts []mounts.ContainerBind) (*models.SandboxRuntimeState, error) {
	// Each step that succeeds closes a Server-Timing stage
	// (create_stages.go); nil, and close to free, when nothing times the
	// create.
	stages := startCreateStages(ctx)
	// The toolbox token and env never go into the pod spec (plan D8):
	// once the pod runs and has proved who it is, the worker hands them
	// to toolboxd over the pinned mTLS channel (handOver).
	sandboxID = strings.TrimSpace(sandboxID)
	if err := rootpolicy.ValidateID(sandboxID); err != nil {
		return nil, err
	}
	if reservedPodID(sandboxID) {
		return nil, fmt.Errorf("%w: %q", ErrReservedPodID, sandboxID)
	}
	if strings.TrimSpace(toolboxToken) == "" {
		return nil, errors.New("kubepod: a toolbox token is required")
	}
	if len(hostMounts) > 0 {
		return nil, ErrHostMountsNotSupported
	}
	// One create of an ID at a time in this driver. The service holds a
	// create lease per ID, but a warm claim gives the sandbox a pod with
	// another name, so the API server's one-pod-per-name no longer catches
	// a duplicate that got past it.
	if !d.beginCreate(sandboxID) {
		return nil, fmt.Errorf("%w: a create of sandbox %s is already running on this worker", dockerpkg.ErrSandboxContainerExists, sandboxID)
	}
	defer d.endCreate(sandboxID)
	if claimed := d.podFor(sandboxID); isParkName(claimed) {
		// A warm claim already gave this sandbox a pod here.
		return nil, fmt.Errorf("%w: sandbox %s already has pod %s on this worker", dockerpkg.ErrSandboxContainerExists, sandboxID, claimed)
	}
	p, err := d.renderPod(req, sandboxID)
	if err == nil {
		stages.mark("kubepod_spec")
		err = d.applyEgress(ctx, p)
	}
	if err != nil {
		return nil, err
	}
	stages.mark("kubepod_egress_addr")
	name := p.Metadata.Name
	// This worker made this sandbox before, under either name; it is
	// running or stopped. Local files only: a warm create pays no call.
	if err := d.madeHere(sandboxID, name); err != nil {
		return nil, err
	}
	// A parked pod that is exactly this pod, if the pool has one: no
	// Kubernetes write (warm.go).
	if state, served, err := d.tryWarm(ctx, req, p, sandboxID, toolboxToken); served || err != nil {
		if err == nil {
			stages.done()
		}
		return state, err
	}
	// The pool timed its own part (kubepod_pool).
	stages.restart()
	// A fenced pod is made only with a grant to give it (a worker that
	// has just started has none before its first read): never a pod that
	// would run, unadopted, and be undone.
	if err := d.requireGrant(p, sandboxID); err != nil {
		return nil, err
	}
	// The fence's other name: a pod an earlier release made for this
	// sandbox is under legacyPodName, which the API server's one pod per
	// name does not guard for this create. One read, before anything is
	// kept or made.
	if err := d.earlierNameTaken(ctx, sandboxID, d.fenced(req)); err != nil {
		return nil, err
	}
	stages.mark("kubepod_fence")
	if err := d.specs.put(p); err != nil {
		return nil, err
	}
	stages.mark("kubepod_keep")
	created, err := d.client.CreatePod(ctx, d.cfg.Namespace, p)
	if err != nil {
		if isAlreadyExists(err) {
			return nil, d.nameTaken(ctx, name, sandboxID, d.fenced(req))
		}
		d.undoUnanswered(ctx, err, name, sandboxID)
		d.forget(name)
		return nil, err
	}
	stages.mark("kubepod_api_create")
	d.forgetTakeover(name)
	d.forgetTakeover(legacyPodName(sandboxID))
	seen := stages.waitSeen()
	state, err := d.waitRunningSeen(ctx, name, created.Metadata.UID, seen)
	if err == nil {
		stages.waited(seen)
		// The pod has its address and nothing of the sandbox runs yet:
		// the caller attaches the address (pod mode's egress) before the
		// adopt starts the sandbox's command, and a failed attach starts
		// nothing.
		if err = sbruntime.NotifyAddressReady(ctx, state.ContainerIP); err == nil {
			stages.mark("kubepod_address")
			err = d.handOverFresh(ctx, created, state.ContainerIP, sandboxID, toolboxToken, req.Env)
		}
		if err != nil {
			sbruntime.NotifyReleasingAddress(ctx, state.ContainerIP)
		}
	}
	if err != nil {
		d.undo(ctx, name, created.Metadata.UID, true)
		return nil, err
	}
	// Only the hand-over is left to close: every step before it closed
	// its own stage, and any failure returned above.
	stages.mark("kubepod_handover")
	stages.done()
	return state, nil
}

// handOver proves the pod at ip is p, then adopts it with the sandbox's
// toolbox token and env, all on the pod's pinned channel (podlink.go).
// Nothing secret leaves the worker before the proof holds. A fenced pod
// gets its lease first: it takes no adopt without one (lease.go).
func (d *Driver) handOver(ctx context.Context, p *Pod, ip, sandboxID, token string, env map[string]string) error {
	l, err := d.link(ctx, p.Metadata.Name, p.Metadata.UID, ip)
	if err != nil {
		return err
	}
	// kubepod_lease and kubepod_adopt (create_stages.go); a link that had
	// to prove the pod timed that itself (proveWhenListening).
	clock := createtiming.StartClock(ctx)
	if leaseOf(p) > 0 {
		if err := d.renew(ctx, l, sandboxID); err != nil {
			return err
		}
		clock.Mark("kubepod_lease")
	}
	if err := d.adopt(ctx, l, sandboxID, token, env); err != nil {
		return err
	}
	clock.Mark("kubepod_adopt")
	return nil
}

var (
	_ sbruntime.IdentityStarter    = (*Driver)(nil)
	_ sbruntime.EnvIdentityStarter = (*Driver)(nil)
)

// StartWithIdentity is StartWithIdentityEnv with no env.
func (d *Driver) StartWithIdentity(ctx context.Context, containerRef, sandboxID, toolboxToken string) (*models.SandboxRuntimeState, error) {
	return d.StartWithIdentityEnv(ctx, containerRef, sandboxID, toolboxToken, nil)
}

// StartWithIdentityEnv starts the sandbox's pod (Start) and hands it its
// toolbox token and env again: a pod made again by a start is a new
// toolboxd with neither. The env is read first, so a failed read starts
// nothing; a hand-over that fails stops the pod again, so a failed start
// leaves the sandbox stopped. For a pod that was already running it
// re-sends the same token and env (toolboxd keeps the first token and
// takes the env again). In pod mode a start must come through here: plain
// Start makes the pod, but it serves nothing until adopted.
func (d *Driver) StartWithIdentityEnv(ctx context.Context, containerRef, sandboxID, toolboxToken string, loadEnv sbruntime.AdoptEnvLoader) (*models.SandboxRuntimeState, error) {
	if strings.TrimSpace(toolboxToken) == "" {
		return nil, errors.New("kubepod: a toolbox token is required")
	}
	var env map[string]string
	if loadEnv != nil {
		var err error
		if env, err = loadEnv(ctx); err != nil {
			return nil, fmt.Errorf("kubepod: the sandbox's env: %w", err)
		}
	}
	state, p, made, err := d.startPod(ctx, containerRef)
	if err != nil {
		return nil, err
	}
	// As at create: the new pod's address is attached before the adopt,
	// and a failed attach starts nothing.
	err = sbruntime.NotifyAddressReady(ctx, state.ContainerIP)
	if err == nil {
		if made {
			err = d.handOverFresh(ctx, p, state.ContainerIP, sandboxID, toolboxToken, env)
		} else {
			// The pod was running: its toolboxd keeps the list it holds
			// (adopting it again with the same identity changes nothing),
			// so what was recorded for it stays (allowed_ports.go).
			err = d.handOverFn(ctx, p, state.ContainerIP, sandboxID, toolboxToken, env)
		}
	}
	if err != nil {
		sbruntime.NotifyReleasingAddress(ctx, state.ContainerIP)
		d.undo(ctx, p.Metadata.Name, p.Metadata.UID, false)
		return nil, err
	}
	return state, nil
}

// nameTaken explains a create the API server refused because a pod of that
// name exists. Only this worker's own running pod for the same sandbox is a
// duplicate create, the error the service answers with the sandbox it
// already has. Another worker's pod of the same sandbox, met by a create
// that takes the sandbox over (takeover: a fenced create), is retired
// (lease.go); anything else is refused without touching that pod.
func (d *Driver) nameTaken(ctx context.Context, name, sandboxID string, takeover bool) error {
	existing, err := d.client.GetPod(ctx, d.cfg.Namespace, name)
	if err != nil {
		d.forget(name)
		if isNotFound(err) {
			return fmt.Errorf("%w: pod %s went away during the create; try again", ErrOldPodPresent, name)
		}
		return err
	}
	if other := sandboxIDOf(existing); other != sandboxID {
		d.forget(name)
		return fmt.Errorf("kubepod: pod name %s is held by sandbox %q", name, other)
	}
	err = d.earlierPod(ctx, existing, takeover)
	if !errors.Is(err, dockerpkg.ErrSandboxContainerExists) {
		// Not this worker's live pod of the sandbox: the spec just kept
		// was for a pod that was not made.
		d.forget(name)
	}
	return err
}

// earlierPod answers a create of a sandbox that met existing, a pod of the
// same sandbox under one of its names (nameTaken; earlierNameTaken for the
// name an earlier release gave it). Only this worker's own live pod is a
// duplicate create, the error the service answers with the sandbox it
// already has. Another worker's pod, met by a create that takes the
// sandbox over (takeover: a fenced create), is retired (lease.go);
// anything else is refused without touching that pod.
func (d *Driver) earlierPod(ctx context.Context, existing *Pod, takeover bool) error {
	name := existing.Metadata.Name
	switch {
	case !d.owns(existing):
		if takeover && existing.Metadata.Labels[LabelComponent] == componentSandbox {
			return d.retire(ctx, existing)
		}
		return fmt.Errorf("%w: pod %s belongs to worker %q", ErrOldPodPresent, name, existing.Metadata.Labels[LabelWorker])
	case existing.Metadata.DeletionTimestamp != nil:
		if takeover && leaseOf(existing) > 0 {
			// This worker's own fenced pod, stuck stopping on a node that
			// cannot be reached: no longer renewed (a stopping pod is not
			// leased), so retire removes it once its lease surely ran out,
			// rather than the recreate waiting on it for good.
			return d.retire(ctx, existing)
		}
		return fmt.Errorf("%w: pod %s is still stopping", ErrOldPodPresent, name)
	}
	// Ours and live: a retried or concurrent create, or a failed earlier
	// create's leftover that the service then removes.
	return fmt.Errorf("%w: pod %s already exists", dockerpkg.ErrSandboxContainerExists, name)
}

// earlierNameTaken is the fence's check of the name an earlier release gave
// sandboxID's pod (legacyPodName): a create makes its pod only once no pod
// of this sandbox is there either, on this worker or any other. So it reads
// the API server, not the watch's view, which holds this worker's pods
// alone. A pod of another sandbox there is not in the way: an ID's earlier
// name can be another sandbox's pod name now ("a-0" is sandbox "a"'s pod,
// and was sandbox "a-0"'s). A read that fails fails the create: the fence
// cannot say the name is free.
func (d *Driver) earlierNameTaken(ctx context.Context, sandboxID string, takeover bool) error {
	old := legacyPodName(sandboxID)
	existing, err := d.client.GetPod(ctx, d.cfg.Namespace, old)
	switch {
	case isNotFound(err):
		return nil
	case err != nil:
		return fmt.Errorf("kubepod: read pod %s, the earlier name of sandbox %s's pod: %w", old, sandboxID, err)
	case sandboxIDOf(existing) != sandboxID:
		return nil
	}
	return d.earlierPod(ctx, existing, takeover)
}

// otherNameTaken is earlierNameTaken for a start that makes fenced pod p
// again: the sandbox's name p does not have (podName or legacyPodName) is
// read, and a pod of the sandbox there, anyone's, stops the start, as a
// pod at p's own name does (ErrOldPodPresent). A start never takes a
// sandbox over, so it retires nothing. Only fenced pods: a sandbox another
// worker can be handed is the only one whose other name can hold a pod
// that this worker's create did not meet.
func (d *Driver) otherNameTaken(ctx context.Context, p *Pod) error {
	id := sandboxIDOf(p)
	for _, other := range []string{podName(id), legacyPodName(id)} {
		if other == p.Metadata.Name {
			continue
		}
		existing, err := d.client.GetPod(ctx, d.cfg.Namespace, other)
		switch {
		case isNotFound(err):
			continue
		case err != nil:
			return fmt.Errorf("kubepod: read pod %s, the other name of sandbox %s's pod: %w", other, id, err)
		case sandboxIDOf(existing) != id:
			continue
		}
		return fmt.Errorf("%w: sandbox %s still has pod %s (worker %q)", ErrOldPodPresent, id, other, existing.Metadata.Labels[LabelWorker])
	}
	return nil
}

// madeHere refuses a create of sandbox id that this worker made before: a
// kept spec under the name it gets now, or under the one an earlier
// release gave it (legacyPodName). A readable spec under either name that
// names another sandbox is that sandbox's: under the earlier name it is
// not in the way (see earlierNameTaken); under this create's own name it
// holds the name, and the create is refused as nameTaken refuses it.
func (d *Driver) madeHere(id, name string) error {
	for _, n := range []string{name, legacyPodName(id)} {
		kept, err := d.specs.has(n)
		if err != nil {
			return err
		}
		if !kept {
			continue
		}
		if p, err := d.specs.get(n); err == nil {
			if other := sandboxIDOf(p); other != id {
				if n == name {
					return fmt.Errorf("kubepod: pod name %s is held by sandbox %q", n, other)
				}
				continue
			}
		}
		return fmt.Errorf("%w: sandbox %s already has a pod on this worker (%s)", dockerpkg.ErrSandboxContainerExists, id, n)
	}
	return nil
}

// Start makes a stopped sandbox's pod again from its kept spec. A pod that
// still runs is left alone (Start is idempotent); one that ended, or is
// stopping, must be gone first, since the new one takes its name.
func (d *Driver) Start(ctx context.Context, containerRef string) (*models.SandboxRuntimeState, error) {
	state, _, _, err := d.startPod(ctx, containerRef)
	return state, err
}

// startPod is Start that also returns the pod it left running: the one it
// found running, or the one it made, and whether it made it (a new pod's
// toolboxd holds no port list; a running one keeps its own).
// StartWithIdentityEnv hands over to that pod; it used to read the pod
// again, and a failed second read left the pod running and not adopted
// (review of #1522).
func (d *Driver) startPod(ctx context.Context, containerRef string) (*models.SandboxRuntimeState, *Pod, bool, error) {
	name := d.podFor(containerRef)
	if d.parkedOnly(name) {
		return nil, nil, false, fmt.Errorf("kubepod: %s is a parked pod, no sandbox: %w", name, sbruntime.ErrInstanceNotFound)
	}
	p, err := d.getPod(ctx, name)
	switch {
	case err == nil:
		if !d.owns(p) {
			return nil, nil, false, fmt.Errorf("%w: pod %s belongs to worker %q", ErrOldPodPresent, name, p.Metadata.Labels[LabelWorker])
		}
		if p.Metadata.DeletionTimestamp == nil && !ended(p) {
			state, err := d.waitRunning(ctx, name, p.Metadata.UID)
			return state, p, false, err
		}
		if p.Metadata.DeletionTimestamp == nil {
			if err := d.client.DeletePod(ctx, d.cfg.Namespace, name, p.Metadata.UID, d.cfg.StopGrace); err != nil && !isNotFound(err) && !isConflict(err) {
				return nil, nil, false, err
			}
		}
		if err := d.waitGone(ctx, name, p.Metadata.UID, d.cfg.StopTimeout); err != nil {
			return nil, nil, false, err
		}
	case !isNotFound(err):
		return nil, nil, false, err
	}
	// Whatever link this worker held to the pod of that name is stale now.
	d.forgetLink(name)
	kept, err := d.specs.get(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, false, fmt.Errorf("kubepod: sandbox %s has no pod and no kept spec: %w", containerRef, sbruntime.ErrInstanceNotFound)
	}
	if err != nil {
		return nil, nil, false, err
	}
	fresh, err := d.rebuild(ctx, kept, name)
	if err != nil {
		return nil, nil, false, err
	}
	if err := d.requireGrant(fresh, sandboxIDOf(fresh)); err != nil {
		return nil, nil, false, err
	}
	if leaseOf(fresh) > 0 {
		if err := d.otherNameTaken(ctx, fresh); err != nil {
			return nil, nil, false, err
		}
	}
	created, err := d.client.CreatePod(ctx, d.cfg.Namespace, fresh)
	if err != nil {
		if isAlreadyExists(err) {
			return nil, nil, false, fmt.Errorf("%w: pod %s came back while starting", ErrOldPodPresent, name)
		}
		d.undoUnanswered(ctx, err, name, sandboxIDOf(fresh))
		return nil, nil, false, err
	}
	state, err := d.waitRunning(ctx, name, created.Metadata.UID)
	if err != nil {
		// The sandbox still exists, stopped: keep its spec.
		d.undo(ctx, name, created.Metadata.UID, false)
		return nil, nil, false, err
	}
	return state, created, true, nil
}

// rebuild makes a start's pod from a kept spec: it reads back only the
// sandbox's own inputs (sandboxRequestOf) and renders the pod again with
// renderPod, so the pod sent is never the file's other content. The pod
// gets this worker's label, its toolbox image (a sandbox started after a
// worker upgrade gets the new toolboxd, as a restarted container on the
// default install does) and the current security settings; whatever else
// the file holds is not sent. The new spec is kept in place of the old.
func (d *Driver) rebuild(ctx context.Context, kept *Pod, name string) (*Pod, error) {
	req, id, err := sandboxRequestOf(kept)
	// A warm claim's sandbox keeps the pool pod's name for its life: its
	// container_id names it (warm.go). So does a sandbox an earlier
	// release made, under legacyPodName: renaming it here would leave the
	// service's container_id naming no pod until the start's row write,
	// and the earlier name is still its own.
	ownName := podName(id) == name || legacyPodName(id) == name || isParkName(name) && kept.Metadata.Name == name
	if err == nil && !ownName {
		err = fmt.Errorf("it names sandbox %q, whose pod is %s", id, podName(id))
	}
	if err != nil {
		return nil, fmt.Errorf("kubepod: the kept spec %s cannot be used: %w", name, err)
	}
	fresh, err := d.render(req, id, name)
	if err != nil {
		return nil, fmt.Errorf("kubepod: sandbox %s cannot start here as it was made: %w", id, err)
	}
	// The gateway's address as it is now, not as the kept spec has it.
	if err := d.applyEgress(ctx, fresh); err != nil {
		return nil, err
	}
	if err := d.specs.put(fresh); err != nil {
		return nil, err
	}
	return fresh, nil
}

// Stop deletes the sandbox's pod and waits until it is gone, so a stopped
// sandbox runs nowhere. Its memory and files go with the pod; its spec is
// kept for Start. Stopping a sandbox with no pod here is a no-op.
func (d *Driver) Stop(ctx context.Context, containerRef string) error {
	name := d.podFor(containerRef)
	if d.parkedOnly(name) {
		// The pool's, not a sandbox's.
		return nil
	}
	p, err := d.getPod(ctx, name)
	if isNotFound(err) {
		// No pod: whatever link this worker held to one is stale.
		d.forgetLink(name)
		return nil
	}
	if err != nil {
		return err
	}
	if !d.owns(p) {
		// Another worker's pod of this name (the sandbox was recreated
		// there): not this worker's to stop, and not this worker's link.
		d.forgetLink(name)
		return nil
	}
	// The address goes back to the cluster with the pod: whatever is kept
	// for it (the egress gateway's attachment) goes first.
	sbruntime.NotifyReleasingAddress(ctx, podIP(p))
	return d.deleteAndWait(ctx, p, d.cfg.StopGrace)
}

// Destroy deletes the sandbox's pods, waits until they are gone, and
// forgets their specs. A retry after any failure starts over and
// converges.
//
// It looks under the pod its container_id names, and then under every name
// the sandbox's own pod can have: a warm claim's pool pod, podName, and the
// legacyPodName of a release before podNameSuffix. A leftover's stub names
// the sandbox by its ID, whose pod is under podName, and a sandbox can
// meet the upgrade with a pod under the other name. Under those extra
// names only a pod or kept spec of this sandbox is touched; and under the
// container_id, nothing that names another sandbox. The stub of a leftover
// "a-0" names "a-0", which is sandbox "a"'s pod now.
func (d *Driver) Destroy(ctx context.Context, sandbox *models.Sandbox) error {
	if sandbox == nil {
		return nil
	}
	id := strings.TrimSpace(sandbox.ID)
	ref := strings.TrimSpace(sandbox.ContainerID)
	if ref == "" {
		ref = id
	}
	names := []string{d.podFor(ref)}
	if id != "" {
		for _, n := range []string{d.podFor(id), podName(id), legacyPodName(id)} {
			if !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
	}
	for i, name := range names {
		if err := d.destroyName(ctx, name, id, i == 0); err != nil {
			return err
		}
	}
	return nil
}

// destroyName is Destroy under one name: byRef for the name the
// container_id gives, whose pod and spec go unless they name another
// sandbox than id (or none known: as before, a claim whose spec cannot be
// read); under the sandbox's other names only a pod or spec that names id
// goes. id "" is a sandbox known by its container_id alone.
func (d *Driver) destroyName(ctx context.Context, name, id string, byRef bool) error {
	if d.parkedOnly(name) {
		// The pool's, not a sandbox's: the pool removes it.
		return nil
	}
	mine := func(sid string, known bool) bool {
		if byRef {
			return id == "" || !known || sid == id
		}
		return known && sid == id
	}
	p, err := d.getPod(ctx, name)
	switch {
	case isNotFound(err):
	case err != nil:
		return err
	case d.owns(p):
		if !mine(d.sandboxOf(p)) {
			// Another sandbox's live pod under this name: none of it, its
			// link included, is touched.
			return nil
		}
		sbruntime.NotifyReleasingAddress(ctx, podIP(p))
		if err := d.deleteAndWait(ctx, p, destroyGrace); err != nil {
			return err
		}
	}
	// deleteAndWait forgot the link of a pod it deleted; with no pod of
	// this worker's, a link held to an earlier one is stale all the same.
	// The sandbox is gone here, and so is any takeover of it. (A takeover
	// of another sandbox's pod, forgotten here, only starts its wait over:
	// longer, never shorter.)
	d.forgetLink(name)
	d.forgetTakeover(name)
	switch kept, err := d.specs.get(name); {
	case err == nil && !mine(sandboxIDOf(kept), true):
		// Another sandbox's kept spec: a stopped sandbox, not this one.
		return nil
	case err != nil && !errors.Is(err, fs.ErrNotExist) && !byRef:
		// Unreadable, so whose it is cannot be told. The container_id's
		// own is forgotten, as before; under another name it stays.
		return nil
	}
	if err := d.specs.remove(name); err != nil {
		return err
	}
	d.dropClaim(name)
	return nil
}

// Inspect reads the sandbox's pod. With no pod of this worker's, a kept
// spec is a stopped sandbox and no spec is a sandbox that is gone.
//
// The ref is a container_id, so the pod it names answers first, whatever
// sandbox it serves. Only with nothing under that name is the ref read as
// a sandbox ID (a leftover's stub; a row with no container_id): its pod
// under podName, or under an earlier release's legacyPodName, answers
// only if it names that sandbox. So a sandbox whose pod is under the other
// name is never reported gone (and reaped) for want of a look there.
func (d *Driver) Inspect(ctx context.Context, containerRef string) (*models.SandboxRuntimeState, error) {
	name := d.podFor(containerRef)
	st, err := d.inspectName(ctx, name, "")
	if !errors.Is(err, sbruntime.ErrInstanceNotFound) || isParkName(name) {
		return st, err
	}
	id := strings.TrimSpace(containerRef)
	for _, n := range []string{podName(id), legacyPodName(id)} {
		if n == name {
			continue
		}
		if alt, altErr := d.inspectName(ctx, n, id); !errors.Is(altErr, sbruntime.ErrInstanceNotFound) {
			return alt, altErr
		}
	}
	return st, err
}

// inspectName is Inspect of the pod named name. With id set, a pod or kept
// spec there that does not name sandbox id is not found.
func (d *Driver) inspectName(ctx context.Context, name, id string) (*models.SandboxRuntimeState, error) {
	if d.parkedOnly(name) {
		return nil, fmt.Errorf("kubepod: %s is a parked pod, no sandbox: %w", name, sbruntime.ErrInstanceNotFound)
	}
	if sid, claimed := d.claimOf(name); claimed && sid == "" {
		return nil, fmt.Errorf("kubepod: warm pod %s: its kept spec cannot be read", name)
	}
	p, err := d.getPod(ctx, name)
	if err == nil && d.owns(p) {
		sid, ok := d.sandboxOf(p)
		if id != "" && (!ok || sid != id) {
			return nil, fmt.Errorf("kubepod: pod %s is sandbox %q's, not %s's: %w", name, sid, id, sbruntime.ErrInstanceNotFound)
		}
		st := stateOf(p)
		if ok {
			st.SandboxID = sid
		}
		return st, nil
	}
	if err != nil && !isNotFound(err) {
		return nil, err
	}
	kept, err := d.specs.get(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("kubepod: pod %s: %w", name, sbruntime.ErrInstanceNotFound)
	}
	if err != nil {
		return nil, err
	}
	if id != "" && sandboxIDOf(kept) != id {
		return nil, fmt.Errorf("kubepod: kept spec %s is sandbox %q's, not %s's: %w", name, sandboxIDOf(kept), id, sbruntime.ErrInstanceNotFound)
	}
	return &models.SandboxRuntimeState{SandboxID: sandboxIDOf(kept), ContainerID: name, Status: models.SandboxStatusStopped}, nil
}

// ListManaged returns this worker's sandboxes: its pods (from the watch's
// view while it is live, else one list), and its kept specs with no pod as
// stopped.
func (d *Driver) ListManaged(ctx context.Context) (map[string]*models.SandboxRuntimeState, error) {
	pods, live := d.cache.all()
	if !live {
		listed, _, err := d.client.ListPods(ctx, d.cfg.Namespace, d.selector())
		if err != nil {
			return nil, err
		}
		pods = make([]*Pod, len(listed))
		for i := range listed {
			pods[i] = &listed[i]
		}
	}
	out := make(map[string]*models.SandboxRuntimeState, len(pods))
	for _, p := range pods {
		if !d.owns(p) {
			continue
		}
		// A parked pod is no sandbox: it is listed nowhere, so reconcile's
		// orphan sweep never takes it for one (the pool and SweepParked
		// own it).
		id, ok := d.sandboxOf(p)
		if !ok {
			continue
		}
		st := stateOf(p)
		st.SandboxID = id
		out[id] = st
	}
	kept, bad, err := d.specs.list()
	if err != nil {
		return nil, err
	}
	for _, name := range bad {
		// Left out, not fatal: reconcile asks Inspect about a row the list
		// misses, and Inspect answers "unknown" for this file, so the row
		// stays.
		d.logger.Warn("kubepod: a kept pod spec cannot be read; its sandbox cannot start until it is fixed", "pod", name)
	}
	for _, k := range kept {
		id := sandboxIDOf(k)
		if _, ok := out[id]; !ok {
			out[id] = &models.SandboxRuntimeState{SandboxID: id, ContainerID: k.Metadata.Name, Status: models.SandboxStatusStopped}
		}
	}
	return out, nil
}

// Ping lists one pod: it proves the API server answers and that this
// worker may list pods in the sandbox namespace.
func (d *Driver) Ping(ctx context.Context) error {
	return d.client.CanList(ctx, d.cfg.Namespace, d.selector())
}

// CreateSnapshot is refused: a pod has no snapshot to take.
func (d *Driver) CreateSnapshot(context.Context, string, string) (string, error) {
	return "", fmt.Errorf("kubepod: pod mode has no snapshots: %w", models.ErrRuntimeNotImplemented)
}

// Resize is refused: the worker's Role has no right to resize pods.
func (d *Driver) Resize(context.Context, string, models.ResizeSandboxRequest) error {
	return fmt.Errorf("kubepod: pod mode cannot resize a running sandbox: %w", models.ErrRuntimeNotImplemented)
}

// RemoveImage does nothing: the kubelet of each machine owns its images and
// removes unused ones itself.
func (d *Driver) RemoveImage(context.Context, string) error { return nil }

var _ sbruntime.NetRulesReporter = (*Driver)(nil)

// NetRulesEnabled reports whether a sandbox pod's network rules hold: its
// egress goes through the gateway (Egress) and the sandbox namespace's
// NetworkPolicy lets it go nowhere else (Egress.Enforced). Otherwise the
// service refuses a create's network policy (network_policy_enforcement.go).
// Either way the gateway holds the rules, never the driver: the service
// sends the pod none, and the driver refuses any it is sent
// (networkRuleFields).
func (d *Driver) NetRulesEnabled() bool { return d.cfg.Egress != nil && d.cfg.Egress.Enforced }

var _ sbruntime.NetRulesExplainer = (*Driver)(nil)

// NetRulesOffReason is the refusal's text in pod mode: a pod has no host
// firewall, so the host-firewall settings the other runtimes name would
// not help. Empty while the rules hold.
func (d *Driver) NetRulesOffReason() string {
	switch {
	case d.cfg.Egress == nil:
		return "pod mode sends no sandbox pod through the egress gateway on this worker (SB_KUBEPOD_EGRESS_SERVICE is not set), so nothing would hold the rules. Install pod mode with the Helm chart, which sets it"
	case !d.cfg.Egress.Enforced:
		return "in pod mode the rules hold only while the sandbox namespace's NetworkPolicy keeps every sandbox pod on the egress gateway, and this worker is not told it is enforced (SB_KUBEPOD_EGRESS_ENFORCED). " +
			"Once your network plugin enforces NetworkPolicy, set networkPolicy.enabled=true and podMode.networkPolicyEnforced=true in the Helm chart"
	}
	return ""
}

// stateOf maps a pod to a sandbox state. A pod still starting, or one whose
// node stopped reporting (phase Unknown), still exists: it is started with
// no address, never gone (runtime.InstanceGone). A pod being deleted that
// is not running is stopped: nothing of it runs, and it is on its way out.
func stateOf(p *Pod) *models.SandboxRuntimeState {
	st := &models.SandboxRuntimeState{SandboxID: sandboxIDOf(p), ContainerID: p.Metadata.Name, Status: models.SandboxStatusStarted}
	if p.Status == nil {
		if p.Metadata.DeletionTimestamp != nil {
			st.Status = models.SandboxStatusStopped
		}
		return st
	}
	switch p.Status.Phase {
	case PhaseSucceeded, PhaseFailed:
		st.Status = models.SandboxStatusStopped
		// Read off the pod, so a worker that was down when its lease ended
		// the pod still tells that end from a crash (#2249).
		if cs := sandboxStatus(p); cs != nil {
			st.LeaseEnded = endedByLease(p, cs.State.Terminated)
		}
	case PhasePending, "":
		if p.Metadata.DeletionTimestamp != nil {
			st.Status = models.SandboxStatusStopped
		}
	case PhaseRunning:
		st.ContainerIP = p.Status.PodIP
		for _, cs := range p.Status.ContainerStatuses {
			if cs.Name == sandboxContainer && cs.State.Running != nil && cs.State.Running.StartedAt != nil {
				st.StartedAt = *cs.State.Running.StartedAt
			}
		}
	}
	return st
}

// ended reports a pod whose toolboxd has exited. With restartPolicy Never
// it never runs again; a start makes a new one.
func ended(p *Pod) bool {
	return p.Status != nil && (p.Status.Phase == PhaseSucceeded || p.Status.Phase == PhaseFailed)
}

// cannotStart are the waiting reasons of a container the kubelet will not
// start however long the create waits. ErrImagePull is the first failed
// pull: the kubelet would retry with backoff, but the default install also
// fails a create on a failed pull.
var cannotStart = map[string]bool{
	"ErrImagePull":               true,
	"ImagePullBackOff":           true,
	"InvalidImageName":           true,
	"ErrImageNeverPull":          true,
	"CreateContainerConfigError": true,
	"CreateContainerError":       true,
	"RunContainerError":          true,
}

// progress reads a starting pod: its state once it runs with an address, an
// error once it cannot run, or else what it is waiting for.
func progress(p *Pod) (*models.SandboxRuntimeState, string, error) {
	name := p.Metadata.Name
	if p.Metadata.DeletionTimestamp != nil {
		return nil, "", fmt.Errorf("kubepod: pod %s is being deleted", name)
	}
	if p.Status == nil {
		return nil, "no status yet", nil
	}
	switch p.Status.Phase {
	case PhaseRunning:
		if p.Status.PodIP != "" {
			return stateOf(p), "", nil
		}
		return nil, "running, no address yet", nil
	case PhaseSucceeded, PhaseFailed:
		return nil, "", fmt.Errorf("kubepod: pod %s ended before it was ready: %s", name, endReason(p))
	}
	waiting := "pending"
	for _, c := range p.Status.Conditions {
		if c.Type == "PodScheduled" && c.Status == "False" {
			waiting = fmt.Sprintf("not scheduled: %s: %s", c.Reason, c.Message)
		}
	}
	for _, cs := range append(slices.Clone(p.Status.InitContainerStatuses), p.Status.ContainerStatuses...) {
		w := cs.State.Waiting
		if w == nil {
			continue
		}
		if cannotStart[w.Reason] {
			return nil, "", fmt.Errorf("kubepod: container %s of pod %s cannot start: %s: %s", cs.Name, name, w.Reason, w.Message)
		}
		if w.Reason != "" {
			waiting = cs.Name + ": " + w.Reason
		}
	}
	return nil, waiting, nil
}

// endReason says why an ended pod ended: the first container that ended
// with an error, else the pod's own reason.
func endReason(p *Pod) string {
	for _, cs := range append(slices.Clone(p.Status.InitContainerStatuses), p.Status.ContainerStatuses...) {
		if t := cs.State.Terminated; t != nil && (t.ExitCode != 0 || t.Reason != "Completed") {
			return fmt.Sprintf("container %s: exit %d %s %s", cs.Name, t.ExitCode, t.Reason, strings.TrimSpace(t.Message))
		}
	}
	return strings.TrimSpace(p.Status.Phase + " " + p.Status.Reason + " " + p.Status.Message)
}

// waitRunning waits until the pod (uid) runs with an address, it cannot,
// or StartTimeout passes: on the watch's changes while it is live, else by
// reading the pod with backoff. A failed read is tried again until then:
// one API server hiccup must not fail a create.
func (d *Driver) waitRunning(ctx context.Context, name, uid string) (*models.SandboxRuntimeState, error) {
	return d.waitRunningSeen(ctx, name, uid, nil)
}

// waitRunningSeen is waitRunning that also notes, in seen, each read of
// the pod (a timed create's stages, create_stages.go). seen nil notes
// nothing.
func (d *Driver) waitRunningSeen(ctx context.Context, name, uid string, seen *podSeen) (*models.SandboxRuntimeState, error) {
	ctx, cancel := context.WithTimeout(ctx, d.cfg.StartTimeout)
	defer cancel()
	waiting := "not read yet"
	for delay := d.pollMin; ; delay = min(delay*2, d.pollMax) {
		wake, live := d.cache.changes()
		p, err := d.getPod(ctx, name)
		switch {
		case err != nil && ctx.Err() != nil:
			// The read was cut short by the deadline: what the pod was
			// waiting for is the answer worth giving.
			return nil, fmt.Errorf("kubepod: pod %s did not start (%s): %w", name, waiting, ctx.Err())
		case isNotFound(err) && live && !d.cache.deleted(uid):
			// Made, but its first watch event has not come yet.
			waiting = "not shown by the watch yet"
		case isNotFound(err):
			return nil, fmt.Errorf("kubepod: pod %s was deleted while it started", name)
		case err != nil:
			waiting = err.Error()
		case p.Metadata.UID != uid:
			return nil, fmt.Errorf("%w: pod %s was replaced while it started", ErrOldPodPresent, name)
		default:
			seen.note(p)
			state, why, err := progress(p)
			if err != nil || state != nil {
				return state, err
			}
			waiting = why
		}
		if d.pause(ctx, wake, live, delay) != nil {
			return nil, fmt.Errorf("kubepod: pod %s did not start (%s): %w", name, waiting, ctx.Err())
		}
	}
}

// deleteAndWait deletes p (by UID, so never a newer pod of its name) and
// waits until it is gone.
func (d *Driver) deleteAndWait(ctx context.Context, p *Pod, grace time.Duration) error {
	err := d.client.DeletePod(ctx, d.cfg.Namespace, p.Metadata.Name, p.Metadata.UID, grace)
	if err != nil && !isNotFound(err) && !isConflict(err) {
		// The delete did not land (the API server is down, say): the pod
		// still runs, and its lease is still renewed over its link, which
		// is kept. Dropping it here ended healthy pods (review of #1531).
		return err
	}
	// Deleted, gone, or replaced by another pod: it is no longer renewed
	// (a stopping pod is not leased), and its link is stale.
	d.forgetLink(p.Metadata.Name)
	if err != nil {
		return nil
	}
	return d.waitGone(ctx, p.Metadata.Name, p.Metadata.UID, d.cfg.StopTimeout)
}

// waitGone waits until the pod (uid) no longer exists, on the watch's
// changes while it is live, else by reading with backoff. The view holds
// every pod of this worker's from the list on, so a pod of uid missing
// from it is gone. A pod on a node that cannot be reached stays until its
// node answers or someone removes it; the wait then ends with an error and
// the sandbox is not reported stopped.
func (d *Driver) waitGone(ctx context.Context, name, uid string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	last := "still there"
	for delay := d.pollMin; ; delay = min(delay*2, d.pollMax) {
		wake, live := d.cache.changes()
		p, err := d.getPod(ctx, name)
		switch {
		case err != nil && ctx.Err() != nil:
			return fmt.Errorf("kubepod: pod %s is still stopping (%s); is its node reachable?: %w", name, last, ctx.Err())
		case isNotFound(err):
			return nil
		case err != nil:
			last = err.Error()
		case p.Metadata.UID != uid:
			return nil
		}
		if d.pause(ctx, wake, live, delay) != nil {
			return fmt.Errorf("kubepod: pod %s is still stopping (%s); is its node reachable?: %w", name, last, ctx.Err())
		}
	}
}

// undo deletes the pod of a create or start that failed and waits, up to
// undoTimeout, until it is gone; with forgetSpec it also forgets its spec.
// So a failed create leaves nothing behind when it returns, and a retry of
// the same sandbox ID is not refused as "old pod still stopping". A pod
// that outlives the wait (its node cannot be reached) is listed, and
// reconcile's orphan sweep finishes it. It runs on a context of its own:
// the caller's may be the one that ran out.
func (d *Driver) undo(ctx context.Context, name, uid string, forgetSpec bool) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), d.undoWait)
	defer cancel()
	err := d.client.DeletePod(ctx, d.cfg.Namespace, name, uid, destroyGrace)
	if err == nil || isNotFound(err) || isConflict(err) {
		// Only once the delete landed: a pod still running keeps its link.
		d.forgetLink(name)
	}
	if err == nil {
		err = d.waitGone(ctx, name, uid, d.undoWait)
	} else if isNotFound(err) || isConflict(err) {
		err = nil
	}
	if err != nil {
		d.logger.Warn("kubepod: the pod of a failed start is not gone yet; the worker's list still shows it",
			"pod", name, "error", err)
	}
	if forgetSpec {
		d.forget(name)
	}
}

// undoUnanswered cleans up after a pod create that got no answer: the call
// ended (the caller's context, a dropped connection) after the API server
// may have made the pod. A pod of that name for this sandbox that this
// worker made can only be that one: there was no kept spec before the
// create, and Start's spec is this sandbox's. So it is deleted, by its
// UID, and the caller is told the create failed. An answer from the API
// server (an *APIError) means nothing was made.
//
// The API server may store the pod only after this read found nothing.
// That pod is this worker's, with no spec and no store row: ListManaged
// lists it (it lists every pod with this worker's label), and reconcile's
// orphan sweep destroys every listed instance that has no row, so it goes
// at the next pass (TestLatePodIsListedAndDestroyed).
func (d *Driver) undoUnanswered(ctx context.Context, createErr error, name, sandboxID string) {
	var answered *APIError
	if errors.As(createErr, &answered) {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), d.undoWait)
	defer cancel()
	p, err := d.client.GetPod(ctx, d.cfg.Namespace, name)
	switch {
	case isNotFound(err):
		return
	case err != nil:
		d.logger.Warn("kubepod: a pod create got no answer, and the pod cannot be read to clean it up; the worker's list still shows it",
			"pod", name, "error", err)
		return
	case !d.owns(p) || sandboxIDOf(p) != sandboxID:
		return
	}
	d.undo(ctx, name, p.Metadata.UID, false)
}

// forget drops a kept spec, logging a failure: the caller is already
// returning an error of its own.
func (d *Driver) forget(name string) {
	if err := d.specs.remove(name); err != nil {
		d.logger.Warn("kubepod: could not forget a pod spec", "pod", name, "error", err)
	}
}
