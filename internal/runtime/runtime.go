// Package runtime defines the abstraction the service layer uses to drive a
// sandbox container, regardless of which OCI runtime executes it. The first
// implementation is pkg/docker.Client, which talks to the local Docker daemon
// and can drive either runc or runsc (gVisor) depending on per-sandbox /
// host-default selection. Future implementations (e.g. native runsc without
// Docker, Firecracker, WASM) plug in behind the same interface.
//
// Methods that are intrinsically Docker-API-shaped — exec hijacking, the
// /events stream — intentionally stay off this interface and on the concrete
// *docker.Client. Pulling them through the abstraction would only buy
// clutter; gVisor under Docker uses the same exec/event paths anyway.
package runtime

import (
	"context"
	"errors"
	"net/http"
	"net/netip"

	"github.com/aerol-ai/microvm/pkg/docker/netrules"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
)

// ErrInstanceNotFound is a runtime's definitive "no such instance": Docker
// answered 404, containerd answered NotFound. Drivers wrap it so callers can
// tell it from a runtime that could not answer at all.
var ErrInstanceNotFound = errors.New("runtime: instance not found")

// InstanceGone reports whether an Inspect result proves the instance does not
// exist. Only that may justify deleting a sandbox's row: an unknown answer (a
// timeout, an unreadable netns, a shim that did not reply) once did, and
// reconcile deleted live sandboxes on it.
func InstanceGone(state *models.SandboxRuntimeState, err error) bool {
	if err != nil {
		return errors.Is(err, ErrInstanceNotFound)
	}
	return state == nil
}

// Runtime is the core contract the service layer requires of any sandbox
// runtime driver. Implementations must be safe for concurrent use; the
// service serializes per-sandbox operations but issues calls for different
// sandboxes in parallel.
//
// Network-rule methods (per-IP iptables, in-container toolbox allowlists) live
// on ContainerRuntime instead — WASM satisfies only Runtime (see plans/wasm-runtime.md D17).
type Runtime interface {
	// Create provisions and starts a managed container. The caller owns the
	// sandbox ID. The runtime sets it as the container's canonical name so
	// the sandbox ID is the end-to-end identifier (the container ID is an
	// internal detail). The chosen OCI runtime is read from
	// req.Runtime; the implementation is expected to substitute its own
	// default when req.Runtime is empty.
	Create(ctx context.Context, req models.CreateSandboxRequest, sandboxID, toolboxToken string, hostMounts []mounts.ContainerBind) (*models.SandboxRuntimeState, error)

	// Start boots a previously created container and waits for the in-container
	// toolbox to become reachable.
	Start(ctx context.Context, containerRef string) (*models.SandboxRuntimeState, error)

	// Stop sends a graceful stop with a default timeout.
	Stop(ctx context.Context, containerRef string) error

	// Destroy removes the container and clears any per-IP network rules.
	// Passing nil is a no-op — convenient for cleanup paths that may not yet
	// have a sandbox record.
	Destroy(ctx context.Context, sandbox *models.Sandbox) error

	// CreateSnapshot commits a managed container into a reusable local image
	// reference and returns the resulting image ID.
	CreateSnapshot(ctx context.Context, containerRef, imageRef string) (string, error)

	// Resize updates CPU/memory caps on a running container. DiskGB is not
	// resizable on a live container; resize-up at create time is honored
	// per-runtime.
	Resize(ctx context.Context, containerRef string, req models.ResizeSandboxRequest) error

	// Inspect returns the current runtime state for a single container.
	//
	// A result says one of three things, and callers that delete anything
	// must tell them apart (see InstanceGone):
	//   - a state: the instance exists. An instance whose address could not
	//     be read this time is still a state (Started, empty ContainerIP);
	//   - gone: an error wrapping ErrInstanceNotFound, or (nil, nil) from a
	//     driver whose registry is in-process memory (firecracker, wasm,
	//     isolate), where a registry miss is the definitive answer;
	//   - unknown: any other error. The runtime could not answer; the
	//     instance may well be running.
	Inspect(ctx context.Context, containerRef string) (*models.SandboxRuntimeState, error)

	// ListManaged returns the runtime state of every container managed by
	// this sandboxd, keyed by sandbox ID. Used by reconcile.
	ListManaged(ctx context.Context) (map[string]*models.SandboxRuntimeState, error)

	// Ping verifies the underlying runtime daemon is reachable.
	Ping(ctx context.Context) error

	// RemoveImage GCs an image from the runtime's local store. 404/409 are
	// treated as success — see implementation notes.
	RemoveImage(ctx context.Context, imageRef string) error
}

// ContainerRuntime extends Runtime with per-IP network rules and the in-container
// toolbox port allowlist. Docker and Firecracker satisfy both; WASM satisfies
// only Runtime and uses host-mediated sockets instead.
// IPOwnerResolver is implemented by container runtimes that can report which
// sandbox currently holds a bridge IP. Event-driven rule clears consult it so
// a late stop or destroy event for an old owner never strips the rules of a
// sandbox that has since been given the same IP — which would leave the new
// sandbox unrestricted (plans/egress-domain-filtering.md P0-6). It catches the
// window before the new owner's store row records the IP. An empty id means
// no sandbox holds the IP (free or parked pool slots included).
type IPOwnerResolver interface {
	IPOwner(ctx context.Context, ip string) (sandboxID string, err error)
}

// ErrNoIPOwnerView is an IPOwner answer from a runtime that has no view of
// who holds addresses in its current setup (the containerd driver without
// its native netns pool): callers decide from the store alone, as for a
// runtime with no IPOwner at all. Any other error means the owner could
// not be read, and nothing is cleared.
var ErrNoIPOwnerView = errors.New("runtime: no view of address owners")

// EgressHolder is implemented by container runtimes that can install the
// fail-closed egress hold: a comment-tagged DROP of its own that quota and
// limits code never touch (plans/egress-domain-filtering.md CEO D16). Only a
// successful gateway attach clears it.
type EgressHolder interface {
	ApplyEgressHold(containerIP string) error
	ClearEgressHold(containerIP string) error
}

// NetRulesReporter is implemented by drivers that enforce a sandbox's network
// policy (block-all, CIDR allow/deny lists, byte-cap blocks, the egress
// gateway's fail-closed hold) with host firewall rules: docker, containerd and
// Firecracker. NetRulesEnabled is false when that firewall is off
// (SB_ENABLE_NETWORK_RULES=false, or a non-Linux host such as macOS local
// mode). Every rule call is then a silent no-op, so the service refuses those
// policies instead of storing one nothing enforces.
type NetRulesReporter interface {
	NetRulesEnabled() bool
}

// StuckReporter is a runtime that keeps an instance that would not stop:
// the Firecracker driver holds such a VM, its address shut, until a kill
// works. StuckInstance is an error while sandboxID's instance is held (a
// capacity error, so the API answers 503: retry shortly), and nil
// otherwise. The service refuses a change to the sandbox's rules while it
// is (the driver would refuse the change's last step anyway).
type StuckReporter interface {
	StuckInstance(sandboxID string) error
}

// InspectAddressReporter says whether a runtime's Inspect reports the
// address of an instance it runs. The Firecracker driver's never does: its
// "started" stands for the VM it runs under that sandbox ID, at the address
// the row records. A runtime without the method reports addresses, so a
// "started" from it with no address means it could not read the address,
// and the instance may be at another one: a containerd task whose address
// is unreadable, a pod still Pending, or a Docker container on another
// container's network whose owner cannot be inspected.
type InspectAddressReporter interface {
	InspectReportsAddress() bool
}

// NetRulesExplainer is a NetRulesReporter whose rules are not host firewall
// rules: pod mode's sandbox pods, held by the egress gateway behind the
// sandbox namespace's NetworkPolicy. While NetRulesEnabled is false,
// NetRulesOffReason says what is missing and how to turn it on, in place
// of the refusal's host-firewall text, which would send the operator to a
// setting the worker does not have.
type NetRulesExplainer interface {
	NetRulesOffReason() string
}

// EgressFloorSetter is implemented by container runtimes that can install
// the operator's node-wide deny floor for every sandbox on their bridge
// (plans/egress-domain-filtering.md §5.10 PC-2). It works without the
// egress gateway, which carries its own copy of the floor.
type EgressFloorSetter interface {
	SetEgressFloor(ctx context.Context, cidrs []netip.Prefix) error
	// ReassertEgressFloor puts back a floor something removed; repaired
	// reports that it had to.
	ReassertEgressFloor(ctx context.Context) (repaired bool, err error)
}

// ErrEgressFloorUnavailable means the runtime has no host firewall (network
// rules are off), so nothing on the host keeps its sandboxes off the cloud
// metadata endpoints.
var ErrEgressFloorUnavailable = errors.New("runtime: the host firewall is off; sandboxes can reach the cloud metadata endpoints")

// NodeGuardSetter is implemented by runtimes whose sandboxes reach the node
// over a host bridge or TAP subnet (containers, gVisor, Firecracker): it
// default-denies every sandbox on that subnet from the node itself, except
// allow (pkg/docker/netrules ChainAerolvmNode). WASM and isolate sandboxes
// dial from host processes and are held off the node by the dial guard
// instead (egresspolicy.CheckNode).
type NodeGuardSetter interface {
	SetNodeGuard(ctx context.Context, allow []netrules.NodePort) error
	// ReassertNodeGuard puts back a guard something removed; repaired
	// reports that it had to.
	ReassertNodeGuard(ctx context.Context) (repaired bool, err error)
}

// ErrNodeGuardUnavailable means the runtime has no host firewall (network
// rules are off), so nothing keeps its sandboxes off the node's services.
var ErrNodeGuardUnavailable = errors.New("runtime: the host firewall is off; sandboxes can reach every service on this node")

// WritableLayerSizer is a container engine that can say how much a
// sandbox has written to its writable layer. Neither containerd's overlay
// snapshotter nor Docker's overlay2 on a stock ext4 root enforces a size,
// so the disk watchdog (Service.runDiskLimitWatch) stops a sandbox that has
// written past its DiskGB.
type WritableLayerSizer interface {
	WritableLayerBytes(ctx context.Context, containerRef string) (int64, error)
}

// CgroupLocator is a runtime that gives each sandbox its own cgroup v2
// group and can name it without asking anyone: SandboxCgroup returns the
// group's path below the cgroup mount, such as "/aerolvm/<id>". The usage
// exporter reads CPU and memory there (C20). One reader then covers runc
// and gVisor alike, since gVisor puts its sandbox kernel in that group.
type CgroupLocator interface {
	SandboxCgroup(containerRef string) string
}

type ContainerRuntime interface {
	Runtime

	// PushAllowedPorts updates the in-container toolbox's allowlist of ports
	// reachable through its proxy. Best-effort; callers log on failure.
	PushAllowedPorts(ctx context.Context, containerIP, toolboxToken string, ports []int) error

	// ClearNetworkRules releases any per-IP network rules previously attached
	// to a sandbox. Used by the event-driven path when a container exits or
	// is destroyed out-of-band; Destroy() handles this during normal teardown.
	ClearNetworkRules(containerIP string) error

	// ApplyNetworkBlockAll installs the per-IP egress DROP rule for sandboxes
	// created with NetworkBlockAll=true. Idempotent — safe to call on every
	// Start and reconcile pass. Used to reapply the rule after Stop+Start
	// cycles (which clear it on the stop event) and after host-side state
	// loss (iptables flush, daemon restart that rebuilds chains).
	ApplyNetworkBlockAll(containerIP string) error

	// ApplyNetworkBlockIngress installs the per-IP ingress DROP rule. Used
	// by the network-quota enforcer when net_bytes_in_limit is crossed.
	// Idempotent at the netrules layer. Distinct from the egress block so
	// quota enforcement composes with NetworkBlockAll independently on each
	// direction.
	ApplyNetworkBlockIngress(containerIP string) error

	// ClearNetworkBlockIngress removes the per-IP ingress DROP rule. The
	// caller is responsible for not racing this against quota state — the
	// service layer only clears when limits are raised above current usage.
	ClearNetworkBlockIngress(containerIP string) error

	// ClearNetworkBlockEgress removes the per-IP egress DROP rule. Symmetric
	// to ApplyNetworkBlockAll for callers that need to walk back a quota-
	// driven block without also undoing NetworkBlockAll. Today the underlying
	// rule is shared, so the service must consult NetworkBlockAll before
	// invoking this on a quota-clear path.
	ClearNetworkBlockEgress(containerIP string) error

	// ApplyEgressPolicy installs the selective-egress CIDR policy (E2B
	// network.allowOut / denyOut). At most one of allowCIDRs / denyCIDRs is
	// non-empty. Comment-tagged so it composes with, rather than collides
	// with, the NetworkBlockAll / quota DROP. Idempotent — reapplied on Start
	// and reconcile just like ApplyNetworkBlockAll.
	ApplyEgressPolicy(containerIP string, allowCIDRs, denyCIDRs []string) error

	// ClearEgressPolicy removes the rules ApplyEgressPolicy installed for the
	// same (containerIP, allowCIDRs, denyCIDRs). Callers pass the policy from
	// the sandbox row so cleanup is exact and the blanket DROP is untouched.
	ClearEgressPolicy(containerIP string, allowCIDRs, denyCIDRs []string) error
}

// Freezer is implemented by runtimes that can stop every process of a sandbox
// where it stands and let it continue later with its memory intact (the
// cgroup freezer behind docker pause and containerd task.Pause). The cluster
// ownership fence uses it: a worker that cannot confirm it still owns a
// failover.policy=recreate sandbox freezes it, so it neither runs nor serves
// while another node may be starting a replacement, and thaws it when
// ownership is confirmed. Both calls are idempotent: freezing a frozen or
// stopped instance, or thawing one that is not frozen, is a no-op. Neither
// changes the sandbox's recorded status.
type Freezer interface {
	Freeze(ctx context.Context, containerRef string) error
	Thaw(ctx context.Context, containerRef string) error
}

// ErrCannotFreeze is a Freezer's answer for a sandbox it cannot freeze where
// it runs (a Firecracker VM outside a group of its own, on a host without
// cgroup v2). The ownership fence then refuses the sandbox but leaves it
// running, as for a runtime with no Freezer, instead of retrying.
var ErrCannotFreeze = errors.New("runtime: this sandbox cannot be frozen in place")

// FenceGrouper is a runtime whose sandboxes are not containers: it names
// the cgroup, under the sandboxes' cgroup parent, that the runtime
// supervisor freezes for one sandbox when sandboxd's ownership lease runs
// out with sandboxd down (internal/supervisor/lease.go). A container's
// group is its container ref, so container runtimes need not implement it.
type FenceGrouper interface {
	FenceGroup(sandboxID string) string
}

// FenceChecker is a runtime that can say whether one running instance
// actually sits in the group FenceGroup names. Config decides where an
// instance should go; only the instance shows where it went (a Firecracker
// VM whose move into its own group failed stays in the VMs' shared group,
// where nothing can freeze it alone). FenceReady answers nil when the
// instance is in its group or nothing of that ref is running, and an error
// naming why when a running instance is outside it.
type FenceChecker interface {
	FenceReady(sandboxID string) error
}

// AsContainerRuntime returns the network-rule surface when rt implements it.
// WASM and other host-mediated runtimes return false.
func AsContainerRuntime(rt Runtime) (ContainerRuntime, bool) {
	cr, ok := rt.(ContainerRuntime)
	return cr, ok
}

// NetworkBlockReporter is the reporting variant of
// ContainerRuntime.ApplyNetworkBlockAll: same install, but it also says
// whether the rule was actually missing. Kept as a separate optional
// interface rather than widening ApplyNetworkBlockAll's signature so drivers
// that can't answer the question (Firecracker, which doesn't implement per-IP
// rules at all) stay untouched.
//
// Only reconcile needs the answer — it reapplies on every pass, so the raw
// call count is a constant, not a drift signal.
type NetworkBlockReporter interface {
	ApplyNetworkBlockAllReport(containerIP string) (inserted bool, err error)
}

// AsNetworkBlockReporter returns the reporting surface when cr implements it.
// Callers must fall back to plain ApplyNetworkBlockAll when this returns
// false — the healing behavior is mandatory, the metric is not.
func AsNetworkBlockReporter(cr ContainerRuntime) (NetworkBlockReporter, bool) {
	r, ok := cr.(NetworkBlockReporter)
	return r, ok
}

// ToolboxAddresser reports the host:port at which sandboxd reaches a
// sandbox's toolboxd when that is not ContainerIP:ToolboxPort — Docker with
// SB_DOCKER_TOOLBOX_LOOPBACK publishes it on a 127.0.0.1 port that changes
// on every start. Optional so drivers whose toolbox sits at the guest IP
// (Firecracker, containerd) stay untouched.
type ToolboxAddresser interface {
	ToolboxAddress(ctx context.Context, sandbox *models.Sandbox) (string, error)
}

// AsToolboxAddresser returns the addressing surface when rt implements it.
// Callers fall back to ContainerIP:ToolboxPort when this returns false.
func AsToolboxAddresser(rt Runtime) (ToolboxAddresser, bool) {
	a, ok := rt.(ToolboxAddresser)
	return a, ok
}

// ToolboxChannel is a runtime whose sandboxes' toolbox is reached only over
// a channel of its own, never at ContainerIP:ToolboxPort: a pod-mode
// sandbox (kubepod), whose plain port answers /health only and whose
// toolbox API is on the worker's pinned mTLS link. ToolboxChannel returns
// the base URL to call (https) and the transport to send every toolbox
// call on; that transport refuses any other scheme, so a toolbox token is
// never sent in clear.
type ToolboxChannel interface {
	ToolboxChannel(ctx context.Context, containerRef string) (base string, transport http.RoundTripper, err error)
}

// AsToolboxChannel returns the channel surface when rt implements it.
// Callers fall back to ToolboxAddresser, then ContainerIP:ToolboxPort.
func AsToolboxChannel(rt Runtime) (ToolboxChannel, bool) {
	c, ok := rt.(ToolboxChannel)
	return c, ok
}

// SandboxPortsPusher is a runtime that sets its toolbox's allow list of
// ports (the list toolboxd's /proxy/<port>/ serves) by sandbox, not by
// container address: a pod-mode sandbox, whose toolbox API answers only on
// the worker's pinned link to the pod (ToolboxChannel). It has no
// ContainerRuntime, so without this the list was never sent.
type SandboxPortsPusher interface {
	PushSandboxAllowedPorts(ctx context.Context, containerRef, toolboxToken string, ports []int) error
}

// AsSandboxPortsPusher returns the surface when rt implements it. Callers
// fall back to ContainerRuntime.PushAllowedPorts.
func AsSandboxPortsPusher(rt Runtime) (SandboxPortsPusher, bool) {
	p, ok := rt.(SandboxPortsPusher)
	return p, ok
}

// IdentityStarter is a Runtime whose start must hand the container its
// sandbox identity again. A Docker or containerd container adopted from the
// warm pool keeps the pool's parked env for life (Docker can't change a
// container's env; containerd adoption relabels the container and leaves
// its spec alone), so after every stop its toolboxd boots parked and serves
// nothing until it is adopted again with the sandbox's ID and toolbox token. A Firecracker guest
// restored from its stopped snapshot is adopted again over vsock: its
// toolboxd serves nothing without the token.
type IdentityStarter interface {
	StartWithIdentity(ctx context.Context, containerRef, sandboxID, toolboxToken string) (*models.SandboxRuntimeState, error)
}

// AsIdentityStarter returns the identity-aware start when rt implements it.
// Callers fall back to Start when this returns false.
func AsIdentityStarter(rt Runtime) (IdentityStarter, bool) {
	s, ok := rt.(IdentityStarter)
	return s, ok
}

// AdoptEnvLoader returns the env a start must hand a warm-pool container
// again, exactly as the create handed it: the sandbox's env from its sealed
// row, with the withheld-key placeholders in place of the values the egress
// gateway injects. It holds plaintext secrets, so it is called only when
// the start really re-adopts a container that was adopted with env, and
// what it returns is never logged.
type AdoptEnvLoader func(ctx context.Context) (map[string]string, error)

// EnvIdentityStarter is an IdentityStarter whose re-adopt also carries the
// sandbox's env. A containerd warm-pool create hands the env to the toolbox
// in the adopt frame instead of the container spec (plans/cluster-phase-2.md
// §2), so the spec a start re-creates the task from has none: each start
// must send it again, as a cold container's start re-reads it from its
// spec. loadEnv is lazy so a start that needs no env (a cold container, a
// pool container adopted without env) reads and decrypts nothing more.
type EnvIdentityStarter interface {
	StartWithIdentityEnv(ctx context.Context, containerRef, sandboxID, toolboxToken string, loadEnv AdoptEnvLoader) (*models.SandboxRuntimeState, error)
}

// AsEnvIdentityStarter returns the env-carrying start when rt implements it.
// Callers fall back to AsIdentityStarter when this returns false.
func AsEnvIdentityStarter(rt Runtime) (EnvIdentityStarter, bool) {
	s, ok := rt.(EnvIdentityStarter)
	return s, ok
}
