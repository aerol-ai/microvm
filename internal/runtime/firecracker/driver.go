// Package firecracker is the native Firecracker runtime driver. It is the
// second implementation of internal/runtime.Runtime (the first being
// pkg/docker.Client) and runs sandboxes as Firecracker microVMs with no
// Docker daemon in the path.
//
// This file lands the package as a skeleton: the Driver type implements
// every Runtime method but returns models.ErrRuntimeNotImplemented from
// each one until the actual lifecycle code arrives. The point of landing
// the skeleton first is to:
//
//   - prove the runtime.Runtime interface holds with a second
//     implementation (the "visible property at end of Phase 1" from
//     plans/snapshot-clone-fast-boot.md),
//   - give cmd/sandboxd/main.go a real type to wire alongside the Docker
//     driver when SB_ENABLE_FIRECRACKER is true, and
//   - give the service layer a non-nil firecracker driver to dispatch to,
//     so the rejection lives in this package's methods (where the future
//     real implementation will replace them) rather than as a special-case
//     branch in CreateSandbox.
//
// Phase 1 (per the plan): the methods below get filled in one at a time:
// Ping first (cheapest), then Create / Start / Destroy on a single cold
// boot, then Stop / Inspect / ListManaged, then snapshot support. Each
// step is independently mergeable because the surface stays stable.
package firecracker

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/internal/runtime/allowedports"
	"github.com/aerol-ai/microvm/pkg/createtiming"
	dockerpkg "github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
)

// Driver implements runtime.Runtime against Firecracker. The zero value is
// not usable; callers must go through New.
//
// Concurrency model mirrors pkg/docker.Client: methods are safe for
// concurrent use across different sandboxes; per-sandbox serialization is
// the service layer's responsibility. The driver keeps a small registry of
// per-sandbox API clients (one Firecracker process => one Unix socket =>
// one *firecracker.Client) so callers don't re-resolve the socket path on
// every method call.
type Driver struct {
	cfg    Config
	logger *slog.Logger
	// split is the root helper in privilege mode split (split.go); nil in
	// single mode, which this leaves as it was.
	split SplitHelper
	// netRules is the per-guest-IP host firewall (egress Phase 4); nil
	// keeps every network-rule method unimplemented.
	netRules  NetRules
	tapSubnet netip.Prefix
	// pool is the per-host TAP+IP+vsock-CID allocator. Non-nil only when
	// SetPool has been called from main.go. Unit tests that don't need
	// pool semantics (Ping, ListManaged, Destroy(nil)) leave it nil and
	// the methods cope. Create requires pool to be set.
	pool TapPool

	// Host-environment seams. Production impls are injected by
	// cmd/sandboxd/main.go via the Set* methods; tests construct a
	// Driver with fakes for each. Each seam is independently
	// nil-checked at the point of first use so the failure message can
	// say which adapter was missing.
	rootfs    RootfsBuilder
	tapHost   TapHost
	vsockDial VsockDialer
	// images is the node's container image store: CreateSnapshot puts a
	// stopped sandbox's filesystem there, and a create reads from it a
	// snapshot this node holds but no registry has. Optional: without it
	// CreateSnapshot is not implemented. Set via SetImageStore.
	images ImageStore
	// helperImages caches the root image of the VM CreateSnapshot reads a
	// disk in (snapshot_export_vm.go).
	helperImages exportHelperImages
	// gate lets Stop and a snapshot of a running VM take turns, so a Stop
	// never saves a VM whose filesystem a snapshot has frozen. destroying
	// lets Destroys of one sandbox take turns (Destroy).
	gate       vmGate
	destroying vmGate
	// aocrPullAuth is the cluster PAT a cold-boot pull of an in-scope AOCR
	// `cluster/` ref presents, the same credential the container engines
	// use (docker.AOCRPullAuth), so a snapshot pushed by another node can
	// be pulled. nil off a cluster. Set via ConfigureAOCRPullAuth.
	aocrPullAuth *dockerpkg.AOCRPullAuth
	// templates resolves a CreateSandboxRequest.TemplateID to the
	// host path of a pre-built rootfs.ext4. Optional: when nil, every
	// Create runs the OCI build pipeline (Phase 1 behavior). Set by
	// main.go via SetTemplateResolver once the template service is
	// constructed. Tests stub it to return a fake rootfs path.
	templates TemplateResolver
	// warmPool is the Phase 4 PR-B warm-VMM pool. Optional: when nil,
	// every snapshot-load Create runs the cold-spawn + LoadSnapshot
	// path; when non-nil, Create.tryAcquireWarm consults the pool
	// before falling back. Production wires this to
	// *internal/pool/vmm.Pool via SetWarmPool from main.go; tests
	// inject a fake satisfying the WarmPool interface.
	warmPool WarmPool
	// sampler is the Phase 5 (PR 5-C) per-VMM RSS sampler. Optional:
	// when nil, none of the lifecycle paths (Create / WarmSpawn /
	// tryAcquireWarm / Destroy) touch the sampler — the field is a
	// concrete pointer rather than an interface so a nil check is a
	// real nil-pointer check, not the typed-nil pitfall capacity's
	// RSSSource wiring already documented in main.go. Capacity sees
	// the same sampler via the RSSSource interface; main.go is
	// responsible for ensuring both halves point at the same instance.
	sampler *RSSSampler
	// healthNotifier is the Phase 6 PR-A reverse seam used by the
	// warm-spawn path to tell the service layer that a snapshot is
	// corrupt at load time. Optional: nil disables warm-path
	// notification (the cold-load path goes through
	// service.createFirecrackerSandbox directly and detects corruption
	// itself via errors.Is). Set by main.go's SetTemplateHealthNotifier
	// wiring. See internal/runtime/firecracker/health.go for the
	// interface contract.
	healthNotifier TemplateHealthNotifier
	// formatNotifier asks for a template's snapshot to be saved again when
	// this node's binary cannot load its format (template_format.go).
	formatNotifier TemplateFormatNotifier

	// spawn is the seam Create uses to construct a VMMHandle for a
	// sandbox. Default impl wraps newVMM (which is the production
	// process supervisor); tests inject a fake. Function-shaped so
	// the contract stays "give me a handle" and nothing more.
	spawn vmmSpawner
	// newClient is the seam Create uses to construct a Firecracker REST
	// client. Default wraps firecracker.New (a thin HTTP-over-UDS
	// client); tests inject a fake that records REST calls without
	// needing a real socket.
	newClient vmmClientFactory
	// snapshotVerifier is the hash seam used by the load-time integrity
	// cache. Production uses verifySnapshotChecksum; tests replace it to
	// count hash invocations without timing a large file read.
	snapshotVerifier snapshotVerifierFunc
	// snapIO runs a stop's, start's and template build's file copies and
	// hashes in a helper in a cgroup of its own (snapshot_io.go); nil, the
	// default (Config.SnapshotIOCgroup off), runs them in process.
	snapIO *snapshotIO
	// toolboxTCPProbe is the log-only TCP reachability probe. Create
	// schedules it out of band; tests replace it to assert the request
	// path no longer waits for the probe tail.
	toolboxTCPProbe toolboxTCPProbeFunc
	// allowed is the port list each guest's agent holds, so a push that
	// changes nothing is skipped (allowed_ports.go). toolboxAddr is where
	// a guest's agent answers; nil is GuestIP:guestToolboxPort, and tests
	// point it at a fake toolboxd.
	allowed     allowedports.Known
	toolboxAddr func(guestIP string) string

	mu       sync.Mutex
	clients  map[string]VMMClient // sandbox-id -> API client
	vmms     map[string]VMMHandle // sandbox-id -> VMM handle (for Destroy)
	guestCID map[string]uint32    // sandbox-id -> CID baked into the running guest
	// facts is what each running VM was made with: its nested-
	// virtualization record (nested_virt.go), its binary's snapshot format
	// (snapshot_format.go) and its disk layout. Its stop snapshot saves
	// them (vm_facts.go).
	facts map[string]vmFacts
	// staleTemplates holds the ids of templates already logged as saved
	// under the other nested-virtualization setting (noteStaleTemplate).
	staleTemplates sync.Map
	// frozenAdopted is every VM adopted while the ownership lease had it
	// frozen: its adoption steps that need the VM to answer (resuming a
	// paused VM, thawing the guest's disk) run once it is thawed
	// (finishFrozenAdoption).
	frozenAdopted map[string]frozenAdoption
	// nitroEnded holds a Nitro VM's shape from the moment Stop ended it
	// until its disks are kept (nitro.go stopNitro): a retried Stop then
	// keeps them without a VM to freeze, and Inspect reports it stopped.
	nitroEnded map[string]firecracker.MachineConfig
	// guestMeasures holds what each running confidential VM measured into
	// PCR16-18 (nitro_guest.go), for its record and its stop's manifest: a
	// start measures the same.
	guestMeasures map[string]guestMeasure
	// guestAttest is what a measured boot's document is checked against;
	// the zero value is production (nitro_guest.go guestAttestPolicy).
	// attestRecorder takes every measured boot's result for the audit log
	// (SetGuestAttestationRecorder); nil records nothing.
	guestAttest    guestAttestPolicy
	attestRecorder GuestAttestationRecorder
	// releaser releases a confidential guest's token (SetGuestReleaser).
	releaser sbruntime.GuestReleaser

	healthMu sync.Mutex
	// runtimeHealth caches the vmgenid-capability probe result. The Firecracker
	// binary path and kernel artifact are static for a daemon lifetime, so
	// recomputing on every /health call just burns a subprocess and disk reads
	// without adding signal.
	runtimeHealth string
	healthReady   bool

	// probe is what the Firecracker binary said about itself: its version
	// and the snapshot format it writes (snapshot_format.go). probeReady
	// is the latch, set once probe holds an answer; probeMu lets one
	// caller run the binary at a time. probeTriedAt is when the create
	// path's background probe or Start last tried one (UnixNano), which
	// spaces those out.
	probeMu      sync.Mutex
	probeReady   atomic.Bool
	probe        atomic.Pointer[firecrackerProbe]
	probeTriedAt atomic.Int64
	// refusedDescribes holds, per stopped sandbox, the stop this binary
	// could not describe (sandbox id → refusedDescribe), so a drain that
	// asks again each pass does not run the binary again for the same
	// answer (SandboxSnapshotFormat).
	refusedDescribes sync.Map

	verifyMu          sync.Mutex
	verifiedSnapshots map[snapshotVerifyKey]*snapshotVerifyEntry
	verifiedTemplates map[string]snapshotVerifyKey

	// budget is the Nitro backend's admission (nitro_budget.go); nil on KVM.
	budget *nitroBudget
	// parked is the Nitro backend's parked pool (nitro_park.go); nil on KVM
	// and while SB_FIRECRACKER_NITRO_PARKED_POOL is empty. Set once at boot
	// (StartNitroParkedPool), before any create.
	parked *nitroParkPool
	// parkNetReady reports whether the node-wide rules every guest relies
	// on (the egress deny floor, the node guard) are installed; the parked
	// pool boots no VM until they are (SetNitroParkGate).
	parkNetReady func() error
	// held is the parked VMs, or their TAP slots, that could not be given
	// back (heldVM); parkedAlive, by parked ID, the VMs an earlier
	// sandboxd left that AdoptRunningVMs could not kill, with a way to
	// try again. Nitro only; empty elsewhere.
	held        nitroHeldSet
	parkedAlive map[string]func() error
}

// TapPool is the interface Driver depends on for network allocation.
// Defined here rather than referencing *tap.Pool directly so the runtime
// package has no import dependency on internal/network/tap (which would
// drag the store into the runtime's test binary). main.go injects the
// real *tap.Pool, which satisfies the interface structurally.
type TapPool interface {
	Allocate(ctx context.Context, sandboxID string, now time.Time) (*TapSlot, error)
	Transfer(ctx context.Context, fromID, toID string, now time.Time) (*TapSlot, error)
	Release(ctx context.Context, sandboxID string) error
	Get(ctx context.Context, sandboxID string) (*TapSlot, error)
}

// TapSlot mirrors internal/network/tap.Slot. Re-declared here to keep
// the import-cycle wall up; main.go's adapter converts between the two
// shapes. GuestMAC is optional and is set only when snapshot restore needs
// the host neighbor entry to match a MAC frozen in snapshot state.
//
// HostMAC is the MAC the TAP's host end gets (taphost.Slot.HostMAC); set
// only by the restore of a stopped VM, to the MAC its TAP had at the stop.
type TapSlot struct {
	TapName  string
	CIDR     string
	HostIP   string
	GuestIP  string
	VsockCID uint32
	GuestMAC string
	HostMAC  string
}

// Config is the subset of internal/config.Config the driver actually uses.
// Lifted to its own type so unit tests can construct a driver without
// reaching into the full daemon config, and so the package has no import
// cycle with internal/config (the public config package depends on pkg/
// types via models — this package depends on neither for its core surface).
type Config struct {
	// FirecrackerBinary is the absolute path to the firecracker VMM. The
	// driver checks it on Ping (does the file exist and is it executable),
	// not on construction — the daemon can start with a misconfigured
	// path; /healthz surfaces the failure.
	FirecrackerBinary string
	// JailerBinary is the absolute path to the jailer helper. Same
	// existence-check policy as FirecrackerBinary.
	JailerBinary string
	// KernelImage is the host path to the guest kernel image used for
	// template builds (and, until per-template kernels arrive, for every
	// cold-boot VMM).
	KernelImage string
	// RunDir is the per-sandbox runtime state root. Each sandbox gets a
	// subdirectory <RunDir>/<sandbox-id>/ holding the API socket, the
	// jailer chroot, and per-sandbox vsock UDS files. tmpfs strongly
	// recommended; the daemon does not enforce it.
	RunDir string
	// TemplatesDir is the persistent root for template artifacts (kernel,
	// rootfs.ext4, snapshot.memory, snapshot.state, manifest.json). Lives
	// across daemon restarts.
	TemplatesDir string
	// UseJailer flips the spawn from `firecracker` directly to `jailer`,
	// which chroots+cgroups+drops-priv into JailerUID/JailerGID. Production
	// hosts always set this; dev/CI without root leave it false. When
	// true, vmm.go re-roots a sandbox's runDir under JailerChrootBase
	// rather than RunDir; see jailer.go for the path math.
	UseJailer bool
	// JailerChrootBase is the parent directory under which jailer creates
	// each sandbox's chroot. Canonical layout is
	// <JailerChrootBase>/firecracker/<sandbox-id>/root/.
	JailerChrootBase string
	// JailerUID / JailerGID are the UID/GID the firecracker process drops
	// into inside the jail. Must already exist on the host.
	JailerUID int
	JailerGID int
	// SnapshotVerifyOnLoad gates SHA256 verification of snapshot.memory
	// and snapshot.state immediately before each LoadSnapshot. Default
	// true on production daemons; bypass only for benchmarking the raw
	// load-cost of a known-good snapshot. Mirrors
	// internal/config.Config.FirecrackerSnapshotVerifyOnLoad.
	SnapshotVerifyOnLoad bool
	// SnapshotVerifyMode controls whether a verified snapshot is re-hashed
	// on every LoadSnapshot ("always") or once per daemon boot and file
	// identity ("once", default). Only consulted when SnapshotVerifyOnLoad
	// is true and the template has a persisted checksum.
	SnapshotVerifyMode string
	// VMMCgroupParent is the cgroup (a path under the cgroup v2 root) the
	// VMs' cgroup is made under, so they outlive sandboxd; "" for the root.
	// A worker pod sets the runtime container's sandboxes group (C14).
	VMMCgroupParent string
	// SnapshotIOCgroup runs a stop's, start's and template build's file
	// copies and hashes in a helper started in the cgroup
	// aerolvm-snapshot-io, beside the VMs', instead of in sandboxd
	// (snapshot_io.go). Off by default. SnapshotIOMemoryHighMB is that
	// cgroup's memory.high; 0 sets none. Mirror
	// SB_FIRECRACKER_SNAPSHOT_IO_CGROUP and
	// SB_FIRECRACKER_SNAPSHOT_IO_MEMORY_HIGH_MB.
	SnapshotIOCgroup       bool
	SnapshotIOMemoryHighMB int
	// OverlayEnabled is the daemon-wide opt-out for the per-sandbox
	// writable overlay drive. Mirrors
	// internal/config.Config.FirecrackerOverlayEnabled. When false,
	// Create rejects any request with OverlaySizeGB > 0.
	OverlayEnabled bool
	// CommandFromSnapshot lets a KVM create with a container_command take
	// the warm pool or the template's snapshot, sending the command over
	// vsock after the claim (guest_command.go). Off: such a create boots.
	// Mirrors internal/config.Config.FirecrackerCommandFromSnapshot.
	CommandFromSnapshot bool
	// OverlayMkfs makes the driver run mkfs.ext4 -F on each per-
	// sandbox overlay.ext4 right after sparse allocation. Mirrors
	// internal/config.Config.FirecrackerOverlayMkfs. Off by default —
	// the guest is normally expected to mkfs /dev/vdb itself.
	OverlayMkfs bool
	// Mkfs4Bin is the host path to the mkfs.ext4 binary, reused from
	// the OCI builder for the host-side overlay format steps: the optional
	// per-sandbox one (OverlayMkfs) and a template's overlay disk
	// (TemplateOverlayGB).
	Mkfs4Bin string
	// TemplateOverlayGB is the size of the writable layer each sandbox made
	// from a template gets for its root: the template's snapshot VM formats
	// an overlay disk this big and puts it under an overlayfs over the
	// read-only root, so every clone writes to its own copy of that disk
	// (root_overlay.go). 0 keeps template sandboxes' roots read-only, as
	// before. Mirrors internal/config.Config.FirecrackerTemplateOverlayGB.
	TemplateOverlayGB int
	// TemplateVCPU and TemplateMemoryMB are the shape a template's snapshot
	// VM is saved with, so every clone's. Only a fresh boot of a template
	// clone whose stop recorded no shape reads them (D12,
	// bootFreshFromStop). Mirror internal/config.Config's
	// FirecrackerTemplateVCPU and FirecrackerTemplateMemoryMB.
	TemplateVCPU     int
	TemplateMemoryMB int
	// PostResumeTimeout bounds the best-effort post_resume vsock send
	// (carries host wall clock to the guest for clock+RNG resync).
	// Mirrors internal/config.Config.FirecrackerSnapshotPostResumeTimeout.
	PostResumeTimeout time.Duration
	// HandshakeTimeout bounds vsockHandshake, the wait for the guest
	// agent's first answer. 0 (a Config built by hand, as tests do) is
	// config.DefaultFirecrackerHandshakeTimeout. Mirrors
	// internal/config.Config.FirecrackerHandshakeTimeout.
	HandshakeTimeout time.Duration
	// ToolboxBinaryPath is the host path to the toolboxd agent binary,
	// baked into every cold-boot rootfs so the guest has something
	// listening on vsock (the Create readiness handshake) and HTTP (exec /
	// files / sessions). Mirrors internal/config.Config.ToolboxBinaryPath.
	// When empty, cold-boot still works but the guest comes up with no
	// agent — Create's vsock handshake will then time out, so production
	// daemons must set it. The template builder adapter also uses this
	// binary so templates built from stock OCI images can be snapshotted
	// after the same toolbox readiness handshake.
	ToolboxBinaryPath string
	// NestedVirt lets guests see the CPU's virtualization extensions.
	// Off, every VM this node boots hides them (nested_virt.go). Mirrors
	// internal/config.Config.FirecrackerNestedVirt.
	NestedVirt bool
	// Backend is config.FirecrackerBackendKVM ("kvm", also when empty) or
	// config.FirecrackerBackendNitro (nitro.go). NitroMode is
	// config.FirecrackerNitroModeDirect or ...Confidential; only the Nitro
	// backend reads it. Mirror SB_FIRECRACKER_BACKEND /
	// SB_FIRECRACKER_NITRO_MODE.
	Backend   string
	NitroMode string
	// NitroEIF is the measured guest a confidential Nitro VM boots in
	// place of KernelImage (nitro_guest.go). Mirrors
	// SB_FIRECRACKER_NITRO_EIF; read only in confidential mode.
	NitroEIF string
	// NitroProfile is the profile a confidential guest runs (PCR17);
	// ConfidentialKMSKeyARN and IdentityIssuerURL are where its disk key
	// lives (PCR19): the customer's key and this deployment's issuer.
	// Mirror SB_FIRECRACKER_NITRO_PROFILE, SB_CONFIDENTIAL_KMS_KEY_ARN and
	// SB_IDENTITY_ISSUER_URL; read only in confidential mode.
	NitroProfile          string
	ConfidentialKMSKeyARN string
	IdentityIssuerURL     string
	// ConfidentialEnvKeyARN is the customer's env key
	// (SB_CONFIDENTIAL_ENV_KEY_ARN): a create's sealed env must be sealed
	// to it, as the guest asks KMS with it. "" opens none.
	ConfidentialEnvKeyARN string
}

// FromDaemonConfig copies the Firecracker-relevant fields out of the full
// daemon config. Defined as a free helper rather than a method so the
// driver package doesn't import internal/config in its hot path; main.go
// is the only caller.
func FromDaemonConfig(c config.Config) Config {
	return Config{
		FirecrackerBinary:     c.FirecrackerBinary,
		JailerBinary:          c.JailerBinary,
		KernelImage:           c.FirecrackerKernelImage,
		RunDir:                c.FirecrackerRunDir,
		TemplatesDir:          c.FirecrackerTemplatesDir,
		UseJailer:             c.UseJailer,
		JailerChrootBase:      c.JailerChrootBase,
		JailerUID:             c.JailerUID,
		JailerGID:             c.JailerGID,
		SnapshotVerifyOnLoad:  c.FirecrackerSnapshotVerifyOnLoad,
		SnapshotVerifyMode:    c.FirecrackerSnapshotVerifyMode,
		OverlayEnabled:        c.FirecrackerOverlayEnabled,
		CommandFromSnapshot:   c.FirecrackerCommandFromSnapshot,
		OverlayMkfs:           c.FirecrackerOverlayMkfs,
		Mkfs4Bin:              c.FirecrackerMkfs4Bin,
		TemplateOverlayGB:     c.FirecrackerTemplateOverlayGB,
		TemplateVCPU:          c.FirecrackerTemplateVCPU,
		TemplateMemoryMB:      c.FirecrackerTemplateMemoryMB,
		PostResumeTimeout:     c.FirecrackerSnapshotPostResumeTimeout,
		HandshakeTimeout:      c.FirecrackerHandshakeTimeout,
		ToolboxBinaryPath:     c.ToolboxBinaryPath,
		VMMCgroupParent:       c.HostProcessCgroupParent,
		NestedVirt:            c.FirecrackerNestedVirt,
		Backend:               c.FirecrackerBackend,
		NitroMode:             c.FirecrackerNitroMode,
		NitroEIF:              c.FirecrackerNitroEIF,
		NitroProfile:          c.FirecrackerNitroProfile,
		ConfidentialKMSKeyARN: c.ConfidentialKMSKeyARN,
		IdentityIssuerURL:     c.IdentityIssuerURL,
		ConfidentialEnvKeyARN: c.ConfidentialEnvKeyARN,

		SnapshotIOCgroup:       c.FirecrackerSnapshotIOCgroup,
		SnapshotIOMemoryHighMB: c.FirecrackerSnapshotIOMemoryHighMB,
	}
}

// New returns a Driver. The constructor does not stat the binaries or
// create RunDir — those checks land in Ping so a daemon with a transient
// misconfiguration can still boot and surface the problem through
// /healthz, the same model the Docker driver uses for unreachable
// dockerd.
func New(cfg Config, logger *slog.Logger) *Driver {
	if logger == nil {
		logger = slog.Default()
	}
	parent := cfg.VMMCgroupParent
	vmmCgroupParent.Store(&parent)
	d := &Driver{
		cfg:      cfg,
		logger:   logger,
		clients:  make(map[string]VMMClient),
		vmms:     make(map[string]VMMHandle),
		guestCID: make(map[string]uint32),

		facts:         make(map[string]vmFacts),
		frozenAdopted: make(map[string]frozenAdoption),
		nitroEnded:    make(map[string]firecracker.MachineConfig),
		guestMeasures: make(map[string]guestMeasure),
	}
	// Default spawn function wires the real vmm. Tests overwrite via
	// SetSpawner. The captured logger is used inside newVMM, so the
	// closure here keeps it pinned even after construction.
	d.spawn = func(cfg Config, sandboxID string) (VMMHandle, error) {
		return newVMM(cfg, sandboxID, logger)
	}
	// Default client factory wires the real REST client. Tests override
	// via SetClientFactory.
	d.newClient = func(socketPath string) VMMClient {
		return firecracker.New(socketPath)
	}
	d.snapshotVerifier = verifySnapshotChecksum
	if cfg.SnapshotIOCgroup {
		root := filepath.Join(snapshotIOCgroupRoot, filepath.FromSlash(cfg.VMMCgroupParent))
		d.snapIO = &snapshotIO{cgroup: newSnapshotIOCgroup(logger, root, int64(cfg.SnapshotIOMemoryHighMB)<<20)}
	}
	d.toolboxTCPProbe = d.probeToolboxTCP
	if d.nitro() {
		d.budget = newNitroBudget(runtime.NumCPU(), logger)
	}
	return d
}

// SetPool injects the network-allocation pool. Called once by main.go
// after both the store and the pool have been constructed, before the
// driver is registered with the service. Passing nil clears the
// dependency (used by tests that exercise non-Create methods).
func (d *Driver) SetPool(p TapPool) {
	d.pool = p
}

// SetRootfsBuilder injects the OCI-image-to-rootfs.ext4 builder.
// Production impl is a thin adapter around *pkg/oci.Builder; tests
// inject a fake that touches a file at the requested OutPath.
func (d *Driver) SetRootfsBuilder(b RootfsBuilder) { d.rootfs = b }

// SetTapHost injects the host-side TAP-device manager. Production
// impl is *internal/network/tap.Host; tests inject a recording fake.
func (d *Driver) SetTapHost(h TapHost) { d.tapHost = h }

// SetVsockDialer injects the host-side Firecracker vsock proxy dialer.
// Production impl is the Linux-only NewLinuxVsockDialer(); tests inject a
// fake that returns an in-memory io.ReadWriteCloser pair.
func (d *Driver) SetVsockDialer(v VsockDialer) { d.vsockDial = v }

// SetSpawner overrides the default VMM spawn function. Tests use
// this to swap in a fake handle that records Start/WaitSocket/
// Shutdown calls without exec'ing firecracker.
func (d *Driver) SetSpawner(s vmmSpawner) { d.spawn = s }

// SetClientFactory overrides the default REST-client constructor.
// Tests use this to swap in a fake client recording every REST call.
func (d *Driver) SetClientFactory(f vmmClientFactory) { d.newClient = f }

// SetTemplateResolver injects the Phase 2 template→rootfs lookup. When
// non-nil, Create with req.TemplateID != "" hard-links the resolved
// rootfs into the per-sandbox runDir and skips the OCI pipeline. Nil
// leaves the driver in Phase 1 mode (every Create runs skopeo+umoci+
// mkfs).
func (d *Driver) SetTemplateResolver(t TemplateResolver) { d.templates = t }

// SetRSSSampler injects the Phase 5 per-VMM RSS sampler. When non-nil
// the driver Registers each spawned VMM's PID (cold sandboxes by
// sandbox ID, warm pool slots by slot ID, then re-keyed to sandbox ID
// on warm acquire) and Unregisters on Destroy / warm Shutdown.
// nil leaves admission on nominal accounting — same as a daemon built
// without Phase 5. Tests that exercise lifecycle ordering can use this
// to inspect Register/Unregister calls via the sampler's TotalRSSMB.
func (d *Driver) SetRSSSampler(s *RSSSampler) { d.sampler = s }

// rssRegister is the nil-safe Register helper. Centralised so the
// Create / WarmSpawn / tryAcquireWarm sites can stay one-liners — the
// alternative was repeating "if d.sampler != nil && pid > 0" at every
// call site, which would invite someone to forget the pid > 0 check
// (the sampler already rejects, but a misleading "register failed"
// log line at the call site would still cost time).
func (d *Driver) rssRegister(id string, pid int) {
	if d.sampler == nil || pid <= 0 {
		return
	}
	d.sampler.Register(id, pid)
}

// rssUnregister is the nil-safe Unregister helper. Same rationale as
// rssRegister.
func (d *Driver) rssUnregister(id string) {
	if d.sampler == nil {
		return
	}
	d.sampler.Unregister(id)
}

// TemplateResolver maps a template ID to a *TemplateResolution describing
// where the prepared artifacts live on disk. Implementations are
// responsible for asserting that the template is in a usable state
// (status=ready or ready_no_snapshot) — a non-nil path returned with
// status=pending/failed would crash the VMM at boot. The interface lives
// in this package (rather than re-exporting the service-layer one) so the
// runtime package has no service import.
type TemplateResolver interface {
	Resolve(ctx context.Context, templateID string) (*TemplateResolution, error)
}

// TemplateResolution is the richer return shape the driver needs to
// pick between the cold-boot (link rootfs + boot) and snapshot-load
// (LoadSnapshot + Resume) paths in Create. HasSnapshot=false signals
// the driver to fall back to cold-boot — the rootfs is usable on its
// own, snapshot artifacts are not present. When HasSnapshot=true,
// SnapshotMemoryPath / SnapshotStatePath / SnapshotVsockCID are
// required; SnapshotChecksum is optional (used for integrity
// verification when SnapshotVerifyOnLoad is on).
type TemplateResolution struct {
	TemplateID         string
	RootfsPath         string
	SnapshotMemoryPath string
	SnapshotStatePath  string
	SnapshotChecksum   string
	SnapshotVsockCID   uint32
	HasSnapshot        bool
	// HasOverlay reports whether the template was built with the
	// per-sandbox overlay drive placeholder baked into its snapshot
	// state (Phase 3 PR-B). False for PR-A templates. The driver
	// rejects a snapshot-load request with OverlaySizeGB > 0 against
	// a HasOverlay=false template with a clear "rebuild template"
	// error rather than failing mid-PATCH — Firecracker cannot add a
	// virtio-blk device post-load, only PATCH an existing one's path.
	HasOverlay bool
	// SnapshotNestedVirt is the SB_FIRECRACKER_NESTED_VIRT setting the
	// snapshot's VM booted under, which each clone inherits
	// (nested_virt.go).
	SnapshotNestedVirt firecracker.NestedVirt
	// SnapshotOverlayPath is the snapshot's overlay image when its guest
	// has a writable root (root_overlay.go): each clone's overlay disk
	// starts as a copy of it. Empty for a snapshot whose clones keep a
	// read-only root; they get the 1 MiB placeholder.
	SnapshotOverlayPath string
	// ReadyAt is when the template last became ready (its build or a
	// rebuild); zero when unknown. SnapshotSavedAt is no earlier than the
	// last save of its snapshot, which a save again (with the root drive
	// as today's settings put it) moves and ReadyAt does not
	// (service.TemplateSnapshotSavedAt). Unhealthy: its snapshot is being
	// rebuilt (store.TemplateBootable: unhealthy, or a rebuild's
	// snapshotting), so HasSnapshot is false until the rebuild ends, though
	// sandboxes may have been made from it. Only a fresh boot of a stop
	// that records no disk layout or size reads them (D12,
	// bootFreshFromStop): a template rebuilt or saved again after the
	// sandbox was made no longer says how the sandbox's disks were
	// attached.
	ReadyAt         time.Time
	SnapshotSavedAt time.Time
	Unhealthy       bool
	// SnapshotFormat is the Firecracker snapshot format the snapshot is in;
	// unknown for one saved before the format was recorded. When this
	// node's binary cannot load it, the create boots the template's disks
	// instead (template_format.go).
	SnapshotFormat firecracker.SnapshotFormat
	// VCPU and MemoryMB are the size the template's snapshot VM had, which
	// every clone resumes with. A create that boots the template's disks
	// because of the format gets the same size. Zero: the request's.
	VCPU     int
	MemoryMB int
}

// methodNotImplemented produces the canonical "not yet implemented" error
// for a Runtime method, wrapping models.ErrRuntimeNotImplemented so
// pkg/api/apihttp.WriteStoreAwareError can keep mapping it to the right
// HTTP status. The method name in the message is what operators see in
// the log line, so it should be unambiguous (the wrap above is enough for
// errors.Is checks).
func methodNotImplemented(method string) error {
	return fmt.Errorf("firecracker runtime: %s not yet implemented (see plans/snapshot-clone-fast-boot.md): %w",
		method, models.ErrRuntimeNotImplemented)
}

// Create provisions a sandbox on Firecracker. Phase 1 path (no snapshots):
// spawn a jailed firecracker VMM, write machine-config + boot-source +
// rootfs drive + TAP iface + vsock, issue InstanceStart, wait for the
// in-VM toolbox to handshake over vsock, return the runtime state.
//
// Phase 3+ path (snapshot clone): pull a paused VMM from the warm pool,
// PATCH the per-sandbox overlay and TAP onto it, PATCH /vm state=Resumed,
// return.
//
// Cleanup contract — pr-review.md §4: every failure path between an
// acquired resource and the function return must release that
// resource. The implementation uses deferred-with-flag closures so
// every step's cleanup is in scope for every later step's failure.
// The order — pool slot → rootfs staging → host-side TAP → VMM
// process → registry entries — matches the order in which each is
// acquired, so cleanup unwinds in LIFO order.
//
// Boot-path latency — pr-review.md §2: under normal load this issues
// 3 SQLite writes (pool allocation), 1 OCI subprocess pipeline (the
// dominant cost — skopeo+umoci+mkfs.ext4 can be tens of seconds on a
// large image), 3 `ip` shell-outs, 1 firecracker subprocess spawn,
// 6 HTTP-over-UDS calls, and 1 Firecracker vsock proxy dial. The OCI pipeline
// is the only stage with multi-second worst-case latency; per the plan, Phase
// 2 caches the rootfs and skips this stage when a template hit lands.
// A request with an env adds one more vsock round trip (set_env, recorded
// as the fc_env stage) on every path; an env-less request adds nothing.
// Every create adds one vsock round trip, adopt (the fc_adopt stage), which
// hands the guest its sandbox ID and toolbox token; see guest_identity.go.
// A KVM request with a container_command cold-boots (no warm pool, no
// snapshot load; a template with a snapshot boots its snapshot VM's disks)
// and adds one more round trip, start_command (the fc_command stage), and
// for a template's writable root one more, root_overlay. With
// CommandFromSnapshot on it takes the warm pool or the snapshot instead, and
// adds only start_command, carrying the argv. A request without one adds
// nothing, on either setting (guest_command.go).
// Every successful create records that its agent holds no port list
// (allowed_ports.go): one map write under its own lock, no I/O.
func (d *Driver) Create(ctx context.Context, req models.CreateSandboxRequest, sandboxID, toolboxToken string, binds []mounts.ContainerBind) (*models.SandboxRuntimeState, error) {
	state, err := d.create(ctx, req, sandboxID, toolboxToken, binds)
	if err == nil && state != nil {
		d.allowed.Fresh(state.ContainerIP, toolboxToken)
	}
	return state, err
}

// create is Create's work, on every boot path.
func (d *Driver) create(ctx context.Context, req models.CreateSandboxRequest, sandboxID, toolboxToken string, binds []mounts.ContainerBind) (*models.SandboxRuntimeState, error) {
	// All seams are required for a real Create. Distinct error messages
	// per missing seam so the operator can localize the wiring bug from
	// a log line.
	if d.pool == nil {
		return nil, fmt.Errorf("firecracker runtime: TAP pool not registered (main.go must call SetPool): %w",
			models.ErrRuntimeNotImplemented)
	}
	if d.rootfs == nil {
		return nil, fmt.Errorf("firecracker runtime: rootfs builder not registered (main.go must call SetRootfsBuilder): %w",
			models.ErrRuntimeNotImplemented)
	}
	if d.tapHost == nil {
		return nil, fmt.Errorf("firecracker runtime: TAP host manager not registered (main.go must call SetTapHost): %w",
			models.ErrRuntimeNotImplemented)
	}
	if d.vsockDial == nil {
		return nil, fmt.Errorf("firecracker runtime: vsock dialer not registered (main.go must call SetVsockDialer): %w",
			models.ErrRuntimeNotImplemented)
	}
	if d.cfg.KernelImage == "" {
		return nil, fmt.Errorf("firecracker runtime: KernelImage not configured (SB_FIRECRACKER_KERNEL): %w",
			models.ErrRuntimeNotImplemented)
	}
	// In privilege mode split the kernel is the root helper's: it checks
	// the file and puts it in every jail itself.
	if _, err := os.Stat(d.cfg.KernelImage); err != nil && d.split == nil {
		return nil, fmt.Errorf("firecracker runtime: kernel %q unreachable: %w",
			d.cfg.KernelImage, err)
	}
	// The service layer's firecracker branch passes a synthesized
	// sandboxID today (see service.go createSandboxFirecracker). The
	// fallback synth here is the last line of defense for direct
	// driver tests that call Create with the empty string — it does not
	// otherwise fire in production.
	allocID := sandboxID
	if allocID == "" {
		allocID = fmt.Sprintf("fc-phase1-%d", time.Now().UnixNano())
	}
	if err := validateSandboxID(allocID); err != nil {
		return nil, fmt.Errorf("firecracker runtime: %w", err)
	}
	if err := d.checkRuntimeFits(req.Runtime); err != nil {
		return nil, err
	}
	if d.nitro() && req.TemplateID != "" {
		return nil, errNitroUnsupported("start from a template snapshot")
	}
	if d.nitro() {
		if err := checkNitroShape(req.MemoryMB); err != nil {
			return nil, err
		}
	}
	if err := d.checkConfidential(); err != nil {
		return nil, err
	}
	if err := d.checkConfidentialCreate(sandboxID, req); err != nil {
		return nil, err
	}
	// vmHeld: the failure unwind could not stop the VM (vm_hold.go), which
	// keeps its share and, below, its slot and rules.
	nitroHeld, vmHeld := false, false
	defer func() {
		if nitroHeld && !vmHeld {
			d.budget.release(allocID)
		}
	}()

	// Phase 0 (plans/firecracker-create-latency.md): per-stage boot
	// attribution. The recorder rides the request context (nil-safe
	// methods — a bare driver test without a recorder records nothing);
	// the v1 handler surfaces the stages as Server-Timing entries so
	// the bench can break the create total down without guessing.
	// fc_driver is recorded on error paths too: a failed create's cost
	// is exactly what an operator debugging latency wants to see.
	timing := createtiming.From(ctx)
	driverStart := time.Now()
	defer func() {
		timing.RecordStage("fc_driver", time.Since(driverStart))
	}()

	// Step 0: overlay-request sanity. Both the daemon-wide opt-out and
	// the wire-level upper bound are checked before any allocation so a
	// bad request fails fast and never leaks a slot. The upper bound
	// mirrors models.CreateSandboxRequest documentation (0–1024). The
	// runtime-vs-template-feature check (HasOverlay) lands later, once
	// the template resolution result is in hand.
	if req.OverlaySizeGB < 0 || req.OverlaySizeGB > 1024 {
		return nil, fmt.Errorf("firecracker runtime: overlay_size_gb=%d out of range [0,1024]", req.OverlaySizeGB)
	}
	if req.OverlaySizeGB > 0 && !d.cfg.OverlayEnabled {
		return nil, fmt.Errorf("firecracker runtime: overlay drive disabled on this daemon (SB_FIRECRACKER_OVERLAY_ENABLED=false)")
	}
	// The env is delivered to the guest after boot (deliverGuestEnv); an
	// env the guest agent would refuse fails here, before a VM exists.
	if err := validateGuestEnv(req.Env); err != nil {
		return nil, fmt.Errorf("firecracker runtime: %w", err)
	}
	// Nor does a confidential guest take one: refused here, before a VM
	// exists, not only at delivery after the boot (deliverGuestEnv).
	if d.confidential() && len(req.Env) > 0 {
		return nil, fmt.Errorf("firecracker runtime: %w: %w", errConfidentialEnv, models.ErrRuntimeNotImplemented)
	}
	// The command rides the cold boot's kernel command line
	// (guest_command.go); one it cannot carry fails here, before a VM
	// exists.
	runCommand := d.runsGuestCommand(req)
	if runCommand {
		if _, err := encodeGuestCommand(req.ContainerCommand); err != nil {
			return nil, fmt.Errorf("firecracker runtime: %w", err)
		}
	}
	// The guest is adopted with this token after boot (adoptGuest); without
	// one it would serve nothing, so refuse before a VM exists.
	if strings.TrimSpace(toolboxToken) == "" {
		return nil, fmt.Errorf("firecracker runtime: %w", errGuestTokenMissing)
	}
	if d.nitro() {
		// A retry under the ID of a create whose parked VM did not stop, and
		// whose TAP slot could not move off that ID, would be handed that
		// slot: refused while the VM is held (nitro_park.go heldSlotOwner).
		if err := d.heldIDError(allocID); err != nil {
			return nil, err
		}
		// A parked VM of this image and shape skips the boot (nitro_park.go).
		if state, hit, err := d.claimParked(ctx, req, allocID, toolboxToken); err != nil {
			return nil, err
		} else if hit {
			return state, nil
		}
		// Past the budget, parked VMs give way to this create.
		took, err := d.reserveNitro(ctx, allocID, vcpuFromRequest(req.CPU), d.nitroNeed(req.MemoryMB, req.OverlaySizeGB > 0))
		if err != nil {
			return nil, err
		}
		nitroHeld = took
	}

	// Step 1: Phase 4 warm-VMM pool fast path. Resolve the template
	// early (before cold-spawn) so a pool hit avoids spending the
	// firecracker process + LoadSnapshot wall-clock — that's the
	// ~150ms+ this whole pool exists to skip. Warm slots already own
	// their TAP at LoadSnapshot time, so a hit must run before the cold
	// path allocates a second TAP for this sandbox. On a miss (no
	// template, no snapshot, no pool slot) we fall through to the
	// cold-spawn path unchanged.
	//
	// Template resolution is the only work we move earlier; the rest
	// of Create still expects to resolve+stage inside its existing
	// structure, so we keep the resolved snapshotInfo handy and reuse
	// it below rather than re-resolving.
	var earlySnap *TemplateResolution
	// templateBooted: a create with a command from a template that has a
	// snapshot, which boots the template's disks instead of loading it.
	// formatBooted: booted because this node's binary cannot load the
	// snapshot's format, not for a command.
	var templateBooted, formatBooted bool
	if req.TemplateID != "" && d.templates != nil {
		var err error
		earlySnap, err = d.templates.Resolve(ctx, req.TemplateID)
		if err != nil {
			return nil, fmt.Errorf("firecracker runtime: template %q resolve: %w", req.TemplateID, err)
		}
		// The snapshot's toolboxd started without this command. With
		// CommandFromSnapshot off, only a boot hands it one: boot the
		// template's disks as its snapshot VM had them (Step 3,
		// guest_command.go), and skip the warm pool, which holds the same
		// snapshot (tryAcquireWarm). On, the snapshot is loaded and the
		// command goes over vsock (Step 8e). The stale-template note is
		// about the snapshot's CPU, which a boot does not use.
		templateBooted = d.bootsForCommand(req) && earlySnap != nil && earlySnap.HasSnapshot
		// A snapshot in a format this node's binary cannot load is booted
		// the same way, with the size its VM had, and saved again once
		// (template_format.go). It skips the warm pool too. A matching
		// format costs one string compare here.
		if !templateBooted && d.templateCannotLoad(earlySnap) {
			templateBooted, formatBooted = true, true
			d.noteTemplateFormatBoot(allocID, earlySnap, req.TemplateID)
		}
		if !templateBooted {
			d.noteStaleTemplate(earlySnap)
		}
		// An overlay size the template's snapshot cannot serve fails
		// before anything is allocated, on the warm and the cold path,
		// and on a template boot, which uses the same disks.
		if err := overlayRequestError(req.OverlaySizeGB, earlySnap); err != nil {
			return nil, err
		}
	}
	warmStart := time.Now()
	if formatBooted {
		// The pool's VMs loaded the snapshot this binary cannot load (the
		// daemon's lister does not warm such a template either). Decided
		// in Step 1, so the claim below does no extra work.
		if d.warmPool != nil {
			d.skipWarm("snapshot_format", allocID, req.TemplateID)
		}
	} else if state, hit, err := d.tryAcquireWarm(ctx, req, allocID, toolboxToken, earlySnap, nil, ""); err != nil {
		return nil, err
	} else if hit {
		// UC-98's warm-hit marker: fc_warm carries both the acquire
		// duration and desc=hit so the bench can split warm vs cold
		// samples from the header alone.
		timing.RecordStageDesc("fc_warm", time.Since(warmStart), "hit")
		return state, nil
	}

	// Step 1b: allocate the network slot for the cold-spawn path. A VM an
	// earlier Destroy or failed create of this ID could not stop still
	// holds the ID's slot (vm_hold.go), and Allocate would hand it out
	// again: refused until that VM is gone. (A warm claim above cannot
	// take it either: its TAP transfer refuses an ID that holds a slot, and
	// says why.) A Nitro create was checked above, before its parked claim.
	if !d.nitro() {
		if err := d.heldIDError(allocID); err != nil {
			return nil, err
		}
	}
	tapAllocStart := time.Now()
	slot, err := d.pool.Allocate(ctx, allocID, time.Now())
	if err != nil && d.parked != nil {
		// Nitro only (d.parked is nil on KVM): parked VMs give their TAP
		// slots way to a real create (nitro_park.go).
		slot, err = d.allocateTapPastParked(ctx, allocID, err)
	}
	timing.RecordStage("fc_tap_alloc", time.Since(tapAllocStart))
	if err != nil {
		return nil, fmt.Errorf("firecracker runtime: tap allocate: %w", err)
	}
	released := false
	// egressApplied: the guest IP may carry the request's rules;
	// addressReported: the create was told the guest IP
	// (runtime.AddressObserver).
	var egressApplied, addressReported bool
	defer func() {
		if !released && !vmHeld {
			// Last of the failure cleanups: the VM is down and its TAP gone,
			// so nothing sends from the address; the create lets go of what
			// it keyed by it before the slot can go to another sandbox.
			if addressReported {
				sbruntime.NotifyReleasingAddress(ctx, slot.GuestIP)
			}
			// Not on ctx: a create cut short by its caller (a client that
			// timed out mid-boot) ends with ctx cancelled, the store refuses
			// a cancelled context, and the slot stayed taken for good, with
			// no row and no held VM to bring anything back to it.
			if relErr := d.pool.Release(context.WithoutCancel(ctx), allocID); relErr != nil {
				d.logger.Warn("firecracker: pool release after error failed",
					"sandbox_id", allocID, "tap", slot.TapName, "error", relErr)
			}
		}
	}()
	defer func() {
		// Runs after the VMM cleanup and the TAP removal below (defers
		// unwind in reverse), so a guest that had booted is down before its
		// rules lift; the slot is still held, so the rules are still its. A
		// guest that would not go down keeps them (vmHeld).
		if !released && !vmHeld && egressApplied {
			if cErr := d.clearGuestRules(slot.GuestIP, req.NetworkAllowOut, req.NetworkDenyOut); cErr != nil {
				d.logger.Warn("firecracker: clear egress rules after error failed",
					"sandbox_id", allocID, "guest_ip", slot.GuestIP, "error", cErr)
			}
		}
	}()
	d.logger.Info("firecracker create: allocated network slot",
		"sandbox_id", allocID, "tap", slot.TapName,
		"guest_ip", slot.GuestIP, "vsock_cid", slot.VsockCID)

	// Step 2: spawn the VMM. We spawn but do NOT yet Start — the rootfs must
	// be in place inside the runDir before firecracker boots.
	handle, err := d.spawn(d.cfg, allocID)
	if err != nil {
		return nil, fmt.Errorf("firecracker runtime: spawn handle: %w", err)
	}
	vmmStarted := false
	cleanupVMM := func() {
		if vmmStarted {
			if err := stopVM(context.Background(), handle, 3*time.Second); err != nil {
				// The VM may still run on this slot: it keeps its run dir
				// here, and the unwind steps after this one (its rules,
				// its slot, its share) give nothing back (vm_hold.go).
				vmHeld = true
				h := &heldVM{id: allocID, slot: slot, kill: handle.Kill, cleanup: handle.Cleanup}
				if egressApplied {
					h.allow, h.deny = req.NetworkAllowOut, req.NetworkDenyOut
				}
				if addressReported {
					h.releasing = addressReleaser(ctx)
				}
				if nitroHeld {
					h.budgetOwner = allocID
				}
				d.holdSandboxVM(h, slot.GuestIP, "firecracker create", err)
				return
			}
		}
		if cErr := handle.Cleanup(); cErr != nil {
			d.logger.Warn("firecracker: vmm cleanup after error failed",
				"sandbox_id", allocID, "error", cErr)
		}
	}
	defer func() {
		if !released {
			cleanupVMM()
		}
	}()

	// Ensure the runDir exists before staging. In jailer mode handle.RunDir()
	// is the chroot root (<chroot-base>/firecracker/<id>/root) which the jailer
	// binary only materializes when it execs firecracker — i.e. at Start, AFTER
	// we stage the rootfs into it here. Without this MkdirAll, the cold-boot OCI
	// path's `mkfs.ext4 -d <bundle> <runDir>/rootfs.ext4` fails with "No such
	// file or directory while trying to determine filesystem size" because its
	// output directory doesn't exist yet. Pre-creating the chroot root as the
	// daemon UID is safe: the jailer populates and re-owns the chroot contents
	// at Start. Idempotent — a no-op on the direct-mode path where the spawner
	// already created <RunDir>/<id>.
	if err := os.MkdirAll(handle.RunDir(), 0o755); err != nil {
		return nil, fmt.Errorf("firecracker runtime: create runDir %s: %w", handle.RunDir(), err)
	}

	// Step 3: provision the rootfs.ext4 inside the runDir.
	//
	// Two paths:
	//
	//   - Template hit (Phase 2): req.TemplateID is set and the resolver
	//     returns the host path of a pre-built rootfs. A snapshot load
	//     hard-links it (cheap, same filesystem in the canonical layout;
	//     EXDEV → copy) since the snapshot attaches it read-only; a cold
	//     boot copies it (copyRootfsPrivate), since it attaches it
	//     read-write. No OCI pipeline
	//     runs on this Create. This is the boot-path-latency win the
	//     plan calls for.
	//
	//   - Ad-hoc (Phase 1): no TemplateID; run the OCI pipeline as
	//     before. Builds rootfs straight into the runDir so the jailer
	//     chroot already covers it.
	rootfsPath := filepath.Join(stageDirOf(handle), rootfsFileName)
	// Snapshot-load path is opt-in per template. When the resolver returns
	// HasSnapshot=true we skip configureVMM + InstanceStart and instead
	// issue LoadSnapshot + Resume on the same paused VMM. The pool slot
	// is still allocated (for TAP) but slot.VsockCID is unused — the
	// guest's CID was baked into the template snapshot at build time and
	// the host dials *that* CID to handshake.
	var (
		snapshotLoadPath bool
		snapshotInfo     *TemplateResolution
		// templateSnap is the template's snapshot resolution, loaded or
		// (templateBooted) booted; boot is the cold boot's disk layout
		// for the latter, the zero value otherwise.
		templateSnap *TemplateResolution
		boot         templateBoot
		// overlayImage copies a writable-root template's overlay image
		// for this sandbox while the VM process and the TAP come up
		// (Steps 4-5); Step 5b waits for it.
		overlayImage *overlayCopy
		// confidentialImage and confidentialDrive are a confidential VM's
		// image drive, attached in the overlay's slot.
		confidentialImage string
		confidentialDrive *ImageDrive
	)
	rootfsStart := time.Now()
	if req.TemplateID != "" {
		if d.templates == nil {
			return nil, fmt.Errorf("firecracker runtime: template resolver not registered (main.go must call SetTemplateResolver): %w",
				models.ErrRuntimeNotImplemented)
		}
		// Reuse the resolution from Step 1b's warm-pool eligibility
		// check. earlySnap is non-nil here because the warm path's
		// eligibility test required req.TemplateID != "" AND
		// d.templates != nil, exactly the same gate as this branch.
		// Re-resolving would double the template-store I/O on every
		// snapshot-load Create.
		src := earlySnap
		// A snapshot load attaches the template's rootfs read-only (the
		// snapshot holds the drive that way), so every clone shares one
		// file; so does a template boot (templateBooted), which boots the
		// snapshot VM's disks. A cold boot of a template with no snapshot
		// attaches it read-write, so it gets a copy of its own: a link
		// would let the guest write into the template that every later
		// sandbox starts from.
		stage := linkOrCopyRootfs
		if !src.HasSnapshot {
			stage = copyRootfsPrivate
		}
		if err := stage(src.RootfsPath, rootfsPath); err != nil {
			return nil, fmt.Errorf("firecracker runtime: template stage: %w", err)
		}
		if src.HasSnapshot {
			// PR-A templates (HasOverlay=false) baked no overlay drive
			// into their snapshot state; Firecracker can only PATCH the
			// path of a drive that already exists in the snapshot — it
			// cannot add a new virtio-blk device post-load. Reject up
			// front rather than failing mid-PATCH (which would leave
			// the VMM loaded-but-unable-to-resume). Operator fix is to
			// rebuild the template via POST /v1/templates. A template
			// whose overlay disk is its sandboxes' root write layer
			// fixed that disk's size when it was built.
			if err := overlayRequestError(req.OverlaySizeGB, src); err != nil {
				return nil, err
			}
			templateSnap = src
			if src.SnapshotOverlayPath != "" {
				overlayImage = startOverlayCopy(src.SnapshotOverlayPath, filepath.Join(stageDirOf(handle), overlayFileName))
				// Runs before the VM's cleanup above removes its folder:
				// a failed create never leaves the copy writing there.
				defer func() { _ = overlayImage.wait() }()
			}
			if formatBooted {
				// The same disks, booted because this binary cannot load
				// the snapshot (template_format.go), with the size the
				// template's snapshot VM had: what a load would have given
				// the sandbox, not the request's size.
				boot = templateBoot{sharedRoot: true, rootOverlay: src.SnapshotOverlayPath != "",
					vcpu: src.VCPU, memoryMiB: src.MemoryMB}
			} else if templateBooted {
				// A create with a command boots these same disks instead
				// of loading the snapshot (guest_command.go): the shared
				// read-only rootfs, and the overlay image's copy as the
				// root's write layer when the template has one.
				boot = templateBoot{sharedRoot: true, rootOverlay: src.SnapshotOverlayPath != ""}
				d.logger.Info("firecracker create: template snapshot skipped; a container_command needs a boot, so the template's disks are booted",
					"sandbox_id", allocID, "template_id", req.TemplateID, "writable_root", boot.rootOverlay)
			} else {
				snapshotLoadPath = true
				snapshotInfo = src
				d.logger.Info("firecracker create: snapshot-load path",
					"sandbox_id", allocID, "template_id", req.TemplateID,
					"template_cid", src.SnapshotVsockCID,
					"unused_slot_cid", slot.VsockCID,
					"overlay_size_gb", req.OverlaySizeGB)
			}
		} else {
			d.logger.Info("firecracker create: staged template rootfs (cold-boot)",
				"sandbox_id", allocID, "template_id", req.TemplateID, "src", src.RootfsPath)
		}
	} else if d.confidential() {
		// The host builds no disk for a confidential VM: it attaches the
		// image as the registry holds it and an empty disk, and the
		// measured guest checks, encrypts and unpacks (nitro_guest.go).
		confidentialImage = filepath.Join(stageDirOf(handle), imageDriveFileName)
		if confidentialDrive, err = d.buildConfidentialDisks(ctx, req, rootfsPath, confidentialImage); err != nil {
			return nil, err
		}
	} else {
		// Bake the in-guest agent (toolboxd) + its PID-1 init shim + the
		// per-sandbox token into the otherwise-stock OCI rootfs. Without
		// this the guest boots with nothing on vsock and Create's readiness
		// handshake times out (a plain image carries no agent). Empty when
		// no toolbox binary is configured — see coldBootInjectFiles.
		inject := coldBootInjectFiles(d.cfg.ToolboxBinaryPath, toolboxToken, slot)
		if inject == nil {
			d.logger.Warn("firecracker cold-boot: no toolbox binary configured; guest will boot without an agent and the vsock handshake will fail",
				"sandbox_id", allocID)
		}
		source, auth, releaseSource, err := d.rootfsSource(ctx, req.Image, req.ImageRegistryRef, req.Registry)
		if err != nil {
			return nil, fmt.Errorf("firecracker runtime: rootfs source: %w", err)
		}
		rootfsResult, err := d.rootfs.Build(ctx, RootfsBuildRequest{
			ImageRef: source,
			Auth:     auth,
			OutPath:  rootfsPath,
			// MinSizeMiB carries the user's disk request through to mkfs;
			// the OCI builder rounds up to the larger of the image and
			// this floor. Zero (the wire default) means "use whatever the
			// unpacked rootfs needs".
			MinSizeMiB:  req.DiskGB * 1024,
			Tag:         "latest",
			InjectFiles: inject,
		})
		releaseSource()
		if err != nil {
			return nil, fmt.Errorf("firecracker runtime: rootfs build: %w", err)
		}
		defer func() {
			// Clean up the OCI staging directory regardless of success: the
			// rootfs.ext4 has been written into the runDir; we don't need
			// the unpacked OCI bundle after that.
			if cErr := rootfsResult.Cleanup(); cErr != nil {
				d.logger.Warn("firecracker: rootfs staging cleanup failed",
					"sandbox_id", allocID, "error", cErr)
			}
		}()
	}

	timing.RecordStage("fc_rootfs", time.Since(rootfsStart))

	// Step 4: bring the host-side TAP up. After this point, error
	// returns must call tapHost.Remove. The flag-and-defer pattern
	// mirrors the pool-release one above.
	hostSlot := *slot
	if snapshotLoadPath && snapshotInfo != nil && snapshotInfo.SnapshotVsockCID >= 3 {
		// Snapshot restore preserves the guest NIC MAC captured in the
		// template. network_overrides moves that NIC to this clone's TAP,
		// but it does not rewrite guest_mac, so the host neighbor entry
		// must target the frozen template MAC rather than this clone's
		// allocated slot MAC.
		hostSlot.GuestMAC = macFromCID(snapshotInfo.SnapshotVsockCID)
	}
	tapEnsureStart := time.Now()
	if err := d.tapHost.Ensure(ctx, hostSlot); err != nil {
		return nil, fmt.Errorf("firecracker runtime: tap host ensure %s: %w", slot.TapName, err)
	}
	timing.RecordStage("fc_tap_ensure", time.Since(tapEnsureStart))
	tapRemoved := false
	defer func() {
		if !released && !tapRemoved {
			if rmErr := d.tapHost.Remove(context.Background(), slot.TapName); rmErr != nil {
				d.logger.Warn("firecracker: tap remove after error failed",
					"sandbox_id", allocID, "tap", slot.TapName, "error", rmErr)
			}
		}
	}()
	// Egress policy on the guest IP before the VM runs (Phase 4): it never
	// runs unfiltered, and a failed create leaves no rule for the next
	// sandbox on this slot (a partial install included).
	egressApplied = true
	if err := d.applyCreateEgress(slot.GuestIP, req); err != nil {
		return nil, fmt.Errorf("firecracker runtime: egress policy: %w", err)
	}
	// The guest IP is fixed and shut, and the VM hasn't started: report it,
	// so the create's egress gateway attach overlaps the boot.
	addressReported = true
	sbruntime.NotifyAddressKnown(ctx, slot.GuestIP)

	// Step 5: start the VMM process and wait for the API socket.
	spawnStart := time.Now()
	// The latch before the binary runs; startedSnapshotFormat checks it
	// against the binary's file once the socket is up.
	formatProbe := d.latchedProbe()
	if err := handle.Start(ctx); err != nil {
		return nil, fmt.Errorf("firecracker runtime: vmm start: %w", err)
	}
	vmmStarted = true
	// The 5s WaitSocket default fits cold-boot firecracker on a healthy
	// host (sub-100ms is typical). The jailer chroot copy step is the
	// only thing that pushes this above 1s; the generous ceiling
	// absorbs it.
	if err := handle.WaitSocket(ctx, 5*time.Second); err != nil {
		return nil, fmt.Errorf("firecracker runtime: wait api socket: %w (stderr: %s)",
			err, handle.StderrTail())
	}
	timing.RecordStage("fc_spawn", time.Since(spawnStart))
	// The format this VM's stop snapshot will be in (snapshot_format.go):
	// the latched probe's, when the binary's file is the one it probed
	// both before Start and now, after the binary was exec'd (or copied
	// into the jail). One stat, no exec. A Nitro VM keeps no memory, so
	// it records none.
	var spawnFormat firecracker.SnapshotFormat
	if !d.nitro() {
		spawnFormat = d.startedSnapshotFormat(formatProbe)
	}

	// Step 5b: per-sandbox overlay file. Allocated unconditionally when
	// the request asks for one — both cold-boot (PutDrive overlay) and
	// snapshot-load (PatchDrive overlay) consume the same file. Lives
	// in the runDir so the deferred VMM cleanup also drops it; no
	// extra cleanup branch needed (pr-review.md §4). Sparse so a 64
	// GiB overlay request occupies sub-MiB on disk until the guest
	// actually mutates it. When cfg.OverlayMkfs is true, the host
	// formats the file as ext4 here so the guest can mount /dev/vdb
	// directly; default off — see pr-review.md §2 boot-path latency.
	var overlayPath string
	if req.OverlaySizeGB > 0 {
		overlayPath = filepath.Join(stageDirOf(handle), overlayFileName)
		if err := allocateSparse(overlayPath, int64(req.OverlaySizeGB)<<30); err != nil {
			return nil, fmt.Errorf("firecracker runtime: overlay alloc: %w", err)
		}
		if d.cfg.OverlayMkfs {
			if d.cfg.Mkfs4Bin == "" {
				return nil, fmt.Errorf("firecracker runtime: SB_FIRECRACKER_OVERLAY_MKFS=true but SB_FIRECRACKER_MKFS_BIN is unset")
			}
			if mErr := d.makeOverlayFS(ctx, overlayPath); mErr != nil {
				return nil, fmt.Errorf("firecracker runtime: mkfs.ext4 overlay: %w", mErr)
			}
		}
	}
	switch {
	case overlayImage != nil:
		// The snapshot's guest has a writable root on its overlay disk
		// (root_overlay.go): this sandbox's disk starts as a copy of the
		// template's image, the disk the snapshot's memory describes (a
		// template boot mounts it as the root's write layer instead).
		// overlay_size_gb was refused for it before anything was
		// allocated. fc_overlay is the time the create waited for the
		// copy, which started at Step 3.
		waitStart := time.Now()
		if err := overlayImage.wait(); err != nil {
			return nil, fmt.Errorf("firecracker runtime: %w", err)
		}
		overlayPath = overlayImage.path
		timing.RecordStage("fc_overlay", time.Since(waitStart))
	case templateSnap != nil && templateSnap.HasOverlay && overlayPath == "":
		// A loaded snapshot needs its overlay drive's path patched; a
		// template boot attaches the same placeholder, so its disks are
		// the load's.
		overlayPath = filepath.Join(stageDirOf(handle), overlayFileName)
		if err := allocateSparse(overlayPath, overlayPlaceholderBytes); err != nil {
			return nil, fmt.Errorf("firecracker runtime: overlay placeholder alloc: %w", err)
		}
	case confidentialImage != "":
		overlayPath = confidentialImage
	}

	// Step 6: REST orchestration. Order matters per the firecracker
	// docs: machine-config and boot-source before drives; drives and
	// network-interfaces before InstanceStart. The snapshot-load path
	// only issues machine-config + LoadSnapshot — everything else is
	// restored from the snapshot state file.
	client := d.newClient(handle.APISocket())
	if snapshotLoadPath {
		// fc_verify + fc_load are recorded inside configureVMMForLoad.
		if err := d.configureVMMForLoad(ctx, client, snapshotInfo, rootfsPath, slot, overlayPath); err != nil {
			return nil, err
		}
	} else {
		// A template boot's disks are the snapshot's, so it checks them as
		// a load would.
		if templateBooted {
			if err := d.verifyTemplateSnapshot(ctx, templateSnap); err != nil {
				return nil, err
			}
		}
		configureStart := time.Now()
		if err := d.configureBoot(ctx, client, req, rootfsPath, slot, overlayPath, boot); err != nil {
			return nil, err
		}
		timing.RecordStage("fc_configure", time.Since(configureStart))
	}

	// Step 6b: a confidential VM's measured guest dials the driver as it
	// boots; listen before it starts (nitro_guest.go). Nothing on any
	// other node.
	var measured *measuredBoot
	var measure guestMeasure
	if !snapshotLoadPath {
		if measure, err = d.newGuestMeasure(req, allocID, sbruntime.CreateOwner(ctx)); err != nil {
			return nil, err
		}
		var driveSize int64
		if confidentialDrive != nil {
			measure.Agent, driveSize = confidentialDrive.Agent, confidentialDrive.SizeBytes
		}
		if measured, err = d.prepareMeasuredBoot(measure, slot, toolboxToken, handle.RunDir(), driveSize, req.MemoryMB); err != nil {
			return nil, err
		}
		defer measured.close()
	}

	// Step 7: Resume the restored VMM (snapshot-load) OR InstanceStart
	// a freshly-configured one (cold-boot). LoadSnapshot above left the
	// VMM paused (ResumeVM=false) so the driver retains control over
	// when execution actually begins — a Phase 4 (PR-B) hook to PATCH
	// per-sandbox state before resume slots in here.
	resumeStart := time.Now()
	if snapshotLoadPath {
		if err := client.PatchVM(ctx, firecracker.VM{State: firecracker.VMStateResumed}); err != nil {
			return nil, fmt.Errorf("firecracker runtime: patch VM Resumed: %w", err)
		}
		// Split mode: the helper gives the vsock socket, bound at the
		// load, to sandboxd's group.
		if err := shareSockets(ctx, handle); err != nil {
			return nil, fmt.Errorf("firecracker runtime: share the VM's sockets: %w", err)
		}
	} else {
		if err := client.Action(ctx, firecracker.Action{ActionType: firecracker.ActionInstanceStart}); err != nil {
			if full := d.nitroOutOfResources(allocID, err); full != nil {
				return nil, full
			}
			return nil, fmt.Errorf("firecracker runtime: action InstanceStart: %w", err)
		}
		// Split mode: the helper gives the vsock socket, bound at the
		// start, to sandboxd's group.
		if err := shareSockets(ctx, handle); err != nil {
			return nil, fmt.Errorf("firecracker runtime: share the VM's sockets: %w", err)
		}
	}
	timing.RecordStage("fc_resume", time.Since(resumeStart))
	if measured != nil {
		guestStart := time.Now()
		if err := measured.finish(ctx); err != nil {
			return nil, err
		}
		timing.RecordStage("fc_guest_init", time.Since(guestStart))
	}

	// Step 8: vsock handshake. The toolbox-in-guest listens on
	// (cid=<guestCID>, port=1024); we dial from the host. A failed
	// handshake here means the guest didn't boot far enough to expose
	// the listener — either the kernel cmdline is wrong, the init
	// binary didn't run, or the vsock device wasn't attached
	// correctly. Surface the error verbatim; the operator's first
	// debug step is to check the firecracker.log for boot diagnostics.
	//
	// On the snapshot-load path the guest's CID is the template's
	// reserved CID (baked into the snapshot at build time), NOT the
	// per-sandbox slot CID. Dialing the slot CID would race a guest
	// that's listening on the template CID and hang until deadline.
	handshakeCID := slot.VsockCID
	if snapshotLoadPath {
		handshakeCID = snapshotInfo.SnapshotVsockCID
	}
	vsockPath := filepath.Join(handle.RunDir(), hostVsockUDSName)
	handshakeStart := time.Now()
	if err := d.vsockHandshake(ctx, vsockPath, handshakeCID); err != nil {
		return nil, fmt.Errorf("firecracker runtime: vsock handshake: %w", err)
	}
	timing.RecordStage("fc_handshake", time.Since(handshakeStart))
	d.logger.Info("firecracker create: vsock handshake complete",
		"sandbox_id", allocID,
		"snapshot_load", snapshotLoadPath,
		"vsock_cid", handshakeCID,
		"guest_ip", slot.GuestIP,
		"tap", slot.TapName)

	// Step 8b: post-boot/post-resume quiesce signal. Snapshot clones
	// resumed with the template's RNG entropy pool and wall clock, so
	// toolboxd reseeds and sets CLOCK_REALTIME. Cold boots do not need
	// the entropy fix, but the same message also re-applies the static
	// TAP address after toolboxd is definitely running, which closes
	// the boot-time race where PID 1 starts before the virtio-net
	// device is fully visible.
	postCtx, cancel := context.WithTimeout(ctx, d.cfg.PostResumeTimeout)
	postResumeStart := time.Now()
	postErr := d.sendPostResume(postCtx, vsockPath, handshakeCID, postResumeData(slot), snapshotLoadPath && d.runsGuestCommand(req))
	timing.RecordStage("fc_post_resume", time.Since(postResumeStart))
	cancel()
	if postErr != nil && snapshotLoadPath && d.runsGuestCommand(req) {
		// A snapshot clone that runs the sandbox's command must have been
		// reseeded first (sent and acked: sendPostResume), or the program
		// starts on the template's clock and RNG state, with no new clone
		// generation: the create fails and the deferred cleanups end the
		// VM. A cold boot, or a clone with no command, goes on as before.
		return nil, fmt.Errorf("firecracker runtime: post_resume before the sandbox's command: %w", postErr)
	}
	if postErr != nil {
		d.logger.Warn("firecracker create: post_resume send failed (continuing)",
			"sandbox_id", allocID, "snapshot_load", snapshotLoadPath, "error", postErr)
	} else {
		d.logger.Info("firecracker create: post_resume acked",
			"sandbox_id", allocID,
			"snapshot_load", snapshotLoadPath,
			"vsock_cid", handshakeCID,
			"guest_ip", slot.GuestIP,
			"gateway_ip", slot.HostIP,
			"tap", slot.TapName)
	}
	// Step 8c: the sandbox env. Neither the rootfs nor a template snapshot
	// carries it, so the agent gets it now, before Create returns and any
	// exec can reach the guest. Mandatory when the request has an env: a
	// failure unwinds the VM through the deferred cleanups above.
	if err := d.deliverGuestEnv(ctx, vsockPath, handshakeCID, allocID, req.Env); err != nil {
		return nil, err
	}
	// Step 8d: the sandbox's identity, last, so the agent starts serving
	// only once everything it needs is in place. A template rootfs or
	// snapshot carries no token and its agent serves nothing until now; a
	// cold-booted agent already holds this token and the op converges.
	if err := d.adoptGuest(ctx, vsockPath, handshakeCID, allocID, toolboxToken, adoptRemedyCreate); err != nil {
		return nil, err
	}
	// Step 8e: the create's container_command starts now that the agent has
	// the env and the identity (guest_command.go). Nothing is sent without
	// one. A booted guest has held it since boot; a template boot first
	// makes sure the guest's root is writable, as a snapshot clone's is, so
	// the command never runs on a read-only root. A snapshot clone
	// (CommandFromSnapshot on) gets it in the op.
	if runCommand {
		if err := d.checkTemplateRoot(ctx, vsockPath, handshakeCID, boot); err != nil {
			return nil, err
		}
		if err := d.startGuestCommand(ctx, vsockPath, handshakeCID, allocID, req.ContainerCommand, !snapshotLoadPath); err != nil {
			return nil, err
		}
	}
	d.scheduleToolboxTCPProbe("create", allocID, slot, snapshotLoadPath)

	// All steps succeeded. Register the client + handle so Destroy can
	// find them. Order matters: the map writes happen AFTER we flip
	// `released = true`, so a panic between them still cleans up the
	// half-built state (the deferred closures run on panic).
	released = true
	nitroHeld = false  // the VM's now; Stop and Destroy give it back
	tapRemoved = false // sandbox-owned now; Destroy will remove
	// A cold boot got this node's setting (configureVMM); a clone has the
	// CPU its template was saved with. The disk layout is the boot's (a
	// root of its own, or a template boot's), or a clone's template's.
	facts := vmFacts{NestedVirt: d.hostNestedVirt(), SnapshotFormat: spawnFormat}
	if !d.nitro() {
		facts.DiskLayout = boot.layout()
	}
	if snapshotLoadPath {
		facts.NestedVirt = snapshotInfo.SnapshotNestedVirt
		facts.DiskLayout = loadedLayout(snapshotInfo)
	}
	if measured != nil {
		// Before register, which records it with the VM: the measure,
		// with the wrapped disk key the guest's first boot made.
		d.setGuestMeasure(allocID, measured.measure)
	}
	d.register(allocID, client, handle, handshakeCID, true, facts)

	return &models.SandboxRuntimeState{
		SandboxID: allocID,
		// ContainerID is reused as the human-readable identity of the
		// VMM process. Phase 1 doesn't have a container in the strict
		// Docker sense; the firecracker socket path is the closest
		// analogue and is what operators grep for in `ps`.
		ContainerID: handle.APISocket(),
		// ContainerIP is the guest's IP. The service layer's caddy
		// route, network rules, and external API surface use this
		// field opaquely — they don't care whether it's a docker veth
		// peer or a firecracker TAP guest.
		ContainerIP: slot.GuestIP,
		Status:      models.SandboxStatusStarted,
	}, nil
}

// configureVMM issues the cold-boot REST sequence against an
// already-running firecracker VMM. Broken out from Create so the
// happy-path flow stays readable and so future test variants (e.g.
// snapshot-clone) can call it directly.
func (d *Driver) configureVMM(ctx context.Context, client VMMClient, req models.CreateSandboxRequest, rootfsPath string, slot *TapSlot, overlayPath string) error {
	return d.configureBoot(ctx, client, req, rootfsPath, slot, overlayPath, templateBoot{})
}

// configureBoot is configureVMM with the disk layout of a template boot
// (guest_command.go): the zero templateBoot is configureVMM's plain cold
// boot, byte for byte.
func (d *Driver) configureBoot(ctx context.Context, client VMMClient, req models.CreateSandboxRequest, rootfsPath string, slot *TapSlot, overlayPath string, boot templateBoot) error {
	vcpu, memoryMiB := boot.size(req)
	if err := client.PutMachineConfig(ctx, firecracker.MachineConfig{
		VcpuCount:  vcpu,
		MemSizeMib: memoryMiB,
		// TrackDirtyPages must be on for any VMM we may later
		// snapshot; flipping it post-boot requires a snapshot+restore
		// cycle. Phase 4 will use this; Phase 1 sandboxes don't
		// snapshot but we pay the (small) overhead now for uniformity.
		// A Nitro VM is never snapshotted, and Firecracker refuses the
		// setting there at InstanceStart.
		TrackDirtyPages: !d.nitro(),
	}); err != nil {
		return fmt.Errorf("firecracker runtime: PutMachineConfig: %w", err)
	}
	if !d.nitro() {
		// No CPU template on Nitro: Firecracker refuses one at InstanceStart.
		if err := d.configureGuestCPU(ctx, client); err != nil {
			return fmt.Errorf("firecracker runtime: %w", err)
		}
	}
	// In jailer mode firecracker is chrooted into the runDir, so every file
	// path handed to its API must be chroot-relative and the file must live
	// inside the chroot. The kernel lives elsewhere on the host, so stage it in;
	// the rootfs/overlay were already built into the runDir, so staging is a
	// no-op that just yields their basenames. In direct mode these return the
	// original absolute paths unchanged. (Before this, the absolute kernel path
	// failed with "kernel file cannot be opened: No such file or directory" the
	// moment the OCI rootfs build started succeeding.)
	runDir := filepath.Dir(rootfsPath)
	kernel, kernelName, bootArgs := d.cfg.KernelImage, kernelFileName, d.bootArgs(slot)
	if d.confidential() {
		// The measured guest boots as it is: Firecracker ignores boot_args
		// and initrd_path for a pre-built EIF, and the guest gets what the
		// boot line carried over vsock instead (nitro_guest.go).
		kernel, kernelName, bootArgs = d.cfg.NitroEIF, eifFileName, ""
	}
	// A template boot asks for the writable root its template's snapshot
	// VM had, on the same line (guest_command.go).
	bootArgs = boot.bootArgs(bootArgs)
	if d.runsGuestCommand(req) {
		// toolboxd-init hands the command to toolboxd (guest_command.go).
		// Without one the line is unchanged.
		var err error
		if bootArgs, err = withGuestCommand(bootArgs, req.ContainerCommand); err != nil {
			return fmt.Errorf("firecracker runtime: %w", err)
		}
	}
	kernelAPIPath, err := d.chrootSharedFile(runDir, kernel, kernelName)
	if err != nil {
		return fmt.Errorf("firecracker runtime: stage kernel: %w", err)
	}
	// A template boot's rootfs is the template's own file, linked in:
	// staged as a shared file (root's, read-only to the jailer's group), as
	// a snapshot load stages it, never handed to the jailer's user.
	stageRootfs := d.chrootFilePath
	if boot.sharedRoot {
		stageRootfs = d.chrootSharedFile
	}
	rootfsAPIPath, err := stageRootfs(runDir, rootfsPath, rootfsFileName)
	if err != nil {
		return fmt.Errorf("firecracker runtime: stage rootfs: %w", err)
	}
	// Cold-boot args: base + kernel IP autoconfig (so eth0 is up for the
	// agent's HTTP server) + init=toolboxd-init when the agent was injected
	// into the rootfs. The injection condition mirrors coldBootInjectFiles
	// exactly (both key off a configured toolbox binary), so the init=
	// override is present iff the shim is actually in the image.
	if err := client.PutBootSource(ctx, firecracker.BootSource{
		KernelImagePath: kernelAPIPath,
		BootArgs:        bootArgs,
	}); err != nil {
		return fmt.Errorf("firecracker runtime: PutBootSource: %w", err)
	}
	if err := client.PutDrive(ctx, rootDriveID, firecracker.Drive{
		DriveID:    rootDriveID,
		PathOnHost: rootfsAPIPath,
		// The kernel mounts the root device (root= on the boot line). The
		// measured guest's init mounts it itself: it is the first drive,
		// so the guest's vda (guestRootDisk).
		IsRootDevice: !d.confidential(),
		// Read-write rootfs in Phase 1 — the ext4 was created
		// per-sandbox and dies with it. A template boot's rootfs is the
		// template's, shared by all its sandboxes: read-only, with the
		// writes on the overlay disk (root_overlay.go).
		IsReadOnly: boot.sharedRoot,
		// Writeback caching is required for snapshot-safe overlays;
		// for Phase 1 cold-boot rootfs the cache type is less
		// important, but uniformity here helps Phase 4 reuse.
		CacheType: "Writeback",
	}); err != nil {
		return fmt.Errorf("firecracker runtime: PutDrive root: %w", err)
	}
	// Optional per-sandbox overlay (Phase 3 PR-B). Attaches as
	// /dev/vdb. On cold-boot we PutDrive the freshly-allocated sparse
	// file directly — no PATCH needed because the VMM hasn't booted
	// yet and no snapshot state pins a placeholder path.
	//
	// A confidential VM has no overlay: its second drive is the read-only
	// image drive the measured guest unpacks (nitro_guest.go).
	if overlayPath != "" {
		id, name, readOnly := overlayDriveID, overlayFileName, false
		if d.confidential() {
			id, name, readOnly = imageDriveID, imageDriveFileName, true
		}
		overlayAPIPath, err := d.chrootFilePath(runDir, overlayPath, name)
		if err != nil {
			return fmt.Errorf("firecracker runtime: stage %s: %w", id, err)
		}
		if err := client.PutDrive(ctx, id, firecracker.Drive{
			DriveID:    id,
			PathOnHost: overlayAPIPath,
			IsReadOnly: readOnly,
			CacheType:  "Writeback",
		}); err != nil {
			return fmt.Errorf("firecracker runtime: PutDrive %s: %w", id, err)
		}
	}
	if err := client.PutNetworkInterface(ctx, primaryIfaceID, firecracker.NetworkInterface{
		IfaceID:     primaryIfaceID,
		HostDevName: slot.TapName,
		// Static guest MAC derived from the slot so the host's DHCP /
		// static-IP machinery can key off it deterministically.
		// Phase 1 doesn't run DHCP, so this is mostly cosmetic, but
		// pinning the value keeps the guest's `ip addr` output
		// stable across restarts.
		GuestMAC: macFromSlot(slot),
	}); err != nil {
		return fmt.Errorf("firecracker runtime: PutNetworkInterface: %w", err)
	}
	if err := client.PutVsock(ctx, firecracker.Vsock{
		GuestCID: int(slot.VsockCID),
		UDSPath:  hostVsockUDSName, // chroot-relative; jailer resolves it
	}); err != nil {
		return fmt.Errorf("firecracker runtime: PutVsock: %w", err)
	}
	if err := d.putEnclave(ctx, client); err != nil {
		return fmt.Errorf("firecracker runtime: %w", err)
	}
	return nil
}

// verifyTemplateSnapshot checks a template's snapshot files against its
// checksum (fc_verify) when SB_FIRECRACKER_SNAPSHOT_VERIFY_ON_LOAD is on:
// before a load, and before a template boot (guest_command.go). The boot
// does not use the memory, but its sandbox's root starts from the same
// overlay image, and a snapshot that fails the check is a bad template
// either way: the error wraps ErrSnapshotCorrupt, which the service acts
// on. Both share verifySnapshotForLoad's cache, so a template checked once
// is not read again for either.
func (d *Driver) verifyTemplateSnapshot(ctx context.Context, snap *TemplateResolution) error {
	if !d.cfg.SnapshotVerifyOnLoad || snap.SnapshotChecksum == "" {
		return nil
	}
	verifyStart := time.Now()
	err := d.verifySnapshotForLoad(snap.TemplateID, snap.SnapshotMemoryPath, snap.SnapshotStatePath, snap.SnapshotOverlayPath, snap.SnapshotChecksum)
	createtiming.From(ctx).RecordStage("fc_verify", time.Since(verifyStart))
	if err != nil {
		return fmt.Errorf("firecracker runtime: snapshot integrity: %w", err)
	}
	return nil
}

// configureVMMForLoad is the snapshot-load sibling of configureVMM.
// Per the firecracker docs, the ONLY pre-LoadSnapshot REST call allowed
// is PutLogger (optional, debug-only); machine config, boot source, drives,
// network interfaces, and vsock come from the snapshot state file. The TAP
// host device must be overridden in LoadSnapshot.network_overrides because
// Firecracker v1.15 to v1.18 reject host_dev_name on PATCH /network-interfaces.
// After load and before Resume, we PATCH mutable drive paths captured from
// the template build: rootfs and optional overlay.
//
// Integrity verification happens here, on the host, before the load
// request is issued. A mismatch surfaces immediately as an error
// rather than letting firecracker mmap a corrupt snapshot.memory and
// fault later. The check is gated by SnapshotVerifyOnLoad so operators
// can bypass it for raw-load-cost benchmarking.
//
// TrackDirtyPages=true is set unconditionally: it costs nothing
// on the first load and is required for PR-B's per-clone CoW
// (writes hit a dirty bitmap rather than the shared memory file).
// ResumeVM=false keeps the clone paused so Create's caller controls
// when the guest's vCPUs actually start ticking.
func (d *Driver) configureVMMForLoad(ctx context.Context, client VMMClient, snap *TemplateResolution, rootfsPath string, slot *TapSlot, overlayPath string) error {
	if snap == nil {
		return fmt.Errorf("firecracker runtime: configureVMMForLoad called with nil resolution")
	}
	if rootfsPath == "" {
		return fmt.Errorf("firecracker runtime: configureVMMForLoad called with empty rootfs path")
	}
	if slot == nil {
		return fmt.Errorf("firecracker runtime: configureVMMForLoad called with nil tap slot")
	}
	timing := createtiming.From(ctx)
	if err := d.verifyTemplateSnapshot(ctx, snap); err != nil {
		return err
	}
	loadStart := time.Now()
	defer func() {
		timing.RecordStage("fc_load", time.Since(loadStart))
	}()
	runDir := filepath.Dir(rootfsPath)
	if d.split != nil {
		// The three read-only files in one helper call: the load's fast
		// path pays one round trip for them.
		if err := d.splitShare(ctx, runDir, sharedFile{sandboxSnapshotMemoryFileName, snap.SnapshotMemoryPath},
			sharedFile{sandboxSnapshotStateFileName, snap.SnapshotStatePath}, sharedFile{rootfsFileName, rootfsPath}); err != nil {
			return fmt.Errorf("firecracker runtime: stage snapshot load artifacts: %w", err)
		}
	}
	snapshotMemoryPath, snapshotStatePath, err := d.stageSnapshotLoadPaths(runDir, snap.SnapshotMemoryPath, snap.SnapshotStatePath)
	if err != nil {
		return fmt.Errorf("firecracker runtime: stage snapshot load artifacts: %w", err)
	}
	// Staged before LoadSnapshot, which reopens the drive with the mode the
	// snapshot saved: read-only for every template snapshotted with the
	// overlay placeholder (HasOverlay). An older snapshot saved it
	// read-write, so its load fails here (closed) until the service saves
	// it again at start (templateNeedsResave). The shared rootfs stays
	// root's with the jailer's group.
	rootfsAPIPath, err := d.chrootSharedFile(runDir, rootfsPath, rootfsFileName)
	if err != nil {
		return fmt.Errorf("firecracker runtime: stage snapshot rootfs: %w", err)
	}
	var overlayAPIPath string
	if overlayPath != "" {
		overlayAPIPath, err = d.chrootFilePath(runDir, overlayPath, overlayFileName)
		if err != nil {
			return fmt.Errorf("firecracker runtime: stage snapshot overlay: %w", err)
		}
	}
	if err := client.LoadSnapshot(ctx, firecracker.SnapshotLoad{
		SnapshotPath: snapshotStatePath,
		MemBackend: &firecracker.MemoryBackend{
			BackendType: "File",
			BackendPath: snapshotMemoryPath,
		},
		TrackDirtyPages: true,
		ResumeVM:        false,
		NetworkOverrides: []firecracker.NetworkOverride{{
			IfaceID:     primaryIfaceID,
			HostDevName: slot.TapName,
		}},
	}); err != nil {
		return fmt.Errorf("firecracker runtime: LoadSnapshot: %w", err)
	}
	if err := client.PatchDrive(ctx, rootDriveID, firecracker.DrivePatch{
		DriveID:    rootDriveID,
		PathOnHost: rootfsAPIPath,
	}); err != nil {
		return fmt.Errorf("firecracker runtime: PatchDrive rootfs: %w", err)
	}
	// Per-sandbox overlay swap. Firecracker's snapshot state captured
	// the overlay placeholder (1 MiB scratch from the template
	// build); PATCH the path to the per-sandbox file before Resume so
	// the guest's first write hits this clone's own backing store and
	// not the shared placeholder. Drive geometry (read-only flag,
	// cache type) is inherited from the snapshot state — only the
	// path is mutable post-load. The caller has already rejected this
	// request when snap.HasOverlay=false, so a missing placeholder
	// here is a corrupted template, not a user error.
	if overlayPath != "" {
		if err := client.PatchDrive(ctx, overlayDriveID, firecracker.DrivePatch{
			DriveID:    overlayDriveID,
			PathOnHost: overlayAPIPath,
		}); err != nil {
			return fmt.Errorf("firecracker runtime: PatchDrive overlay: %w", err)
		}
	}
	return nil
}

func (d *Driver) stageSnapshotLoadPaths(runDir, memoryPath, statePath string) (memoryAPIPath, stateAPIPath string, err error) {
	memoryAPIPath, err = d.chrootSharedFile(runDir, memoryPath, sandboxSnapshotMemoryFileName)
	if err != nil {
		return "", "", fmt.Errorf("stage snapshot memory: %w", err)
	}
	stateAPIPath, err = d.chrootSharedFile(runDir, statePath, sandboxSnapshotStateFileName)
	if err != nil {
		return "", "", fmt.Errorf("stage snapshot state: %w", err)
	}
	return memoryAPIPath, stateAPIPath, nil
}

func (d *Driver) probeToolboxTCP(ctx context.Context, operation, sandboxID string, slot *TapSlot, snapshotLoad bool) {
	if slot == nil || slot.GuestIP == "" {
		return
	}
	timeout := d.cfg.PostResumeTimeout
	if timeout <= 0 {
		return
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	addr := net.JoinHostPort(slot.GuestIP, strconv.Itoa(guestToolboxPort))
	attempts := 0
	var lastErr error
	for {
		attempts++
		dialCtx, dialCancel := context.WithTimeout(probeCtx, 200*time.Millisecond)
		conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", addr)
		dialCancel()
		if err == nil {
			_ = conn.Close()
			d.logger.Info("firecracker: toolbox tcp reachable after vsock readiness",
				"operation", operation,
				"sandbox_id", sandboxID,
				"snapshot_load", snapshotLoad,
				"addr", addr,
				"attempts", attempts,
				"tap", slot.TapName)
			return
		}
		lastErr = err
		select {
		case <-probeCtx.Done():
			d.logger.Warn("firecracker: toolbox tcp not reachable after vsock readiness",
				"operation", operation,
				"sandbox_id", sandboxID,
				"snapshot_load", snapshotLoad,
				"addr", addr,
				"attempts", attempts,
				"tap", slot.TapName,
				"error", lastErr)
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// vsockHandshake dials the in-guest toolbox through Firecracker's host-side
// vsock proxy and exchanges a Ping/Ok. The handshake is the canonical proof
// that the guest booted far enough to bring the toolbox up — without this, a
// guest that crashed during init would still register as "Running" because the
// firecracker process is alive.
//
// Protocol wire shape mirrors cmd/toolboxd/vsock.go:
//   - send: {"op":"ping"}\n
//   - recv: {"ok":true}\n
//
// We bound the whole handshake by handshakeTimeout (5s unless
// SB_FIRECRACKER_HANDSHAKE_TIMEOUT says otherwise), or by ctx's deadline
// when that comes first. Cold-boot is usually under 500ms but the
// headroom keeps a slow host (CI under load) from flaking. A server that
// runs inside another VM (nested KVM) can take longer than 5s to bring
// the guest's agent up, so the operator can raise it (issue #1499).
// Raising it never slows a handshake that succeeds: the retry pace is
// the same, only a guest that has not answered yet is waited for longer.
//
// A connection the guest accepted and then closed before answering (EOF,
// reset, broken pipe) is dialed again inside the same deadline. On every
// snapshot restore Firecracker has the guest reset all its vsock
// connections, and the guest does that a moment after it resumes; when
// that moment comes after it accepted this first connection (more often
// under nested virtualization), the connection is torn. In the M2 spike
// (SP-A, 2026-11-26, m8i.xlarge nested) 24 of 60 resumes were lost to
// that tear with no redial and none with it. The success path is unchanged:
// one dial, one ping, one answer.
func (d *Driver) vsockHandshake(ctx context.Context, socketPath string, guestCID uint32) error {
	limit := d.handshakeTimeout()
	// ownLimit: the setting, not ctx, sets the deadline. Only then does a
	// timeout name the setting (handshakeTimedOut).
	deadline, ownLimit := limit, true
	if dl, ok := ctx.Deadline(); ok {
		if remaining := time.Until(dl); remaining > 0 && remaining < deadline {
			deadline, ownLimit = remaining, false
		}
	}
	dialCtx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()

	// The first connect after InstanceStart often races the guest's
	// vsock listener coming up. Retry on connection refused / EAGAIN
	// for up to the deadline; capped backoff avoids rounding the common
	// fast path up to the old fixed 50ms cadence.
	var (
		conn io.ReadWriteCloser
		err  error
	)
	delay := vsockPollInitial
	for {
		conn, err = d.vsockDial.Dial(dialCtx, socketPath, guestCID, defaultVsockPort)
		if err == nil {
			err = pingVsock(conn)
			_ = conn.Close()
			// Only a torn connection is dialed again (see above); a
			// refusal, a bad answer or a timeout keeps today's result.
			// A timeout here is the guest's agent taking the connection
			// and not answering before the deadline the dialer put on it.
			if err == nil {
				return nil
			}
			if !isTornVsockConn(err) {
				if errors.Is(err, os.ErrDeadlineExceeded) {
					return handshakeTimedOut(ctx, ownLimit, limit, err)
				}
				return err
			}
			if d.logger != nil {
				d.logger.Info("firecracker: vsock handshake connection torn; redialing", "error", err)
			}
		}
		if dialCtx.Err() != nil {
			return handshakeTimedOut(ctx, ownLimit, limit,
				fmt.Errorf("vsock dial cid=%d port=%d: %w (last error: %v)", guestCID, defaultVsockPort, dialCtx.Err(), err))
		}
		// Bounded sleep so a kernel that's permanently failing
		// doesn't burn the CPU.
		select {
		case <-dialCtx.Done():
			return handshakeTimedOut(ctx, ownLimit, limit,
				fmt.Errorf("vsock dial cid=%d port=%d: %w (last error: %v)", guestCID, defaultVsockPort, dialCtx.Err(), err))
		case <-time.After(delay):
		}
		delay = nextRetryDelay(delay, vsockPollMax)
	}
}

// handshakeTimeout is how long vsockHandshake waits for the guest agent's
// first answer: the configured HandshakeTimeout, or the 5s default when it
// is unset (a Config built by hand).
func (d *Driver) handshakeTimeout() time.Duration {
	if d.cfg.HandshakeTimeout > 0 {
		return d.cfg.HandshakeTimeout
	}
	return config.DefaultFirecrackerHandshakeTimeout
}

// handshakeTimedOut adds the setting's name to the error of a handshake
// that ran out of its own time while its caller still waited, so an
// operator on a slow host knows what to raise. When the caller's own
// deadline came first, or the caller gave up, raising the setting would
// not help, and the error is left as it was. The result is a
// models.GuestAgentTimeoutError: the API answers it with a 500 whose
// message is the hint, and it still wraps err, such as the
// context.DeadlineExceeded the create metrics count as a timeout.
func handshakeTimedOut(ctx context.Context, ownLimit bool, limit time.Duration, err error) error {
	if !ownLimit || ctx.Err() != nil {
		return err
	}
	return &models.GuestAgentTimeoutError{Limit: limit, Err: err}
}

// isTornVsockConn reports a connection the guest closed under us: the end
// of the stream, a reset or a broken pipe. A read deadline is not one.
func isTornVsockConn(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}

// pingVsock sends one ping on conn and checks the guest's answer.
func pingVsock(conn io.ReadWriter) error {
	// Send Ping.
	if _, err := conn.Write([]byte(`{"op":"ping"}` + "\n")); err != nil {
		return fmt.Errorf("vsock write: %w", err)
	}
	// Read one line of response. bufio.Reader.ReadBytes('\n') matches
	// the toolbox's newline-delimited JSON convention.
	reader := bufio.NewReader(conn)
	line, err := reader.ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("vsock read: %w", err)
	}
	var resp struct {
		Ok    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		return fmt.Errorf("vsock decode: %w (raw=%q)", err, string(line))
	}
	if !resp.Ok {
		if resp.Error == "" {
			resp.Error = "guest returned ok=false"
		}
		return fmt.Errorf("vsock handshake rejected: %s", resp.Error)
	}
	return nil
}

// vcpuFromRequest rounds the user's fractional CPU request to a whole
// vCPU count Firecracker can accept. Firecracker has no CPU-quota
// concept like Docker — it allocates whole vCPUs. We round UP because
// rounding down would silently throttle a workload below what the
// caller paid for.
func vcpuFromRequest(cpu float64) int {
	if cpu <= 0 {
		return 1
	}
	whole := int(cpu)
	if float64(whole) < cpu {
		whole++
	}
	return whole
}

// defaultBootArgs returns the Linux kernel command line for Phase 1
// cold-boot VMMs. Mirrors the firecracker docs' recommended baseline
// plus our toolbox init:
//
//   - console=ttyS0: useful for early-boot panics on the firecracker
//     stdio (vmmOutput keeps these).
//   - reboot=k panic=1: convert kernel panics into a clean VMM exit
//     rather than a hung guest — the driver's cleanup contract relies
//     on the VMM process actually exiting on failure.
//   - pci=off: there's no PCI bus in the firecracker microVM model;
//     leaving it on costs boot time for no benefit.
//   - nomodules: rootfs has no /lib/modules tree.
//   - quiet: suppresses the spammy kernel boot lines.
//
// Deliberately ABSENT: acpi=off. Firecracker surfaces its VM Generation ID
// (vmgenid) through ACPI, and a guest kernel built with CONFIG_VMGENID uses
// that device to reseed its CRNG synchronously on snapshot restore — before
// userspace runs — which is the only thing that closes the entropy window
// between PATCH /vm state=Resumed and the post_resume reseed (see
// plans/snapshot-clone-rng-userspace.md Phase C and Hazard 2 of the
// Snapshot Clone Correctness doc). pci=off is fine — ACPI is a separate bus
// — but acpi=off would silently disable that pre-userspace reseed. The
// bootArgsKeepVMGenid invariant (bootargs_test.go) guards these lines so a
// future edit can't silently disable pre-userspace CRNG reseed on restore.
const (
	baseBootArgsAMD64 = "console=ttyS0 reboot=k panic=1 pci=off nomodules quiet"
	// aarch64 Firecracker has no ACPI; vmgenid is delivered via FDT. ttyAMA0
	// is the PL011 UART Firecracker wires on Graviton hosts.
	baseBootArgsARM64 = "console=ttyAMA0 reboot=k panic=1 nomodules quiet"
)

func baseBootArgsFor(goarch string) string {
	if goarch == "arm64" {
		return baseBootArgsARM64
	}
	return baseBootArgsAMD64
}

func defaultBootArgs() string {
	// Phase 1 does NOT pass an init= override yet — the kernel runs the
	// guest's normal /sbin/init. The toolbox-in-guest is responsible
	// for bringing up the vsock listener; how exactly that's wired
	// (systemd unit, /etc/inittab line, etc.) is a Phase 2 concern.
	return baseBootArgsFor(runtime.GOARCH)
}

// macFromSlot derives a deterministic guest MAC from a Slot. The vsock
// CID is unique per slot per host, so embedding it into the MAC's
// final 4 bytes gives stable, collision-free MACs. The first byte
// (0x02) sets the locally-administered bit per IEEE 802.
func macFromSlot(slot *TapSlot) string {
	return macFromCID(slot.VsockCID)
}

func macFromCID(cid uint32) string {
	return fmt.Sprintf("02:00:00:%02x:%02x:%02x",
		byte(cid>>16),
		byte(cid>>8),
		byte(cid))
}

func postResumeData(slot *TapSlot) map[string]any {
	data := map[string]any{
		"wallclock_unix_ns": time.Now().UnixNano(),
	}
	if network := toolboxNetworkPayload(slot); network != nil {
		data["network"] = network
	}
	return data
}

// ociImageRefFor expands a bare Docker-style image reference into a
// skopeo transport ref. The OCI builder requires the "docker://" (or
// "oci-archive:") prefix. A caller may write the transport itself:
// "docker://" anyone, any other only with host powers, which the service
// checks before the driver sees the ref.
//
// Edge cases:
//   - "docker://..." and "oci-archive:..." pass through unchanged (the
//     caller already specified the transport). Which refs carry one is
//     dockerpkg.SplitImageTransport's call, the reading the service checks
//     a user token's ref by; this driver trusts that check.
//   - Anything else gets "docker://" prepended.
func ociImageRefFor(ref string) string {
	if ref == "" {
		return ""
	}
	switch transport, name := dockerpkg.SplitImageTransport(ref); {
	case name == "":
	case transport == dockerpkg.RegistryTransport, transport == dockerpkg.OCIArchiveTransport:
		return ref
	}
	return "docker://" + ref
}

// Start boots a previously-stopped Firecracker sandbox by restoring the
// per-sandbox snapshot Stop wrote under the persistent artifact directory.
// The VMM process itself does not survive Stop; the stable contract is
// snapshot-on-stop, destroy host resources, then LoadSnapshot+PATCH+Resume
// on Start.
//
// Start has no toolbox token, so it only reports a VMM that is already
// running; a restore needs StartWithIdentity, which the service always uses
// (runtime.IdentityStarter).
func (d *Driver) Start(ctx context.Context, sandboxID string) (*models.SandboxRuntimeState, error) {
	return d.startFromSandboxSnapshot(ctx, sandboxID, "")
}

// StartWithIdentity implements runtime.IdentityStarter: Start, then adopt the
// restored guest with the sandbox's token. An agent restored from a snapshot
// taken after its create already holds that token and the adopt converges;
// one restored without it (a guest stopped while it ran a toolboxd from before
// identity delivery, or one built by an older daemon) gets it now or, if it
// cannot take it, is not started. For Firecracker containerRef is the
// sandbox ID (Service.runtimeRef).
func (d *Driver) StartWithIdentity(ctx context.Context, containerRef, sandboxID, toolboxToken string) (*models.SandboxRuntimeState, error) {
	if containerRef != sandboxID {
		return nil, fmt.Errorf("firecracker runtime: start %q: runtime reference does not name sandbox %q", containerRef, sandboxID)
	}
	return d.startFromSandboxSnapshot(ctx, sandboxID, toolboxToken)
}

// StartWithIdentityEnv implements runtime.EnvIdentityStarter, which the
// service prefers. On KVM it is StartWithIdentity: the restored memory
// holds the env, and loadEnv is called only when the binary cannot load
// the stop snapshot and the VM boots fresh from its kept disks instead
// (bootFreshFromStop). On Nitro the guest always boots afresh from its
// kept disk (startNitro), so its env is handed over again.
func (d *Driver) StartWithIdentityEnv(ctx context.Context, containerRef, sandboxID, toolboxToken string, loadEnv sbruntime.AdoptEnvLoader) (*models.SandboxRuntimeState, error) {
	if containerRef != sandboxID {
		return nil, fmt.Errorf("firecracker runtime: start %q: runtime reference does not name sandbox %q", containerRef, sandboxID)
	}
	if !d.nitro() {
		return d.startFromStop(ctx, sandboxID, toolboxToken, loadEnv)
	}
	if _, ended := d.nitroEndedShape(sandboxID); ended {
		// The last Stop ended the VM but has not kept its disks yet. The VM
		// is still recorded, so startChecks would report it running: keep
		// the disks first, then boot from them.
		if err := d.stopNitro(ctx, sandboxID); err != nil {
			return nil, fmt.Errorf("firecracker runtime: start %s: the last stop has not kept its disks yet: %w", sandboxID, err)
		}
	}
	if state, err := d.startChecks(ctx, sandboxID); err != nil || state != nil {
		return state, err
	}
	// The guest boots afresh, so bootFromKeptDisks records that its agent
	// holds no port list (allowed_ports.go).
	return d.startNitro(ctx, sandboxID, toolboxToken, loadEnv)
}

// Stop captures a full per-sandbox snapshot, persists the root/overlay disk
// files that snapshot expects, then tears down the VMM and host TAP. The TAP
// pool allocation is intentionally kept so Start can restore the same guest IP
// and vsock identity; Destroy releases that allocation and deletes the
// snapshot.
func (d *Driver) Stop(ctx context.Context, sandboxID string) error {
	// A snapshot of the running VM may have its filesystem frozen; stopping
	// now would save the VM frozen. Wait for the thaw.
	release, err := d.gate.lock(ctx, sandboxID)
	if err != nil {
		return fmt.Errorf("firecracker runtime: stop %s: %w", sandboxID, err)
	}
	defer release()
	if d.nitro() {
		return d.stopNitro(ctx, sandboxID)
	}
	return d.stopToSandboxSnapshot(ctx, sandboxID)
}

// Destroy tears down the VMM, releases the per-sandbox TAP/IP/vsock-CID
// back to their pools, removes the per-sandbox overlay file, and
// removes the host-side TAP device. Idempotent: calling Destroy on an
// already-destroyed sandbox is a no-op (the maps and the pool will all
// be empty). Destroys of one sandbox take turns.
//
// Cleanup order — inverse of Create:
//  1. shutdown the VMM (kills the process supervising the guest); a
//     shutdown that fails, a cancelled one included, is followed by a
//     Kill (stopVM).
//  2. remove the host-side TAP device.
//  3. release the pool slot back to SQLite.
//  4. drop the per-sandbox runDir.
//  5. unregister from the in-memory maps.
//
// A VM that step 1 cannot end may still run: Destroy holds it (vm_hold.go)
// and returns errVMStuck at once, keeping its TAP slot, the rules on its
// address, its group, its run dir and its share. The next Destroy, and the
// driver's retrier, try the kill again and finish the job once it is gone.
//
// After step 1 each step's error is logged and we continue — a partial
// cleanup is better than aborting halfway and leaking resources on a
// daemon restart. The first error encountered is returned at the end so
// the caller can surface it; subsequent errors are logged.
func (d *Driver) Destroy(ctx context.Context, sandbox *models.Sandbox) error {
	if sandbox == nil {
		return nil
	}
	sandboxID := sandbox.ID
	// One at a time: a duplicate finds no VM in the maps (the first took
	// it) and, without waiting, would give the slot back while the first
	// still waits for the VM to go.
	unlock, err := d.destroying.lock(ctx, sandboxID)
	if err != nil {
		return fmt.Errorf("firecracker runtime: destroy %s: %w", sandboxID, err)
	}
	defer unlock()
	// The agent goes with the VM: its port list is forgotten here, and
	// for the slot's own address when the slot is freed (freeSandboxSlot).
	d.allowed.Forget(sandbox.ContainerIP)
	// Before Shutdown, so a slow Shutdown can't leave the sampler reading
	// a dying pid for one extra tick.
	handle, hasHandle := d.unregister(sandboxID)
	d.refusedDescribes.Delete(sandboxID)

	var firstErr error
	rememberErr := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	if hasHandle {
		// A VM the ownership lease froze is a copy another node may be
		// running now (the stale copy a failover leaves): killed where it
		// stands, never thawed to shut down (SIGKILL ends a frozen task).
		// Shutdown still runs after: for a VM this sandboxd started it
		// finds the process gone; for a warm pool's VM it is what frees
		// the slot's TAP, slot and run dir.
		if vmmGroupFrozen(sandboxID) {
			if err := handle.Kill(); err != nil {
				d.logger.Warn("firecracker destroy: kill of a frozen VM failed",
					"sandbox_id", sandboxID, "error", err)
				rememberErr(err)
			}
		}
		if err := stopVM(ctx, handle, 3*time.Second); err != nil {
			return d.holdDestroyedVM(context.WithoutCancel(ctx), sandbox, handle, err)
		}
	} else if err := d.retryHeldForDestroy(ctx, sandbox); err != nil {
		// An earlier Destroy, or the failed create, of this sandbox held
		// its VM, and the VM may still run.
		return err
	}
	// The VM is down, or there never was one. The rest runs to its end
	// even if the caller gives up now, so a cancel never leaves the slot
	// half given back.
	ctx = context.WithoutCancel(ctx)
	defer d.budget.release(sandboxID)
	removeVMMGroup(sandboxID)

	// The slot AFTER the VM is down, so the host-side TAP is removed only
	// after the firecracker process has released it, and whatever the
	// destroy keyed by the guest IP (the egress gateway attach) lets go
	// before the slot can go to another sandbox (freeSandboxSlot). d.pool
	// may be nil in unit tests that exercise Destroy on a driver
	// constructed without SetPool: no slot to release.
	_, freeErr := d.freeSandboxSlot(ctx, sandboxID, sandbox.NetworkAllowOut, sandbox.NetworkDenyOut, addressReleaser(ctx), false)
	rememberErr(freeErr)

	// Warm-VMM pool release (Phase 4 PR-B). Idempotent on sandboxes
	// that never went through the pool — Release with no row to
	// update is a no-op at the store layer (the WHERE filter just
	// matches zero rows). For sandboxes that DID acquire a warm slot,
	// this moves the row from 'allocated' to 'released'; the GC sweep
	// will drop the row after the TTL. The handle.Shutdown above
	// already brought the firecracker process down, so the pool's GC
	// drain on this row is a no-op for the in-memory handle map (it
	// was emptied at AcquireWithHandle time).
	if d.warmPool != nil {
		if err := d.warmPool.Release(ctx, sandboxID, time.Now().UTC()); err != nil {
			d.logger.Warn("firecracker destroy: warm pool release failed",
				"sandbox_id", sandboxID, "error", err)
			rememberErr(err)
		}
	}

	if hasHandle {
		if err := handle.Cleanup(); err != nil {
			d.logger.Warn("firecracker destroy: vmm cleanup failed",
				"sandbox_id", sandboxID, "error", err)
			rememberErr(err)
		}
	}
	if err := os.RemoveAll(d.sandboxSnapshotDir(sandboxID)); err != nil {
		d.logger.Warn("firecracker destroy: sandbox snapshot cleanup failed",
			"sandbox_id", sandboxID, "error", err)
		rememberErr(err)
	}
	return firstErr
}

// Resize updates VCPU and memory caps. Firecracker only supports
// PATCH /machine-config for memory hot-add via the balloon device today;
// CPU resize requires a snapshot+restore cycle. The driver may reject
// CPU-resize on a running VMM with a clearer error than Docker's.
func (d *Driver) Resize(_ context.Context, _ string, _ models.ResizeSandboxRequest) error {
	return methodNotImplemented("Resize")
}

// InspectReportsAddress implements runtime.InspectAddressReporter: Inspect
// never reports the guest IP (the TAP slot holds it, in the store). Its
// "started" is the VM registered under that sandbox ID.
func (d *Driver) InspectReportsAddress() bool { return false }

// Inspect returns the runtime state of a single VMM. Cheap: one GET /
// against the API socket. Returns nil/nil when the sandbox isn't in
// the driver's registry — mirrors the Docker driver's behavior for a
// recently-destroyed sandbox.
func (d *Driver) Inspect(ctx context.Context, sandboxID string) (*models.SandboxRuntimeState, error) {
	d.mu.Lock()
	client, ok := d.clients[sandboxID]
	d.mu.Unlock()
	if !ok {
		// A held VM is in no map, but it is not gone: reconcile keeps the
		// row on this answer, and would reap it, and Destroy it again for
		// nothing, on (nil, nil) (vm_hold.go).
		if err := d.heldSandboxError(sandboxID); err != nil {
			return nil, err
		}
		return nil, nil
	}
	if _, ended := d.nitroEndedShape(sandboxID); ended {
		return &models.SandboxRuntimeState{SandboxID: sandboxID, Status: models.SandboxStatusStopped}, nil
	}
	// A VM the ownership lease froze cannot answer (the call would wait
	// out the client's 30 s): it is alive, and the fence, not reconcile,
	// decides what becomes of it.
	if vmmGroupFrozen(sandboxID) {
		return &models.SandboxRuntimeState{SandboxID: sandboxID, Status: models.SandboxStatusStarted}, nil
	}
	d.finishFrozenAdoption(sandboxID)
	info, err := client.InstanceInfo(ctx)
	if err != nil {
		return nil, fmt.Errorf("firecracker runtime: inspect %s: %w", sandboxID, err)
	}
	return &models.SandboxRuntimeState{
		SandboxID: sandboxID,
		Status:    statusFromInstanceState(info.State),
	}, nil
}

// listManagedInspectTimeout bounds one VMM's state query in ListManaged.
const listManagedInspectTimeout = 5 * time.Second

// ListManaged enumerates every Firecracker VMM the driver knows about.
// Walks the in-memory registry (no SQLite hit) — reconcile uses this
// to compare driver state against the persisted row set.
func (d *Driver) ListManaged(ctx context.Context) (map[string]*models.SandboxRuntimeState, error) {
	d.mu.Lock()
	ids := make([]string, 0, len(d.clients))
	clients := make([]VMMClient, 0, len(d.clients))
	handles := make([]VMMHandle, 0, len(d.clients))
	for id, c := range d.clients {
		ids = append(ids, id)
		clients = append(clients, c)
		handles = append(handles, d.vmms[id])
	}
	d.mu.Unlock()

	out := make(map[string]*models.SandboxRuntimeState, len(ids))
	for i, id := range ids {
		// A Nitro VM whose Stop ended it but could not keep its disks yet
		// is stopped, not gone (nitro.go stopNitro).
		if _, ended := d.nitroEndedShape(id); ended {
			out[id] = &models.SandboxRuntimeState{SandboxID: id, Status: models.SandboxStatusStopped}
			continue
		}
		// A VM the ownership lease froze is alive and cannot answer: not
		// asked, or reconcile at boot (and every pass of a partition)
		// pays the timeout for each one in turn.
		if vmmGroupFrozen(id) {
			out[id] = &models.SandboxRuntimeState{SandboxID: id, Status: models.SandboxStatusStarted}
			continue
		}
		d.finishFrozenAdoption(id)
		// A VMM that does not answer costs listManagedInspectTimeout, not
		// the client's 30 s: reconcile at boot walks every VM in turn.
		ictx, cancel := context.WithTimeout(ctx, listManagedInspectTimeout)
		info, err := clients[i].InstanceInfo(ictx)
		cancel()
		if err != nil {
			// One unreachable VMM doesn't fail the whole walk —
			// reconcile uses this as a snapshot, and a transient API
			// blip shouldn't mark every sandbox as unknown.
			d.logger.Warn("firecracker list_managed: inspect failed",
				"sandbox_id", id,
				"error", err,
				"vmm_pid", handlePID(handles[i]),
				"run_dir", handleRunDir(handles[i]),
				"stderr_tail", handleStderrTail(handles[i]))
			continue
		}
		out[id] = &models.SandboxRuntimeState{
			SandboxID: id,
			Status:    statusFromInstanceState(info.State),
		}
	}
	return out, nil
}

func handlePID(handle VMMHandle) int {
	if handle == nil {
		return 0
	}
	return handle.Pid()
}

func handleRunDir(handle VMMHandle) string {
	if handle == nil {
		return ""
	}
	return handle.RunDir()
}

func handleStderrTail(handle VMMHandle) string {
	if handle == nil {
		return ""
	}
	return handle.StderrTail()
}

// statusFromInstanceState maps Firecracker's self-reported VMM state
// strings to our SandboxStatus enum. Unknown values map to "running"
// — better to optimistically reconcile against an in-progress state
// than to mark a sandbox as failed because a future firecracker
// release added a new state name we haven't taught the daemon.
func statusFromInstanceState(state string) models.SandboxStatus {
	switch state {
	case "Running":
		return models.SandboxStatusStarted
	case "Paused":
		return models.SandboxStatusStopped
	case "Not started":
		return models.SandboxStatusStopped
	default:
		return models.SandboxStatusStarted
	}
}

// Ping confirms the daemon has working Firecracker tooling on this host.
// We check the binaries exist and that the run directory is creatable.
// Phase 1 enhancement: also try to spawn-and-immediately-kill a VMM as a
// liveness probe; for now the binary check is enough to make /healthz
// useful.
func (d *Driver) Ping(_ context.Context) error {
	if d.cfg.FirecrackerBinary == "" {
		return errors.New("firecracker runtime: SB_FIRECRACKER_BINARY is not set")
	}
	if d.cfg.JailerBinary == "" {
		return errors.New("firecracker runtime: SB_JAILER_BINARY is not set")
	}
	if _, err := os.Stat(d.cfg.FirecrackerBinary); err != nil {
		return fmt.Errorf("firecracker runtime: SB_FIRECRACKER_BINARY=%q: %w", d.cfg.FirecrackerBinary, err)
	}
	if _, err := os.Stat(d.cfg.JailerBinary); err != nil {
		return fmt.Errorf("firecracker runtime: SB_JAILER_BINARY=%q: %w", d.cfg.JailerBinary, err)
	}
	if d.cfg.KernelImage != "" {
		if _, err := os.Stat(d.cfg.KernelImage); err != nil {
			return fmt.Errorf("firecracker runtime: SB_FIRECRACKER_KERNEL=%q: %w", d.cfg.KernelImage, err)
		}
	}
	return nil
}

var firecrackerVersionRE = regexp.MustCompile(`(?i)\bv?(\d+)\.(\d+)\.(\d+)\b`)

// RuntimeHealth reports whether this node can prove the vmgenid prerequisites
// needed to close the pre-userspace snapshot-clone entropy window. "ok" means
// the daemon validated its local Firecracker binary and found a neighboring
// kernel config artifact with CONFIG_VMGENID=y; any other string is an
// operator-facing degradation reason suitable for /health.
func (d *Driver) RuntimeHealth(ctx context.Context) string {
	d.healthMu.Lock()
	defer d.healthMu.Unlock()
	if d.healthReady {
		return d.runtimeHealth
	}
	status := "ok"
	if err := d.Ping(ctx); err != nil {
		status = err.Error()
	} else if d.nitro() {
		if err := d.nitroHealth(ctx); err != nil {
			status = err.Error()
		}
	} else if err := d.validateVMGenIDCapability(ctx); err != nil {
		status = err.Error()
	}
	d.runtimeHealth = status
	d.healthReady = true
	return status
}

func (d *Driver) validateVMGenIDCapability(ctx context.Context) error {
	if err := d.requireFirecrackerVersion(ctx, "vmgenid", 1, 8, 0); err != nil {
		return err
	}
	if err := d.requireKernelVMGenID(); err != nil {
		return err
	}
	return nil
}

// requireFirecrackerVersion checks the binary is at least the version
// that what (a feature, named in the error) needs. It reads the probe the
// daemon start latched (snapshot_format.go), so the vmgenid and Nitro
// checks and the snapshot format share one run of the binary.
func (d *Driver) requireFirecrackerVersion(ctx context.Context, what string, wantMajor, wantMinor, wantPatch int) error {
	p, err := d.firecrackerProbeNow(ctx)
	if err != nil {
		return fmt.Errorf("firecracker runtime: %s capability check %w", what, err)
	}
	if versionLess(p.major, p.minor, p.patch, wantMajor, wantMinor, wantPatch) {
		return fmt.Errorf("firecracker runtime: %s requires Firecracker >= %d.%d.%d, found %d.%d.%d",
			what, wantMajor, wantMinor, wantPatch, p.major, p.minor, p.patch)
	}
	return nil
}

func versionLess(gotMajor, gotMinor, gotPatch, wantMajor, wantMinor, wantPatch int) bool {
	if gotMajor != wantMajor {
		return gotMajor < wantMajor
	}
	if gotMinor != wantMinor {
		return gotMinor < wantMinor
	}
	return gotPatch < wantPatch
}

func (d *Driver) requireKernelVMGenID() error {
	if d.cfg.KernelImage == "" {
		return errors.New("firecracker runtime: vmgenid capability check cannot verify guest kernel because SB_FIRECRACKER_KERNEL is not set")
	}
	paths := kernelConfigCandidates(d.cfg.KernelImage)
	sawConfig := false
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("firecracker runtime: vmgenid capability check could not read kernel config %q: %w", path, err)
		}
		sawConfig = true
		if kernelConfigEnablesVMGenID(data) {
			return nil
		}
		return fmt.Errorf("firecracker runtime: guest kernel config %q does not enable CONFIG_VMGENID=y", path)
	}
	if sawConfig {
		return errors.New("firecracker runtime: vmgenid capability check could not verify guest kernel CONFIG_VMGENID")
	}
	return fmt.Errorf("firecracker runtime: vmgenid capability check could not find a kernel config near %q; looked for %s",
		d.cfg.KernelImage, strings.Join(paths, ", "))
}

func kernelConfigCandidates(kernelPath string) []string {
	dir := filepath.Dir(kernelPath)
	base := filepath.Base(kernelPath)
	return []string{
		kernelPath + ".config",
		filepath.Join(dir, base+".config"),
		filepath.Join(dir, "config"),
		filepath.Join(dir, "config-"+base),
	}
}

func kernelConfigEnablesVMGenID(data []byte) bool {
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "CONFIG_VMGENID=y" {
			return true
		}
	}
	return false
}

// RemoveImage is a Docker concept; on the Firecracker path images are
// flattened into per-template rootfs files and GCed by the template
// service. Calls here are unexpected but harmless — surfacing
// ErrRuntimeNotImplemented makes the misuse observable.
func (d *Driver) RemoveImage(_ context.Context, _ string) error {
	return methodNotImplemented("RemoveImage")
}

// chrootFilePath returns the path to hand to the firecracker API for a host
// file, staging it into the jailer chroot when needed.
//
// In jailer mode firecracker is chrooted into runDir, so it can only open files
// that live there, referenced by a path relative to the chroot root (the jailer
// docs in jailer.go spell this out). srcAbs is hardlinked — or copied across
// devices — to runDir/destName and destName is returned. When srcAbs already IS
// runDir/destName (the rootfs and overlay are built in place) staging is a
// no-op. In direct mode there is no chroot, so srcAbs is returned unchanged and
// nothing is staged.
//
// The staged file is then chowned to JailerUID:JailerGID. The jailer drops
// privilege to that uid/gid before firecracker opens the drives, and a
// writable drive is opened read-write, so a root-owned rootfs.ext4 — the
// shape mkfs/the OCI builder produces — fails with "Permission denied (os error
// 13)".
//
// chrootFilePath is for a file this one VM owns: its own rootfs or overlay,
// a disk copy. A file several VMs share and only read (the kernel, a
// template's rootfs and snapshot) goes through chrootSharedFile instead:
// every VM runs as the one jailer uid, and a shared inode that uid owned
// could be rewritten by any VM's firecracker process, for every VM after it.
func (d *Driver) chrootFilePath(runDir, srcAbs, destName string) (string, error) {
	if d.split != nil {
		return d.splitStage(runDir, srcAbs, destName, false)
	}
	if !d.cfg.UseJailer {
		return srcAbs, nil
	}
	dst := filepath.Join(runDir, destName)
	if srcAbs != dst {
		// A leftover file from a previous attempt would make os.Link fail with
		// EEXIST; clear it first so staging is idempotent across retries.
		_ = os.Remove(dst)
		if err := linkOrCopyRootfs(srcAbs, dst); err != nil {
			return "", err
		}
	}
	// Only chown when the jailer actually drops to a non-root identity.
	// JailerUID/GID of 0 means no privilege drop (root opens the drives as
	// root, no EPERM possible), so the chown is both unnecessary and — for the
	// non-root unit-test process — itself a guaranteed EPERM. Skipping it on 0
	// keeps the direct-spawn-shaped tests green while still chowning on every
	// real production host (which runs the jailer as a dedicated uid/gid).
	if d.cfg.JailerUID != 0 || d.cfg.JailerGID != 0 {
		if err := chownStaged(dst, d.cfg.JailerUID, d.cfg.JailerGID); err != nil {
			return "", fmt.Errorf("chown %s to jailer %d:%d: %w", destName, d.cfg.JailerUID, d.cfg.JailerGID, err)
		}
	}
	return destName, nil
}

// chrootSharedFile stages a file many VMs share and only read: the kernel,
// a template's rootfs (a snapshot load and the template's own snapshot VM
// attach it read-only), a snapshot's memory and state, the export helper's
// image. Like chrootFilePath it links (or copies) the file into the
// chroot, but the file stays root's: it gets the jailer's group and mode
// 0640, so every VM's firecracker can read it and none can write it. A
// file an earlier release chowned to the jailer uid is given back to root
// here.
func (d *Driver) chrootSharedFile(runDir, srcAbs, destName string) (string, error) {
	if d.split != nil {
		return d.splitStage(runDir, srcAbs, destName, true)
	}
	if !d.cfg.UseJailer {
		return srcAbs, nil
	}
	dst := filepath.Join(runDir, destName)
	if srcAbs != dst {
		_ = os.Remove(dst)
		if err := linkOrCopyRootfs(srcAbs, dst); err != nil {
			return "", err
		}
	}
	// No privilege drop (uid and gid 0): root reads it as it is, as in
	// chrootFilePath. The jailer needs root, so sandboxd runs as root
	// wherever it drops privilege, and gives the file to root; a sandboxd
	// that is not root (a test) can only set the group.
	if d.cfg.JailerUID != 0 || d.cfg.JailerGID != 0 {
		owner := -1
		if stagerIsRoot() {
			owner = 0
		}
		if err := chownStaged(dst, owner, d.cfg.JailerGID); err != nil {
			return "", fmt.Errorf("chown %s to root:%d: %w", destName, d.cfg.JailerGID, err)
		}
		if err := os.Chmod(dst, 0o640); err != nil {
			return "", fmt.Errorf("chmod %s: %w", destName, err)
		}
	}
	return destName, nil
}

// chownStaged is os.Chown and stagerIsRoot reports whether sandboxd runs as
// root; tests replace both, since only root may give a file to root.
var (
	chownStaged  = os.Chown
	stagerIsRoot = func() bool { return os.Geteuid() == 0 }
)

// copyRootfsPrivate gives a VM its own copy of a template's rootfs, for a
// cold boot, which attaches the rootfs read-write, and for
// linkOrCopyRootfs's fallback. Only the blocks that hold data are written
// (copySparse), so the copy takes the space of the template's data, not its
// full size. No fsync: the copy lives as long as the VM, and a host crash
// ends the VM anyway.
//
// Whatever is already at dst is removed first and the copy is created with
// O_EXCL. A jail left on disk by a create that crashed can hold a hard link
// to the template (from a snapshot load) or a symlink there; opening it
// with O_TRUNC would empty the template itself.
func copyRootfsPrivate(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open template rootfs: %w", err)
	}
	defer in.Close()
	// The copy goes by the file's size, so a directory or device (a size of
	// 0 or a block count) must not be taken for a file.
	info, err := in.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", src)
	}
	if err != nil {
		return fmt.Errorf("copy template rootfs: %w", err)
	}
	if err := os.Remove(dst); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("create staged rootfs: clear %s: %w", dst, err)
	}
	out, err := openPrivateRootfs(dst)
	if err != nil {
		return fmt.Errorf("create staged rootfs: %w", err)
	}
	if err := copySparse(out, in, dataRanges(in, info.Size()), info.Size()); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return fmt.Errorf("copy template rootfs: %w", err)
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return fmt.Errorf("close staged rootfs: %w", err)
	}
	return nil
}

// openPrivateRootfs creates a VM's own rootfs copy: a new file, never one
// already there (O_EXCL also refuses a symlink in its place). Tests
// replace it to fail the copy midway.
var openPrivateRootfs = func(path string) (copyFileDest, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

// linkOrCopyRootfs makes dst point at the same bytes as src. Hard-link
// first because it's O(1) and shares the underlying inode — the common
// case where TemplatesDir and RunDir are on the same filesystem (the
// installer's canonical layout). EXDEV (cross-device link) falls back
// to a streamed copy so a TemplatesDir on a different mount still
// works. The dst directory must already exist (the jailer/vmm setup
// path creates the runDir before Create reaches this helper).
//
// A link shares the template's inode, so it is only for a VM that opens
// the file read-only (a snapshot load, the template's own snapshot VM, a
// warm VM). A cold boot, which writes its root disk, uses
// copyRootfsPrivate.
// linkRootfsFn is os.Link in production; tests swap it to force the EXDEV
// copy fallback without needing two real mount points.
var linkRootfsFn = os.Link

func linkOrCopyRootfs(src, dst string) error {
	if err := linkRootfsFn(src, dst); err == nil {
		return nil
	} else if !errors.Is(err, syscall.EXDEV) && !errors.Is(err, os.ErrPermission) {
		// EXDEV → fall through to copy. ErrPermission also falls through
		// because filesystems like overlayfs and some FUSE mounts reject
		// link() with EPERM even within a single mount; copy is the
		// only path that always works.
		// Any other error (target exists, source missing, etc.) is a real
		// failure the caller should surface.
		return fmt.Errorf("link template rootfs: %w", err)
	}

	return copyRootfsPrivate(src, dst)
}

// overlayMkfsFeatures and overlayMkfsExtended make an overlay disk with
// as little written as can be. The disk is a new sparse file, so its holes
// already read as zeros, and mkfs.ext4 would otherwise write zeros it does
// not need: 64 MiB of journal (lazy_journal_init leaves it unwritten) and
// 4 MiB of GDT blocks reserved to grow the filesystem online, which an
// overlay never does (^resize_inode). A 10 GiB disk then holds under
// 200 KiB, and a template's overlay image, a boot later, about 1-2 MiB:
// that is what each sandbox's copy of it costs (root_overlay.go). The root
// helper passes the same in split mode (internal/rootd mkfsArgs).
const (
	overlayMkfsFeatures = "^resize_inode"
	overlayMkfsExtended = "lazy_itable_init=1,lazy_journal_init=1"
)

// runOverlayMkfs formats an overlay file as ext4 with mkfs.ext4 -F (single
// mode, as root).
func runOverlayMkfs(ctx context.Context, mkfs, path string) error {
	if out, err := exec.CommandContext(ctx, mkfs, "-O", overlayMkfsFeatures, "-E", overlayMkfsExtended, "-F", path).CombinedOutput(); err != nil {
		return fmt.Errorf("%w (stderr: %s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}
