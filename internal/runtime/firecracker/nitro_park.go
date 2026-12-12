package firecracker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"expvar"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/scaleobs"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/createtiming"
	dockerpkg "github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// nitro_park.go is the Nitro backend's parked pool (eng review D21,
// plans/security-gaps-m1-m4.md §4.3). The KVM warm pool restores memory
// snapshots, which a Nitro VM cannot have. This pool keeps whole VMs booted
// ahead of time instead, per image and shape, each with its agent waiting
// inside. A create of the same image and shape takes one and ends with the
// steps every Firecracker create already ends with: the vsock handshake,
// the sandbox's env (set_env) and its identity (adopt). The SP-B spike
// timed that claim at 3.2 ms p50 on a Nitro machine, where a boot alone
// takes about 674 ms to the agent, after the disk is built.
//
// The rules this file keeps:
//
//   - No identity before a claim. A parked VM boots from a disk with no
//     token (its agent serves nothing but /health until adopted) and no
//     env, under an ID of its own (nitropark-<hex>) for its jail, run dir
//     and budget share, with a TAP slot owned by nitro-parked:<id>, which
//     no sandbox ID can be (':' is not allowed in one). It is in no driver
//     map and has no VM record, so nothing lists, inspects or adopts it as
//     a sandbox.
//   - One VM, one sandbox. take removes a VM from the pool under the pool's
//     lock, so two creates never get the same one; the agent also keeps
//     only the first token it is given.
//   - A failed claim ends the VM (it may hold part of an identity by then)
//     and gives back its budget share and TAP slot under whichever owner
//     holds them at that step. The create then boots cold. A VM that
//     neither Shutdown nor Kill ends may still run: it gives back nothing
//     and keeps its address shut (keepStuckParkedVM).
//   - Shut until claimed. No VM boots before the node-wide rules every
//     guest relies on are installed: the egress deny floor and the node
//     guard (parkNetReady, which the service answers). The pool starts
//     earlier in the daemon's boot than they do, and a refill waits, quietly,
//     until they are in. A parked VM's address is also blocked, in and out,
//     from before the VM starts until a claim has put the create's own rules
//     on it; the claim then lifts the block. Nothing the parked VM runs
//     reaches the network before it is a sandbox with its rules.
//   - Real creates come first. A parked VM holds its Nitro share like any
//     VM (nitro_budget.go). A refill that does not fit stops there, and
//     nobody sees it. A real create that does not fit ends parked VMs, a
//     booting one too, until it fits or none is left, and holds refills off
//     for a while, so they do not take the room straight back.
//   - Restart. Parked VMs never outlive sandboxd: AdoptRunningVMs kills
//     them without asking the store, SweepNitroParked frees their TAP slots
//     and run dirs, and the pool boots new ones.
//   - Exact matches only. A parked VM serves a create of the same image
//     reference, vCPUs, memory and disk, with no registry credential,
//     snapshot image or overlay. Anything else boots cold.
//   - Egress before identity. A create's address (CIDR) egress policy, the
//     private-range default a Kubernetes worker gives every create
//     included, goes on the guest IP at the claim, after the TAP slot is
//     the sandbox's and before the park block lifts, its env and its
//     identity, as on the cold path, which puts it on before the boot. A
//     failed install or lift ends the VM (and clears its rules and the
//     block) and the create boots cold. Block-all and hostname policies
//     (the driver gets those as block-all, which the egress gateway attach
//     lifts) boot cold, as the KVM warm pool does.
//
// A KVM node never starts this pool (d.parked stays nil), so its create path
// is the one it always was.

const (
	nitroParkedIDPrefix  = "nitropark-"
	nitroParkedTapPrefix = "nitro-parked:"
	// nitroParkedBootTimeout bounds one parked boot, the disk build (an
	// image pull) included.
	nitroParkedBootTimeout = 5 * time.Minute
	// nitroParkedMaxBackoff caps how long a shape whose boots keep failing
	// waits between tries.
	nitroParkedMaxBackoff = 5 * time.Minute
	nitroParkedShutdown   = 3 * time.Second
	// adoptRemedyParked is the remedy when a parked VM's agent cannot be
	// adopted: every parked VM's disk gets SB_TOOLBOX_BINARY_PATH.
	adoptRemedyParked = "make sure SB_TOOLBOX_BINARY_PATH is the current release; the parked pool puts it in every parked VM"
)

// The pool's numbers, as the other warm pools publish theirs
// (internal/pool/*/metrics.go): the aerolvm_ prefix puts them on the
// observability scrape.
var (
	// hits: creates served by a parked VM. misses: creates of a parked
	// shape that found none ready (a shape the pool does not park is not
	// pool traffic and counts as neither).
	metricNitroParkHits   = expvar.NewInt("aerolvm_nitro_pool_hits_total")
	metricNitroParkMisses = expvar.NewInt("aerolvm_nitro_pool_misses_total")
	// orphans: parked VMs an earlier sandboxd left, found and freed at boot.
	metricNitroParkOrphans = expvar.NewInt("aerolvm_nitro_pool_orphans_total")
	metricNitroParkRefills = expvar.NewInt("aerolvm_nitro_pool_refills_total")
	// spawn_fails: parked boots that failed for a reason other than the
	// node's limits (which only stop the refill).
	metricNitroParkSpawnFails = expvar.NewInt("aerolvm_nitro_pool_spawn_fails_total")
	// claim_fails: claims that ended their VM and booted cold instead.
	metricNitroParkClaimFails = expvar.NewInt("aerolvm_nitro_pool_claim_fails_total")
	// evictions: parked VMs ended to make room for a real create.
	metricNitroParkEvictions = expvar.NewInt("aerolvm_nitro_pool_evictions_total")
	// parked: VMs ready to be claimed now.
	metricNitroParked = expvar.NewInt("aerolvm_nitro_pool_parked")
	// skips: creates a parked VM could not serve, by reason (nitroParkKey
	// reasons, and "shape" for an image and shape the pool does not park).
	// With a log line each, so a pool that fills and serves nothing says
	// why (M2 run m2-nitro-1201a: 0 of 3 claims, and no line).
	metricNitroParkSkips = expvar.NewMap("aerolvm_nitro_pool_skips_total")
	// stuck: parked VMs, or their TAP slots, held out of the pool (heldVM):
	// a VM neither Shutdown nor Kill ended, or one whose address could not
	// be cleared. Above 0 for long means a VM or a firewall needs a look.
	metricNitroParkStuck = expvar.NewInt("aerolvm_nitro_pool_stuck")
)

// The refill's retries of one held VM (retryHeld): at most
// nitroParkedHeldTries, and after each failed one the next waits
// nitroParkedHeldBackoff, doubled per failure up to
// nitroParkedHeldMaxBackoff: about nine minutes for all twelve. Every
// claim kicks a refill, so without the wait a busy node would spend them
// in seconds. What is still held then waits for the next sandboxd start.
// Variables for tests.
var (
	nitroParkedHeldTries      = 12
	nitroParkedHeldBackoff    = 5 * time.Second
	nitroParkedHeldMaxBackoff = time.Minute
	// heldLateBackoff spaces the tries at a sandbox's held VM once it has
	// had nitroParkedHeldTries (it has no last try): a VM still there after
	// nine minutes is rarely gone a minute later, and each failed try is a
	// root helper call and its log lines (about 100 a second fleet-wide at
	// 2,000 nodes with 3 such VMs each, at one a minute).
	heldLateBackoff = 5 * time.Minute
	// nitroLeftoverKillWait bounds one try to end a parked VM an earlier
	// sandboxd left (leftoverParkedKill).
	nitroLeftoverKillWait = nitroParkedShutdown
	// heldTryWaiting runs as a try is about to wait for a held VM's turn;
	// tests set it to know a second try is there.
	heldTryWaiting = func(*heldVM) {}
)

// nitroParkedClaimPing bounds the claim's first ping. A parked agent
// answers in about a millisecond; a VM that died answers never, and a claim
// must not spend the cold path's 5 s on it before booting cold. A variable
// for tests.
var nitroParkedClaimPing = time.Second

// newNitroParkedID names a parked VM. A variable for tests.
var newNitroParkedID = func() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return nitroParkedIDPrefix + hex.EncodeToString(b[:]), nil
}

// isNitroParkedID reports an ID newNitroParkedID makes, exactly: the prefix
// and 16 lowercase hex digits.
func isNitroParkedID(id string) bool {
	rest, ok := strings.CutPrefix(id, nitroParkedIDPrefix)
	if !ok || len(rest) != 16 {
		return false
	}
	for _, r := range rest {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

func nitroParkedTapOwner(id string) string { return nitroParkedTapPrefix + id }

// nitroStuckOwner holds the budget share of a VM that would not stop
// (keepStuckParkedVM): not parked, so no create counts on ending it, and
// not the sandbox's, so its create can take a share of its own. Like the
// TAP owner, it holds a ':', which no sandbox ID can.
func nitroStuckOwner(id string) string { return "nitro-stuck:" + id }

var (
	// errNitroParkWaiting is a parked boot the node is not ready for yet:
	// its egress floor or node guard is not installed (parkNetReady). The
	// refill stops quietly and tries again on its next round.
	errNitroParkWaiting = errors.New("the node's egress floor and node guard are not installed yet")
	// errParkedVMStuck is a failed claim whose VM was held (heldVM) and whose
	// TAP slot the sandbox still holds: its create fails instead of booting
	// cold, which would take that same slot, and so does a retry under that
	// ID until the slot is free. A state of this node that clears in
	// minutes, as capacity does: so a capacity error (503 with Retry-After),
	// which the cluster's recreate also retries, as the containerd warm
	// pool's leftover-claim error does.
	errParkedVMStuck = fmt.Errorf("a parked VM claimed for this sandbox could not be given back and still holds its TAP slot; retry shortly (%w)", capacity.ErrCapacityExceeded)
	// errNoGuestFirewall: the sweep cannot clear a leftover address, as
	// this start has no guest firewall.
	errNoGuestFirewall = errors.New("no guest firewall on this start to clear a leftover park block")
)

// SetNitroParkGate wires the check the parked pool makes before every boot:
// nil when the node's egress deny floor and node guard are installed for
// Firecracker guests. The service answers it (NitroParkNetworkReady). The
// pool refuses to start without one.
func (d *Driver) SetNitroParkGate(ready func() error) { d.parkNetReady = ready }

// nitroParkKey is what a parked VM can serve: the image (in the form the
// cold path pulls, so "alpine:3.20" and "docker://alpine:3.20" match) and
// the VM's shape.
type nitroParkKey struct {
	image  string
	vcpus  int
	memMiB int
	diskGB int
}

// nitroParkKeyFor is the key a create would be served under, or false when
// a parked VM cannot serve it (nitroParkKeyOrReason).
func nitroParkKeyFor(req models.CreateSandboxRequest) (nitroParkKey, bool) {
	key, reason := nitroParkKeyOrReason(req)
	return key, reason == ""
}

// nitroParkKeyOrReason is the key a create would be served under, or why a
// parked VM cannot serve it: each excluded field is one the cold path acts
// on before or during the boot, which a parked VM has already done without
// it. The request is the one the driver gets, after every step of the
// service that fills fields in (normalizeCreateRequest, the image
// distribution metadata, the egress defaults); a field the service sets
// on a plain create must not exclude it. Three runs found one each: the
// disk default (m2-nitro-1201a), the image's own registry ref
// (m2-nitro-1202) and the private-range egress default (m2e-1207b).
// NitroParkedServes is the same answer for the service's tests.
//
// A disk of 0 is the create default, models.DefaultDiskGB: the service
// gives every create that names no disk_gb that size before the driver
// sees it (normalizeCreateRequest), and the cold path builds its disk with
// that floor. So a pool entry with no disk_gb parks VMs of that size, and a
// create with no disk_gb matches them. Keyed as written, the entry's 0
// never met the create's 10, and the pool served none (M2 run
// m2-nitro-1201a).
//
// An address egress policy is not a reason: it is host rules on the guest
// IP, which the claim installs before the VM is the sandbox's (adoptParked).
// SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT, which the chart turns on, gives every
// create such a policy, and refusing it skipped every claim on Kubernetes
// (run m2e-1207b). Block-all is one: the service hands every hostname
// policy to the driver as block-all, which the egress gateway attach lifts
// once the cold path has reported the address before the boot. So are
// lists that are not an address policy, which the cold path refuses.
func nitroParkKeyOrReason(req models.CreateSandboxRequest) (nitroParkKey, string) {
	image := strings.TrimSpace(req.Image)
	switch {
	case image == "":
		return nitroParkKey{}, "no_image"
	case req.TemplateID != "":
		return nitroParkKey{}, "template"
	case req.Registry != nil, nitroRegistryCopy(req, image):
		return nitroParkKey{}, "registry"
	case dockerpkg.IsSnapshotImageRef(image):
		return nitroParkKey{}, "snapshot_image"
	case req.OverlaySizeGB != 0:
		return nitroParkKey{}, "overlay"
	case req.NetworkBlockAll:
		return nitroParkKey{}, "egress_block_all"
	case !firewallLists(req.NetworkAllowOut, req.NetworkDenyOut):
		return nitroParkKey{}, "egress_not_cidr"
	}
	disk := req.DiskGB
	if disk <= 0 {
		disk = models.DefaultDiskGB
	}
	return nitroParkKey{image: ociImageRefFor(image), vcpus: vcpuFromRequest(req.CPU), memMiB: req.MemoryMB, diskGB: disk}, ""
}

// nitroRegistryCopy is a create whose image is not simply its own name in
// a public registry: an AOCR copy, a pushed snapshot's registry copy, or a
// digest-pinned image whose tagged name the service kept aside. A parked VM
// holds the operator's image as pulled by name, so it serves none of them.
// A plain registry image is not a copy: the service gives every such create
// its own name as ImageRegistryRef (normalizeImageDistributionMetadata), and
// keying on the field alone skipped every claim (M2 run m2-nitro-1202).
func nitroRegistryCopy(req models.CreateSandboxRequest, image string) bool {
	ref := strings.TrimSpace(req.ImageRegistryRef)
	if ref == "" {
		return false
	}
	mode := strings.TrimSpace(req.ImageDistributionMode)
	return (mode != "" && mode != models.ImageDistributionExternalRegistry) || ref != image
}

// nitroParkEntryKey is the key the VMs parked for e serve, or false when no
// create could ever match them.
func nitroParkEntryKey(e config.NitroParkedPoolEntry) (nitroParkKey, bool) {
	return nitroParkKeyFor(models.CreateSandboxRequest{Image: strings.TrimSpace(e.Image), CPU: float64(e.VCPUs), MemoryMB: e.MemoryMB, DiskGB: e.DiskGB})
}

// NitroParkedServes reports whether a VM parked for e can serve req, a
// create as the driver gets it: "" when it can, or the reason it boots
// cold (the reasons aerolvm_nitro_pool_skips_total counts, and "shape" for
// an image or shape e does not park). The service's tests hold its create
// normalization to it, so a field it starts to fill in on a plain create
// fails a test there, not a live run.
func NitroParkedServes(e config.NitroParkedPoolEntry, req models.CreateSandboxRequest) string {
	want, ok := nitroParkEntryKey(e)
	if !ok {
		return "entry"
	}
	key, reason := nitroParkKeyOrReason(req)
	switch {
	case reason != "":
		return reason
	case key != want:
		return "shape"
	}
	return ""
}

// nitroParkTarget is one configured shape: its key, the image as the
// operator wrote it (what the disk is built from) and how many to keep.
type nitroParkTarget struct {
	key   nitroParkKey
	image string
	count int
}

// parkedVM is a booted VM waiting in the pool, owned by the pool alone.
type parkedVM struct {
	id     string
	key    nitroParkKey
	handle VMMHandle
	client VMMClient
	slot   *TapSlot
	// egress is set by a claim as it starts to put a create's egress lists
	// on the guest IP, so endParkedVM clears those lists too.
	egress *parkedEgress
}

// parkedEgress is the egress lists a claim put on the slot's guest IP. A
// VM that ends clears every rule keyed by that IP (the park block, and
// these lists when set) with the VM down and before the slot goes back, as
// a failed cold create clears its own: the next sandbox on the slot starts
// clean.
type parkedEgress struct {
	allow, deny []string
}

// parkedBoot is a parked VM being booted. evicted marks one a real create
// cancelled to take its share: it is ended, never parked.
type parkedBoot struct {
	id      string
	target  nitroParkTarget
	ctx     context.Context
	cancel  context.CancelFunc
	done    chan struct{}
	evicted bool
}

type nitroParkPool struct {
	d        *Driver
	targets  []nitroParkTarget
	interval time.Duration
	kick     chan struct{}
	now      func() time.Time
	cancel   context.CancelFunc
	stopped  chan struct{}

	mu      sync.Mutex
	ready   map[nitroParkKey][]*parkedVM
	booting map[string]*parkedBoot
	// pressureUntil: no refill starts before it. A real create that found
	// the node full sets it (evict).
	pressureUntil time.Time
	// fails and retryAt back off a shape whose boots keep failing (a bad
	// image reference would otherwise be pulled every tick).
	fails   map[nitroParkKey]int
	retryAt map[nitroParkKey]time.Time
	closed  bool
	// waiting: the last boot found the node's floor or guard not installed
	// (errNitroParkWaiting). Logged once when it starts and once when it
	// ends, not on every refill.
	waiting bool
}

// nitroParkedTapSweeper is what the boot-time sweep needs of the TAP pool
// (tap.Pool through the daemon's adapter): the slots held by owners with a
// prefix, by owner, listed without a change, and a release that frees a
// slot only while owner still holds that TAP, and says whether it did. The
// sweep decides slot by slot which to free. Optional: a pool without it
// leaves the slots to the operator.
type nitroParkedTapSweeper interface {
	ListOwnerPrefix(ctx context.Context, prefix string) (map[string]*TapSlot, error)
	ReleaseIfOwned(ctx context.Context, owner, tapName string) (bool, error)
}

// heldVM is what a parked VM could not give back when it ended: a VM that
// neither Shutdown nor Kill ended (kill is set: its address is blocked,
// and its TAP device, run dir and share stay), or a VM that ended but
// whose address could not be cleared (kill is nil). Either way its TAP
// slot stays out of the pool, so no create is handed an address that
// still carries a block or a sandbox's lists, or that a running VM still
// uses. The refill retries each one (retryHeld) at most
// nitroParkedHeldTries times; what is left then waits for the next
// sandboxd start (AdoptRunningVMs, SweepNitroParked).
//
// A sandbox's own VM that a failed cold create or a Destroy could not stop
// is held the same way (sandbox is set; vm_hold.go holdSandboxVM), on KVM
// and Nitro alike.
type heldVM struct {
	id string
	// slot is the VM's TAP slot; for a sandbox's VM it may be nil (the
	// pool did not answer), and freeSandboxSlot reads it again anyway.
	slot        *TapSlot
	allow, deny []string
	// kill ends the VM, cleanup removes its run dir; both nil once it is
	// down (cleanup is nil, too, for a VM an earlier sandboxd left).
	kill, cleanup func() error
	// tapOwner holds the slot: the parked owner, or the sandbox the VM was
	// claimed for when the slot could not move back; for a sandbox's VM,
	// the sandbox, which keeps it. budgetOwner holds its share, "" when
	// none is held.
	tapOwner, budgetOwner string
	// sandbox: the VM is a sandbox's own, held by source (the path, for
	// the logs) with its slot left under the sandbox's ID. releasing tells
	// the create's or Destroy's address observer the slot is about to go
	// back (addressReleaser); nil when nothing was told the address.
	sandbox   bool
	source    string
	releasing func(ip string)
	// keepsSlot: a sandbox's VM that a failed start (bootFromKeptDisks)
	// held. The sandbox is still stopped and keeps its slot for its next
	// start, so once the VM is down the hold gives back only what the start
	// added (the hold block and the TAP device), and never the slot
	// (clearHeldStart). A Destroy then frees the slot as usual.
	keepsSlot bool
	// blocked is the address the hold block shuts (holdSandboxVM), ""
	// when none: no one lifts a block there while h is held
	// (heldAddressError).
	blocked string
	// tries counts the failed retries; nextTry is the earliest time for
	// the next. Both change under the set's lock.
	tries   int
	nextTry time.Time
	// turn lets one try at a time change this VM (take, give): the parked
	// pool's refill, the driver's retrier and a Destroy of its sandbox all
	// try it. One per VM, not one for the set: a kill can take minutes (a
	// root helper that does not answer), and a try at another VM must not
	// wait on it. Made by hold.
	turn chan struct{}
}

// take waits for h's turn, or for ctx to end.
func (h *heldVM) take(ctx context.Context) error {
	select {
	case h.turn <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// give ends h's turn.
func (h *heldVM) give() { <-h.turn }

// nitroHeldSet is the driver's held VMs, by parked ID, or by sandbox ID for
// a sandbox's own VM. retrying: the driver's retrier runs
// (startHeldRetrier); under mu.
type nitroHeldSet struct {
	mu       sync.Mutex
	m        map[string]*heldVM
	retrying bool
	// blocked counts the held VMs whose address is shut (heldVM.blocked),
	// so a lift on a node with none held costs one atomic load
	// (heldAddressError): a gateway-mode create, warm ones included, ends
	// with one. It changes under mu, with the field.
	blocked atomic.Int64
}

// slotHome is the owner a held VM's TAP slot stays with: the parked owner
// for a parked VM, the sandbox itself for a sandbox's own VM.
func (h *heldVM) slotHome() string {
	if h.sandbox {
		return h.id
	}
	return nitroParkedTapOwner(h.id)
}

// logPrefix names who held h, for its log lines.
func (h *heldVM) logPrefix() string {
	if h.sandbox {
		return h.source + ": "
	}
	return "firecracker nitro parked pool: "
}

// gauge counts h while it is held: aerolvm_firecracker_stuck_vms for a
// sandbox's own VM, aerolvm_nitro_pool_stuck for a parked one.
func (h *heldVM) gauge() *expvar.Int {
	if h.sandbox {
		return metricFirecrackerStuckVMs
	}
	return metricNitroParkStuck
}

// guestIP is h's address, for the logs; "" when its slot is not known.
func (h *heldVM) guestIP() string {
	if h.slot == nil {
		return ""
	}
	return h.slot.GuestIP
}

// StartNitroParkedPool starts the parked pool for entries
// (SB_FIRECRACKER_NITRO_PARKED_POOL) and returns; the pool fills in the
// background, one boot at a time, and tops itself up every interval and
// after every claim. Call it once at boot, after AdoptRunningVMs and
// SweepNitroParked. An entry the pool cannot serve fails the start.
func (d *Driver) StartNitroParkedPool(ctx context.Context, entries []config.NitroParkedPoolEntry, interval time.Duration) error {
	p, err := d.newNitroParkPool(entries, interval)
	if err != nil || p == nil {
		return err
	}
	runCtx, cancel := context.WithCancel(ctx)
	p.cancel = cancel
	d.parked = p
	go p.run(runCtx)
	d.logger.Info("firecracker nitro parked pool started", "shapes", len(p.targets), "refill_interval", p.interval)
	return nil
}

// newNitroParkPool checks entries and builds the pool, not yet running;
// nil when entries is empty.
func (d *Driver) newNitroParkPool(entries []config.NitroParkedPoolEntry, interval time.Duration) (*nitroParkPool, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	switch {
	case !d.nitro():
		return nil, fmt.Errorf("firecracker nitro parked pool: this node's backend is %q; only a Nitro node parks VMs", d.cfg.Backend)
	case d.confidential():
		// The config refuses this too (SB_FIRECRACKER_NITRO_PARKED_POOL).
		return nil, errors.New("firecracker nitro parked pool: a confidential VM measures its sandbox as it boots (nitro_guest.go), and a parked VM has none yet")
	case d.parked != nil:
		return nil, errors.New("firecracker nitro parked pool: already started")
	case d.cfg.ToolboxBinaryPath == "":
		return nil, errors.New("firecracker nitro parked pool: needs SB_TOOLBOX_BINARY_PATH; a claim talks to the agent it puts in each parked VM")
	case d.pool == nil || d.rootfs == nil || d.tapHost == nil || d.vsockDial == nil:
		return nil, fmt.Errorf("firecracker nitro parked pool: the TAP pool, rootfs builder, TAP host and vsock dialer must be set first: %w", models.ErrRuntimeNotImplemented)
	case d.netRules == nil:
		// Fail closed: a parked VM's address is held shut on the guest
		// firewall until a claim puts the create's rules on it.
		return nil, fmt.Errorf("firecracker nitro parked pool: needs the guest firewall (SB_ENABLE_NETWORK_RULES); a parked VM's address stays blocked until a create takes it: %w", models.ErrRuntimeNotImplemented)
	case d.parkNetReady == nil:
		return nil, errors.New("firecracker nitro parked pool: no check of the node's egress floor and node guard was wired (SetNitroParkGate); no VM may boot before they are installed")
	}
	if interval <= 0 {
		interval = 5 * time.Second
	}
	targets := make([]nitroParkTarget, 0, len(entries))
	seen := map[nitroParkKey]bool{}
	for _, e := range entries {
		image := strings.TrimSpace(e.Image)
		key, ok := nitroParkEntryKey(e)
		switch {
		case !ok:
			return nil, fmt.Errorf("firecracker nitro parked pool: %q is not an image a parked VM can serve (empty, or a snapshot image, which belongs to one owner)", image)
		case e.VCPUs < 1 || e.Count < 1:
			return nil, fmt.Errorf("firecracker nitro parked pool: %q needs at least 1 vCPU and a count of at least 1", image)
		case seen[key]:
			return nil, fmt.Errorf("firecracker nitro parked pool: %q with %d vCPUs and %d MiB is listed twice", image, e.VCPUs, e.MemoryMB)
		}
		if err := checkNitroShape(e.MemoryMB); err != nil {
			return nil, fmt.Errorf("firecracker nitro parked pool: %q: %w", image, err)
		}
		seen[key] = true
		targets = append(targets, nitroParkTarget{key: key, image: image, count: e.Count})
	}
	return &nitroParkPool{
		d: d, targets: targets, interval: interval, kick: make(chan struct{}, 1), now: time.Now,
		stopped: make(chan struct{}),
		ready:   map[nitroParkKey][]*parkedVM{}, booting: map[string]*parkedBoot{},
		fails: map[nitroParkKey]int{}, retryAt: map[nitroParkKey]time.Time{},
	}, nil
}

// StopNitroParkedPool ends every parked VM and any boot in flight, and stops
// the refill (graceful shutdown). It reports how many parked VMs it ended.
// A VM already claimed is a sandbox's and is not touched.
func (d *Driver) StopNitroParkedPool(ctx context.Context) int {
	p := d.parked
	if p == nil {
		return 0
	}
	p.mu.Lock()
	p.closed = true
	var vms []*parkedVM
	for key, q := range p.ready {
		vms = append(vms, q...)
		delete(p.ready, key)
	}
	var boots []*parkedBoot
	for _, b := range p.booting {
		boots = append(boots, b)
	}
	p.mu.Unlock()
	metricNitroParked.Add(-int64(len(vms)))
	if p.cancel != nil {
		p.cancel()
	}
	for _, b := range boots {
		b.cancel()
	}
	for _, vm := range vms {
		d.endParkedVM(vm, vm.id, nitroParkedTapOwner(vm.id))
	}
	for _, b := range boots {
		select {
		case <-b.done:
		case <-ctx.Done():
		}
	}
	if p.cancel != nil {
		select {
		case <-p.stopped:
		case <-ctx.Done():
		}
	}
	return len(vms)
}

func (p *nitroParkPool) run(ctx context.Context) {
	defer close(p.stopped)
	t := time.NewTicker(p.interval)
	defer t.Stop()
	for {
		p.refill(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-p.kick:
		}
	}
}

// kickRefill starts a refill now (after a claim) without waiting for the
// tick; a kick already pending is enough.
func (p *nitroParkPool) kickRefill() {
	select {
	case p.kick <- struct{}{}:
	default:
	}
}

// refill tries again to give back what held VMs kept, replaces parked VMs
// that died, then boots one VM at a time until every shape has its count,
// or a boot fails, or the node is full.
func (p *nitroParkPool) refill(ctx context.Context) {
	p.d.retryHeld(ctx, p.now())
	p.reapExited()
	for ctx.Err() == nil {
		b := p.nextBoot(ctx)
		if b == nil {
			return
		}
		if !p.boot(b) {
			return
		}
	}
}

// exiter is a VM handle that can tell its process has ended (vmm.Exited).
type exiter interface{ Exited() bool }

// reapExited ends parked VMs whose process is gone, so no claim gets one.
func (p *nitroParkPool) reapExited() {
	var dead []*parkedVM
	p.mu.Lock()
	for key, q := range p.ready {
		kept := q[:0]
		for _, vm := range q {
			if e, ok := vm.handle.(exiter); ok && e.Exited() {
				dead = append(dead, vm)
				continue
			}
			kept = append(kept, vm)
		}
		p.ready[key] = kept
	}
	p.mu.Unlock()
	for _, vm := range dead {
		metricNitroParked.Add(-1)
		p.d.logger.Warn("firecracker nitro parked pool: a parked VM ended on its own; replacing it", "vm", vm.id, "stderr_tail", handleStderrTail(vm.handle))
		p.d.endParkedVM(vm, vm.id, nitroParkedTapOwner(vm.id))
	}
}

// nextBoot picks a shape short of its count and registers its boot, or
// returns nil: the pool is closed, a real create recently found the node
// full, or every shape is full or backing off.
func (p *nitroParkPool) nextBoot(ctx context.Context) *parkedBoot {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	if p.closed || now.Before(p.pressureUntil) {
		return nil
	}
	for _, t := range p.targets {
		if now.Before(p.retryAt[t.key]) {
			continue
		}
		// One boot at a time (refill): nothing is booting now.
		if len(p.ready[t.key]) >= t.count {
			continue
		}
		id, err := newNitroParkedID()
		if err != nil {
			p.d.logger.Warn("firecracker nitro parked pool: no VM ID", "error", err)
			return nil
		}
		bctx, cancel := context.WithTimeout(ctx, nitroParkedBootTimeout)
		b := &parkedBoot{id: id, target: t, ctx: bctx, cancel: cancel, done: make(chan struct{})}
		p.booting[id] = b
		return b
	}
	return nil
}

// boot boots b and parks the VM, or ends it if the pool closed or a real
// create evicted it meanwhile. It reports whether the refill may go on.
// done closes only after the VM's share is back, so an evicting create
// that waits on it finds the room.
func (p *nitroParkPool) boot(b *parkedBoot) bool {
	vm, err := p.d.bootParked(b.ctx, b.id, b.target)
	b.cancel()
	p.mu.Lock()
	delete(p.booting, b.id)
	keep := err == nil && !p.closed && !b.evicted
	if keep {
		p.ready[vm.key] = append(p.ready[vm.key], vm)
		delete(p.fails, b.target.key)
		delete(p.retryAt, b.target.key)
	}
	_, full := capacity.SlotPoolExhausted(err)
	// Waiting for the node's floor is no failed boot: no backoff, so the
	// pool fills at the first refill after the floor is in.
	waiting := errors.Is(err, errNitroParkWaiting)
	if err != nil && !full && !waiting && !b.evicted && !p.closed {
		p.fails[b.target.key]++
		p.retryAt[b.target.key] = p.now().Add(min(p.interval<<min(p.fails[b.target.key], 10), nitroParkedMaxBackoff))
	}
	wasWaiting := p.waiting
	p.waiting = waiting
	evicted, closed := b.evicted, p.closed
	p.mu.Unlock()
	if err == nil && !keep {
		p.d.endParkedVM(vm, vm.id, nitroParkedTapOwner(vm.id))
	}
	close(b.done)
	if wasWaiting && !waiting {
		p.d.logger.Info("firecracker nitro parked pool: the node's egress floor and node guard are in; filling")
	}
	switch {
	case keep:
		metricNitroParkRefills.Add(1)
		metricNitroParked.Add(1)
		return true
	case evicted || closed:
		return false
	case waiting:
		if !wasWaiting {
			p.d.logger.Info("firecracker nitro parked pool: waiting for the node's egress floor and node guard before booting any VM", "reason", err)
		}
		return false
	case full:
		p.d.logger.Info("firecracker nitro parked pool: refill stopped at the node's Nitro limits", "image", b.target.image, "error", err)
		return false
	default:
		metricNitroParkSpawnFails.Add(1)
		p.d.logger.Warn("firecracker nitro parked pool: a parked boot failed", "image", b.target.image, "vcpus", b.target.key.vcpus,
			"memory_mib", b.target.key.memMiB, "error", err)
		return false
	}
}

// take removes one ready VM of key from the pool, or returns nil. Under the
// lock, so a VM goes to one caller only.
func (p *nitroParkPool) take(key nitroParkKey) *parkedVM {
	p.mu.Lock()
	defer p.mu.Unlock()
	q := p.ready[key]
	if p.closed || len(q) == 0 {
		return nil
	}
	vm := q[0] // the longest parked first
	p.ready[key] = q[1:]
	return vm
}

// parks reports whether key is a shape this pool keeps.
func (p *nitroParkPool) parks(key nitroParkKey) bool {
	for _, t := range p.targets {
		if t.key == key {
			return true
		}
	}
	return false
}

// evict ends one parked VM so a real create can take its share, and holds
// refills off for two intervals. A ready VM goes first (ending it takes a
// moment); otherwise a boot in flight is cancelled and waited for, or, when
// every boot is already being cancelled for another create, one of those is
// waited for: its share comes back too. It reports false when the pool
// holds nothing to give, or ctx ends first.
func (p *nitroParkPool) evict(ctx context.Context) bool {
	p.mu.Lock()
	p.pressureUntil = p.now().Add(2 * p.interval)
	var victim *parkedVM
	var most nitroParkKey
	for key, q := range p.ready {
		if len(q) > len(p.ready[most]) {
			most = key
		}
	}
	if q := p.ready[most]; len(q) > 0 {
		victim = q[len(q)-1]
		p.ready[most] = q[:len(q)-1]
	}
	var boot *parkedBoot
	cancelled := false
	if victim == nil {
		for _, b := range p.booting {
			if boot == nil || (boot.evicted && !b.evicted) {
				boot = b
			}
		}
		if boot != nil && !boot.evicted {
			boot.evicted, cancelled = true, true
			boot.cancel()
		}
	}
	p.mu.Unlock()
	switch {
	case victim != nil:
		metricNitroParked.Add(-1)
		metricNitroParkEvictions.Add(1)
		p.d.logger.Info("firecracker nitro parked pool: a parked VM ended to make room for a create", "vm", victim.id)
		p.d.endParkedVM(victim, victim.id, nitroParkedTapOwner(victim.id))
		return true
	case boot != nil:
		if cancelled {
			metricNitroParkEvictions.Add(1)
			p.d.logger.Info("firecracker nitro parked pool: a parked boot cancelled to make room for a create", "vm", boot.id)
		}
		select {
		case <-boot.done:
			return true
		case <-ctx.Done():
			return false
		}
	}
	return false
}

// bootParked boots a parked VM for t: the cold path of Create, with no
// sandbox. It boots nothing while the node's egress floor or node guard is
// not installed (errNitroParkWaiting). Its disk carries the agent with no
// token and no env, its TAP slot is owned by nitro-parked:<id>, and its
// guest IP is blocked, in and out, before the VM starts: the claim puts the
// create's rules on and only then lifts the block (adoptParked). On any
// failure everything it took is given back.
func (d *Driver) bootParked(ctx context.Context, id string, t nitroParkTarget) (*parkedVM, error) {
	if err := d.parkNetReady(); err != nil {
		return nil, fmt.Errorf("%w: %w", errNitroParkWaiting, err)
	}
	if _, err := d.budget.reserveParked(id, t.key.vcpus, d.nitroNeed(t.key.memMiB, false)); err != nil {
		return nil, err
	}
	owner := nitroParkedTapOwner(id)
	var (
		handle                    VMMHandle
		slot                      *TapSlot
		tapName                   string
		slotTaken, tapUp, started bool
		blocked, committed        bool
	)
	// One unwind, in the order Destroy uses: the VM down, then its TAP
	// device (busy while the VM runs), its rules, its slot, its run dir and
	// its share. A VM that will not stop keeps all of them, its address
	// blocked, and an address whose block will not come off keeps its slot
	// (holdStuckVM, holdUncleared); the refill tries again.
	defer func() {
		if committed {
			return
		}
		if started {
			if err := stopVM(context.Background(), handle, nitroParkedShutdown); err != nil {
				d.holdStuckVM(&heldVM{id: id, slot: slot, kill: handle.Kill, cleanup: handle.Cleanup,
					tapOwner: owner, budgetOwner: id}, err)
				return
			}
			removeVMMGroup(id)
		}
		if tapUp {
			if err := d.tapHost.Remove(context.Background(), tapName); err != nil {
				d.logger.Warn("firecracker nitro parked pool: tap remove after a failed boot", "vm", id, "error", err)
			}
		}
		if handle != nil {
			if err := handle.Cleanup(); err != nil {
				d.logger.Warn("firecracker nitro parked pool: cleanup after a failed boot", "vm", id, "error", err)
			}
		}
		if blocked {
			if err := d.clearGuestRules(slot.GuestIP, nil, nil); err != nil {
				d.budget.release(id)
				d.holdUncleared(&heldVM{id: id, slot: slot, tapOwner: owner}, err)
				return
			}
		}
		if slotTaken {
			if err := d.pool.Release(context.Background(), owner); err != nil {
				d.logger.Warn("firecracker nitro parked pool: tap release after a failed boot", "vm", id, "error", err)
			}
		}
		d.budget.release(id)
	}()
	slot, err := d.pool.Allocate(ctx, owner, time.Now())
	if err == nil && slot == nil {
		err = errors.New("the TAP pool returned no slot")
	}
	if err != nil {
		return nil, fmt.Errorf("parked %s: tap allocate: %w", id, err)
	}
	slotTaken, tapName = true, slot.TapName
	if handle, err = d.spawn(d.cfg, id); err != nil {
		return nil, fmt.Errorf("parked %s: spawn handle: %w", id, err)
	}
	if err := os.MkdirAll(handle.RunDir(), 0o755); err != nil {
		return nil, fmt.Errorf("parked %s: create runDir: %w", id, err)
	}
	rootfsPath := filepath.Join(stageDirOf(handle), rootfsFileName)
	source, auth, releaseSource, err := d.rootfsSource(ctx, t.image, "", nil)
	if err != nil {
		return nil, fmt.Errorf("parked %s: rootfs source: %w", id, err)
	}
	// No token: the agent fails closed until a claim adopts it.
	built, err := d.rootfs.Build(ctx, RootfsBuildRequest{
		ImageRef: source, Auth: auth, OutPath: rootfsPath, MinSizeMiB: t.key.diskGB * 1024, Tag: "latest",
		InjectFiles: coldBootInjectFiles(d.cfg.ToolboxBinaryPath, "", slot),
	})
	releaseSource()
	if err != nil {
		return nil, fmt.Errorf("parked %s: rootfs build: %w", id, err)
	}
	if err := built.Cleanup(); err != nil {
		d.logger.Warn("firecracker nitro parked pool: rootfs staging cleanup failed", "vm", id, "error", err)
	}
	if err := d.tapHost.Ensure(ctx, *slot); err != nil {
		return nil, fmt.Errorf("parked %s: tap host ensure %s: %w", id, slot.TapName, err)
	}
	tapUp = true
	// The park block, before the VM starts: a parked VM runs the image's
	// own shell and tools as well as the agent, and it must not reach the
	// network, the node or its neighbours before it is a sandbox with its
	// own rules. Block-all drops the address's forwarded and node-bound
	// traffic. It is in before the VM's first packet, so no flow of the
	// VM's own can be established when the block lifts. Marked first, so
	// a partial install is cleared too.
	blocked = true
	r, err := d.rules("park block")
	if err == nil {
		err = r.BlockAllEgress(slot.GuestIP)
	}
	if err != nil {
		return nil, fmt.Errorf("parked %s: park block on %s: %w", id, slot.GuestIP, err)
	}
	if err := handle.Start(ctx); err != nil {
		return nil, fmt.Errorf("parked %s: vmm start: %w", id, err)
	}
	started = true
	if err := handle.WaitSocket(ctx, 5*time.Second); err != nil {
		return nil, fmt.Errorf("parked %s: wait api socket: %w (stderr: %s)", id, err, handle.StderrTail())
	}
	client := d.newClient(handle.APISocket())
	shape := models.CreateSandboxRequest{CPU: float64(t.key.vcpus), MemoryMB: t.key.memMiB}
	if err := d.configureVMM(ctx, client, shape, rootfsPath, slot, ""); err != nil {
		return nil, fmt.Errorf("parked %s: %w", id, err)
	}
	if err := client.Action(ctx, firecracker.Action{ActionType: firecracker.ActionInstanceStart}); err != nil {
		if full := d.nitroOutOfResources(id, err); full != nil {
			return nil, full
		}
		return nil, fmt.Errorf("parked %s: action InstanceStart: %w", id, err)
	}
	if err := shareSockets(ctx, handle); err != nil {
		return nil, fmt.Errorf("parked %s: share the VM's sockets: %w", id, err)
	}
	if err := d.vsockHandshake(ctx, filepath.Join(handle.RunDir(), hostVsockUDSName), slot.VsockCID); err != nil {
		return nil, fmt.Errorf("parked %s: vsock handshake: %w", id, err)
	}
	committed = true
	return &parkedVM{id: id, key: t.key, handle: handle, client: client, slot: slot}, nil
}

// endParkedVM ends a VM that is no sandbox's: a parked one, or one whose
// claim failed. budgetOwner and tapOwner name who holds its share and TAP
// slot at that point (the parked ID and its TAP owner, or the sandbox after
// a claim moved them). The order is the cold path's: the VM down, its TAP
// device, every rule keyed by its guest IP (the park block, and the lists
// a claim put on), then its slot. A VM neither Shutdown nor Kill ends gives
// back nothing (holdStuckVM); an address that cannot be cleared keeps its
// slot (holdUncleared), so the slot's next owner never starts behind a
// stale block or stale lists. Every other failure is logged. It reports
// false only when a held VM's TAP slot is still the sandbox's, whose
// create then must not boot cold (and is refused until the slot is free).
func (d *Driver) endParkedVM(vm *parkedVM, budgetOwner, tapOwner string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*nitroParkedShutdown)
	defer cancel()
	h := &heldVM{id: vm.id, slot: vm.slot, tapOwner: tapOwner, budgetOwner: budgetOwner}
	if e := vm.egress; e != nil {
		h.allow, h.deny = e.allow, e.deny
	}
	if err := stopVM(ctx, vm.handle, nitroParkedShutdown); err != nil {
		h.kill, h.cleanup = vm.handle.Kill, vm.handle.Cleanup
		return d.holdStuckVM(h, err)
	}
	removeVMMGroup(vm.id)
	if err := d.tapHost.Remove(ctx, vm.slot.TapName); err != nil {
		d.logger.Warn("firecracker nitro parked pool: tap remove failed", "vm", vm.id, "tap", vm.slot.TapName, "error", err)
	}
	cleared := d.clearGuestRules(vm.slot.GuestIP, h.allow, h.deny)
	if cleared == nil {
		if err := d.pool.Release(ctx, tapOwner); err != nil {
			d.logger.Warn("firecracker nitro parked pool: tap release failed", "vm", vm.id, "owner", tapOwner, "error", err)
		}
	}
	d.budget.release(budgetOwner)
	if err := vm.handle.Cleanup(); err != nil {
		d.logger.Warn("firecracker nitro parked pool: run dir not removed", "vm", vm.id, "error", err)
	}
	if cleared != nil {
		h.budgetOwner = ""
		return d.holdUncleared(h, cleared)
	}
	return true
}

// holdStuckVM holds a VM that neither Shutdown nor Kill ended: it may still
// run, so it gives back nothing it uses. Its address is blocked again (a
// claim may have lifted the block) and the create's own lists come off once
// the block is in, so the address holds the park block alone; its TAP
// device and run dir stay. Its TAP slot goes back to its parked owner and
// its share to nitroStuckOwner, so the sandbox it was claimed for holds
// nothing of it. The refill keeps trying to end it (retryHeld). It reports
// false when the slot could not move and is still the sandbox's.
func (d *Driver) holdStuckVM(h *heldVM, err error) bool {
	d.logger.Error("firecracker nitro parked pool: a VM did not stop; its address stays blocked and it keeps its TAP slot and share while the pool tries again",
		"vm", h.id, "guest_ip", h.slot.GuestIP, "error", err)
	if r, rErr := d.rules("park block"); rErr == nil {
		if bErr := r.BlockAllEgress(h.slot.GuestIP); bErr != nil {
			d.logger.Error("firecracker nitro parked pool: a VM that did not stop could not be blocked again", "vm", h.id, "guest_ip", h.slot.GuestIP, "error", bErr)
		} else if firewallLists(h.allow, h.deny) && len(h.allow)+len(h.deny) > 0 {
			if cErr := r.ClearEgressPolicy(h.slot.GuestIP, h.allow, h.deny); cErr != nil {
				d.logger.Warn("firecracker nitro parked pool: a stuck VM's egress lists not cleared", "vm", h.id, "error", cErr)
			} else {
				h.allow, h.deny = nil, nil
			}
		}
	}
	if h.budgetOwner != "" {
		if bErr := d.budget.transfer(h.budgetOwner, nitroStuckOwner(h.id)); bErr != nil {
			d.logger.Warn("firecracker nitro parked pool: a stuck VM's share not moved", "vm", h.id, "owner", h.budgetOwner, "error", bErr)
		} else {
			h.budgetOwner = nitroStuckOwner(h.id)
		}
	}
	return d.hold(h)
}

// holdUncleared holds the TAP slot of a VM that is down but whose address
// could not be cleared: a create given that address would start behind a
// stale park block (no network) or a sandbox's stale lists. The slot goes
// back to its parked owner when a claim had moved it, and stays out of the
// pool while the refill tries the clear again (retryHeld). It reports false
// when the slot could not move and is still the sandbox's.
func (d *Driver) holdUncleared(h *heldVM, err error) bool {
	d.logger.Error("firecracker nitro parked pool: a parked VM's address could not be cleared; its TAP slot stays out of the pool while the pool tries again",
		"vm", h.id, "guest_ip", h.slot.GuestIP, "error", err)
	return d.hold(h)
}

// hold moves a held VM's slot to its parked owner when a sandbox holds it,
// and records it (aerolvm_nitro_pool_stuck). Once per VM: a VM already
// held keeps its entry, so a second hold neither counts it twice nor
// resets its tries and backoff. It reports whether the slot is off the
// sandbox.
func (d *Driver) hold(h *heldVM) bool {
	free := d.moveHeldSlot(h)
	d.held.mu.Lock()
	defer d.held.mu.Unlock()
	if d.held.m == nil {
		d.held.m = map[string]*heldVM{}
	}
	if _, again := d.held.m[h.id]; again {
		return free
	}
	h.turn = make(chan struct{}, 1)
	h.gauge().Add(1)
	if h.blocked != "" {
		d.held.blocked.Add(1)
	}
	d.held.m[h.id] = h
	return free
}

// moveHeldSlot gives a held VM's TAP slot back to its parked owner when a
// claim had moved it to a sandbox: the sandbox's ID is then free again, and
// the next start's sweep finds the slot by prefix. A sandbox's own VM
// keeps its slot where it is, under the sandbox (slotHome).
func (d *Driver) moveHeldSlot(h *heldVM) bool {
	parked := h.slotHome()
	d.held.mu.Lock()
	owner := h.tapOwner
	d.held.mu.Unlock()
	if owner == parked {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), nitroParkedShutdown)
	defer cancel()
	if _, err := d.pool.Transfer(ctx, owner, parked, time.Now()); err != nil {
		d.logger.Error("firecracker nitro parked pool: a held VM's TAP slot could not go back to its parked owner; its sandbox ID is refused until it does",
			"vm", h.id, "owner", owner, "error", err)
		return false
	}
	// Under the set's lock: heldSlotOwner reads it for every create.
	d.held.mu.Lock()
	h.tapOwner = parked
	d.held.mu.Unlock()
	return true
}

// heldSlotOwner reports whether a held VM's TAP slot is still id's: a
// create of that ID (a retry under the same ID) would be handed the slot
// a VM that may still run uses, and, were its boot to fail, its unwind
// would lift that VM's block. Driver.Create refuses such a create
// (heldIDError).
func (d *Driver) heldSlotOwner(id string) bool { return d.heldIDError(id) != nil }

// heldIDError is the refusal of a create or start under id while a held
// VM's TAP slot is still id's (heldSlotOwner), or nil.
func (d *Driver) heldIDError(id string) error {
	d.held.mu.Lock()
	defer d.held.mu.Unlock()
	for _, h := range d.held.m {
		switch {
		case h.tapOwner != id:
		case h.sandbox:
			return fmt.Errorf("firecracker runtime: sandbox %s: %w", id, errVMStuck)
		default:
			return fmt.Errorf("firecracker runtime: sandbox %s: %w; the parked pool keeps trying to end it, and the next sandboxd start frees the slot for good",
				id, errParkedVMStuck)
		}
	}
	return nil
}

// retryHeld tries again, on every refill, to give back what held VMs kept:
// it ends a VM that did not stop (its TAP device, run dir and share go
// back once it is down), moves a slot a sandbox still holds back to its
// parked owner, clears the address, and then frees the slot. Each try is
// spaced by a backoff that doubles per failure (nitroParkedHeldBackoff up
// to nitroParkedHeldMaxBackoff): a refill before a VM's next try skips it.
// A parked VM gets nitroParkedHeldTries tries; after the last it is logged
// once and left for the next sandboxd start, whose sweep finds its slot by
// prefix. A sandbox's own VM has no last try (due): no sweep would ever
// free its slot. Past that many tries it waits heldLateBackoff between
// them. now is the pool's clock. The driver's retrier runs it too
// (startHeldRetrier). Each VM is tried in its own turn, so a slow kill
// holds up no try at another VM.
func (d *Driver) retryHeld(ctx context.Context, now time.Time) {
	d.held.mu.Lock()
	held := make([]*heldVM, 0, len(d.held.m))
	for _, h := range d.held.m {
		if h.due(now) {
			held = append(held, h)
		}
	}
	d.held.mu.Unlock()
	for _, h := range held {
		heldTryWaiting(h)
		if h.take(ctx) != nil {
			return
		}
		d.retryHeldInTurn(ctx, h, now)
		h.give()
	}
}

// due reports whether h waits for a try at now.
func (h *heldVM) due(now time.Time) bool {
	return (h.sandbox || h.tries < nitroParkedHeldTries) && !now.Before(h.nextTry)
}

// retryHeldInTurn is one try at h, in h's turn. A try that ran while this
// one waited may have freed h, or set its next try: then it does nothing.
func (d *Driver) retryHeldInTurn(ctx context.Context, h *heldVM, now time.Time) {
	d.held.mu.Lock()
	current := d.held.m[h.id] == h && h.due(now)
	d.held.mu.Unlock()
	if !current {
		return
	}
	if d.retryHeldVM(ctx, h) {
		d.forgetHeld(h)
		return
	}
	d.held.mu.Lock()
	h.tries++
	tries := h.tries
	wait := min(nitroParkedHeldBackoff<<min(tries-1, 10), nitroParkedHeldMaxBackoff)
	if h.sandbox && tries >= nitroParkedHeldTries {
		wait = heldLateBackoff
	}
	h.nextTry = now.Add(wait)
	d.held.mu.Unlock()
	switch {
	case tries != nitroParkedHeldTries:
	case h.sandbox:
		d.logger.Error(h.logPrefix()+"a held VM has still not stopped; sandboxd keeps trying, every 5 minutes from now, and its TAP slot, its address and the rules on it stay out of use until then",
			"vm", h.id, "guest_ip", h.guestIP(), "tries", tries, "still_running", h.kill != nil)
	default:
		d.logger.Error(h.logPrefix()+"giving up on a held VM; its TAP slot stays out of the pool (and its address blocked) until sandboxd restarts",
			"vm", h.id, "guest_ip", h.guestIP(), "tries", tries, "still_running", h.kill != nil)
	}
}

// forgetHeld drops h, which is gone and gave everything back.
func (d *Driver) forgetHeld(h *heldVM) {
	d.held.mu.Lock()
	delete(d.held.m, h.id)
	d.unblockHeld(h)
	d.held.mu.Unlock()
	h.gauge().Add(-1)
	if h.keepsSlot {
		d.logger.Info(h.logPrefix()+"a held VM is gone; its TAP slot stays the stopped sandbox's", "vm", h.id)
		return
	}
	d.logger.Info(h.logPrefix()+"a held VM is gone and its TAP slot is back in the pool", "vm", h.id)
}

// retryHeldVM is one try for h; it reports whether h is fully given back.
// The caller holds h's turn (take).
func (d *Driver) retryHeldVM(ctx context.Context, h *heldVM) bool {
	if h.kill != nil {
		if err := h.kill(); err != nil {
			return false
		}
		h.kill = nil
		// Down: a lift on its address opens nothing that runs any more, so
		// it is no longer refused (heldAddressError), even while a retry
		// still has to clear the address and free its slot.
		d.held.mu.Lock()
		d.unblockHeld(h)
		d.held.mu.Unlock()
		removeVMMGroup(h.id)
		// A sandbox's TAP device goes with its slot, as in Destroy
		// (freeSandboxSlot, below).
		if !h.sandbox {
			if err := d.tapHost.Remove(ctx, h.slot.TapName); err != nil {
				d.logger.Warn("firecracker nitro parked pool: a held VM's TAP device not removed", "vm", h.id, "tap", h.slot.TapName, "error", err)
			}
		}
		if h.cleanup != nil {
			if err := h.cleanup(); err != nil {
				d.logger.Warn(h.logPrefix()+"a held VM's run dir not removed", "vm", h.id, "error", err)
			}
			h.cleanup = nil
		}
		if h.budgetOwner != "" {
			d.budget.release(h.budgetOwner)
			h.budgetOwner = ""
		}
	}
	if h.keepsSlot {
		return d.clearHeldStart(ctx, h)
	}
	if h.sandbox {
		// The VM is down: its slot goes back the way Destroy gives it
		// back, its rules (the hold block too) and its address first. h is
		// done once the slot is free, whatever else failed (logged): the
		// sandbox ID holds no slot then, and a later try would free the one
		// a new claim under that ID took. A read or a clear that fails
		// keeps the slot for the next try, so no address goes back still
		// blocked or carrying the sandbox's lists.
		released, _ := d.freeHeldSandboxSlot(ctx, h)
		return released
	}
	if !d.moveHeldSlot(h) {
		return false
	}
	if err := d.clearParkedAddress(h.slot.GuestIP, h.allow, h.deny); err != nil {
		return false
	}
	h.allow, h.deny = nil, nil
	if err := d.pool.Release(ctx, h.tapOwner); err != nil {
		return false
	}
	return true
}

// claimParked serves a create from a parked VM of the request's image and
// shape. On a miss, or a claim that failed (its VM is ended), it returns
// false and the create boots cold. The error is a claim whose VM did not
// stop and whose TAP slot the sandbox still holds (errParkedVMStuck): the
// create fails, as a cold boot would take that slot.
func (d *Driver) claimParked(ctx context.Context, req models.CreateSandboxRequest, sandboxID, token string) (*models.SandboxRuntimeState, bool, error) {
	p := d.parked
	if p == nil {
		return nil, false, nil
	}
	key, reason := nitroParkKeyOrReason(req)
	if reason == "" && !p.parks(key) {
		reason = "shape"
	}
	if reason != "" {
		metricNitroParkSkips.Add(reason, 1)
		d.logger.Info("firecracker create: parked pool skipped",
			"sandbox_id", sandboxID, "reason", reason, "image", key.image,
			"vcpus", key.vcpus, "memory_mib", key.memMiB, "disk_gb", key.diskGB)
		return nil, false, nil
	}
	start := time.Now()
	vm := p.take(key)
	if vm == nil {
		metricNitroParkMisses.Add(1)
		d.logger.Info("firecracker create: parked pool miss: none ready",
			"sandbox_id", sandboxID, "image", key.image, "vcpus", key.vcpus, "memory_mib", key.memMiB, "disk_gb", key.diskGB)
		return nil, false, nil
	}
	metricNitroParked.Add(-1)
	p.kickRefill()
	state, err := d.adoptParked(ctx, vm, req, sandboxID, token)
	if err != nil {
		metricNitroParkClaimFails.Add(1)
		if errors.Is(err, errParkedVMStuck) {
			return nil, false, fmt.Errorf("firecracker runtime: %w", err)
		}
		d.logger.Warn("firecracker create: parked VM claim failed; its VM is ended and the create boots cold",
			"sandbox_id", sandboxID, "vm", vm.id, "error", err)
		return nil, false, nil
	}
	metricNitroParkHits.Add(1)
	createtiming.From(ctx).RecordStageDesc("fc_parked", time.Since(start), "hit")
	scaleobs.MarkWarmStart(ctx)
	return state, true, nil
}

// adoptParked hands a parked VM to sandboxID: a ping (a VM that died is
// found here, before any other step), its budget share and TAP slot moved
// to the sandbox, the create's egress policy on its guest IP and then the
// park block lifted, the clock and address re-sent (post_resume), the env,
// and last the identity, so the agent serves only once everything is in
// place. Then the VM is registered as the sandbox's, like any create's. On
// a failure the VM is ended, and what it holds is given back under
// whichever owner holds it by then (endParkedVM); when that VM did not stop
// and the sandbox still holds its slot, the error wraps errParkedVMStuck.
func (d *Driver) adoptParked(ctx context.Context, vm *parkedVM, req models.CreateSandboxRequest, sandboxID, token string) (_ *models.SandboxRuntimeState, err error) {
	budgetOwner, tapOwner := vm.id, nitroParkedTapOwner(vm.id)
	committed := false
	defer func() {
		if !committed && !d.endParkedVM(vm, budgetOwner, tapOwner) {
			err = fmt.Errorf("%w: %w", errParkedVMStuck, err)
		}
	}()
	vsockPath := filepath.Join(vm.handle.RunDir(), hostVsockUDSName)
	pingCtx, cancel := context.WithTimeout(ctx, nitroParkedClaimPing)
	err = d.vsockHandshake(pingCtx, vsockPath, vm.slot.VsockCID)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("parked VM %s: vsock handshake: %w", vm.id, err)
	}
	if err := d.budget.transfer(vm.id, sandboxID); err != nil {
		return nil, fmt.Errorf("parked VM %s: %w", vm.id, err)
	}
	budgetOwner = sandboxID
	slot, err := d.pool.Transfer(ctx, tapOwner, sandboxID, time.Now())
	if err == nil && slot == nil {
		err = errors.New("the TAP pool returned no slot")
	}
	if err != nil {
		// The slot stays with its parked owner and is freed with the VM. A
		// sandbox that already holds a slot keeps it.
		return nil, fmt.Errorf("parked VM %s: tap transfer: %w", vm.id, err)
	}
	tapOwner = sandboxID
	// The create's egress policy goes on the guest IP while the park block
	// still holds it shut, and only then does the block lift: the address
	// is never open without the sandbox's own rules, and nothing of the
	// sandbox's (its env, its identity, and so any program of its: the
	// agent serves nothing until adopted) reaches the VM before them, as on
	// the cold path, which puts them on before the boot. The lists are
	// marked first, so a partial install is cleared too (endParkedVM).
	//
	// The lift is the block sets' create-path unblock (LiftBlockAllEgress),
	// the one a hostname-filtered create and a containerd warm adopt end
	// with: the address then drops nothing, as a cold create with no policy
	// has nothing on it, and Destroy forgets it. Clearing it here instead
	// would wait out a kernel grace period on every claim. A create with no
	// policy installs nothing and only lifts.
	egressStart := time.Now()
	if req.NetworkBlockAll || len(req.NetworkAllowOut) > 0 || len(req.NetworkDenyOut) > 0 {
		vm.egress = &parkedEgress{allow: req.NetworkAllowOut, deny: req.NetworkDenyOut}
		if err := d.applyCreateEgress(slot.GuestIP, req); err != nil {
			return nil, fmt.Errorf("parked VM %s: egress policy: %w", vm.id, err)
		}
	}
	if !req.NetworkBlockAll {
		r, err := d.rules("lift the park block")
		if err == nil {
			err = r.LiftBlockAllEgress(slot.GuestIP)
		}
		if err != nil {
			return nil, fmt.Errorf("parked VM %s: lift the park block: %w", vm.id, err)
		}
	}
	createtiming.From(ctx).RecordStage("fc_egress", time.Since(egressStart))
	postCtx, cancel := context.WithTimeout(ctx, d.cfg.PostResumeTimeout)
	if err := d.sendVsockOp(postCtx, vsockPath, slot.VsockCID, "post_resume", postResumeData(slot)); err != nil {
		d.logger.Warn("firecracker create: parked post_resume send failed (continuing)", "sandbox_id", sandboxID, "error", err)
	}
	cancel()
	if err := d.deliverGuestEnv(ctx, vsockPath, slot.VsockCID, sandboxID, req.Env); err != nil {
		return nil, err
	}
	if err := d.adoptGuest(ctx, vsockPath, slot.VsockCID, sandboxID, token, adoptRemedyParked); err != nil {
		return nil, err
	}
	d.scheduleToolboxTCPProbe("parked_claim", sandboxID, slot, false)
	// The VM owns its run dir (the parked one) from here, like any cold
	// boot's; register moves its process into the sandbox's own group,
	// which leaves the parked one empty.
	d.register(sandboxID, vm.client, vm.handle, slot.VsockCID, true, vmFacts{NestedVirt: d.hostNestedVirt()})
	removeVMMGroup(vm.id)
	committed = true
	d.logger.Info("firecracker create: served by a parked VM", "sandbox_id", sandboxID, "vm", vm.id, "guest_ip", slot.GuestIP)
	return &models.SandboxRuntimeState{
		SandboxID:   sandboxID,
		ContainerID: vm.handle.APISocket(),
		ContainerIP: slot.GuestIP,
		Status:      models.SandboxStatusStarted,
	}, nil
}

// reserveNitro is a real create's budget reserve on a Nitro node: when the
// node is full and the parked pool holds VMs, it ends them one at a time
// until the create fits or none is left. Parked VMs never cost a real
// create a refusal.
func (d *Driver) reserveNitro(ctx context.Context, id string, vcpus, needMiB int) (bool, error) {
	for {
		took, err := d.budget.reserve(id, vcpus, needMiB)
		if err == nil || d.parked == nil {
			return took, err
		}
		// A create no parked VM's share could make room for (more vCPUs
		// than the node has) is refused without ending any.
		if !d.budget.fitsPastParked(vcpus, needMiB) || !d.parked.evict(ctx) {
			return false, err
		}
	}
}

// allocateTapPastParked retries a real create's TAP allocation that found
// the pool empty, ending a parked VM before each try, until it gets a slot
// or no parked VM is left. Any other error is returned as it is.
func (d *Driver) allocateTapPastParked(ctx context.Context, id string, err error) (*TapSlot, error) {
	for {
		if _, full := capacity.SlotPoolExhausted(err); !full || !d.parked.evict(ctx) {
			return nil, err
		}
		var slot *TapSlot
		if slot, err = d.pool.Allocate(ctx, id, time.Now()); err == nil {
			return slot, nil
		}
	}
}

// SweepNitroParked frees what parked VMs of an earlier sandboxd left: their
// TAP slots (in the store, which outlives a reboot), the slots' host TAP
// devices, the rules on their addresses (the park block) and their run
// dirs. Their VMs are gone by then (AdoptRunningVMs kills them), except
// one it could not kill: that VM keeps its slot, blocked, and its run dir,
// and is held (heldVM) for the refill to try again. So is a slot whose
// address will not clear, and every slot when this start has no guest
// firewall: the park block an earlier start put may still be in the
// kernel, and nothing here could take it off. Run it at boot after
// AdoptRunningVMs and before the pool or any create starts, so no one
// takes a freed slot first; with nothing parked before, it changes
// nothing. A run dir a registered VM uses (a claimed VM keeps its parked
// run dir) stays. It reports how many slots it freed.
func (d *Driver) SweepNitroParked(ctx context.Context) int {
	freed := 0
	if l, ok := d.pool.(nitroParkedTapSweeper); ok {
		slots, err := l.ListOwnerPrefix(ctx, nitroParkedTapPrefix)
		if err != nil {
			d.logger.Warn("firecracker nitro parked pool: leftover TAP slots not listed", "error", err)
		}
		owners := make([]string, 0, len(slots))
		for owner, s := range slots {
			if s != nil {
				owners = append(owners, owner)
			}
		}
		slices.Sort(owners)
		for _, owner := range owners {
			if d.sweepParkedSlot(ctx, owner, slots[owner]) {
				freed++
			}
		}
	}
	pattern := filepath.Join(d.cfg.RunDir, nitroParkedIDPrefix+"*")
	if d.cfg.UseJailer {
		pattern = filepath.Join(d.cfg.JailerChrootBase, "*", nitroParkedIDPrefix+"*")
	}
	if d.cfg.RunDir != "" || d.cfg.UseJailer {
		d.mu.Lock()
		var live []string
		for _, h := range d.vmms {
			live = append(live, h.RunDir())
		}
		d.mu.Unlock()
		matches, _ := filepath.Glob(pattern)
		for _, dir := range matches {
			_, alive := d.parkedAlive[filepath.Base(dir)]
			if !isNitroParkedID(filepath.Base(dir)) || alive || runDirInUse(dir, live) {
				continue
			}
			if err := os.RemoveAll(dir); err != nil {
				d.logger.Warn("firecracker nitro parked pool: leftover run dir not removed", "path", dir, "error", err)
			}
		}
	}
	if freed > 0 {
		metricNitroParkOrphans.Add(int64(freed))
		d.logger.Info("firecracker nitro parked pool: freed what an earlier sandboxd's parked VMs left", "vms", freed)
	}
	return freed
}

// sweepParkedSlot frees one leftover parked slot, listed as owner's, and
// reports whether it did. A slot whose VM still runs keeps its block (put
// again, in case something removed it) and is held for the refill; so is
// one whose address will not clear, or cannot (no guest firewall). Neither
// goes back to the pool. The list may be older than a change made after
// it, so no step acts on the entry as listed: each first reads the slot
// again by owner (parkedSlotStill) and leaves a slot that changed hands
// alone, and the free itself checks owner and TAP in one write.
func (d *Driver) sweepParkedSlot(ctx context.Context, owner string, s *TapSlot) bool {
	sw, ok := d.pool.(nitroParkedTapSweeper)
	if !ok || !d.parkedSlotStill(ctx, owner, s) {
		return false
	}
	id := strings.TrimPrefix(owner, nitroParkedTapPrefix)
	if kill, alive := d.parkedAlive[id]; alive {
		h := &heldVM{id: id, slot: s, kill: kill, tapOwner: owner}
		if r, err := d.rules("park block"); err == nil {
			if err := r.BlockAllEgress(s.GuestIP); err != nil {
				d.logger.Error("firecracker nitro parked pool: a leftover VM that still runs could not be blocked again", "vm", id, "guest_ip", s.GuestIP, "error", err)
			}
		}
		d.logger.Error("firecracker nitro parked pool: a parked VM an earlier sandboxd left still runs; its TAP slot stays out of the pool, blocked, while the pool tries to end it",
			"vm", id, "guest_ip", s.GuestIP, "tap", s.TapName)
		d.hold(h)
		return false
	}
	if d.tapHost != nil {
		if err := d.tapHost.Remove(ctx, s.TapName); err != nil {
			d.logger.Warn("firecracker nitro parked pool: leftover TAP device not removed", "tap", s.TapName, "error", err)
		}
	}
	if !d.parkedSlotStill(ctx, owner, s) {
		return false
	}
	if err := d.clearParkedAddress(s.GuestIP, nil, nil); errors.Is(err, errNoGuestFirewall) {
		d.logger.Error("firecracker nitro parked pool: no guest firewall on this start, so a leftover parked address may still carry its park block; its TAP slot stays out of the pool until a start with the firewall frees it",
			"vm", id, "guest_ip", s.GuestIP, "tap", s.TapName)
		d.hold(&heldVM{id: id, slot: s, tapOwner: owner})
		return false
	} else if err != nil {
		d.holdUncleared(&heldVM{id: id, slot: s, tapOwner: owner}, err)
		return false
	}
	freed, err := sw.ReleaseIfOwned(ctx, owner, s.TapName)
	if err != nil {
		d.logger.Warn("firecracker nitro parked pool: leftover TAP slot not freed", "owner", owner, "error", err)
		return false
	}
	return freed
}

// parkedSlotStill reports whether owner still holds the TAP slot the sweep
// listed for it. A slot that moved, or an owner that holds another TAP by
// now, is left alone: its TAP device, its address and its rules are
// another owner's.
func (d *Driver) parkedSlotStill(ctx context.Context, owner string, s *TapSlot) bool {
	cur, err := d.pool.Get(ctx, owner)
	if err != nil {
		d.logger.Warn("firecracker nitro parked pool: leftover TAP slot not read again; left as it is", "owner", owner, "tap", s.TapName, "error", err)
		return false
	}
	if cur == nil || cur.TapName != s.TapName {
		d.logger.Info("firecracker nitro parked pool: a leftover TAP slot changed hands after the sweep listed it; left to its new owner", "owner", owner, "tap", s.TapName)
		return false
	}
	return true
}

// clearParkedAddress clears a parked slot's address before the slot is
// freed. With no guest firewall on this start it cannot (clearGuestRules
// would do nothing and report success): a park block an earlier start put
// may still be in the kernel, and a slot freed with it would give the next
// create an address with no network.
func (d *Driver) clearParkedAddress(guestIP string, allow, deny []string) error {
	if d.netRules == nil {
		return errNoGuestFirewall
	}
	return d.clearGuestRules(guestIP, allow, deny)
}

// noteParkedAlive records a parked VM an earlier sandboxd left that
// AdoptRunningVMs could not kill, with a way to try again: the sweep then
// keeps its slot and run dir, and the refill retries the kill. Boot only,
// before the sweep and the pool, so it needs no lock.
func (d *Driver) noteParkedAlive(id string, kill func() error) {
	if d.parkedAlive == nil {
		d.parkedAlive = map[string]func() error{}
	}
	d.parkedAlive[id] = kill
}

func runDirInUse(dir string, live []string) bool {
	for _, r := range live {
		if r == dir || strings.HasPrefix(r, dir+string(filepath.Separator)) {
			return true
		}
	}
	return false
}
