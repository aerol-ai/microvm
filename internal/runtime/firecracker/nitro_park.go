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
	"strings"
	"sync"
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
//     holds them at that step. The create then boots cold.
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
//     the sandbox's and before its env and its identity: nothing of the
//     sandbox's reaches the VM, and no program of its runs there, before
//     the rules do, as on the cold path, which puts them on before the
//     boot. A failed install ends the VM (and clears what went on) and
//     the create boots cold. Block-all and hostname policies (the driver
//     gets those as block-all, which the egress gateway attach lifts)
//     boot cold, as the KVM warm pool does.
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
	// egress is set by a claim as it starts to put a create's egress
	// policy on the guest IP; endParkedVM then clears it.
	egress *parkedEgress
}

// parkedEgress is what a claim put on a guest IP, for endParkedVM to clear
// with the VM down and before the slot goes back, as a failed cold create
// clears its own: the next sandbox on the slot starts clean.
type parkedEgress struct {
	guestIP     string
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
}

// nitroParkedTapReleaser is the TAP pool's boot-time sweep by owner prefix
// (tap.Pool ReleaseOwnerPrefix through the daemon's adapter). Optional: a
// pool without it leaves the slots to the operator.
type nitroParkedTapReleaser interface {
	ReleaseOwnerPrefix(ctx context.Context, prefix string) ([]*TapSlot, error)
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

// refill replaces parked VMs that died, then boots one VM at a time until
// every shape has its count, or a boot fails, or the node is full.
func (p *nitroParkPool) refill(ctx context.Context) {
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
	if err != nil && !full && !b.evicted && !p.closed {
		p.fails[b.target.key]++
		p.retryAt[b.target.key] = p.now().Add(min(p.interval<<min(p.fails[b.target.key], 10), nitroParkedMaxBackoff))
	}
	evicted, closed := b.evicted, p.closed
	p.mu.Unlock()
	if err == nil && !keep {
		p.d.endParkedVM(vm, vm.id, nitroParkedTapOwner(vm.id))
	}
	close(b.done)
	switch {
	case keep:
		metricNitroParkRefills.Add(1)
		metricNitroParked.Add(1)
		return true
	case evicted || closed:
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
// sandbox. Its disk carries the agent with no token and no env, its TAP
// slot is owned by nitro-parked:<id>, and nothing is applied to its guest
// IP: the claim puts the create's egress policy there (adoptParked). On
// any failure everything it took is given back.
func (d *Driver) bootParked(ctx context.Context, id string, t nitroParkTarget) (*parkedVM, error) {
	if _, err := d.budget.reserveParked(id, t.key.vcpus, d.nitroNeed(t.key.memMiB, false)); err != nil {
		return nil, err
	}
	owner := nitroParkedTapOwner(id)
	var (
		handle                    VMMHandle
		tapName                   string
		slotTaken, tapUp, started bool
		committed                 bool
	)
	// One unwind, in the order Destroy uses: the VM down, then its TAP
	// device (busy while the VM runs), its slot, its run dir and its share.
	defer func() {
		if committed {
			return
		}
		if started {
			_ = handle.Shutdown(context.Background(), nitroParkedShutdown)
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
// device, the egress rules a claim put on its guest IP, then its slot.
// Best effort: every step runs, and each failure is logged.
func (d *Driver) endParkedVM(vm *parkedVM, budgetOwner, tapOwner string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*nitroParkedShutdown)
	defer cancel()
	if err := vm.handle.Shutdown(ctx, nitroParkedShutdown); err != nil {
		if kErr := vm.handle.Kill(); kErr != nil {
			d.logger.Warn("firecracker nitro parked pool: VM not stopped", "vm", vm.id, "error", err, "kill_error", kErr)
		}
	}
	removeVMMGroup(vm.id)
	if err := d.tapHost.Remove(ctx, vm.slot.TapName); err != nil {
		d.logger.Warn("firecracker nitro parked pool: tap remove failed", "vm", vm.id, "tap", vm.slot.TapName, "error", err)
	}
	if e := vm.egress; e != nil {
		if err := d.clearGuestRules(e.guestIP, e.allow, e.deny); err != nil {
			d.logger.Warn("firecracker nitro parked pool: egress rules not cleared", "vm", vm.id, "guest_ip", e.guestIP, "error", err)
		}
	}
	if err := d.pool.Release(ctx, tapOwner); err != nil {
		d.logger.Warn("firecracker nitro parked pool: tap release failed", "vm", vm.id, "owner", tapOwner, "error", err)
	}
	d.budget.release(budgetOwner)
	if err := vm.handle.Cleanup(); err != nil {
		d.logger.Warn("firecracker nitro parked pool: run dir not removed", "vm", vm.id, "error", err)
	}
}

// claimParked serves a create from a parked VM of the request's image and
// shape. On a miss, or a claim that failed (its VM is ended), it returns
// false and the create boots cold.
func (d *Driver) claimParked(ctx context.Context, req models.CreateSandboxRequest, sandboxID, token string) (*models.SandboxRuntimeState, bool) {
	p := d.parked
	if p == nil {
		return nil, false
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
		return nil, false
	}
	start := time.Now()
	vm := p.take(key)
	if vm == nil {
		metricNitroParkMisses.Add(1)
		d.logger.Info("firecracker create: parked pool miss: none ready",
			"sandbox_id", sandboxID, "image", key.image, "vcpus", key.vcpus, "memory_mib", key.memMiB, "disk_gb", key.diskGB)
		return nil, false
	}
	metricNitroParked.Add(-1)
	p.kickRefill()
	state, err := d.adoptParked(ctx, vm, req, sandboxID, token)
	if err != nil {
		metricNitroParkClaimFails.Add(1)
		d.logger.Warn("firecracker create: parked VM claim failed; its VM is ended and the create boots cold",
			"sandbox_id", sandboxID, "vm", vm.id, "error", err)
		return nil, false
	}
	metricNitroParkHits.Add(1)
	createtiming.From(ctx).RecordStageDesc("fc_parked", time.Since(start), "hit")
	scaleobs.MarkWarmStart(ctx)
	return state, true
}

// adoptParked hands a parked VM to sandboxID: a ping (a VM that died is
// found here, before any other step), its budget share and TAP slot moved
// to the sandbox, the create's egress policy on its guest IP, the clock and
// address re-sent (post_resume), the env, and last the identity, so the
// agent serves only once everything is in place. Then the VM is registered
// as the sandbox's, like any create's. On a failure the VM is ended, and
// what it holds is given back under whichever owner holds it by then.
func (d *Driver) adoptParked(ctx context.Context, vm *parkedVM, req models.CreateSandboxRequest, sandboxID, token string) (*models.SandboxRuntimeState, error) {
	budgetOwner, tapOwner := vm.id, nitroParkedTapOwner(vm.id)
	committed := false
	defer func() {
		if !committed {
			d.endParkedVM(vm, budgetOwner, tapOwner)
		}
	}()
	vsockPath := filepath.Join(vm.handle.RunDir(), hostVsockUDSName)
	pingCtx, cancel := context.WithTimeout(ctx, nitroParkedClaimPing)
	err := d.vsockHandshake(pingCtx, vsockPath, vm.slot.VsockCID)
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
	// The create's egress policy goes on the guest IP before anything of
	// the sandbox's reaches the VM: its env, its identity, and so any
	// program of its (the agent serves nothing until adopted). The parked
	// VM has run only its agent. So the sandbox never runs without its
	// rules, as on the cold path, which puts them on before the boot. It is
	// marked first, so a partial install is cleared too (endParkedVM).
	if req.NetworkBlockAll || len(req.NetworkAllowOut) > 0 || len(req.NetworkDenyOut) > 0 {
		egressStart := time.Now()
		vm.egress = &parkedEgress{guestIP: slot.GuestIP, allow: req.NetworkAllowOut, deny: req.NetworkDenyOut}
		if err := d.applyCreateEgress(slot.GuestIP, req); err != nil {
			return nil, fmt.Errorf("parked VM %s: egress policy: %w", vm.id, err)
		}
		createtiming.From(ctx).RecordStage("fc_egress", time.Since(egressStart))
	}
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
	d.register(sandboxID, vm.client, vm.handle, slot.VsockCID, true, d.hostNestedVirt())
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
// devices, and their run dirs. Their VMs are gone by then (AdoptRunningVMs
// kills them). Run it at boot after AdoptRunningVMs and before the pool or
// any create starts; with nothing parked before, it changes nothing. A run
// dir a registered VM uses (a claimed VM keeps its parked run dir) stays.
// It reports how many parked VMs were left behind.
func (d *Driver) SweepNitroParked(ctx context.Context) int {
	freed := 0
	if r, ok := d.pool.(nitroParkedTapReleaser); ok {
		slots, err := r.ReleaseOwnerPrefix(ctx, nitroParkedTapPrefix)
		if err != nil {
			d.logger.Warn("firecracker nitro parked pool: leftover TAP slots not freed", "error", err)
		}
		for _, s := range slots {
			if s == nil || d.tapHost == nil {
				continue
			}
			if err := d.tapHost.Remove(ctx, s.TapName); err != nil {
				d.logger.Warn("firecracker nitro parked pool: leftover TAP device not removed", "tap", s.TapName, "error", err)
			}
		}
		freed = len(slots)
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
			if !isNitroParkedID(filepath.Base(dir)) || runDirInUse(dir, live) {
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

func runDirInUse(dir string, live []string) bool {
	for _, r := range live {
		if r == dir || strings.HasPrefix(r, dir+string(filepath.Separator)) {
			return true
		}
	}
	return false
}
