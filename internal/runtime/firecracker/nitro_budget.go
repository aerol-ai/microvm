package firecracker

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Admission on the Nitro backend (plans/security-gaps-m1-m4.md §4.3). A
// Nitro VM's vCPUs and memory come from the Nitro System, not from what the
// node's admitter counts, and it has limits of its own (Firecracker's Nitro
// Sandboxes guide and the AWS user guide):
//
//   - all sandboxes together get at most 5 vCPUs per host vCPU (CPU
//     overcommit is always on here, nitro.go putEnclave);
//   - each takes from the memory pool reserved at boot
//     (nitro_enclaves.mempool) its memory, a 2 MiB control page and, in
//     confidential mode, a 16 MiB buffer per virtual device;
//   - each holds one of the device's PCIe slots while it runs. A freshly
//     booted machine has 4 (pcie_slots); writing a higher target to
//     pcie_slots grows them in steps of 8, up to pcie_slots_total, and each
//     step takes 128 MiB of the pool until the machine reboots.
//
// nitroBudget holds each running Nitro VM's share and refuses a boot (a
// create, or the start of a stopped sandbox) that would pass a limit, as a
// capacity refusal (503, retried elsewhere by the cluster). When the next
// VM needs a slot past the current ones, it grows them one step first: the
// live run m2-nitro-adm-1126 stopped at 4 sandboxes without that. A stopped
// VM holds nothing: its enclave is gone. The share is written in the VM's
// record, so a restarted sandboxd takes it back with the VM (adoptVM).

const (
	nitroVcpusPerHostVcpu = 5
	nitroControlPageMiB   = 2
	nitroDeviceBufferMiB  = 16
	nitroBaseSlots        = 4
	nitroSlotStep         = 8
	nitroSlotStepMiB      = 128
	// nitroMinMemoryMiB is AWS's floor for a Nitro Sandbox ("Give each
	// Nitro Sandbox at least 256 MiB of memory"); memory comes in 2 MiB
	// steps. Checked here so a create learns before any work. The value
	// lives in pkg/models, so GET /v1/runtimes reports the floor this
	// check enforces.
	nitroMinMemoryMiB = models.FirecrackerNitroMinMemoryMB
)

// The refusals name the limit, not the node's numbers: a tenant learns
// which limit to wait for, not the server's size. The numbers are logged.
const (
	nitroVcpuPool  = "Nitro vCPU budget"
	nitroMemPool   = "Nitro memory pool"
	nitroSlotsPool = "Nitro PCIe slots"
)

// nitroSysfsDir is where the Nitro Enclaves driver reports its pools. A
// variable for tests.
var nitroSysfsDir = "/sys/class/misc/nitro_enclaves"

// nitroHold is one VM's share: its vCPUs, and the pool memory it takes
// (memory, control page and device buffers). parked marks a parked VM's
// share (nitro_park.go): it counts against every limit like any other, but
// placement sees it as free, since a real create here ends a parked VM to
// take it. A claim moves it to the sandbox (transfer), unparked.
type nitroHold struct {
	vcpus, memMiB int
	parked        bool
}

type nitroBudget struct {
	mu        sync.Mutex
	loaded    bool
	hostVcpus int
	// poolMiB and slotsTotal are 0 when the device does not report them:
	// that limit is then not checked (Firecracker still refuses past it,
	// nitroOutOfResources).
	poolMiB    int
	slotsTotal int
	held       map[string]nitroHold
	logger     *slog.Logger
	// The device, as seams for tests: its fixed limits; its current slots
	// (0: not reported, so never grown); growing them.
	readLimits func() (poolMiB, slotsTotal int)
	readSlots  func() int
	writeSlots func(target int) error
}

func newNitroBudget(hostVcpus int, logger *slog.Logger) *nitroBudget {
	return &nitroBudget{hostVcpus: hostVcpus, held: map[string]nitroHold{}, logger: logger,
		readLimits: readNitroDevice, readSlots: func() int { return readNitroSysfs("pcie_slots") }, writeSlots: writeNitroSlots}
}

func readNitroSysfs(name string) int {
	raw, err := os.ReadFile(filepath.Join(nitroSysfsDir, name))
	if err != nil {
		return 0
	}
	// Atoi parses to int directly and refuses a value int cannot hold.
	n, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// readNitroDevice reads mem_pool/total (bytes) and pcie_slots_total.
func readNitroDevice() (poolMiB, slotsTotal int) {
	return readNitroSysfs("mem_pool/total") >> 20, readNitroSysfs("pcie_slots_total")
}

// writeNitroSlots asks the driver for at least target slots; it rounds up
// to the next step of 8. ENOMEM: the pool cannot give the step's memory.
func writeNitroSlots(target int) error {
	// Never create it: a missing attribute is a missing driver.
	f, err := os.OpenFile(filepath.Join(nitroSysfsDir, "pcie_slots"), os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, werr := f.Write([]byte(strconv.Itoa(target)))
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return werr
}

// load reads the device's limits once, at the first boot rather than at
// driver construction, which does no I/O.
func (b *nitroBudget) loadLocked() {
	if b.loaded {
		return
	}
	b.loaded = true
	b.poolMiB, b.slotsTotal = b.readLimits()
	if b.logger != nil {
		b.logger.Info("firecracker nitro: limits", "sandbox_vcpus", b.hostVcpus*nitroVcpusPerHostVcpu,
			"memory_pool_mib", b.poolMiB, "pcie_slots_total", b.slotsTotal, "pcie_slots", b.readSlots())
	}
}

func (b *nitroBudget) usedLocked() nitroHold {
	var used nitroHold
	for _, h := range b.held {
		used.vcpus += h.vcpus
		used.memMiB += h.memMiB
	}
	return used
}

// slotStepsMiB is the pool memory that slots took to grow to slots.
func slotStepsMiB(slots int) int {
	if slots <= nitroBaseSlots {
		return 0
	}
	return (slots - nitroBaseSlots + nitroSlotStep - 1) / nitroSlotStep * nitroSlotStepMiB
}

// nitroPoolNeed is the pool memory a VM of memMiB with devices virtual
// devices takes: its memory, the control page and, in confidential mode,
// a buffer per device.
func nitroPoolNeed(memMiB, devices int, confidential bool) int {
	need := memMiB + nitroControlPageMiB
	if confidential {
		need += devices * nitroDeviceBufferMiB
	}
	return need
}

// reserve holds a share for id, growing the PCIe slots a step when the VM
// needs one past them, or refuses with the limit it would pass. took says
// whether this call took the share: a second reserve for the same id takes
// nothing, and its caller must not release the share it did not take.
func (b *nitroBudget) reserve(id string, vcpus, needMiB int) (took bool, err error) {
	return b.take(id, nitroHold{vcpus: vcpus, memMiB: needMiB})
}

// reserveParked is reserve for a parked VM (nitro_park.go): the same limits,
// with the share marked parked.
func (b *nitroBudget) reserveParked(id string, vcpus, needMiB int) (took bool, err error) {
	return b.take(id, nitroHold{vcpus: vcpus, memMiB: needMiB, parked: true})
}

func (b *nitroBudget) take(id string, h nitroHold) (took bool, err error) {
	vcpus, needMiB := h.vcpus, h.memMiB
	if b == nil {
		return false, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.loadLocked()
	if _, ok := b.held[id]; ok {
		return false, nil
	}
	used := b.usedLocked()
	running := len(b.held)
	slots := b.readSlots()
	grow := slots > 0 && running+1 > slots
	stepsMiB := slotStepsMiB(slots)
	if grow {
		stepsMiB = slotStepsMiB(running + 1)
	}
	pool := ""
	switch {
	case used.vcpus+vcpus > b.hostVcpus*nitroVcpusPerHostVcpu:
		pool = nitroVcpuPool
	case b.slotsTotal > 0 && running+1 > b.slotsTotal:
		pool = nitroSlotsPool
	case b.poolMiB > 0 && used.memMiB+needMiB+stepsMiB > b.poolMiB:
		pool = nitroMemPool
	}
	if pool == "" && grow {
		if err := b.writeSlots(running + 1); err != nil {
			pool = nitroSlotsPool
			if errors.Is(err, syscall.ENOMEM) {
				pool = nitroMemPool
			}
			if b.logger != nil {
				b.logger.Warn("firecracker nitro: growing the PCIe slots failed", "sandbox_id", id, "pcie_slots", slots, "target", running+1, "error", err)
			}
		}
	}
	if pool != "" {
		if b.logger != nil {
			b.logger.Info("firecracker nitro: boot refused", "sandbox_id", id, "limit", pool,
				"ask_vcpus", vcpus, "ask_pool_mib", needMiB, "used_vcpus", used.vcpus, "used_pool_mib", used.memMiB,
				"slot_steps_mib", stepsMiB, "running", running, "pcie_slots", slots, "pcie_slots_total", b.slotsTotal,
				"sandbox_vcpus", b.hostVcpus*nitroVcpusPerHostVcpu, "memory_pool_mib", b.poolMiB)
		}
		return false, capacity.NewSlotPoolExhausted(pool)
	}
	b.held[id] = h
	return true, nil
}

// fitsPastParked reports whether a share of vcpus and needMiB would fit
// with every parked VM's share given back: whether ending parked VMs can
// make room for it at all. It counts the PCIe slot steps the running VMs
// would need, not the steps already taken (slots do not shrink until a
// reboot), so in that one corner it can say yes where ending VMs will not
// help; the create is then refused as without the pool.
func (b *nitroBudget) fitsPastParked(vcpus, needMiB int) bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.loadLocked()
	var used nitroHold
	running := 0
	for _, h := range b.held {
		if !h.parked {
			used.vcpus += h.vcpus
			used.memMiB += h.memMiB
			running++
		}
	}
	switch {
	case used.vcpus+vcpus > b.hostVcpus*nitroVcpusPerHostVcpu:
		return false
	case b.slotsTotal > 0 && running+1 > b.slotsTotal:
		return false
	case b.poolMiB > 0 && used.memMiB+needMiB+slotStepsMiB(running+1) > b.poolMiB:
		return false
	}
	return true
}

// transfer moves a parked VM's share to the sandbox that claimed it, in one
// step under the lock, so the share is never counted twice or not at all,
// and unmarks it. It refuses when from holds nothing, or when to holds a
// share already (a second create of the same sandbox): that share is not
// this VM's to replace.
func (b *nitroBudget) transfer(from, to string) error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	h, ok := b.held[from]
	if !ok {
		return fmt.Errorf("nitro budget: %s holds no share to hand over", from)
	}
	if _, taken := b.held[to]; taken {
		return fmt.Errorf("nitro budget: %s holds a share already", to)
	}
	delete(b.held, from)
	h.parked = false
	b.held[to] = h
	return nil
}

// adopt takes back the share of a VM that already runs (a restarted
// sandboxd): it is counted whatever the limits say, since it is there.
func (b *nitroBudget) adopt(id string, h nitroHold) {
	if b == nil || h.vcpus < 1 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.held[id] = h
}

func (b *nitroBudget) release(id string) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.held, id)
}

func (b *nitroBudget) holding(id string) (nitroHold, bool) {
	if b == nil {
		return nitroHold{}, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	h, ok := b.held[id]
	return h, ok
}

// nitroHostPool names a refusal by the Nitro System itself.
const nitroHostPool = "Nitro resources"

// nitroResourceRefusals are Firecracker's words when the Nitro System
// refuses a VM for want of resources (its Nitro Sandboxes guide): no slot
// left ("No space left on device"), the machine's slot limit (errno 553),
// and no slot on the NUMA node the VM asked for (errno 554). The budget
// counts slots for the whole machine, not per NUMA node, so the last can
// come while it has room.
var nitroResourceRefusals = []string{"No space left", "errno=553", "errno=554", "NE_ERR_NO_MEM_SLOTS_ON_NODE"}

// nitroOutOfResources turns the Nitro System refusing a VM at InstanceStart
// for want of resources into a capacity refusal (503, retried elsewhere),
// or returns nil for any other error. The live run m2-nitro-adm-1126 met
// the first of them before the budget grew the PCIe slots. Firecracker's
// words go to the log; the caller gets the limit's name, as for the
// budget's own refusals.
func (d *Driver) nitroOutOfResources(sandboxID string, err error) error {
	if !d.nitro() || err == nil {
		return nil
	}
	msg, refused := err.Error(), false
	for _, w := range nitroResourceRefusals {
		refused = refused || strings.Contains(msg, w)
	}
	if !refused {
		return nil
	}
	if d.logger != nil {
		d.logger.Info("firecracker nitro: the Nitro System refused the VM for want of resources", "sandbox_id", sandboxID, "error", err)
	}
	return capacity.NewSlotPoolExhausted(nitroHostPool)
}

// slotPool is the vCPU budget as a slot pool for placement: one slot per
// sandbox vCPU, so a node with none left gets no Nitro creates. A node
// with one left may still refuse a two-vCPU create; the cluster then tries
// another, as for any capacity refusal. Parked VMs' vCPUs count as free: a
// real create here ends a parked VM to take them (nitro_park.go).
func (b *nitroBudget) slotPool() capacity.SlotPool {
	b.mu.Lock()
	defer b.mu.Unlock()
	total := b.hostVcpus * nitroVcpusPerHostVcpu
	used := 0
	for _, h := range b.held {
		if !h.parked {
			used += h.vcpus
		}
	}
	return capacity.SlotPool{
		Name:     capacity.SlotPoolNitroVcpus,
		Runtimes: []string{models.RuntimeFirecrackerNitro},
		Total:    total,
		Free:     max(total-used, 0),
	}
}

// memoryFree is the pool memory no running VM holds, for the capacity
// report (capacity.Snapshot.NitroMemoryFreeMB): the pool, less the running
// VMs' shares and the memory the PCIe slots took to grow. Parked VMs count
// as free, as in slotPool. false when the device reports no pool (the
// limit is then not checked here either). It loads the device's limits if
// no VM has yet: one sysfs read, once.
func (b *nitroBudget) memoryFree() (int, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.loadLocked()
	if b.poolMiB <= 0 {
		return 0, false
	}
	used := 0
	for _, h := range b.held {
		if !h.parked {
			used += h.memMiB
		}
	}
	return max(b.poolMiB-used-slotStepsMiB(b.readSlots()), 0), true
}

// NitroMemoryFree is the driver's free Nitro pool memory, in MiB, for the
// service's capacity report; false on a KVM node or when the device
// reports no pool.
func (d *Driver) NitroMemoryFree() (int, bool) {
	if !d.nitro() || d.budget == nil {
		return 0, false
	}
	return d.budget.memoryFree()
}

// nitroNeed is the pool memory one of this node's VMs takes: the root
// disk, the network and vsock, and an overlay disk when it has one.
func (d *Driver) nitroNeed(memMiB int, overlay bool) int {
	devices := 3
	if overlay {
		devices++
	}
	return nitroPoolNeed(memMiB, devices, d.cfg.NitroMode == config.FirecrackerNitroModeConfidential)
}

// NitroSlotPool is the driver's Nitro vCPU budget for the service's slot
// pools (internal/service slot_pools.go); false on a KVM node.
func (d *Driver) NitroSlotPool() (capacity.SlotPool, bool) {
	if !d.nitro() || d.budget == nil {
		return capacity.SlotPool{}, false
	}
	return d.budget.slotPool(), true
}

// checkNitroShape refuses, before any work, a memory size a Nitro Sandbox
// cannot have.
func checkNitroShape(memMiB int) error {
	if memMiB < nitroMinMemoryMiB || memMiB%2 != 0 {
		return fmt.Errorf("runtime %q needs memory_mb to be an even number, at least %d; got %d",
			models.RuntimeFirecrackerNitro, nitroMinMemoryMiB, memMiB)
	}
	return nil
}
