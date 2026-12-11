package firecracker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/createtiming"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/hostproc"
)

// A running VM outlives the sandboxd that started it, as a Docker container
// outlives dockerd. Three parts make that work:
//
//   - vmm.Start moves each VM into a cgroup of its own (vmmCgroupName), out
//     of sandboxd's unit, so a restart or upgrade does not kill it.
//   - register writes a record of each running VM under the run dir: its
//     process (pid, start time, boot), API socket and vsock CID.
//   - At boot, AdoptRunningVMs reads the records back, takes over the VMs
//     whose sandboxes should still run, and kills every other process in
//     the VMs' cgroup: nothing would ever manage it.
//
// The run dir is on tmpfs (/run), so a reboot, which ends every VM, also
// ends every record.

const (
	// vmmCgroupName is the cgroup, under the cgroup v2 root or the
	// configured parent (Config.VMMCgroupParent), every VM runs in.
	vmmCgroupName = "aerolvm-vmm"
	// vmmRecordDirName holds one record per running VM, under the run dir.
	vmmRecordDirName = "vmms"
)

// vmmCgroupParent is Config.VMMCgroupParent of the driver this process
// runs. There is one driver per sandboxd, and the host seams below read it
// without a driver at hand, so New sets it once.
var vmmCgroupParent atomic.Pointer[string]

func currentVMMCgroupParent() string {
	if p := vmmCgroupParent.Load(); p != nil {
		return *p
	}
	return ""
}

var (
	// errProcessGone: the process exited, or its pid now names another.
	errProcessGone = errors.New("process is gone")
	// errVMMAdoptionUnsupported: this host cannot hand a VM to the next
	// sandboxd (not Linux).
	errVMMAdoptionUnsupported = errors.New("VMs do not outlive sandboxd on this host")
)

// liveProcess is a running process held so that a signal reaches it and no
// other process that later reuses its pid.
type liveProcess interface {
	Signal(sig syscall.Signal) error
	// Done is closed once the process has exited.
	Done() <-chan struct{}
	Close() error
}

// Host seams, replaced in tests.
var (
	moveVMMToCgroup = moveToVMMCgroup
	listVMMCgroup   = vmmCgroupPIDs
	processStart    = procStartTicks
	hostBootID      = currentBootID
	openProcess     = openLiveProcess
	killStrayVMM    = killCgroupStray
	processCmdline  = procCmdline
	sweepVMMGroups  = removeEmptyVMMGroups
	vmmGroupOfPID   = vmmProcessGroup
	dropVMMGroup    = removeVMMGroup
)

// vmmRecord is what a running VM leaves for the next sandboxd.
type vmmRecord struct {
	SandboxID string `json:"sandbox_id"`
	PID       int    `json:"pid"`
	// StartTicks and BootID tell this process from a later one with the
	// same pid.
	StartTicks uint64 `json:"start_ticks"`
	BootID     string `json:"boot_id"`
	APISocket  string `json:"api_socket"`
	RunDir     string `json:"run_dir"`
	VsockCID   uint32 `json:"vsock_cid"`
	// OwnsRunDir: Destroy removes the run dir. A VM taken from the warm
	// pool leaves its run dir to the pool, as warmDestroyHandle does.
	OwnsRunDir bool `json:"owns_run_dir"`
	// NestedVirt is the VM's nested-virtualization record (nested_virt.go),
	// which its stop snapshot saves. Empty in a record from a release before
	// it: unknown.
	NestedVirt firecracker.NestedVirt `json:"nested_virt,omitempty"`
	// SnapshotFormat is the format the VM's Firecracker writes, and
	// DiskLayout how its disks were attached (vm_facts.go): its stop
	// snapshot saves both. A VM adopted after an upgrade is still the old
	// process, so its record still names the format it writes. Absent in a
	// record from a release before them: unknown, and the VM's stop then
	// saves none.
	SnapshotFormat firecracker.SnapshotFormat `json:"snapshot_format,omitempty"`
	*DiskLayout
	// NitroVcpus and NitroMemMiB are a Nitro VM's share of the node's Nitro
	// budget (nitro_budget.go), taken back on adoption. Zero on KVM, and
	// zero once the VM ended (NitroEnded): its enclave gave the share back.
	NitroVcpus  int `json:"nitro_vcpus,omitempty"`
	NitroMemMiB int `json:"nitro_mem_mib,omitempty"`
	// NitroEnded is set once a Nitro Stop has ended the VM but not yet
	// kept its disks (nitro.go stopNitro): the VM's shape, which the kept
	// manifest needs. A restarted sandboxd registers such a VM as ended
	// (adoptEndedNitroVM) so the disks in its run folder are not lost.
	NitroEnded *firecracker.MachineConfig `json:"nitro_ended,omitempty"`
	// GuestMeasure is what a confidential Nitro VM measured into PCR16-18
	// (nitro_guest.go), taken back on adoption, so its stop's manifest
	// still has it after a sandboxd restart.
	GuestMeasure *guestMeasure `json:"guest_measure,omitempty"`
}

// facts is what the recorded VM was made with.
func (rec vmmRecord) facts() vmFacts {
	return vmFacts{NestedVirt: rec.NestedVirt, SnapshotFormat: rec.SnapshotFormat, DiskLayout: rec.DiskLayout}
}

func (d *Driver) vmmRecordDir() string {
	if d.cfg.RunDir == "" {
		return ""
	}
	return filepath.Join(d.cfg.RunDir, vmmRecordDirName)
}

// register makes a running VM the driver's: the maps every lifecycle call
// reads, the RSS sampler, and the record a restarted sandboxd adopts it
// from. The maps come first, so a sampler tick never sees a pid the rest of
// the driver does not know.
func (d *Driver) register(sandboxID string, client VMMClient, handle VMMHandle, guestCID uint32, ownsRunDir bool, facts vmFacts) {
	d.registerTimed(context.Background(), nil, sandboxID, client, handle, guestCID, ownsRunDir, facts)
}

// registerTimed is register with each of its parts a stage of ctx's create
// timing: fc_register_rss (the maps and the RSS sampler), fc_register_cgroup
// (placeVMM) and fc_register_record (the record). The warm claim calls it:
// in a Kubernetes worker pod its fc_register took 30-55 ms and no part said
// which (M2 (a), run m2a-pod-1202c). No recorder on ctx: no time is read.
// placed is the claim's early move (startPlaceVMM), joined already: when it
// put the VM in its group, register leaves the cgroup alone.
func (d *Driver) registerTimed(ctx context.Context, placed *vmmPlacement, sandboxID string, client VMMClient, handle VMMHandle, guestCID uint32, ownsRunDir bool, facts vmFacts) {
	clock := createtiming.StartClock(ctx)
	d.mu.Lock()
	d.clients[sandboxID] = client
	d.vmms[sandboxID] = handle
	d.guestCID[sandboxID] = guestCID
	d.facts[sandboxID] = facts
	d.mu.Unlock()
	d.rssRegister(sandboxID, handle.Pid())
	clock.Mark("fc_register_rss")
	if !placed.moved() {
		d.placeVMM(sandboxID, handle.Pid())
	}
	clock.Mark("fc_register_cgroup")
	if err := d.writeVMMRecord(sandboxID, handle, guestCID, ownsRunDir, facts); err != nil {
		d.logger.Warn("firecracker: running VM not recorded; a sandboxd restart will stop it",
			"sandbox_id", sandboxID, "error", err)
	}
	clock.Mark("fc_register_record")
}

// unregister forgets a VM: the maps, the sampler and its record. The
// record goes before the VM does, so a sandboxd that dies in between finds
// an unrecorded VM at boot and kills it rather than adopting one that is
// being stopped or destroyed.
// placeVMM puts a sandbox's VM in a group of its own (moveToVMMCgroup): a
// warm VM taken for a sandbox, or one adopted from a release that started
// VMs in the shared group. A VM already there moves nowhere. Without one,
// the ownership lease cannot freeze it: logged, and Freeze answers
// ErrCannotFreeze for it.
func (d *Driver) placeVMM(sandboxID string, pid int) {
	if pid <= 0 || d.split != nil {
		// In split mode the root helper starts each VM in its own group.
		return
	}
	if err := moveVMMToCgroup(pid, sandboxID); err != nil && !errors.Is(err, errVMMAdoptionUnsupported) {
		d.logger.Warn("firecracker: VM not in a group of its own; the ownership lease cannot freeze it",
			"sandbox_id", sandboxID, "error", err)
	}
}

// vmmPlacement is placeVMM's move run beside the rest of a warm claim
// (startPlaceVMM). Its fields are set before done closes.
type vmmPlacement struct {
	done chan struct{}
	took time.Duration
	err  error
}

// startPlaceVMM starts the move of a claimed warm VM from its slot's group
// into the sandbox's own while the claim goes on. One move waits out an RCU
// grace period in the kernel (moveToVMMCgroup), and the claim's resume,
// vsock handshake, post_resume, env and adopt run in that time instead of
// after it. The claim joins it (join) before register and before it
// returns, so the VM is in aerolvm-vmm/<sandbox> when the create returns,
// as before: the lease fence can freeze it from then on. nil when placeVMM
// would not move (no pid; split mode, where the root helper places VMs).
func (d *Driver) startPlaceVMM(sandboxID string, pid int) *vmmPlacement {
	if pid <= 0 || d.split != nil {
		return nil
	}
	p := &vmmPlacement{done: make(chan struct{})}
	go func() {
		defer close(p.done)
		start := time.Now()
		p.err = moveVMMToCgroup(pid, sandboxID)
		p.took = time.Since(start)
	}()
	return p
}

// wait returns once the move ended. Nil-safe.
func (p *vmmPlacement) wait() {
	if p != nil {
		<-p.done
	}
}

// moved reports, once the move ended, whether it put the VM in its group.
// Nil-safe: no move, false.
func (p *vmmPlacement) moved() bool {
	if p == nil {
		return false
	}
	<-p.done
	return p.err == nil
}

// join waits for the move and records the wait as fc_warm_cgroup, with the
// move's own time in its desc ("move_31.2ms"; "failed" when it failed): the
// wait is what the claim paid, the move what it hid. A failed move is
// logged; register's placeVMM then tries again, as it did before the move
// ran early. Nil-safe.
func (p *vmmPlacement) join(ctx context.Context, d *Driver, sandboxID string) {
	if p == nil {
		return
	}
	start := time.Now()
	p.wait()
	desc := "move_" + strconv.FormatFloat(float64(p.took.Microseconds())/1000, 'f', 1, 64) + "ms"
	if p.err != nil && !errors.Is(p.err, errVMMAdoptionUnsupported) {
		desc = "failed"
		if d.logger != nil {
			d.logger.Info("firecracker create: early move of the warm VM to its own group failed; register tries again",
				"sandbox_id", sandboxID, "error", p.err)
		}
	}
	createtiming.From(ctx).RecordStageDesc("fc_warm_cgroup", time.Since(start), desc)
}

// FenceReady (sbruntime.FenceChecker) reports whether sandboxID's running
// VM sits in its own group, aerolvm-vmm/<sandbox>: the one Freeze freezes
// and the runtime supervisor freezes with sandboxd down (FenceGroup).
// placeVMM only warns when the move fails, because a VM outside its group
// still runs and serves; whether that is acceptable depends on the
// sandbox's failover policy, which the driver does not know. The service
// asks here before it lets a failover.policy=recreate VM run on a node that
// writes the ownership lease file (review V4). It reads the VM's own
// /proc/<pid>/cgroup, so it reports where the VM is, not where config says
// it should be. nil when no VM of that ID is running: nothing to fence.
func (d *Driver) FenceReady(sandboxID string) error {
	d.mu.Lock()
	h, ok := d.vmms[sandboxID]
	d.mu.Unlock()
	if !ok || h == nil || h.Pid() <= 0 {
		return nil
	}
	if d.split != nil {
		// In split mode the VM runs under the root helper, and sandboxd
		// cannot freeze it (Freeze): the lease could not hold it while the
		// cluster recreated it elsewhere, so a recreate-policy VM is not
		// let run here.
		return fmt.Errorf("firecracker VM %s runs under the root helper, which sandboxd's ownership lease cannot freeze: %w",
			sandboxID, sbruntime.ErrCannotFreeze)
	}
	child, in, err := vmmGroupOfPID(h.Pid())
	if err != nil {
		return fmt.Errorf("firecracker VM %s: cannot tell which cgroup it runs in: %w", sandboxID, err)
	}
	if !in || child != sandboxID {
		where := "outside the VMs' cgroup"
		switch {
		case in && child == "":
			where = "in the VMs' shared cgroup"
		case in:
			where = "in group " + child
		}
		return fmt.Errorf("firecracker VM %s runs %s, not in its own group %s, so it cannot be frozen alone", sandboxID, where, d.FenceGroup(sandboxID))
	}
	return nil
}

// Freeze stops a sandbox's VM where it stands: its own cgroup frozen. The
// cluster ownership fence calls it when sandboxd's lease runs out
// (internal/service/ownership_lease.go); the runtime supervisor freezes the
// same group with sandboxd down (FenceGroup). A VM with no group of its own
// answers sbruntime.ErrCannotFreeze.
func (d *Driver) Freeze(_ context.Context, sandboxID string) error {
	if d.nitro() {
		// The Nitro System runs a Nitro VM's vCPUs; freezing the
		// Firecracker process's group would not stop the guest.
		return fmt.Errorf("firecracker VM %s runs on the Nitro backend: %w", sandboxID, sbruntime.ErrCannotFreeze)
	}
	if d.split != nil {
		// The VM's group is root's: the lease stops the VM instead.
		return fmt.Errorf("firecracker VM %s runs under the root helper: %w", sandboxID, sbruntime.ErrCannotFreeze)
	}
	return setVMMGroupFrozen(sandboxID, true)
}

// Thaw lets a frozen VM run on, and finishes its adoption if it was
// adopted frozen.
func (d *Driver) Thaw(_ context.Context, sandboxID string) error {
	if d.split != nil {
		return nil // never frozen (Freeze)
	}
	if err := setVMMGroupFrozen(sandboxID, false); err != nil {
		return err
	}
	d.finishFrozenAdoption(sandboxID)
	return nil
}

// FenceGroup is the group the runtime supervisor freezes for a sandbox's
// VM, under the sandboxes' cgroup parent: aerolvm-vmm/<sandbox>
// (ownerlease.HostGroups). It is under that parent when the VMs' cgroup
// parent is the containerd one, the default (config
// SB_HOST_PROCESS_CGROUP_PARENT); the service checks that before it relies
// on it.
func (d *Driver) FenceGroup(sandboxID string) string {
	return vmmCgroupName + "/" + sandboxID
}

var (
	_ sbruntime.Freezer      = (*Driver)(nil)
	_ sbruntime.FenceGrouper = (*Driver)(nil)
	_ sbruntime.FenceChecker = (*Driver)(nil)
)

func (d *Driver) unregister(sandboxID string) (VMMHandle, bool) {
	d.mu.Lock()
	handle, ok := d.vmms[sandboxID]
	delete(d.clients, sandboxID)
	delete(d.vmms, sandboxID)
	delete(d.guestCID, sandboxID)
	delete(d.facts, sandboxID)
	delete(d.frozenAdopted, sandboxID)
	delete(d.nitroEnded, sandboxID)
	delete(d.guestMeasures, sandboxID)
	d.mu.Unlock()
	d.rssUnregister(sandboxID)
	d.removeVMMRecord(sandboxID)
	return handle, ok
}

func (d *Driver) writeVMMRecord(sandboxID string, handle VMMHandle, guestCID uint32, ownsRunDir bool, facts vmFacts) error {
	dir := d.vmmRecordDir()
	pid := handle.Pid()
	if dir == "" || pid <= 0 {
		return nil
	}
	ticks, err := processStart(pid)
	if errors.Is(err, errVMMAdoptionUnsupported) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read start time of pid %d: %w", pid, err)
	}
	boot, err := hostBootID()
	if err != nil {
		return fmt.Errorf("read boot id: %w", err)
	}
	hold, _ := d.budget.holding(sandboxID)
	rec := vmmRecord{
		SandboxID: sandboxID, PID: pid, StartTicks: ticks, BootID: boot,
		APISocket: handle.APISocket(), RunDir: handle.RunDir(), VsockCID: guestCID,
		OwnsRunDir: ownsRunDir, NestedVirt: facts.NestedVirt,
		SnapshotFormat: facts.SnapshotFormat, DiskLayout: facts.DiskLayout,
		NitroVcpus: hold.vcpus, NitroMemMiB: hold.memMiB,
	}
	if m, ok := d.guestMeasureOf(sandboxID); ok {
		rec.GuestMeasure = &m
	}
	return writeRecordFile(dir, rec)
}

// adoptGuestMeasure takes back a recorded VM's measure (guestMeasures).
func (d *Driver) adoptGuestMeasure(rec vmmRecord) {
	if rec.GuestMeasure != nil {
		d.setGuestMeasure(rec.SandboxID, *rec.GuestMeasure)
	}
}

// writeRecordFile writes rec under dir, whole or not at all.
func writeRecordFile(dir string, rec vmmRecord) error {
	if dir == "" {
		return nil
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".record-*")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(raw)
	cerr := tmp.Close()
	if werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(tmp.Name(), filepath.Join(dir, rec.SandboxID+".json"))
	}
	if werr != nil {
		_ = os.Remove(tmp.Name())
	}
	return werr
}

func (d *Driver) removeVMMRecord(sandboxID string) {
	dir := d.vmmRecordDir()
	if dir == "" {
		return
	}
	if err := os.Remove(filepath.Join(dir, sandboxID+".json")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		d.logger.Warn("firecracker: VM record not removed", "sandbox_id", sandboxID, "error", err)
	}
}

// readVMMRecords returns the records under the record dir, dropping files
// that are not one (a write cut short leaves only a .record-* temp file).
func (d *Driver) readVMMRecords() []vmmRecord {
	dir := d.vmmRecordDir()
	if dir == "" {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			d.logger.Warn("firecracker adopt: VM records unreadable", "dir", dir, "error", err)
		}
		return nil
	}
	var records []vmmRecord
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		id, isRecord := strings.CutSuffix(entry.Name(), ".json")
		var rec vmmRecord
		raw, err := os.ReadFile(path)
		if err == nil && isRecord {
			err = json.Unmarshal(raw, &rec)
		}
		if err != nil || !isRecord || rec.SandboxID != id || validateSandboxID(id) != nil || (rec.PID <= 0 && rec.NitroEnded == nil) {
			_ = os.Remove(path)
			continue
		}
		records = append(records, rec)
	}
	return records
}

// VMMKeeper reports whether a sandbox's VM should still be running on this
// node. An error means the answer is unknown.
type VMMKeeper func(ctx context.Context, sandboxID string) (bool, error)

// AdoptRunningVMs takes over the VMs a previous sandboxd left running. A VM
// whose sandbox should still run is registered as if this sandboxd had
// started it; any other VM in the VMs' cgroup (a warm-pool VM, a Nitro
// parked VM, a template's snapshot VM, a create the restart cut short, a
// stopped sandbox's) is killed. Call it once at boot, before anything
// creates, starts or reconciles a sandbox: reconcile reaps a started
// sandbox whose VM the driver does not know.
//
// A VM is found by its record, or, without one, by its command line: a
// release before records started its VMs in sandboxd's cgroup, and the
// installer moves them out before it restarts sandboxd onto this one.
func (d *Driver) AdoptRunningVMs(ctx context.Context, keep VMMKeeper) int {
	boot, bootErr := hostBootID()
	adopted := map[int]bool{}
	recorded := map[string]bool{}
	for _, rec := range d.readVMMRecords() {
		recorded[rec.SandboxID] = true
		if rec.NitroEnded != nil {
			// No process to tell apart from a later one: its disks are
			// what matter, and they are files.
			d.adoptEndedNitroVM(rec)
			continue
		}
		if bootErr != nil || rec.BootID != boot {
			d.removeVMMRecord(rec.SandboxID)
			continue
		}
		if d.adoptVM(ctx, rec, keep) {
			adopted[rec.PID] = true
		}
	}
	pids, err := listVMMCgroup()
	if err != nil {
		d.logger.Warn("firecracker adopt: VM cgroup unreadable; leftover VMs may still run", "error", err)
	}
	for _, pid := range pids {
		if adopted[pid] {
			continue
		}
		// A parked VM (nitro_park.go) never has a record and is never
		// kept, whatever the store says: it is killed as a stray below,
		// and SweepNitroParked frees its TAP slot and run dir.
		rec, found := d.discoverVM(ctx, pid, boot)
		if found && !recorded[rec.SandboxID] && !isNitroParkedID(rec.SandboxID) {
			recorded[rec.SandboxID] = true
			if d.adoptVM(ctx, rec, keep) {
				adopted[pid] = true
				if err := writeRecordFile(d.vmmRecordDir(), rec); err != nil {
					d.logger.Warn("firecracker adopt: VM not recorded", "sandbox_id", rec.SandboxID, "error", err)
				}
				continue
			}
		}
		// Only a VM is a stray. The installer also puts here the reader it
		// starts for each VM an older release left writing into a pipe
		// (keep_firecracker_vms_running); it exits with its VM.
		if args, err := processCmdline(pid); err != nil || len(args) == 0 || filepath.Base(args[0]) != "firecracker" {
			continue
		}
		kill := killStrayVMM
		if d.split != nil {
			kill = func(pid int) error { return d.splitKillStray(ctx, pid) }
		}
		if err := kill(pid); err != nil {
			d.logger.Warn("firecracker adopt: leftover VM not killed", "pid", pid, "error", err)
			if found && isNitroParkedID(rec.SandboxID) {
				// SweepNitroParked keeps its TAP slot, blocked, and the
				// parked pool tries the kill again, on this very process.
				d.noteParkedAlive(rec.SandboxID, d.leftoverParkedKill(rec))
			}
			continue
		}
		d.logger.Info("firecracker adopt: killed a VM no sandbox owns", "pid", pid)
	}
	// The groups of VMs that are gone (adoptVM moved each adopted VM
	// into its own group already).
	sweepVMMGroups()
	return len(adopted)
}

// leftoverParkedKill is the parked pool's later try to end a parked VM an
// earlier sandboxd left and AdoptRunningVMs could not kill (retryHeld).
// The tries run long after the cgroup was listed, so each first finds that
// very process again by the pid and start time discoverVM read: a VM that
// exited counts as ended, and so does a pid that now names another
// process (a sandbox's VM may have taken it over), which is never
// signalled. In split mode the helper answers by the VM's jail, which is
// the parked VM's own. A kill that does not end the VM within
// nitroLeftoverKillWait is an error, and the pool tries again.
func (d *Driver) leftoverParkedKill(rec vmmRecord) func() error {
	return func() error {
		ctx, cancel := context.WithTimeout(context.Background(), nitroLeftoverKillWait)
		defer cancel()
		var proc liveProcess
		var err error
		if d.split != nil {
			proc, err = d.splitOpenProcess(ctx, d.splitRecordJail(rec), rec.PID, rec.StartTicks)
		} else {
			proc, err = openProcess(rec.PID, rec.StartTicks)
		}
		if processEnded(err) {
			return nil
		}
		if err != nil {
			return err
		}
		defer proc.Close()
		if err := proc.Signal(syscall.SIGKILL); err != nil && !processEnded(err) {
			return err
		}
		select {
		case <-proc.Done():
			return nil
		case <-ctx.Done():
			return fmt.Errorf("parked VM %s (pid %d) still runs after SIGKILL", rec.SandboxID, rec.PID)
		}
	}
}

// processEnded reports whether err says a process exited, or that its pid
// now names another one: the host's pidfd (no such process, or another
// start time) or the root helper's list (hostproc.ErrGone).
func processEnded(err error) bool {
	return errors.Is(err, errProcessGone) || errors.Is(err, hostproc.ErrGone) || errors.Is(err, syscall.ESRCH)
}

// adoptVM registers the VM rec describes if its sandbox should run, and
// kills it otherwise. It reports whether the VM was adopted.
func (d *Driver) adoptVM(ctx context.Context, rec vmmRecord, keep VMMKeeper) bool {
	var proc liveProcess
	var err error
	jail := ""
	if d.split != nil {
		// The helper knows the VM by its jail: the sandbox's for a cold
		// boot, the warm slot's for one claimed from the pool (M1 PR 18).
		jail = d.splitRecordJail(rec)
		proc, err = d.splitOpenProcess(ctx, jail, rec.PID, rec.StartTicks)
	} else {
		proc, err = openProcess(rec.PID, rec.StartTicks)
	}
	if err != nil {
		// The VM ended while sandboxd was down; reconcile handles its
		// sandbox like any other whose VM is gone.
		d.logger.Info("firecracker adopt: recorded VM is gone", "sandbox_id", rec.SandboxID, "error", err)
		d.removeVMMRecord(rec.SandboxID)
		return false
	}
	handle := &adoptedVMM{rec: rec, proc: proc, cleanupRoot: d.runDirRoot()}
	if d.split != nil {
		// sandboxd cannot remove a jail: the helper does, by its name.
		h := d.split
		handle.removeJail = func() error {
			ctx, cancel := context.WithTimeout(context.Background(), splitCallWait)
			defer cancel()
			return h.StopFirecracker(ctx, jail)
		}
	}
	want, err := keep(ctx, rec.SandboxID)
	if err != nil {
		// Unknown is not "stopped": keep the VM, and reconcile decides
		// once the store answers.
		d.logger.Warn("firecracker adopt: cannot tell whether a VM should run; keeping it",
			"sandbox_id", rec.SandboxID, "error", err)
		want = true
	}
	if !want {
		d.logger.Info("firecracker adopt: stopping a VM whose sandbox is not running", "sandbox_id", rec.SandboxID)
		_ = handle.Kill()
		if err := handle.Cleanup(); err != nil {
			d.logger.Warn("firecracker adopt: run dir not removed", "sandbox_id", rec.SandboxID, "error", err)
		}
		d.removeVMMRecord(rec.SandboxID)
		return false
	}
	if handle.out = d.adoptedOutput(rec); handle.out != nil {
		go boundVMMOutput(handle.out, proc.Done())
	}
	client := d.newClient(rec.APISocket)
	// A VM the ownership lease froze (the agent was down past its lease)
	// cannot answer its API: asking it would cost each one the full
	// timeout, one after another, before sandboxd serves. Its adoption
	// finishes once it is thawed (finishFrozenAdoption); it stays frozen,
	// and so fenced, until this node proves it still owns it.
	frozen := vmmGroupFrozen(rec.SandboxID)
	if !frozen {
		d.resumeIfPaused(ctx, rec.SandboxID, client)
	}
	d.mu.Lock()
	d.clients[rec.SandboxID] = client
	d.vmms[rec.SandboxID] = handle
	d.guestCID[rec.SandboxID] = rec.VsockCID
	d.facts[rec.SandboxID] = rec.facts()
	if frozen {
		d.frozenAdopted[rec.SandboxID] = frozenAdoption{client: client, runDir: rec.RunDir, cid: rec.VsockCID}
	}
	d.mu.Unlock()
	d.budget.adopt(rec.SandboxID, nitroHold{vcpus: rec.NitroVcpus, memMiB: rec.NitroMemMiB})
	d.adoptGuestMeasure(rec)
	d.rssRegister(rec.SandboxID, rec.PID)
	// A release before this one started every VM in the VMs' shared
	// cgroup: a group of its own lets the ownership lease freeze it alone.
	d.placeVMM(rec.SandboxID, rec.PID)
	if !frozen {
		d.thawGuestDisk(rec.SandboxID, rec.RunDir, rec.VsockCID)
	}
	d.logger.Info("firecracker adopt: running VM taken over", "sandbox_id", rec.SandboxID, "pid", rec.PID, "frozen", frozen)
	return true
}

// adoptEndedNitroVM registers a Nitro VM a Stop ended but whose disks it
// had not kept when sandboxd stopped: as ended, as stopNitro left it. Its
// disks are still in its run folder; Inspect says stopped, and the next
// Stop or Start keeps them (or Destroy removes them). No process is
// touched: the VM's pid may belong to anything by now.
func (d *Driver) adoptEndedNitroVM(rec vmmRecord) {
	handle := &adoptedVMM{rec: rec, proc: endedProcess{}, cleanupRoot: d.runDirRoot()}
	// The VM has ended: its output head is read now, and the file closed.
	handle.out = d.adoptedOutput(rec)
	handle.out.close()
	client := d.newClient(rec.APISocket)
	d.mu.Lock()
	d.clients[rec.SandboxID] = client
	d.vmms[rec.SandboxID] = handle
	d.guestCID[rec.SandboxID] = rec.VsockCID
	d.nitroEnded[rec.SandboxID] = *rec.NitroEnded
	d.mu.Unlock()
	d.adoptGuestMeasure(rec)
	d.logger.Info("firecracker adopt: a Nitro VM a stop ended before keeping its disks; the next stop or start keeps them",
		"sandbox_id", rec.SandboxID, "run_dir", rec.RunDir)
}

// endedProcess is the process of a VM that has already ended.
type endedProcess struct{}

func (endedProcess) Signal(syscall.Signal) error { return os.ErrProcessDone }
func (endedProcess) Done() <-chan struct{}       { return closedDone }
func (endedProcess) Close() error                { return nil }

var closedDone = func() chan struct{} { c := make(chan struct{}); close(c); return c }()

// markVMMRecordEnded writes into sandboxID's record that its Nitro VM has
// ended with shape mc but its disks are not kept yet, so a restart keeps
// them (adoptEndedNitroVM). With no record to update (adoption unsupported
// on this host, or the record was lost), it writes one.
func (d *Driver) markVMMRecordEnded(sandboxID string, handle VMMHandle, guestCID uint32, mc firecracker.MachineConfig) error {
	dir := d.vmmRecordDir()
	if dir == "" {
		return nil
	}
	// A Nitro VM always owns its run folder: a claimed parked VM's is the
	// one it was parked in, its own (nitro_park.go).
	rec := vmmRecord{SandboxID: sandboxID, APISocket: handle.APISocket(), RunDir: handle.RunDir(), VsockCID: guestCID, OwnsRunDir: true}
	if raw, err := os.ReadFile(filepath.Join(dir, sandboxID+".json")); err == nil {
		var old vmmRecord
		if json.Unmarshal(raw, &old) == nil && old.SandboxID == sandboxID {
			rec = old
		}
	}
	rec.NitroEnded = &mc
	if m, ok := d.guestMeasureOf(sandboxID); ok {
		rec.GuestMeasure = &m
	}
	// The enclave ended with the VM, and stopNitro gave its share back: a
	// restart must not take it again.
	rec.NitroVcpus, rec.NitroMemMiB = 0, 0
	return writeRecordFile(dir, rec)
}

// thawGuestDisk thaws a guest's disk the sandboxd that died may have left
// frozen (a snapshot's copy, or a Stop it never finished): no one else
// ever would. Not waited for: an unresponsive guest must not hold up the
// boot, and its own timer thaws it in the end.
func (d *Driver) thawGuestDisk(sandboxID, runDir string, cid uint32) {
	if d.vsockDial != nil {
		go d.thawGuest(sandboxID, filepath.Join(runDir, hostVsockUDSName), cid)
	}
}

// frozenAdoption is what a VM adopted while frozen still needs once it
// can answer.
type frozenAdoption struct {
	client VMMClient
	runDir string
	cid    uint32
}

// finishFrozenAdoption finishes the adoption of a VM adopted while frozen,
// once its group is thawed: by this driver's Thaw (the ownership lease
// confirmed this node still owns it), or by the runtime supervisor, which
// a listing notices. In the background: the VM answers now, but a resume
// may still take seconds. A VM never adopted frozen, or finished already,
// is left alone.
func (d *Driver) finishFrozenAdoption(sandboxID string) {
	if vmmGroupFrozen(sandboxID) {
		return
	}
	d.mu.Lock()
	a, ok := d.frozenAdopted[sandboxID]
	delete(d.frozenAdopted, sandboxID)
	d.mu.Unlock()
	if !ok {
		return
	}
	go func() {
		d.resumeIfPaused(context.Background(), sandboxID, a.client)
		d.thawGuestDisk(sandboxID, a.runDir, a.cid)
		d.logger.Info("firecracker adopt: a VM adopted frozen is thawed and taken over", "sandbox_id", sandboxID)
	}()
}

// discoverVM builds the record a VM with none would have had, from its
// command line: the jailer starts firecracker with --id <sandbox>, and an
// unjailed one's --api-sock is in its sandbox's run dir. The paths are the
// ones this driver would give that sandbox, and the vsock CID is its TAP
// slot's.
func (d *Driver) discoverVM(ctx context.Context, pid int, boot string) (vmmRecord, bool) {
	args, err := processCmdline(pid)
	if err != nil {
		return vmmRecord{}, false
	}
	id, ok := vmSandboxFromArgs(args, d.cfg.RunDir)
	if !ok {
		return vmmRecord{}, false
	}
	layout, err := newVMM(d.cfg, id, d.logger)
	if err != nil {
		return vmmRecord{}, false
	}
	ticks, err := processStart(pid)
	if err != nil {
		return vmmRecord{}, false
	}
	rec := vmmRecord{SandboxID: id, PID: pid, StartTicks: ticks, BootID: boot,
		APISocket: layout.apiSocket, RunDir: layout.runDir, OwnsRunDir: true}
	if d.pool != nil {
		if slot, err := d.pool.Get(ctx, id); err == nil && slot != nil {
			rec.VsockCID = slot.VsockCID
		}
	}
	return rec, true
}

// vmSandboxFromArgs reads the sandbox ID off a firecracker command line.
func vmSandboxFromArgs(args []string, runDir string) (string, bool) {
	if len(args) == 0 || filepath.Base(args[0]) != "firecracker" {
		return "", false
	}
	for i := 1; i+1 < len(args); i++ {
		switch args[i] {
		case "--id":
			if validateSandboxID(args[i+1]) == nil {
				return args[i+1], true
			}
		case "--api-sock":
			dir := filepath.Dir(args[i+1])
			if runDir != "" && filepath.Dir(dir) == filepath.Clean(runDir) && validateSandboxID(filepath.Base(dir)) == nil {
				return filepath.Base(dir), true
			}
		}
	}
	return "", false
}

// resumeIfPaused resumes a VM a Stop paused and then never finished: the
// sandboxd stopping it died first. Its sandbox is still running, so the VM
// must be too; the next Stop saves it again.
func (d *Driver) resumeIfPaused(ctx context.Context, sandboxID string, client VMMClient) {
	ictx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	info, err := client.InstanceInfo(ictx)
	if err != nil {
		d.logger.Warn("firecracker adopt: VM state unknown", "sandbox_id", sandboxID, "error", err)
		return
	}
	if info.State != "Paused" {
		return
	}
	if err := client.PatchVM(ictx, firecracker.VM{State: firecracker.VMStateResumed}); err != nil {
		d.logger.Warn("firecracker adopt: paused VM not resumed", "sandbox_id", sandboxID, "error", err)
		return
	}
	d.logger.Info("firecracker adopt: resumed a VM an interrupted stop left paused", "sandbox_id", sandboxID)
}

// adoptedOutput opens the output file of a VM a previous sandboxd started,
// once (openVMMOutput). A VM whose file cannot be opened that way keeps
// running, with no head to report and no cut: sandboxd says so unless the
// file is just missing (a release before the file had none). In privilege
// mode split the VM's output goes to the root helper's host log, not here.
func (d *Driver) adoptedOutput(rec vmmRecord) *vmmOutput {
	if rec.RunDir == "" || d.split != nil {
		return nil
	}
	out, err := openVMMOutput(rec.RunDir)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			d.logger.Warn("firecracker adopt: VM output file not opened; it is not cut while the VM runs",
				"sandbox_id", rec.SandboxID, "error", err)
		}
		return nil
	}
	return out
}

// runDirRoot is the directory every VM's run dir is under.
func (d *Driver) runDirRoot() string {
	if d.cfg.UseJailer {
		return d.cfg.JailerChrootBase
	}
	return d.cfg.RunDir
}

// adoptedVMM is a VM a previous sandboxd started. It has no exec.Cmd and
// no output pipe; it is driven by signals through its pidfd.
type adoptedVMM struct {
	rec         vmmRecord
	proc        liveProcess
	cleanupRoot string
	closeOnce   sync.Once
	// out is the VM's output file, opened once at adoption (nil when there
	// is none, or it could not be opened safely).
	out *vmmOutput
	// removeJail removes the VM's jail through the root helper (privilege
	// mode split); nil in single mode, where Cleanup removes the run dir.
	removeJail func() error
}

func (h *adoptedVMM) APISocket() string { return h.rec.APISocket }
func (h *adoptedVMM) RunDir() string    { return h.rec.RunDir }

func (h *adoptedVMM) Start(context.Context) error {
	return errors.New("vmm: an adopted VM is already running")
}

func (h *adoptedVMM) WaitSocket(context.Context, time.Duration) error { return nil }

// StderrTail is the head of the VM's output file, as for a VM this sandboxd
// started. A VM a release before the file started has none.
func (h *adoptedVMM) StderrTail() string { return h.out.String() }

func (h *adoptedVMM) Pid() int {
	select {
	case <-h.proc.Done():
		return 0
	default:
		return h.rec.PID
	}
}

// Shutdown sends SIGTERM, then SIGKILL after grace, as vmm.Shutdown does.
func (h *adoptedVMM) Shutdown(ctx context.Context, grace time.Duration) error {
	select {
	case <-h.proc.Done():
		h.close()
		return nil
	default:
	}
	_ = h.proc.Signal(syscall.SIGTERM)
	if grace <= 0 {
		grace = 3 * time.Second
	}
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-h.proc.Done():
	case <-timer.C:
		_ = h.proc.Signal(syscall.SIGKILL)
		<-h.proc.Done()
	case <-ctx.Done():
		return ctx.Err()
	}
	h.close()
	return nil
}

func (h *adoptedVMM) Kill() error {
	_ = h.proc.Signal(syscall.SIGKILL)
	<-h.proc.Done()
	h.close()
	return nil
}

func (h *adoptedVMM) close() {
	h.closeOnce.Do(func() { _ = h.proc.Close() })
	h.out.close()
}

// Cleanup removes the run dir, with vmm.Cleanup's guard against a path
// outside the run dir root.
func (h *adoptedVMM) Cleanup() error {
	if !h.rec.OwnsRunDir || h.rec.RunDir == "" {
		return nil
	}
	if h.removeJail != nil {
		return h.removeJail()
	}
	if h.cleanupRoot == "" || !strings.HasPrefix(h.rec.RunDir, h.cleanupRoot+string(filepath.Separator)) {
		return fmt.Errorf("vmm: refusing to clean up path outside %q: %s", h.cleanupRoot, h.rec.RunDir)
	}
	if err := os.RemoveAll(h.rec.RunDir); err != nil {
		return err
	}
	removeJailDir(h.rec.RunDir, h.rec.SandboxID)
	return nil
}
