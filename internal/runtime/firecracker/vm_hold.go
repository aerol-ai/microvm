package firecracker

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"time"

	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// vm_hold.go keeps what a sandbox's VM uses for as long as the VM may still
// run. A failed cold create's unwind (Driver.Create), a failed warm claim's
// rollback (tryAcquireWarm), a failed boot from kept disks
// (bootFromKeptDisks) and Driver.Destroy end the VM before they give
// anything back: its TAP slot, the rules keyed by its guest IP, its group,
// its run dir and its Nitro share. A VM that
// neither Shutdown nor Kill ends (stopVM) may still run on that address. A
// slot given back then would put the next sandbox on the same address as
// a VM that still sends, and its unwind or Destroy would lift that VM's
// rules. So the VM is held instead, as the Nitro parked pool holds a parked
// VM that would not stop (nitro_park.go holdStuckVM), on the same set and
// retries (heldVM, hold, retryHeld):
//
//   - It is logged, and counted in aerolvm_firecracker_stuck_vms.
//   - Its TAP slot stays the sandbox's, with the sandbox's rules on its
//     address, and its address is blocked too (the hold block): a sandbox
//     with no egress policy had none, and a VM that may still run must not
//     keep open egress. A create or start under that ID is refused
//     (heldIDError, a capacity error: retry shortly), or it would be
//     handed the same slot. Inspect answers errVMStuck, so reconcile keeps
//     the sandbox's row (and, after its usual streak, marks it error)
//     instead of reaping it.
//     A lift of a block on that address (a policy change, a quota's end)
//     is refused with errVMStuck (heldAddressError).
//   - The driver's retrier owns it until it is gone (startHeldRetrier):
//     the parked pool's backoff (5 s, doubling, up to a minute), then 5
//     minutes apart once past the parked pool's 12 tries (heldLateBackoff),
//     and no last try, as nothing else would ever free a sandbox's slot.
//     Three of the callers that hold a VM have no row to bring a Destroy
//     back: a failed create, the cluster's local cleanup of a moved
//     sandbox and the orphan sweep. A Destroy of the ID tries at once too.
//   - Once a kill works, everything goes back as a Destroy gives it back
//     (freeSandboxSlot): the rules and the hold block, the TAP device, the
//     address's observer, then the slot.
//   - A Destroy that holds its VM returns errVMStuck, so the service keeps
//     the sandbox's row, and a later Destroy finds the VM held.
//   - A failed boot of a stopped sandbox from its kept disks
//     (bootFromKeptDisks) holds its VM the same way, except that the slot
//     stays the sandbox's once the VM is down: it is still stopped, and
//     its next start needs its address (heldVM.keepsSlot, clearHeldStart).
//
// The held set is memory only. After a sandboxd restart AdoptRunningVMs
// kills the VM (it has no record) or adopts it again, and the slot waits
// for a Destroy of the sandbox; a failed create's has none (TODOS.md).

// metricFirecrackerStuckVMs counts sandboxes' VMs held because they did not
// stop (holdSandboxVM). Above 0 for long means a VM, or the root helper
// that ends it, needs a look. The parked pool's own VMs are counted in
// aerolvm_nitro_pool_stuck.
var metricFirecrackerStuckVMs = expvar.NewInt("aerolvm_firecracker_stuck_vms")

// errVMStuck is a Destroy, create or start of a sandbox whose VM did not
// stop and still holds the sandbox's TAP slot (holdSandboxVM). A state of
// this node that clears once the VM is gone, as capacity does: so a
// capacity error (503 with Retry-After), as errParkedVMStuck is.
var errVMStuck = fmt.Errorf("the sandbox's microVM did not stop and still holds its TAP slot; sandboxd keeps trying to end it, retry shortly (%w)", capacity.ErrCapacityExceeded)

// heldRetryEvery is how often the driver's retrier wakes while a sandbox's
// VM is held; each VM still waits out its own backoff (retryHeld). 0 starts
// no retrier: the package's tests call retryHeld themselves.
var heldRetryEvery = 5 * time.Second

// stopVM ends a VM, and returns nil only once it is down. Shutdown runs on
// the caller's ctx, and a cancel cuts it short before the SIGKILL its grace
// ends in (vmm.Shutdown): its error says nothing of whether the VM still
// runs. So a failed Shutdown is always followed by Kill, which no caller's
// cancel cuts short. A VM neither ended may still run, and the caller keeps
// everything it uses (holdStuckVM, holdSandboxVM).
func stopVM(ctx context.Context, h VMMHandle, grace time.Duration) error {
	err := h.Shutdown(ctx, grace)
	if err == nil {
		return nil
	}
	if kErr := h.Kill(); kErr != nil {
		return errors.Join(err, kErr)
	}
	return nil
}

// addressReleaser tells ctx's address observer that an address is about to
// be given back (runtime.NotifyReleasingAddress), at any later time: a held
// VM's slot goes back long after the create or Destroy that held it
// returned, and its caller may have given up by then.
func addressReleaser(ctx context.Context) func(string) {
	ctx = context.WithoutCancel(ctx)
	return func(ip string) { sbruntime.NotifyReleasingAddress(ctx, ip) }
}

// holdSandboxVM holds a sandbox's own VM that stopVM could not end, for
// source (the path, in the logs). h names the sandbox (id), its slot when
// known, the lists to clear on its address (allow, deny), how to end the
// VM and remove its run dir (kill, cleanup), who to tell before its slot
// goes back (releasing) and its Nitro share (budgetOwner, "" for none).
// guestIP is the VM's address, blocked here. The share moves to
// nitroStuckOwner, as a parked VM's does, so a share of the sandbox's own
// is never released while the VM may still use it.
func (d *Driver) holdSandboxVM(h *heldVM, guestIP, source string, err error) {
	h.sandbox, h.source, h.tapOwner = true, source, h.id
	d.logger.Error(source+": a microVM did not stop; its TAP slot, the rules on its address and its run dir stay in place, and its address is blocked, while sandboxd tries again",
		"sandbox_id", h.id, "guest_ip", guestIP, "error", err)
	if guestIP == "" {
		// Neither the pool nor the sandbox named it (a pool read that
		// failed, a row with no address): there is nothing to block.
		d.logger.Error(source+": a microVM that did not stop has no known address, so its address could not be blocked; it keeps the egress its sandbox had",
			"sandbox_id", h.id)
	} else {
		// Lifts of a block there are refused from now on, this one's failure
		// included (heldAddressError): the sandbox's own block may be on.
		h.blocked = guestIP
		r, bErr := d.rules("hold block")
		if bErr == nil {
			bErr = r.BlockAllEgress(guestIP)
		}
		if bErr != nil {
			d.logger.Error(source+": the address of a microVM that did not stop could not be blocked; it keeps the egress its sandbox had",
				"sandbox_id", h.id, "guest_ip", guestIP, "error", bErr)
		}
	}
	if h.budgetOwner != "" {
		if bErr := d.budget.transfer(h.budgetOwner, nitroStuckOwner(h.id)); bErr != nil {
			d.logger.Warn(source+": a stuck microVM's share not moved; the sandbox keeps it", "sandbox_id", h.id, "error", bErr)
		} else {
			h.budgetOwner = nitroStuckOwner(h.id)
		}
	}
	d.hold(h)
	d.startHeldRetrier()
}

// holdDestroyedVM holds the VM a Destroy of sandbox could not stop, and
// returns the Destroy's error. ctx is the Destroy's, with no cancel.
func (d *Driver) holdDestroyedVM(ctx context.Context, sandbox *models.Sandbox, handle VMMHandle, err error) error {
	h := &heldVM{id: sandbox.ID, allow: sandbox.NetworkAllowOut, deny: sandbox.NetworkDenyOut,
		kill: handle.Kill, cleanup: handle.Cleanup, releasing: addressReleaser(ctx)}
	guestIP := sandbox.ContainerIP
	if d.pool != nil {
		// The slot stays where it is; its address is the one to block.
		if h.slot, _ = d.pool.Get(ctx, sandbox.ID); h.slot != nil {
			guestIP = h.slot.GuestIP
		}
	}
	if _, ok := d.budget.holding(sandbox.ID); ok {
		h.budgetOwner = sandbox.ID
	}
	d.holdSandboxVM(h, guestIP, "firecracker destroy", err)
	return fmt.Errorf("firecracker runtime: destroy %s: %w: %w", sandbox.ID, errVMStuck, err)
}

// retryHeldForDestroy is a Destroy's try at its sandbox's held VM, now: one
// more kill and, once the VM is down, everything given back. nil: no VM of
// this sandbox is held, or it is gone now. errVMStuck: it may still run, and
// still holds the slot; also when ctx ends while another try at the same VM
// (the retrier's) runs. Only that VM's turn is waited for: a Destroy with
// nothing held, or of another held sandbox, never waits on a kill.
func (d *Driver) retryHeldForDestroy(ctx context.Context, sandbox *models.Sandbox) error {
	d.held.mu.Lock()
	h := d.held.m[sandbox.ID]
	d.held.mu.Unlock()
	if h == nil || !h.sandbox {
		return nil
	}
	heldTryWaiting(h)
	if err := h.take(ctx); err != nil {
		return fmt.Errorf("firecracker runtime: destroy %s: %w: another try to end it is still running: %w", sandbox.ID, errVMStuck, err)
	}
	defer h.give()
	d.held.mu.Lock()
	current := d.held.m[sandbox.ID] == h
	d.held.mu.Unlock()
	if !current {
		return nil // the try this one waited for freed it
	}
	// This Destroy's observer is told before the slot goes back: it is
	// the one the service waits on now.
	h.releasing = addressReleaser(ctx)
	if !d.retryHeldVM(context.WithoutCancel(ctx), h) {
		return fmt.Errorf("firecracker runtime: destroy %s: %w", sandbox.ID, errVMStuck)
	}
	d.forgetHeld(h)
	return nil
}

// heldSandboxError is Inspect's answer for a sandbox whose VM is held: not
// "gone" (runtime.ErrInstanceNotFound), which would make reconcile reap the
// row and Destroy it again, and every such Destroy fails while the VM may
// still run. nil when no VM of sandboxID is held.
func (d *Driver) heldSandboxError(sandboxID string) error {
	d.held.mu.Lock()
	h := d.held.m[sandboxID]
	d.held.mu.Unlock()
	if h == nil || !h.sandbox {
		return nil
	}
	return fmt.Errorf("firecracker runtime: sandbox %s: %w", sandboxID, errVMStuck)
}

// heldAddressError refuses a lift of a block on a held VM's address: a
// network policy change (its swap block lifts at the end) or new network
// limits after a quota would open the address of a VM that may still run.
// nil for any other address. The service sees errVMStuck: retry once the VM
// is gone. Only the hold's own clear (clearGuestRules, once the VM is down)
// takes the block off.
func (d *Driver) heldAddressError(ip string) error {
	// One atomic load when no held VM shuts an address: every gateway-mode
	// create, warm ones included, lifts its block through here.
	if ip == "" || d.held.blocked.Load() == 0 {
		return nil
	}
	d.held.mu.Lock()
	defer d.held.mu.Unlock()
	for _, h := range d.held.m {
		if h.blocked == ip {
			return fmt.Errorf("firecracker runtime: address %s of sandbox %s: %w", ip, h.id, errVMStuck)
		}
	}
	return nil
}

// freeSandboxSlot gives back a sandbox's TAP slot once its VM is down: the
// rules keyed by its guest IP (a hold block too), its TAP device (`ip link
// delete` fails with EBUSY while a VM still holds it), what the caller keyed
// by the address (the egress gateway attach, told through releasing before
// the slot can go to another sandbox), then the slot. Each failed step is
// logged and the next still runs; the first error is returned, and released
// reports whether the slot went back. Destroy uses it so. A held VM's retry
// sets strict: a pool read or a rules clear that fails keeps the slot, so
// no address goes back to the pool still blocked or with the sandbox's
// lists on it.
func (d *Driver) freeSandboxSlot(ctx context.Context, sandboxID string, allow, deny []string, releasing func(string), strict bool) (released bool, firstErr error) {
	if d.pool == nil {
		// Unit tests that exercise Destroy without SetPool: no slot.
		return true, nil
	}
	remember := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	slot, err := d.pool.Get(ctx, sandboxID)
	if err != nil {
		d.logger.Warn("firecracker destroy: pool get failed", "sandbox_id", sandboxID, "error", err)
		if strict {
			return false, err
		}
		remember(err)
	}
	if strict && slot == nil {
		return true, nil
	}
	if slot != nil {
		if err := d.clearGuestRules(slot.GuestIP, allow, deny); err != nil {
			d.logger.Warn("firecracker destroy: clear egress rules failed",
				"sandbox_id", sandboxID, "guest_ip", slot.GuestIP, "error", err)
			if strict {
				return false, err
			}
			remember(err)
		}
		if d.tapHost != nil {
			if err := d.tapHost.Remove(ctx, slot.TapName); err != nil {
				d.logger.Warn("firecracker destroy: tap remove failed",
					"sandbox_id", sandboxID, "tap", slot.TapName, "error", err)
				remember(err)
			}
		}
		if releasing != nil {
			releasing(slot.GuestIP)
		}
		// The VM is down, and its agent with it: the port list it held is
		// forgotten before the slot can go to another sandbox
		// (allowed_ports.go).
		d.allowed.Forget(slot.GuestIP)
	}
	if err := d.pool.Release(ctx, sandboxID); err != nil {
		d.logger.Warn("firecracker destroy: pool release failed", "sandbox_id", sandboxID, "error", err)
		remember(err)
		return false, firstErr
	}
	return true, firstErr
}

// clearHeldStart gives back what a failed start of a stopped sandbox added
// (a held VM with keepsSlot), now that its VM is down: the hold block on
// its address and its TAP device. Nothing else was on the address: the
// stop cleared the sandbox's rules, and the service sets them again only
// after a start that works. The slot stays the sandbox's, for its next
// start. A block that cannot be cleared keeps h held, so the address stays
// shut and the next try clears it; a TAP device left behind is logged, as
// the next start makes it again anyway.
func (d *Driver) clearHeldStart(ctx context.Context, h *heldVM) bool {
	if d.netRules != nil {
		if err := d.netRules.ClearBlockAllEgress(h.slot.GuestIP); err != nil {
			d.logger.Warn(h.logPrefix()+"a held VM is down, but the block on its address was not cleared; trying again",
				"vm", h.id, "guest_ip", h.slot.GuestIP, "error", err)
			return false
		}
	}
	if err := d.tapHost.Remove(ctx, h.slot.TapName); err != nil {
		d.logger.Warn(h.logPrefix()+"a held VM's TAP device not removed; the next start makes it again", "vm", h.id, "tap", h.slot.TapName, "error", err)
	}
	return true
}

// freeHeldSandboxSlot is freeSandboxSlot for held VM h, now down, strict.
func (d *Driver) freeHeldSandboxSlot(ctx context.Context, h *heldVM) (bool, error) {
	return d.freeSandboxSlot(ctx, h.id, h.allow, h.deny, h.releasing, true)
}

// startHeldRetrier starts the driver's retrier unless one runs: a loop that
// runs retryHeld every heldRetryEvery, and ends once no held VM has a try
// left (a sandbox's own VM always has). A KVM node has no other: the parked
// pool's refill, which also runs retryHeld, runs on Nitro nodes only. Tries
// take turns per VM, so the two never try the same VM at once.
func (d *Driver) startHeldRetrier() {
	every := heldRetryEvery
	if every <= 0 {
		return
	}
	d.held.mu.Lock()
	defer d.held.mu.Unlock()
	if d.held.retrying {
		return
	}
	d.held.retrying = true
	go d.runHeldRetrier(every)
}

func (d *Driver) runHeldRetrier(every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for range t.C {
		d.retryHeld(context.Background(), time.Now())
		if !d.heldTriesLeft() {
			return
		}
	}
}

// heldTriesLeft reports whether a held VM has a retry left, and when none
// has, marks the retrier stopped under the same lock: a VM held after that
// starts a new one.
func (d *Driver) heldTriesLeft() bool {
	d.held.mu.Lock()
	defer d.held.mu.Unlock()
	for _, h := range d.held.m {
		if h.sandbox || h.tries < nitroParkedHeldTries {
			return true
		}
	}
	d.held.retrying = false
	return false
}

// unblockHeld marks h's address as no longer shut for heldAddressError: h
// is down (or gone), so a lift there opens nothing that runs. The caller
// holds the set's mu.
func (d *Driver) unblockHeld(h *heldVM) {
	if h.blocked != "" {
		h.blocked = ""
		d.held.blocked.Add(-1)
	}
}

// StuckInstance implements runtime.StuckReporter: errVMStuck while
// sandboxID's VM is held (vm_hold.go), nil otherwise.
func (d *Driver) StuckInstance(sandboxID string) error {
	return d.heldSandboxError(sandboxID)
}
