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
// run. A failed cold create's unwind (Driver.Create) and Driver.Destroy end
// the VM before they give anything back: its TAP slot, the rules keyed by
// its guest IP, its group, its run dir and its Nitro share. A VM that
// neither Shutdown nor Kill ends (stopVM) may still run on that address. A
// slot given back then would put the next sandbox on the same address as
// a VM that still sends, and its unwind or Destroy would lift that VM's
// rules. So the VM is held instead, as the Nitro parked pool holds a parked
// VM that would not stop (nitro_park.go holdStuckVM), on the same set and
// retries (heldVM, hold, retryHeld):
//
//   - It is logged, and counted in aerolvm_firecracker_stuck_vms.
//   - Its TAP slot stays the sandbox's. A create or start under that ID is
//     refused (heldIDError, a capacity error: retry shortly), or it would
//     be handed the same slot.
//   - The driver's retrier tries the kill again (startHeldRetrier), with
//     the parked pool's backoff and number of tries. The next Destroy of
//     the ID tries at once, past the last of those tries too.
//   - Once a kill works, everything goes back as a Destroy gives it back
//     (freeSandboxSlot): the rules, the TAP device, the address's observer,
//     then the slot.
//   - A Destroy that holds its VM returns errVMStuck, so the service keeps
//     the sandbox's row, and a later Destroy finds the VM held.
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
// The share moves to nitroStuckOwner, as a parked VM's does, so a share of
// the sandbox's own is never released while the VM may still use it.
func (d *Driver) holdSandboxVM(h *heldVM, source string, err error) {
	h.sandbox, h.source, h.tapOwner = true, source, h.id
	d.logger.Error(source+": a microVM did not stop; its TAP slot, the rules on its address and its run dir stay in place while sandboxd tries again",
		"sandbox_id", h.id, "guest_ip", h.guestIP(), "error", err)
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
	if d.pool != nil {
		// For the logs only: the slot stays where it is.
		h.slot, _ = d.pool.Get(ctx, sandbox.ID)
	}
	if _, ok := d.budget.holding(sandbox.ID); ok {
		h.budgetOwner = sandbox.ID
	}
	d.holdSandboxVM(h, "firecracker destroy", err)
	return fmt.Errorf("firecracker runtime: destroy %s: %w: %w", sandbox.ID, errVMStuck, err)
}

// retryHeldForDestroy is a Destroy's try at its sandbox's held VM, now: one
// more kill and, once the VM is down, everything given back. It runs past
// the retrier's last try. nil: no VM of this sandbox is held, or it is gone
// now. errVMStuck: it may still run, and still holds the slot.
func (d *Driver) retryHeldForDestroy(ctx context.Context, sandbox *models.Sandbox) error {
	// Most Destroys find nothing held, and must not wait on retryMu, which
	// a retry holds for as long as a kill takes. Nothing else can hold this
	// sandbox's VM meanwhile: its Destroys take turns, and a create under
	// its ID never runs beside one.
	d.held.mu.Lock()
	_, held := d.held.m[sandbox.ID]
	d.held.mu.Unlock()
	if !held {
		return nil
	}
	d.held.retryMu.Lock()
	defer d.held.retryMu.Unlock()
	d.held.mu.Lock()
	h := d.held.m[sandbox.ID] // again: a retry may have freed it meanwhile
	if h == nil || !h.sandbox {
		d.held.mu.Unlock()
		return nil
	}
	// This Destroy's observer is told before the slot goes back: it is
	// the one the service waits on now.
	h.releasing = addressReleaser(ctx)
	d.held.mu.Unlock()
	if !d.retryHeldVM(context.WithoutCancel(ctx), h) {
		return fmt.Errorf("firecracker runtime: destroy %s: %w", sandbox.ID, errVMStuck)
	}
	d.forgetHeld(h)
	return nil
}

// freeSandboxSlot gives back a sandbox's TAP slot once its VM is down: the
// rules keyed by its guest IP, its TAP device (`ip link delete` fails with
// EBUSY while a VM still holds it), what the caller keyed by the address
// (the egress gateway attach, told through releasing before the slot can
// go to another sandbox), then the slot. Each failed step is logged and the
// next still runs; the first error is returned. Destroy, and a held VM's
// retry, use it.
func (d *Driver) freeSandboxSlot(ctx context.Context, sandboxID string, allow, deny []string, releasing func(string)) error {
	if d.pool == nil {
		// Unit tests that exercise Destroy without SetPool: no slot.
		return nil
	}
	var firstErr error
	remember := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	slot, err := d.pool.Get(ctx, sandboxID)
	if err != nil {
		d.logger.Warn("firecracker destroy: pool get failed", "sandbox_id", sandboxID, "error", err)
		remember(err)
	}
	if slot != nil {
		if err := d.clearGuestRules(slot.GuestIP, allow, deny); err != nil {
			d.logger.Warn("firecracker destroy: clear egress rules failed",
				"sandbox_id", sandboxID, "guest_ip", slot.GuestIP, "error", err)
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
	}
	if err := d.pool.Release(ctx, sandboxID); err != nil {
		d.logger.Warn("firecracker destroy: pool release failed", "sandbox_id", sandboxID, "error", err)
		remember(err)
	}
	return firstErr
}

// startHeldRetrier starts the driver's retrier unless one runs: a loop that
// runs retryHeld every heldRetryEvery, and ends once no held VM has a try
// left. A KVM node has no other: the parked pool's refill, which also runs
// retryHeld, runs on Nitro nodes only. retryHeld takes one caller at a
// time, so the two never try the same VM at once.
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
		if h.tries < nitroParkedHeldTries {
			return true
		}
	}
	d.held.retrying = false
	return false
}
