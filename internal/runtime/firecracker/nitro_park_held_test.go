package firecracker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/hostproc"
	"github.com/aerol-ai/microvm/pkg/models"
)

// heldClock moves retryDue's clock on: each round runs an hour after the
// last, past any held VM's backoff (nitroParkedHeldMaxBackoff) and past
// any the refill set on the real clock.
var heldClock atomic.Int64

// retryDue runs one round of retryHeld at a time when every held VM is
// due a try.
func retryDue(d *Driver) {
	d.retryHeld(context.Background(), time.Now().Add(time.Duration(heldClock.Add(1))*time.Hour))
}

// The address of a parked VM whose block cannot be forgotten is not handed
// to the next create: its slot is held out of the pool (and the pool, here,
// hands a freed slot out again, as the store does), so the next create gets
// another, open address. Once the block can come off, the refill frees the
// slot. Each place a parked VM's address is cleared: a failed claim, a
// failed boot, and the boot sweep of what an earlier sandboxd left.
func TestNitroParkedFailedForgetKeepsTheSlot(t *testing.T) {
	forgetErr := errors.New("nft: transaction failed (fake)")
	for _, tc := range []struct {
		name string
		// hold makes a held slot and returns its address.
		hold func(t *testing.T, pf *parkFixture) string
	}{
		{name: "a failed claim", hold: func(t *testing.T, pf *parkFixture) string {
			p := pf.park(t, entry(1))
			vmID := p.readyIDs()[0]
			ip := pf.vm(vmID).parkedSlotIP(pf)
			pf.dial.refuse[pf.socketOf(vmID)] = "set_env"
			pf.rules.forgetErr = forgetErr
			// The claim fails and its create boots cold on another slot.
			state, err := pf.create(t, context.Background(), "sb-claim", parkedShape(map[string]string{"K": "v"}))
			if err != nil || state.ContainerIP == ip {
				t.Fatalf("the failed claim's own create: %+v %v", state, err)
			}
			return ip
		}},
		{name: "a failed boot", hold: func(t *testing.T, pf *parkFixture) string {
			pf.rules.forgetErr = forgetErr
			pf.vmErr = func(v *fakeVMM) { v.startErr = errors.New("jailer: exec failed (fake)") }
			p := pf.park(t, entry(1))
			if len(p.readyIDs()) != 0 {
				t.Fatal("a VM that did not start was parked")
			}
			s, _ := pf.tap.Get(context.Background(), nitroParkedTapOwner(pf.order[0]))
			if s == nil {
				t.Fatal("the failed boot's slot was not held")
			}
			return s.GuestIP
		}},
		{name: "the boot sweep", hold: func(t *testing.T, pf *parkFixture) string {
			id, _ := newNitroParkedID()
			s, err := pf.tap.Allocate(context.Background(), nitroParkedTapOwner(id), time.Now())
			if err != nil {
				t.Fatal(err)
			}
			_ = pf.rules.BlockAllEgress(s.GuestIP)
			pf.rules.forgetErr = forgetErr
			if n := pf.d.SweepNitroParked(context.Background()); n != 0 {
				t.Fatalf("swept %d, want the slot kept", n)
			}
			return s.GuestIP
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pf := newParkFixture(t, 4)
			pf.tap.reuse = true
			var logs bytes.Buffer
			pf.d.logger = slog.New(slog.NewTextHandler(&logs, nil))
			stuck := counter(metricNitroParkStuck)
			ip := tc.hold(t, pf)
			if got := counter(metricNitroParkStuck) - stuck; got != 1 || !strings.Contains(logs.String(), "could not be cleared") {
				t.Fatalf("stuck +%d; logs %s", got, logs.String())
			}
			// The next create, cold (another image), gets an open address
			// that is not the held one.
			next, err := pf.create(t, context.Background(), "sb-next", parkedShapeOf("alpine:3.20"))
			if err != nil {
				t.Fatalf("next create: %v", err)
			}
			if next.ContainerIP == ip || pf.rules.effective(next.ContainerIP) != "open" {
				t.Fatalf("the next create got %s (%q); the held address is %s", next.ContainerIP, pf.rules.effective(next.ContainerIP), ip)
			}
			// While the block still will not come off, the retry keeps the
			// slot; once it can, the refill frees the slot.
			retryDue(pf.d)
			if len(pf.tap.ownersWith(nitroParkedTapPrefix)) != 1 || counter(metricNitroParkStuck)-stuck != 1 {
				t.Fatal("a retry whose clear failed freed the slot")
			}
			pf.rules.forgetErr = nil
			retryDue(pf.d)
			if got := pf.rules.effective(ip); got != "open" || len(pf.tap.ownersWith(nitroParkedTapPrefix)) != 0 || counter(metricNitroParkStuck) != stuck {
				t.Fatalf("after the retry the address holds %q, parked owners %v, stuck %d (want %d)",
					got, pf.tap.ownersWith(nitroParkedTapPrefix), counter(metricNitroParkStuck), stuck)
			}
		})
	}
}

// parkedShapeOf is the parked shape with another image: a create the pool
// does not serve, so it boots cold.
func parkedShapeOf(image string) models.CreateSandboxRequest {
	req := parkedShape(nil)
	req.Image = image
	return req
}

// A VM that did not stop is held, counted, and killed again on each refill,
// at most nitroParkedHeldTries times. Once a kill works, its TAP device,
// run dir, share, address and slot all go back.
func TestNitroParkedHeldVMIsRetried(t *testing.T) {
	saved := nitroParkedHeldTries
	nitroParkedHeldTries = 3
	t.Cleanup(func() { nitroParkedHeldTries = saved })
	stuckVM := func(t *testing.T) (*parkFixture, *parkVMM, string, *bytes.Buffer) {
		pf := newParkFixture(t, 4)
		var logs bytes.Buffer
		pf.d.logger = slog.New(slog.NewTextHandler(&logs, nil))
		p := pf.park(t, entry(1))
		vmID := p.readyIDs()[0]
		vm := pf.vm(vmID)
		ip := vm.parkedSlotIP(pf)
		vm.fakeVMM.shutdownErr, vm.fakeVMM.killErr = errors.New("shutdown (fake)"), errors.New("kill (fake)")
		pf.dial.refuse[pf.socketOf(vmID)] = "set_env"
		if _, err := pf.create(t, context.Background(), "sb-held", parkedShape(map[string]string{"K": "v"})); err != nil {
			t.Fatalf("create: %v", err)
		}
		return pf, vm, ip, &logs
	}
	t.Run("the kill keeps failing: bounded, then logged once", func(t *testing.T) {
		stuck := counter(metricNitroParkStuck)
		pf, vm, ip, logs := stuckVM(t)
		if counter(metricNitroParkStuck)-stuck != 1 {
			t.Fatal("a VM that did not stop was not counted")
		}
		kills := vm.kills
		for range 5 {
			retryDue(pf.d)
		}
		if vm.kills-kills != 3 || strings.Count(logs.String(), "giving up on a held VM") != 1 {
			t.Fatalf("killed %d more times, want 3; logs %s", vm.kills-kills, logs.String())
		}
		if pf.rules.effective(ip) != "blocked" || len(pf.tap.ownersWith(nitroParkedTapOwner(vm.id))) != 1 {
			t.Fatal("a VM given up on was released")
		}
		if counter(metricNitroParkStuck)-stuck != 1 {
			t.Fatal("a VM given up on left the count")
		}
		pf.d.held.mu.Lock()
		delete(pf.d.held.m, vm.id) // the next test's count starts clean
		pf.d.held.mu.Unlock()
		metricNitroParkStuck.Add(-1)
	})
	t.Run("a later kill works: everything goes back", func(t *testing.T) {
		stuck := counter(metricNitroParkStuck)
		pf, vm, ip, logs := stuckVM(t)
		retryDue(pf.d) // still fails
		vm.fakeVMM.killErr = nil
		pf.host.mu.Lock()
		removes := pf.host.removeCalls
		pf.host.removeErr = errors.New("EBUSY (fake)")
		pf.host.mu.Unlock()
		vm.fakeVMM.cleanupErr = errors.New("busy (fake)")
		// The kill works, but the slot will not free yet: the VM's TAP
		// device and run dir go (logged when they fail), the slot stays.
		pf.tap.mu.Lock()
		pf.tap.relErr = errors.New("store busy (fake)")
		pf.tap.mu.Unlock()
		retryDue(pf.d)
		pf.host.mu.Lock()
		removed := pf.host.removeCalls - removes
		pf.host.mu.Unlock()
		if removed != 1 || !vm.cleaned || len(pf.tap.ownersWith(nitroParkedTapPrefix)) != 1 || counter(metricNitroParkStuck)-stuck != 1 {
			t.Fatalf("TAP removes +%d, cleaned %v, parked owners %v", removed, vm.cleaned, pf.tap.ownersWith(nitroParkedTapPrefix))
		}
		for _, want := range []string{"TAP device not removed", "run dir not removed"} {
			if !strings.Contains(logs.String(), want) {
				t.Errorf("no %q in %s", want, logs.String())
			}
		}
		pf.tap.mu.Lock()
		pf.tap.relErr = nil
		pf.tap.mu.Unlock()
		retryDue(pf.d)
		if pf.rules.effective(ip) != "open" || len(pf.tap.ownersWith(nitroParkedTapPrefix)) != 0 {
			t.Fatalf("address %q, parked owners %v", pf.rules.effective(ip), pf.tap.ownersWith(nitroParkedTapPrefix))
		}
		if _, ok := pf.d.budget.holding(nitroStuckOwner(vm.id)); ok {
			t.Fatal("the held VM's share was kept")
		}
		if counter(metricNitroParkStuck) != stuck || !strings.Contains(logs.String(), "is gone") {
			t.Fatalf("stuck %d, want %d; logs %s", counter(metricNitroParkStuck), stuck, logs.String())
		}
	})
	t.Run("the refill runs the retry", func(t *testing.T) {
		stuck := counter(metricNitroParkStuck)
		pf, vm, _, _ := stuckVM(t)
		vm.fakeVMM.killErr = nil
		pf.d.parked.refill(context.Background())
		if counter(metricNitroParkStuck) != stuck {
			t.Fatal("the refill did not retry the held VM")
		}
	})
}

// A parked VM an earlier sandboxd left that AdoptRunningVMs could not kill
// still runs: the boot sweep keeps its slot, puts its block back on (a
// claim may have lifted it), keeps its run dir, and holds it for the
// refill, which kills it, frees the slot and opens the address.
func TestSweepNitroParkedKeepsALiveVM(t *testing.T) {
	for _, tc := range []struct {
		name string
		// lifted: the address was a claimed (then stuck) VM's, unblocked.
		lifted bool
	}{
		{name: "a parked slot"},
		{name: "a stuck slot, its block lifted", lifted: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pf := newParkFixture(t, 4)
			var logs bytes.Buffer
			pf.d.logger = slog.New(slog.NewTextHandler(&logs, nil))
			id, _ := newNitroParkedID()
			s, err := pf.tap.Allocate(context.Background(), nitroParkedTapOwner(id), time.Now())
			if err != nil {
				t.Fatal(err)
			}
			_ = pf.rules.BlockAllEgress(s.GuestIP)
			if tc.lifted {
				_ = pf.rules.LiftBlockAllEgress(s.GuestIP)
			}
			dir := filepath.Join(pf.d.cfg.RunDir, id)
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			kills, killErr := 0, errors.New("kill: no such helper (fake)")
			pf.d.noteParkedAlive(id, func() error { kills++; return killErr })
			stuck := counter(metricNitroParkStuck)

			if n := pf.d.SweepNitroParked(context.Background()); n != 0 {
				t.Fatalf("swept %d; a live VM's slot must stay", n)
			}
			if pf.rules.effective(s.GuestIP) != "blocked" || len(pf.tap.ownersWith(nitroParkedTapOwner(id))) != 1 {
				t.Fatalf("the live VM's address %q, owners %v", pf.rules.effective(s.GuestIP), pf.tap.ownersWith(nitroParkedTapPrefix))
			}
			if _, err := os.Stat(dir); err != nil {
				t.Fatalf("the live VM's run dir was removed: %v", err)
			}
			if counter(metricNitroParkStuck)-stuck != 1 || !strings.Contains(logs.String(), "still runs") {
				t.Fatalf("stuck +%d; logs %s", counter(metricNitroParkStuck)-stuck, logs.String())
			}
			retryDue(pf.d)
			if kills != 1 || pf.rules.effective(s.GuestIP) != "blocked" {
				t.Fatalf("kills %d, address %q", kills, pf.rules.effective(s.GuestIP))
			}
			killErr = nil
			retryDue(pf.d)
			if pf.rules.effective(s.GuestIP) != "open" || len(pf.tap.ownersWith(nitroParkedTapPrefix)) != 0 || counter(metricNitroParkStuck) != stuck {
				t.Fatalf("after the kill: address %q, owners %v", pf.rules.effective(s.GuestIP), pf.tap.ownersWith(nitroParkedTapPrefix))
			}
		})
	}
}

// AdoptRunningVMs notes a parked VM it could not kill, with a way to try
// again; one it killed, and a VM of another kind, are not noted. The later
// try ends that very VM, found by its pid and start time, and never a bare
// pid: while the VM runs it gets the kill, and once it has exited and a
// sandbox's VM has taken its pid over, the try counts the parked VM as
// ended and leaves the new process alone.
func TestAdoptRunningVMsNotesAParkedVMItCannotKill(t *testing.T) {
	host := stubVMMHost(t)
	d, _, _ := adoptDriver(t)
	d.cfg.FirecrackerBinary = "/firecracker" // as on every node: discoverVM needs it
	stuckID, _ := newNitroParkedID()
	goneID, _ := newNitroParkedID()
	host.cmdlines[300] = []string{"/firecracker", "--id", stuckID}
	host.cmdlines[301] = []string{"/firecracker", "--id", goneID}
	host.cmdlines[302] = []string{"/firecracker", "--id", "warm-slot-1"}
	host.cgroup = []int{300, 301, 302}
	host.killErr[300] = errors.New("operation not permitted (fake)")
	host.killErr[302] = errors.New("operation not permitted (fake)")
	d.AdoptRunningVMs(context.Background(), func(context.Context, string) (bool, error) { return false, nil })
	if len(d.parkedAlive) != 1 || d.parkedAlive[stuckID] == nil {
		t.Fatalf("noted %v, want %s alone", d.parkedAlive, stuckID)
	}
	host.mu.Lock()
	killed := len(host.killed)
	host.mu.Unlock()

	// It still runs, and ignores the kill: the try fails, and the pool
	// tries again.
	saved := nitroLeftoverKillWait
	nitroLeftoverKillWait = 20 * time.Millisecond
	t.Cleanup(func() { nitroLeftoverKillWait = saved })
	vm := newFakeProcess()
	host.mu.Lock()
	host.procs[300] = vm
	host.mu.Unlock()
	if err := d.parkedAlive[stuckID](); err == nil || !strings.Contains(err.Error(), "still runs") {
		t.Fatalf("a VM that ignored the kill: %v", err)
	}
	if got := vm.sent(); !slices.Equal(got, []syscall.Signal{syscall.SIGKILL}) {
		t.Fatalf("the VM got %v, want one SIGKILL", got)
	}

	// It exits, and a sandbox's VM takes pid 300 over (another start
	// time): the try is done, and the new process gets nothing.
	tenant := newFakeProcess(syscall.SIGKILL)
	host.mu.Lock()
	delete(host.procs, 300)
	host.cmdlines[300] = []string{"/firecracker", "--id", "sb-live-tenant"}
	host.mu.Unlock()
	openProcess = func(pid int, ticks uint64) (liveProcess, error) {
		if pid == 300 && ticks == 300*10+1 {
			return tenant, nil
		}
		return nil, fmt.Errorf("pid %d is no longer the process that started at tick %d: %w", pid, ticks, errProcessGone)
	}
	if err := d.parkedAlive[stuckID](); err != nil {
		t.Fatalf("a VM whose pid is another process's now: %v, want it counted as ended", err)
	}
	host.mu.Lock()
	defer host.mu.Unlock()
	if len(tenant.sent()) != 0 || len(host.killed) != killed {
		t.Fatalf("the tenant's VM got %v; bare-pid kills %v", tenant.sent(), host.killed[killed:])
	}
}

// One try to end a parked VM an earlier sandboxd left: the VM is found
// again by pid and start time (by the root helper in split mode) and only
// then killed. A VM that exited, or whose pid names another process now,
// counts as ended and gets no signal; a VM that does not exit, or a host
// that cannot say, is an error, and the pool tries again.
func TestLeftoverParkedKill(t *testing.T) {
	saved, savedOpen := nitroLeftoverKillWait, openProcess
	nitroLeftoverKillWait = 20 * time.Millisecond
	t.Cleanup(func() { nitroLeftoverKillWait, openProcess = saved, savedOpen })
	id, _ := newNitroParkedID()
	rec := vmmRecord{SandboxID: id, PID: 300, StartTicks: 3000}
	for _, tc := range []struct {
		name string
		// proc is the process the host opens for pid 300 at tick 3000; nil
		// when the host answers openErr.
		proc    *fakeProcess
		openErr error
		split   bool
		wantErr string
		wantSig bool
	}{
		{name: "the same VM still runs", proc: newFakeProcess(syscall.SIGKILL), wantSig: true},
		{name: "it ignores the kill", proc: newFakeProcess(), wantErr: "still runs", wantSig: true},
		{name: "the kill is refused", proc: func() *fakeProcess {
			p := newFakeProcess()
			p.sigErr = errors.New("operation not permitted (fake)")
			return p
		}(), wantErr: "operation not permitted", wantSig: true},
		{name: "the pid is another process's", openErr: fmt.Errorf("pid 300: %w", errProcessGone)},
		{name: "no such process", openErr: fmt.Errorf("pidfd_open 300: %w", syscall.ESRCH)},
		{name: "the host cannot say", openErr: errors.New("pidfd_open 300: too many open files (fake)"), wantErr: "too many open files"},
		{name: "split: the VM exited", split: true, openErr: fmt.Errorf("firecracker host %s pid 300: %w", id, hostproc.ErrGone)},
		{name: "split: the helper cannot say", split: true, openErr: errors.New("root helper: connection refused (fake)"), wantErr: "connection refused"},
		{name: "split: it still runs", split: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := New(Config{RunDir: t.TempDir()}, slog.New(slog.NewTextHandler(io.Discard, nil)))
			var helper *fakeSplit
			if tc.split {
				helper = newFakeSplit(t)
				helper.openErr = tc.openErr
				d.SetSplit(helper)
				openProcess = func(int, uint64) (liveProcess, error) {
					t.Fatal("split mode opened the process on the host")
					return nil, nil
				}
			} else {
				openProcess = func(pid int, ticks uint64) (liveProcess, error) {
					if pid != 300 || ticks != 3000 {
						t.Fatalf("opened pid %d at tick %d, want the record's 300 at 3000", pid, ticks)
					}
					if tc.proc == nil {
						return nil, tc.openErr
					}
					return tc.proc, nil
				}
			}
			err := d.leftoverParkedKill(rec)()
			if (err != nil) != (tc.wantErr != "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			if tc.proc != nil {
				if got := tc.proc.sent(); tc.wantSig != slices.Equal(got, []syscall.Signal{syscall.SIGKILL}) {
					t.Fatalf("signals %v, want a SIGKILL: %v", got, tc.wantSig)
				}
				tc.proc.mu.Lock()
				closes := tc.proc.closes
				tc.proc.mu.Unlock()
				if closes != 1 {
					t.Fatalf("closed %d times", closes)
				}
			}
			if helper != nil {
				// The helper is asked about the VM's own jail, and a VM it
				// reports gone is not stopped.
				if calls := helper.seen(); len(calls) != 1 || calls[0] != "open "+id {
					t.Fatalf("helper calls %v, want one open of %s", calls, id)
				}
			}
		})
	}
}

// A create under the ID of a sandbox whose parked VM did not stop, and
// whose TAP slot could not move off that ID, is refused: the retry would
// be handed the slot that VM uses, and, were its boot to fail, its unwind
// would lift that VM's block. Once the VM is ended and the slot freed, the
// same ID creates again.
func TestNitroCreateRefusesAnIDAHeldVMHolds(t *testing.T) {
	pf := newParkFixture(t, 4)
	p := pf.park(t, entry(1))
	vmID := p.readyIDs()[0]
	vm := pf.vm(vmID)
	ip := vm.parkedSlotIP(pf)
	vm.fakeVMM.shutdownErr, vm.fakeVMM.killErr = errors.New("shutdown (fake)"), errors.New("kill (fake)")
	pf.dial.refuse[pf.socketOf(vmID)] = "adopt"
	pf.rules.seen = func(op, _ string) {
		if op == "block-egress" {
			pf.tap.mu.Lock()
			pf.tap.transferErr = errors.New("store busy (fake)")
			pf.tap.mu.Unlock()
		}
	}
	const id = "sb-retried"
	if _, err := pf.create(t, context.Background(), id, parkedShape(nil)); !errors.Is(err, errParkedVMStuck) {
		t.Fatalf("first create: %v, want errParkedVMStuck", err)
	}
	pf.rules.seen = nil
	// The pool parks a new VM in the stuck one's place. A same-ID retry of
	// the parked shape is refused before it claims: the new VM stays
	// parked, untouched (no claim op reached it, and it was not ended).
	p.refill(context.Background())
	ready := p.readyIDs()
	if len(ready) != 1 || ready[0] == vmID {
		t.Fatalf("parked after the refill: %v", ready)
	}
	fresh := pf.vm(ready[0])
	if _, err := pf.create(t, context.Background(), id, parkedShape(nil)); !errors.Is(err, errParkedVMStuck) {
		t.Fatalf("same-ID retry of the parked shape: %v, want errParkedVMStuck", err)
	}
	if got, ops := p.readyIDs(), pf.dial.opsOf(pf.socketOf(fresh.id)); !slices.Equal(got, ready) || !slices.Equal(ops, []string{"ping"}) || fresh.shutdown {
		t.Fatalf("the refused retry touched the pool: parked %v (was %v), new VM ops %v, ended %v", got, ready, ops, fresh.shutdown)
	}
	spawns := pf.spawns()
	// The same-ID retry, for another image so it would boot cold.
	if _, err := pf.create(t, context.Background(), id, parkedShapeOf("alpine:3.20")); !errors.Is(err, errParkedVMStuck) {
		t.Fatalf("same-ID retry: %v, want errParkedVMStuck", err)
	}
	if s, _ := pf.tap.Get(context.Background(), id); pf.spawns() != spawns || s == nil || s.GuestIP != ip || pf.rules.effective(ip) != "blocked" {
		t.Fatalf("the refused retry spawned %d, slot %+v, address %q", pf.spawns()-spawns, s, pf.rules.effective(ip))
	}
	// Another ID is not refused.
	if _, err := pf.create(t, context.Background(), "sb-other", parkedShapeOf("alpine:3.20")); err != nil {
		t.Fatalf("another ID: %v", err)
	}
	// The VM stops; while its slot still cannot move off the ID, the ID
	// stays refused. Once it moves, it is freed and the ID creates again.
	vm.fakeVMM.killErr = nil
	retryDue(pf.d)
	if !pf.d.heldSlotOwner(id) {
		t.Fatal("a slot that could not move off the ID was let go")
	}
	pf.tap.mu.Lock()
	pf.tap.transferErr = nil
	pf.tap.mu.Unlock()
	retryDue(pf.d)
	if _, err := pf.create(t, context.Background(), id, parkedShapeOf("alpine:3.20")); err != nil {
		t.Fatalf("after the VM is gone: %v", err)
	}
}

// The sweep goes on through every failure, logs it, and frees no slot it
// could not finish with: a live VM whose block cannot be put back is still
// kept; a slot whose TAP device will not go is still freed once its
// address is clear; a slot the store will not release is reported unfreed.
func TestSweepNitroParkedLogsItsFailures(t *testing.T) {
	pf := newParkFixture(t, 4)
	var logs bytes.Buffer
	pf.d.logger = slog.New(slog.NewTextHandler(&logs, nil))
	liveID, _ := newNitroParkedID()
	_, err := pf.tap.Allocate(context.Background(), nitroParkedTapOwner(liveID), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pf.d.noteParkedAlive(liveID, func() error { return errors.New("kill (fake)") })
	pf.rules.failBlock = errors.New("nft: busy (fake)")
	if n := pf.d.SweepNitroParked(context.Background()); n != 0 || !strings.Contains(logs.String(), "could not be blocked again") ||
		len(pf.tap.ownersWith(nitroParkedTapOwner(liveID))) != 1 {
		t.Fatalf("swept %d, owners %v; logs %s", n, pf.tap.ownersWith(nitroParkedTapPrefix), logs.String())
	}
	goneID, _ := newNitroParkedID()
	if _, err := pf.tap.Allocate(context.Background(), nitroParkedTapOwner(goneID), time.Now()); err != nil {
		t.Fatal(err)
	}
	delete(pf.d.parkedAlive, liveID)
	pf.d.held.mu.Lock()
	delete(pf.d.held.m, liveID)
	pf.d.held.mu.Unlock()
	metricNitroParkStuck.Add(-1)
	pf.rules.failBlock = nil
	pf.host.mu.Lock()
	pf.host.removeErr = errors.New("EBUSY (fake)")
	pf.host.mu.Unlock()
	pf.tap.mu.Lock()
	pf.tap.relErr = errors.New("store busy (fake)")
	pf.tap.mu.Unlock()
	if n := pf.d.SweepNitroParked(context.Background()); n != 0 {
		t.Fatalf("swept %d with the store refusing every release", n)
	}
	for _, want := range []string{"leftover TAP device not removed", "leftover TAP slot not freed"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("no %q in %s", want, logs.String())
		}
	}
}

// A held VM's tries are spaced out: after each failed one the next waits
// nitroParkedHeldBackoff, doubled per failure up to
// nitroParkedHeldMaxBackoff, on the pool's clock, so a burst of refills
// (every claim kicks one) spends one try, not all of them. The cap still
// holds.
func TestNitroParkedHeldRetryWaitsOutItsBackoff(t *testing.T) {
	savedTries := nitroParkedHeldTries
	nitroParkedHeldTries = 6
	t.Cleanup(func() { nitroParkedHeldTries = savedTries })
	pf := newParkFixture(t, 4)
	p := pf.park(t, entry(1))
	vmID := p.readyIDs()[0]
	vm := pf.vm(vmID)
	vm.fakeVMM.shutdownErr, vm.fakeVMM.killErr = errors.New("shutdown (fake)"), errors.New("kill (fake)")
	pf.dial.refuse[pf.socketOf(vmID)] = "set_env"
	stuck := counter(metricNitroParkStuck)
	if _, err := pf.create(t, context.Background(), "sb-held", parkedShape(map[string]string{"K": "v"})); err != nil {
		t.Fatalf("create: %v", err)
	}
	t.Cleanup(func() {
		pf.d.held.mu.Lock()
		delete(pf.d.held.m, vmID)
		pf.d.held.mu.Unlock()
		metricNitroParkStuck.Add(-1)
	})
	if counter(metricNitroParkStuck)-stuck != 1 {
		t.Fatal("the VM was not held")
	}
	kills := vm.kills
	at := time.Unix(1_000_000, 0)
	refillAt := func(when time.Time) {
		p.now = func() time.Time { return when }
		p.refill(context.Background())
	}
	// The first try is due at once; a burst at the same instant spends it.
	for range 20 {
		refillAt(at)
	}
	if vm.kills-kills != 1 {
		t.Fatalf("a burst of refills killed %d times, want 1", vm.kills-kills)
	}
	// Each wait: 5 s, 10 s, 20 s, 40 s, then the 60 s cap.
	for i, wait := range []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, time.Minute} {
		refillAt(at.Add(wait - time.Millisecond))
		if vm.kills-kills != i+1 {
			t.Fatalf("try %d ran before its %s wait was over", i+2, wait)
		}
		at = at.Add(wait)
		refillAt(at)
		if vm.kills-kills != i+2 {
			t.Fatalf("try %d did not run once its %s wait was over", i+2, wait)
		}
	}
	// Six tries spent: none after, however late.
	refillAt(at.Add(time.Hour))
	if vm.kills-kills != 6 {
		t.Fatalf("killed %d times, want the cap of 6", vm.kills-kills)
	}
}

// A VM is held once: a second hold of it (the same entry, or a new one for
// the same VM) neither counts it twice nor resets its tries and backoff.
func TestNitroParkedHoldIsOncePerVM(t *testing.T) {
	pf := newParkFixture(t, 4)
	id, _ := newNitroParkedID()
	s, err := pf.tap.Allocate(context.Background(), nitroParkedTapOwner(id), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	stuck := counter(metricNitroParkStuck)
	first := &heldVM{id: id, slot: s, tapOwner: nitroParkedTapOwner(id)}
	if !pf.d.hold(first) {
		t.Fatal("a slot on its parked owner was reported still the sandbox's")
	}
	t.Cleanup(func() {
		pf.d.held.mu.Lock()
		delete(pf.d.held.m, id)
		pf.d.held.mu.Unlock()
		metricNitroParkStuck.Add(-1)
	})
	next := time.Unix(2_000_000, 0)
	pf.d.held.mu.Lock()
	first.tries, first.nextTry = 3, next
	pf.d.held.mu.Unlock()
	pf.d.hold(first)
	pf.d.hold(&heldVM{id: id, slot: s, tapOwner: nitroParkedTapOwner(id)})
	pf.d.held.mu.Lock()
	got := pf.d.held.m[id]
	pf.d.held.mu.Unlock()
	if got != first || got.tries != 3 || !got.nextTry.Equal(next) {
		t.Fatalf("held %+v, want the first entry with its 3 tries", got)
	}
	if n := counter(metricNitroParkStuck) - stuck; n != 1 {
		t.Fatalf("stuck +%d after three holds of one VM, want +1", n)
	}
}

// A create refused because a held VM still holds its TAP slot is a
// capacity answer: 503 with Retry-After, which clients and the cluster's
// recreate retry, not the 400 of an unclassified error.
func TestErrParkedVMStuckIsRetryable(t *testing.T) {
	err := fmt.Errorf("firecracker runtime: sandbox sb-x: %w; the parked pool keeps trying to end it", errParkedVMStuck)
	c := apihttp.Classify(err)
	if c.Status != http.StatusServiceUnavailable || c.RetryAfter <= 0 {
		t.Fatalf("classified %d (Retry-After %d), want 503 with Retry-After", c.Status, c.RetryAfter)
	}
	if !errors.Is(err, capacity.ErrCapacityExceeded) {
		t.Fatal("not a capacity error")
	}
}

// The sweep's list is a plain read, older than any change made after it.
// A listed slot that changed hands before a step keeps its TAP device, its
// address and its rules, and is never counted freed: moved to a sandbox
// (before the sweep, after the TAP removal, or even during the clear, where
// only the free can still tell), given back and taken by a sandbox, or
// given back while its owner took another TAP.
func TestSweepNitroParkedLeavesASlotThatChangedHands(t *testing.T) {
	toSandbox := func(t *testing.T, pf *parkFixture, owner string) {
		if _, err := pf.tap.Transfer(context.Background(), owner, "sb-x", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name string
		move func(t *testing.T, pf *parkFixture, owner string)
		// at is when the move runs: "act" before the sweep reaches the
		// slot, "clear" after the TAP removal, "release" during the clear.
		at          string
		wantRemoves int
	}{
		{name: "moved to a sandbox before the sweep", at: "act", move: toSandbox},
		{name: "moved to a sandbox after the TAP removal", at: "clear", move: toSandbox, wantRemoves: 1},
		{name: "moved to a sandbox during the clear", at: "release", move: toSandbox, wantRemoves: 1},
		{name: "freed and taken by a sandbox", at: "act", move: func(t *testing.T, pf *parkFixture, owner string) {
			if err := pf.tap.Release(context.Background(), owner); err != nil {
				t.Fatal(err)
			}
			if _, err := pf.tap.Allocate(context.Background(), "sb-x", time.Now()); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "the owner holds another TAP now", at: "act", move: func(t *testing.T, pf *parkFixture, owner string) {
			if err := pf.tap.Release(context.Background(), owner); err != nil {
				t.Fatal(err)
			}
			for _, id := range []string{"sb-x", owner} { // sb-x gets the listed slot again
				if _, err := pf.tap.Allocate(context.Background(), id, time.Now()); err != nil {
					t.Fatal(err)
				}
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pf := newParkFixture(t, 4)
			pf.tap.reuse = true
			id, _ := newNitroParkedID()
			owner := nitroParkedTapOwner(id)
			s, err := pf.tap.Allocate(context.Background(), owner, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			listed := *s
			_ = pf.rules.BlockAllEgress(s.GuestIP) // the new owner's own rule
			pf.host.mu.Lock()
			removes := pf.host.removeCalls
			pf.host.mu.Unlock()
			switch tc.at {
			case "act":
				tc.move(t, pf, owner)
			case "clear":
				pf.host.mu.Lock()
				pf.host.onRemove = func(string) { tc.move(t, pf, owner) }
				pf.host.mu.Unlock()
			case "release":
				var once sync.Once
				pf.rules.seen = func(op, _ string) {
					if op == "clear-egress" {
						once.Do(func() { tc.move(t, pf, owner) })
					}
				}
			}
			if pf.d.sweepParkedSlot(context.Background(), owner, &listed) {
				t.Fatal("reported freed a slot that changed hands")
			}
			got, _ := pf.tap.Get(context.Background(), "sb-x")
			if got == nil || got.TapName != listed.TapName {
				t.Fatalf("sb-x holds %+v, want %s", got, listed.TapName)
			}
			// During the clear only the free can still tell: the address
			// was cleared before the move was seen.
			if tc.at != "release" && pf.rules.effective(listed.GuestIP) != "blocked" {
				t.Fatalf("sb-x's address was cleared: %q", pf.rules.effective(listed.GuestIP))
			}
			pf.host.mu.Lock()
			removed := pf.host.removeCalls - removes
			pf.host.mu.Unlock()
			if removed != tc.wantRemoves {
				t.Fatalf("TAP removes %d, want %d", removed, tc.wantRemoves)
			}
		})
	}
}

// With no guest firewall on this start, the sweep cannot take an earlier
// start's park block off a parked address (the kernel may still hold it),
// so it frees no parked slot: each is held, counted in
// aerolvm_nitro_pool_stuck, and no create is handed its address. A slot it
// cannot read again is left as it is.
func TestSweepNitroParkedHoldsSlotsWithoutAFirewall(t *testing.T) {
	pf := newParkFixture(t, 4)
	var logs bytes.Buffer
	pf.d.logger = slog.New(slog.NewTextHandler(&logs, nil))
	pf.d.netRules = nil
	id, _ := newNitroParkedID()
	owner := nitroParkedTapOwner(id)
	if _, err := pf.tap.Allocate(context.Background(), owner, time.Now()); err != nil {
		t.Fatal(err)
	}
	stuck := counter(metricNitroParkStuck)
	if n := pf.d.SweepNitroParked(context.Background()); n != 0 {
		t.Fatalf("swept %d with no firewall", n)
	}
	t.Cleanup(func() {
		pf.d.held.mu.Lock()
		delete(pf.d.held.m, id)
		pf.d.held.mu.Unlock()
		metricNitroParkStuck.Add(-1)
	})
	if len(pf.tap.ownersWith(nitroParkedTapPrefix)) != 1 || counter(metricNitroParkStuck)-stuck != 1 ||
		!strings.Contains(logs.String(), "no guest firewall on this start") {
		t.Fatalf("parked owners %v, stuck +%d; logs %s", pf.tap.ownersWith(nitroParkedTapPrefix), counter(metricNitroParkStuck)-stuck, logs.String())
	}
	// A held slot is not freed by a retry with no firewall either.
	retryDue(pf.d)
	if len(pf.tap.ownersWith(nitroParkedTapPrefix)) != 1 {
		t.Fatal("a retry with no firewall freed the slot")
	}

	pf.tap.mu.Lock()
	pf.tap.getErr = errors.New("store busy (fake)")
	pf.tap.mu.Unlock()
	other, _ := newNitroParkedID()
	pf.tap.mu.Lock()
	pf.tap.owners[nitroParkedTapOwner(other)] = &TapSlot{TapName: "fctap-other", GuestIP: "172.16.99.2"}
	pf.tap.mu.Unlock()
	pf.host.mu.Lock()
	removes := pf.host.removeCalls
	pf.host.mu.Unlock()
	stuck = counter(metricNitroParkStuck)
	if pf.d.sweepParkedSlot(context.Background(), nitroParkedTapOwner(other), &TapSlot{TapName: "fctap-other", GuestIP: "172.16.99.2"}) ||
		!strings.Contains(logs.String(), "not read again") {
		t.Fatalf("a slot it could not read again: logs %s", logs.String())
	}
	pf.host.mu.Lock()
	removed := pf.host.removeCalls - removes
	pf.host.mu.Unlock()
	if removed != 0 || counter(metricNitroParkStuck) != stuck {
		t.Fatalf("a slot it could not read again was acted on: TAP removes %d, stuck +%d", removed, counter(metricNitroParkStuck)-stuck)
	}
}
