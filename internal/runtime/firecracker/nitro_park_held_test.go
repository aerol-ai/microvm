package firecracker

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
)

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
			pf.d.retryHeld(context.Background())
			if len(pf.tap.ownersWith(nitroParkedTapPrefix)) != 1 || counter(metricNitroParkStuck)-stuck != 1 {
				t.Fatal("a retry whose clear failed freed the slot")
			}
			pf.rules.forgetErr = nil
			pf.d.retryHeld(context.Background())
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
			pf.d.retryHeld(context.Background())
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
		pf.d.retryHeld(context.Background()) // still fails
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
		pf.d.retryHeld(context.Background())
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
		pf.d.retryHeld(context.Background())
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
			pf.d.retryHeld(context.Background())
			if kills != 1 || pf.rules.effective(s.GuestIP) != "blocked" {
				t.Fatalf("kills %d, address %q", kills, pf.rules.effective(s.GuestIP))
			}
			killErr = nil
			pf.d.retryHeld(context.Background())
			if pf.rules.effective(s.GuestIP) != "open" || len(pf.tap.ownersWith(nitroParkedTapPrefix)) != 0 || counter(metricNitroParkStuck) != stuck {
				t.Fatalf("after the kill: address %q, owners %v", pf.rules.effective(s.GuestIP), pf.tap.ownersWith(nitroParkedTapPrefix))
			}
		})
	}
}

// AdoptRunningVMs notes a parked VM it could not kill, with a way to try
// again; one it killed, and a VM of another kind, are not noted.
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
	before := len(host.killed)
	host.mu.Unlock()
	if err := d.parkedAlive[stuckID](); err == nil {
		t.Fatal("the noted kill does not try the VM again")
	}
	host.mu.Lock()
	defer host.mu.Unlock()
	if len(host.killed) != before+1 || host.killed[len(host.killed)-1] != 300 {
		t.Fatalf("killed %v", host.killed)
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
	pf.d.retryHeld(context.Background())
	if !pf.d.heldSlotOwner(id) {
		t.Fatal("a slot that could not move off the ID was let go")
	}
	pf.tap.mu.Lock()
	pf.tap.transferErr = nil
	pf.tap.mu.Unlock()
	pf.d.retryHeld(context.Background())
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
