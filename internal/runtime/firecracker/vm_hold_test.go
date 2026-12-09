package firecracker

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// holdDeny is the egress list every sandbox in these tests has on its
// address: a rule that must stay while its VM may run, and go with it.
var holdDeny = []string{"10.0.0.0/8"}

// holdBackends: a sandbox's VM is held the same way on both.
var holdBackends = []struct {
	name  string
	nitro bool
}{{name: "kvm"}, {name: "nitro", nitro: true}}

// newHoldFixture is the parked pool's fixture, on KVM or Nitro, with no
// parked pool: a TAP pool that moves and frees slots as the store does, a
// guest firewall that keeps each address's rules, and a fake VM per spawn.
func newHoldFixture(t *testing.T, nitro bool) *parkFixture {
	t.Helper()
	pf := newParkFixture(t, 4)
	if !nitro {
		pf.d.cfg.Backend = config.FirecrackerBackendKVM
		pf.d.budget = nil
	}
	return pf
}

// holdReq is a create both backends boot cold, with holdDeny on it.
func holdReq() models.CreateSandboxRequest {
	return models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 512, NetworkDenyOut: holdDeny}
}

// runningSandbox makes id a sandbox whose VM runs, as a create leaves one:
// a TAP slot, holdDeny on its address, its share on Nitro, and vm
// registered as its VM. It returns the sandbox as the service hands it to
// Destroy, and its slot.
func (pf *parkFixture) runningSandbox(t *testing.T, id string, vm VMMHandle) (*models.Sandbox, *TapSlot) {
	t.Helper()
	slot, err := pf.tap.Allocate(context.Background(), id, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := pf.rules.ApplyEgressPolicy(slot.GuestIP, nil, holdDeny); err != nil {
		t.Fatal(err)
	}
	if pf.d.budget != nil {
		if _, err := pf.d.budget.reserve(id, 1, pf.d.nitroNeed(512, false)); err != nil {
			t.Fatal(err)
		}
	}
	pf.d.register(id, newFakeClient(), vm, slot.VsockCID, true, firecracker.NestedVirtOff)
	return &models.Sandbox{ID: id, ContainerIP: slot.GuestIP, NetworkDenyOut: holdDeny}, slot
}

// failStartOf makes the cold boot of id fail at InstanceStart, after its VM
// process started, so the create's unwind has a VM to stop.
func (pf *parkFixture) failStartOf(id string) {
	c := newFakeClient()
	c.actionErr = errors.New("InstanceStart: refused (fake)")
	pf.mu.Lock()
	pf.clients[filepath.Join(pf.d.cfg.RunDir, id, "api.sock")] = c
	pf.mu.Unlock()
}

// ctxPool is the TAP pool with the store's answer to a cancelled context:
// a read or a write on one fails, as database/sql's do.
type ctxPool struct{ *parkTapPool }

func (p ctxPool) Get(ctx context.Context, id string) (*TapSlot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return p.parkTapPool.Get(ctx, id)
}

func (p ctxPool) Release(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return p.parkTapPool.Release(ctx, id)
}

// cancelledVMM's Shutdown is vmm.Shutdown on a VM that has not exited when
// the caller gives up: it waits out the grace, and returns the cancel
// without the SIGKILL the grace would end in.
type cancelledVMM struct {
	*fakeVMM
	waiting chan struct{}
}

func (v *cancelledVMM) Shutdown(ctx context.Context, _ time.Duration) error {
	v.fakeVMM.shutdown, v.fakeVMM.graceful = true, true
	close(v.waiting)
	<-ctx.Done()
	return ctx.Err()
}

// assertHeld checks that id's VM is held with everything it uses: its slot
// still id's, holdDeny still on its address, its run dir, its share (moved
// off the sandbox on Nitro), and that a create and a start under id are
// refused.
func assertHeld(t *testing.T, pf *parkFixture, id string, slot *TapSlot, vm *fakeVMM) {
	t.Helper()
	if s, _ := pf.tap.Get(context.Background(), id); s == nil || s.TapName != slot.TapName {
		t.Fatalf("the held VM's slot is %+v, want %s still %s's", s, slot.TapName, id)
	}
	if got := pf.rules.effective(slot.GuestIP); got != "open |10.0.0.0/8" {
		t.Fatalf("the held VM's address holds %q, want its lists still on", got)
	}
	if vm.cleaned {
		t.Fatal("the held VM's run dir was removed")
	}
	if pf.d.budget != nil {
		if _, ok := pf.d.budget.holding(nitroStuckOwner(id)); !ok {
			t.Fatal("the held VM's share was given back")
		}
	}
	if _, err := pf.create(t, context.Background(), id, holdReq()); !errors.Is(err, errVMStuck) || !errors.Is(err, capacity.ErrCapacityExceeded) {
		t.Fatalf("a create under a held ID: %v, want errVMStuck (a capacity error)", err)
	}
	if _, err := pf.d.StartWithIdentityEnv(context.Background(), id, id, "tok", nil); !errors.Is(err, errVMStuck) {
		t.Fatalf("a start under a held ID: %v, want errVMStuck", err)
	}
}

// assertFreed checks that everything id's VM used went back: its slot, the
// rules on its address, its run dir and its share.
func assertFreed(t *testing.T, pf *parkFixture, id string, slot *TapSlot, vm *fakeVMM) {
	t.Helper()
	if s, _ := pf.tap.Get(context.Background(), id); s != nil {
		t.Fatalf("%s still holds %+v", id, s)
	}
	if got := pf.rules.effective(slot.GuestIP); got != "open" {
		t.Fatalf("the freed address holds %q, want nothing", got)
	}
	if !vm.cleaned {
		t.Fatal("the run dir was not removed")
	}
	if pf.d.budget != nil {
		for _, owner := range []string{id, nitroStuckOwner(id)} {
			if _, ok := pf.d.budget.holding(owner); ok {
				t.Fatalf("a share is still held under %s", owner)
			}
		}
	}
}

// Destroy gives a VM's slot and rules back only once the VM is down: at
// once when it is gone already or its shutdown works, after a Kill when the
// shutdown fails, the caller's cancel included (the Kill and the rest of
// the destroy still run), and never while it may still run. A VM neither
// ended is held: counted, its create and start refused, killed again by
// the retry, and freed once a kill works.
func TestDestroyFreesTheSlotOnlyOnceTheVMIsDown(t *testing.T) {
	shutdownErr, killErr := errors.New("SIGTERM: no exit (fake)"), errors.New("root helper: no answer (fake)")
	for _, backend := range holdBackends {
		for _, tc := range []struct {
			name                 string
			shutdownErr, killErr error
			// cancel: the caller gives up while Shutdown waits out its grace.
			cancel    bool
			wantKills int
			held      bool
		}{
			{name: "the VM is gone already"},
			{name: "the shutdown fails and the kill works", shutdownErr: shutdownErr, wantKills: 1},
			{name: "the caller cancels mid-shutdown", cancel: true, wantKills: 1},
			{name: "the shutdown and the kill fail", shutdownErr: shutdownErr, killErr: killErr, wantKills: 1, held: true},
			{name: "the caller cancels and the kill fails", cancel: true, killErr: killErr, wantKills: 1, held: true},
		} {
			t.Run(backend.name+"/"+tc.name, func(t *testing.T) {
				pf := newHoldFixture(t, backend.nitro)
				pf.d.SetPool(ctxPool{pf.tap})
				vm := &fakeVMM{shutdownErr: tc.shutdownErr, killErr: tc.killErr}
				var handle VMMHandle = vm
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if tc.cancel {
					cv := &cancelledVMM{fakeVMM: vm, waiting: make(chan struct{})}
					go func() { <-cv.waiting; cancel() }()
					handle = cv
				}
				sb, slot := pf.runningSandbox(t, "sb-1", handle)
				stuck, parkStuck := counter(metricFirecrackerStuckVMs), counter(metricNitroParkStuck)

				err := pf.d.Destroy(ctx, sb)
				if vm.kills != tc.wantKills {
					t.Fatalf("killed %d times, want %d", vm.kills, tc.wantKills)
				}
				if counter(metricNitroParkStuck) != parkStuck {
					t.Fatal("a sandbox's VM was counted as a parked one")
				}
				if !tc.held {
					if err != nil {
						t.Fatalf("Destroy: %v", err)
					}
					assertFreed(t, pf, "sb-1", slot, vm)
					if counter(metricFirecrackerStuckVMs) != stuck {
						t.Fatal("a VM that went down was counted as stuck")
					}
					return
				}
				if !errors.Is(err, errVMStuck) || !errors.Is(err, capacity.ErrCapacityExceeded) {
					t.Fatalf("Destroy of a VM that did not stop: %v, want errVMStuck (a capacity error)", err)
				}
				if counter(metricFirecrackerStuckVMs)-stuck != 1 {
					t.Fatalf("stuck +%d, want +1", counter(metricFirecrackerStuckVMs)-stuck)
				}
				assertHeld(t, pf, "sb-1", slot, vm)
				// The retry tries the kill again; while it fails, nothing goes.
				retryDue(pf.d)
				if vm.kills != 2 {
					t.Fatalf("killed %d times after a retry, want 2", vm.kills)
				}
				assertHeld(t, pf, "sb-1", slot, vm)
				vm.killErr = nil
				retryDue(pf.d)
				assertFreed(t, pf, "sb-1", slot, vm)
				if counter(metricFirecrackerStuckVMs) != stuck {
					t.Fatalf("stuck %d, want %d once the VM is gone", counter(metricFirecrackerStuckVMs), stuck)
				}
				// The ID is free again, and the next Destroy finds nothing.
				if _, err := pf.create(t, context.Background(), "sb-1", holdReq()); err != nil {
					t.Fatalf("a create under a freed ID: %v", err)
				}
			})
		}
	}
}

// A failed cold create's unwind gives the VM's slot, rules and share back
// only once the VM is down: at once when it went down, after a Kill when
// its shutdown failed. One neither ended is held, its ID refused, and its
// address observer told only when the retry frees the slot.
func TestFailedColdCreateFreesTheSlotOnlyOnceTheVMIsDown(t *testing.T) {
	shutdownErr, killErr := errors.New("SIGTERM: no exit (fake)"), errors.New("root helper: no answer (fake)")
	for _, backend := range holdBackends {
		for _, tc := range []struct {
			name                 string
			shutdownErr, killErr error
			wantKills            int
			held                 bool
		}{
			{name: "the VM goes down"},
			{name: "the shutdown fails and the kill works", shutdownErr: shutdownErr, wantKills: 1},
			{name: "the shutdown and the kill fail", shutdownErr: shutdownErr, killErr: killErr, wantKills: 1, held: true},
		} {
			t.Run(backend.name+"/"+tc.name, func(t *testing.T) {
				pf := newHoldFixture(t, backend.nitro)
				pf.failStartOf("sb-c")
				pf.vmErr = func(v *fakeVMM) { v.shutdownErr, v.killErr = tc.shutdownErr, tc.killErr }
				obs := &fcAddrObserver{}
				stuck := counter(metricFirecrackerStuckVMs)

				_, err := pf.create(t, sbruntime.WithAddressObserver(context.Background(), obs), "sb-c", holdReq())
				if err == nil || !strings.Contains(err.Error(), "InstanceStart") {
					t.Fatalf("create: %v, want its InstanceStart failure", err)
				}
				vm := pf.vm("sb-c").fakeVMM
				if !vm.started || vm.kills != tc.wantKills {
					t.Fatalf("started %v, killed %d times, want %d", vm.started, vm.kills, tc.wantKills)
				}
				if len(obs.known) != 1 {
					t.Fatalf("the create reported %v", obs.known)
				}
				slot := &TapSlot{GuestIP: obs.known[0]}
				if !tc.held {
					assertFreed(t, pf, "sb-c", slot, vm)
					if len(obs.released) != 1 || counter(metricFirecrackerStuckVMs) != stuck {
						t.Fatalf("released %v, stuck %d (want %d)", obs.released, counter(metricFirecrackerStuckVMs), stuck)
					}
					return
				}
				if counter(metricFirecrackerStuckVMs)-stuck != 1 || len(obs.released) != 0 {
					t.Fatalf("stuck +%d, released %v", counter(metricFirecrackerStuckVMs)-stuck, obs.released)
				}
				s, _ := pf.tap.Get(context.Background(), "sb-c")
				if s == nil {
					t.Fatal("the held VM's slot was released")
				}
				assertHeld(t, pf, "sb-c", s, vm)
				vm.killErr = nil
				retryDue(pf.d)
				assertFreed(t, pf, "sb-c", s, vm)
				if len(obs.released) != 1 || counter(metricFirecrackerStuckVMs) != stuck {
					t.Fatalf("released %v, stuck %d (want %d)", obs.released, counter(metricFirecrackerStuckVMs), stuck)
				}
			})
		}
	}
}

// slowVMM's Shutdown waits until the test answers for it.
type slowVMM struct {
	*fakeVMM
	entered chan struct{}
	answer  chan error
}

func (v *slowVMM) Shutdown(context.Context, time.Duration) error {
	v.fakeVMM.shutdown = true
	close(v.entered)
	return <-v.answer
}

// Destroy twice, one after the other or at once, is safe: the slot goes
// back once, never while the VM may still run, and never another
// sandbox's. A duplicate waits for the first; one that cannot wait gives
// up and frees nothing.
func TestDestroyTwice(t *testing.T) {
	t.Run("one after the other", func(t *testing.T) {
		pf := newHoldFixture(t, false)
		pf.tap.reuse = true
		sb, slot := pf.runningSandbox(t, "sb-1", &fakeVMM{})
		if err := pf.d.Destroy(context.Background(), sb); err != nil {
			t.Fatal(err)
		}
		// The freed slot goes to the next sandbox, with its own rules.
		_, next := pf.runningSandbox(t, "sb-2", &fakeVMM{})
		if next.TapName != slot.TapName {
			t.Fatalf("the next sandbox got %s, want the freed %s", next.TapName, slot.TapName)
		}
		if err := pf.d.Destroy(context.Background(), sb); err != nil {
			t.Fatalf("a second Destroy: %v", err)
		}
		if s, _ := pf.tap.Get(context.Background(), "sb-2"); s == nil || pf.rules.effective(next.GuestIP) != "open |10.0.0.0/8" {
			t.Fatalf("the second Destroy touched the next sandbox's slot %+v or rules %q", s, pf.rules.effective(next.GuestIP))
		}
	})
	for _, tc := range []struct {
		name string
		// shutdownErr is the first Destroy's Shutdown answer; killErr the
		// VM's Kill answer.
		shutdownErr, killErr error
		held                 bool
	}{
		{name: "at once: the VM goes down"},
		{name: "at once: the VM does not stop", shutdownErr: errors.New("no exit (fake)"), killErr: errors.New("no answer (fake)"), held: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pf := newHoldFixture(t, false)
			vm := &slowVMM{fakeVMM: &fakeVMM{killErr: tc.killErr}, entered: make(chan struct{}), answer: make(chan error)}
			sb, slot := pf.runningSandbox(t, "sb-1", vm)
			first := make(chan error, 1)
			go func() { first <- pf.d.Destroy(context.Background(), sb) }()
			<-vm.entered
			// The first still waits on the VM.
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			err := pf.d.Destroy(ctx, sb)
			cancel()
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("a duplicate that could not wait: %v", err)
			}
			if s, _ := pf.tap.Get(context.Background(), "sb-1"); s == nil || pf.rules.effective(slot.GuestIP) != "open |10.0.0.0/8" {
				t.Fatal("a duplicate Destroy freed the slot while the first still stopped the VM")
			}
			second := make(chan error, 1)
			go func() { second <- pf.d.Destroy(context.Background(), sb) }()
			vm.answer <- tc.shutdownErr
			errFirst, errSecond := <-first, <-second
			if !tc.held {
				if errFirst != nil || errSecond != nil {
					t.Fatalf("Destroys: %v, %v", errFirst, errSecond)
				}
				assertFreed(t, pf, "sb-1", slot, vm.fakeVMM)
				return
			}
			if !errors.Is(errFirst, errVMStuck) || !errors.Is(errSecond, errVMStuck) {
				t.Fatalf("Destroys of a VM that does not stop: %v, %v", errFirst, errSecond)
			}
			// The second tried the kill again, and kept everything.
			if vm.kills != 2 {
				t.Fatalf("killed %d times, want 2", vm.kills)
			}
			assertHeld(t, pf, "sb-1", slot, vm.fakeVMM)
			vm.killErr = nil
			if err := pf.d.Destroy(context.Background(), sb); err != nil {
				t.Fatal(err)
			}
			assertFreed(t, pf, "sb-1", slot, vm.fakeVMM)
		})
	}
}

// After the retry's last try a held VM stays held, and says so once; a
// Destroy of its sandbox still tries, and frees it once the kill works.
func TestDestroyRetriesAHeldVMPastItsLastTry(t *testing.T) {
	saved := nitroParkedHeldTries
	nitroParkedHeldTries = 2
	t.Cleanup(func() { nitroParkedHeldTries = saved })
	pf := newHoldFixture(t, false)
	var logs bytes.Buffer
	pf.d.logger = slog.New(slog.NewTextHandler(&logs, nil))
	vm := &fakeVMM{shutdownErr: errors.New("no exit (fake)"), killErr: errors.New("no answer (fake)")}
	sb, slot := pf.runningSandbox(t, "sb-1", vm)
	if err := pf.d.Destroy(context.Background(), sb); !errors.Is(err, errVMStuck) {
		t.Fatal(err)
	}
	for range 4 {
		retryDue(pf.d)
	}
	if vm.kills != 3 || strings.Count(logs.String(), "giving up on a held VM") != 1 ||
		!strings.Contains(logs.String(), "until a destroy of its sandbox ends it") {
		t.Fatalf("killed %d times, want 3; logs %s", vm.kills, logs.String())
	}
	if pf.d.heldTriesLeft() {
		t.Fatal("a VM past its last try still counts as one to retry")
	}
	if err := pf.d.Destroy(context.Background(), sb); !errors.Is(err, errVMStuck) || vm.kills != 4 {
		t.Fatalf("a Destroy past the last try: %v, killed %d times", err, vm.kills)
	}
	vm.killErr = nil
	if err := pf.d.Destroy(context.Background(), sb); err != nil {
		t.Fatal(err)
	}
	assertFreed(t, pf, "sb-1", slot, vm)
}

// lockedVMM is a VM handle the retrier's goroutine and the test can both
// use: its Kill answer and counts sit behind a lock.
type lockedVMM struct {
	fakeVMM
	mu sync.Mutex
}

func (v *lockedVMM) Shutdown(context.Context, time.Duration) error {
	return errors.New("no exit (fake)")
}

func (v *lockedVMM) Kill() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.fakeVMM.Kill()
}

func (v *lockedVMM) Cleanup() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.fakeVMM.Cleanup()
}

func (v *lockedVMM) set(killErr error) {
	v.mu.Lock()
	v.killErr = killErr
	v.mu.Unlock()
}

func (v *lockedVMM) killCount() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.kills
}

// On a node with no parked pool the driver's own retrier tries a held VM
// again, frees what it kept once a kill works, and then stops.
func TestHeldVMRetrierFreesTheSlotAndStops(t *testing.T) {
	savedEvery, savedBackoff, savedMax, savedTries := heldRetryEvery, nitroParkedHeldBackoff, nitroParkedHeldMaxBackoff, nitroParkedHeldTries
	// Tries enough that a millisecond backoff never spends them all before
	// the kill is let through.
	heldRetryEvery, nitroParkedHeldBackoff, nitroParkedHeldMaxBackoff, nitroParkedHeldTries = time.Millisecond, time.Millisecond, time.Millisecond, 1<<30
	pf := newHoldFixture(t, false)
	t.Cleanup(func() {
		// Only once the retrier is gone: it reads these.
		waitFor(t, func() bool {
			pf.d.held.mu.Lock()
			defer pf.d.held.mu.Unlock()
			return !pf.d.held.retrying
		})
		heldRetryEvery, nitroParkedHeldBackoff, nitroParkedHeldMaxBackoff, nitroParkedHeldTries = savedEvery, savedBackoff, savedMax, savedTries
	})
	vm := &lockedVMM{fakeVMM: fakeVMM{killErr: errors.New("no answer (fake)")}}
	sb, _ := pf.runningSandbox(t, "sb-1", vm)
	stuck := counter(metricFirecrackerStuckVMs)
	if err := pf.d.Destroy(context.Background(), sb); !errors.Is(err, errVMStuck) {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return vm.killCount() >= 3 })
	vm.set(nil)
	waitFor(t, func() bool {
		s, _ := pf.tap.Get(context.Background(), "sb-1")
		return s == nil && counter(metricFirecrackerStuckVMs) == stuck
	})
	waitFor(t, func() bool {
		pf.d.held.mu.Lock()
		defer pf.d.held.mu.Unlock()
		return !pf.d.held.retrying
	})
}

// gatedKillVMM is a VM whose Kill fails, until armed; an armed Kill says
// it has started (entered) and waits for the test (release), then works.
type gatedKillVMM struct {
	lockedVMM
	armed            bool
	entered, release chan struct{}
}

func (v *gatedKillVMM) Kill() error {
	v.mu.Lock()
	armed := v.armed
	v.mu.Unlock()
	if !armed {
		return v.lockedVMM.Kill()
	}
	v.entered <- struct{}{}
	<-v.release
	v.set(nil)
	return v.lockedVMM.Kill()
}

// Every try at a held VM holds retryMu while it changes it: the parked
// pool's refill, the driver's retrier and a Destroy of the sandbox never
// try one VM at once, so it is never given back (or counted out) twice.
func TestHeldVMTriesTakeTurns(t *testing.T) {
	for _, tc := range []struct {
		name string
		try  func(d *Driver, sb *models.Sandbox)
	}{
		{name: "a retry", try: func(d *Driver, _ *models.Sandbox) { retryDue(d) }},
		{name: "a destroy", try: func(d *Driver, sb *models.Sandbox) { _ = d.Destroy(context.Background(), sb) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pf := newHoldFixture(t, false)
			vm := &gatedKillVMM{lockedVMM: lockedVMM{fakeVMM: fakeVMM{killErr: errors.New("no answer (fake)")}},
				entered: make(chan struct{}), release: make(chan struct{})}
			sb, _ := pf.runningSandbox(t, "sb-1", vm)
			stuck := counter(metricFirecrackerStuckVMs)
			if err := pf.d.Destroy(context.Background(), sb); !errors.Is(err, errVMStuck) {
				t.Fatal(err)
			}
			vm.mu.Lock()
			vm.armed = true
			vm.mu.Unlock()
			done := make(chan struct{})
			go func() { tc.try(pf.d, sb); close(done) }()
			<-vm.entered
			if pf.d.held.retryMu.TryLock() {
				pf.d.held.retryMu.Unlock()
				t.Fatal("a try changes a held VM without holding retryMu")
			}
			close(vm.release)
			<-done
			if got := counter(metricFirecrackerStuckVMs); got != stuck {
				t.Fatalf("stuck %d, want %d", got, stuck)
			}
		})
	}
}

// A Destroy that finds no VM held never waits on retryMu, which a retry
// holds for as long as its kill of some other VM takes.
func TestDestroyWithNothingHeldDoesNotWaitOnRetries(t *testing.T) {
	pf := newHoldFixture(t, false)
	// A stopped sandbox: a slot, no VM.
	if _, err := pf.tap.Allocate(context.Background(), "sb-stopped", time.Now()); err != nil {
		t.Fatal(err)
	}
	pf.d.held.retryMu.Lock()
	defer pf.d.held.retryMu.Unlock()
	done := make(chan error, 1)
	go func() { done <- pf.d.Destroy(context.Background(), &models.Sandbox{ID: "sb-stopped"}) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
		if s, _ := pf.tap.Get(context.Background(), "sb-stopped"); s != nil {
			t.Fatalf("the slot %+v was not freed", s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a Destroy with nothing held waited on a retry")
	}
}
