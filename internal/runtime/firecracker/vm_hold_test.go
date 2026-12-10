package firecracker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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
	pf.d.register(id, newFakeClient(), vm, slot.VsockCID, true, vmFacts{NestedVirt: firecracker.NestedVirtOff})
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

// The service's policy retry counts a Firecracker "started" with no address
// as running at the row's address (runningAt) because the driver says its
// Inspect never reports one. That answer must stay false, and true to what
// Inspect does: a running VM comes back started, with no address.
func TestDriverInspectReportsNoAddress(t *testing.T) {
	d := New(Config{}, nil)
	if r, ok := sbruntime.Runtime(d).(sbruntime.InspectAddressReporter); !ok || r.InspectReportsAddress() {
		t.Fatal("the driver must say its Inspect reports no address")
	}
	d.mu.Lock()
	d.clients["sb-run"] = &runningClient{}
	d.mu.Unlock()
	st, err := d.Inspect(context.Background(), "sb-run")
	if err != nil || st == nil || st.Status != models.SandboxStatusStarted || st.ContainerIP != "" {
		t.Fatalf("Inspect of a running VM: %+v, %v; want started with no address", st, err)
	}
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
	if got := pf.rules.effective(slot.GuestIP); got != "blocked |10.0.0.0/8" {
		t.Fatalf("the held VM's address holds %q, want it blocked with its lists still on", got)
	}
	if vm.cleaned {
		t.Fatal("the held VM's run dir was removed")
	}
	// Not gone: reconcile keeps the row on an error, and would reap it on
	// (nil, nil) or a not-found.
	if st, err := pf.d.Inspect(context.Background(), id); !errors.Is(err, errVMStuck) || sbruntime.InstanceGone(st, err) {
		t.Fatalf("Inspect of a held VM: %+v, %v; want errVMStuck, not gone", st, err)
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
				// The Destroy's address observer (the egress gateway detach)
				// is told once, before the slot goes back: by the Destroy, or
				// by the retry that ends a held VM.
				obs := &fcAddrObserver{}
				ctx, cancel := context.WithCancel(sbruntime.WithAddressObserver(context.Background(), obs))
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
					if counter(metricFirecrackerStuckVMs) != stuck || len(obs.released) != 1 {
						t.Fatalf("stuck %d (want %d), observer told %v", counter(metricFirecrackerStuckVMs), stuck, obs.released)
					}
					return
				}
				if len(obs.released) != 0 {
					t.Fatalf("the observer was told %v while the VM may still run", obs.released)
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
				if len(obs.released) != 1 || obs.released[0] != slot.GuestIP {
					t.Fatalf("the Destroy's observer was told %v once the VM was gone, want [%s]", obs.released, slot.GuestIP)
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
			recvWithin(t, vm.entered, "the first Destroy in Shutdown")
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
			errFirst, errSecond := recvWithin(t, first, "the first Destroy"), recvWithin(t, second, "the second Destroy")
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

// A sandbox's held VM has no last try: the parked pool stops after
// nitroParkedHeldTries because a restart's sweep frees parked slots by
// prefix, and nothing would ever free a sandbox's. It says so once, at
// that many tries, and keeps trying at the longest backoff; a Destroy of
// its sandbox tries too. Once a kill works, all of it goes back.
func TestHeldSandboxVMHasNoLastTry(t *testing.T) {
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
	for range 5 {
		retryDue(pf.d)
	}
	if vm.kills != 6 {
		t.Fatalf("killed %d times, want 6 (the Destroy, then every retry)", vm.kills)
	}
	if strings.Count(logs.String(), "has still not stopped") != 1 || strings.Contains(logs.String(), "giving up") {
		t.Fatalf("logs %s: want one 'has still not stopped' line and no give-up", logs.String())
	}
	if !pf.d.heldTriesLeft() {
		t.Fatal("a sandbox's held VM stopped counting as one to retry")
	}
	if err := pf.d.Destroy(context.Background(), sb); !errors.Is(err, errVMStuck) || vm.kills != 7 {
		t.Fatalf("a Destroy of a held sandbox: %v, killed %d times", err, vm.kills)
	}
	vm.killErr = nil
	retryDue(pf.d)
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
// again, past the parked pool's last try, frees what it kept once a kill
// works, and then stops.
func TestHeldVMRetrierFreesTheSlotAndStops(t *testing.T) {
	savedEvery, savedBackoff, savedMax, savedTries, savedLate := heldRetryEvery, nitroParkedHeldBackoff, nitroParkedHeldMaxBackoff, nitroParkedHeldTries, heldLateBackoff
	heldRetryEvery, nitroParkedHeldBackoff, nitroParkedHeldMaxBackoff, nitroParkedHeldTries, heldLateBackoff = time.Millisecond, time.Millisecond, time.Millisecond, 2, time.Millisecond
	pf := newHoldFixture(t, false)
	t.Cleanup(func() {
		// Only once the retrier is gone: it reads these. Restored even if it
		// is not, so one failure here does not fail the tests after it.
		deadline := time.Now().Add(5 * time.Second)
		for {
			pf.d.held.mu.Lock()
			retrying := pf.d.held.retrying
			pf.d.held.mu.Unlock()
			if !retrying {
				break
			}
			if time.Now().After(deadline) {
				t.Error("the retrier did not stop")
				break
			}
			time.Sleep(time.Millisecond)
		}
		heldRetryEvery, nitroParkedHeldBackoff, nitroParkedHeldMaxBackoff, nitroParkedHeldTries, heldLateBackoff = savedEvery, savedBackoff, savedMax, savedTries, savedLate
	})
	vm := &lockedVMM{fakeVMM: fakeVMM{killErr: errors.New("no answer (fake)")}}
	sb, _ := pf.runningSandbox(t, "sb-1", vm)
	stuck := counter(metricFirecrackerStuckVMs)
	if err := pf.d.Destroy(context.Background(), sb); !errors.Is(err, errVMStuck) {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return vm.killCount() >= 5 })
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

func (v *gatedKillVMM) arm() {
	v.mu.Lock()
	v.armed = true
	v.mu.Unlock()
}

func newGatedKillVMM() *gatedKillVMM {
	return &gatedKillVMM{lockedVMM: lockedVMM{fakeVMM: fakeVMM{killErr: errors.New("no answer (fake)")}},
		entered: make(chan struct{}), release: make(chan struct{})}
}

// heldEntry is id's entry in the held set, or nil.
func heldEntry(d *Driver, id string) *heldVM {
	d.held.mu.Lock()
	defer d.held.mu.Unlock()
	return d.held.m[id]
}

// Every try at a held VM changes it in the VM's own turn: the parked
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
			vm := newGatedKillVMM()
			sb, _ := pf.runningSandbox(t, "sb-1", vm)
			stuck := counter(metricFirecrackerStuckVMs)
			if err := pf.d.Destroy(context.Background(), sb); !errors.Is(err, errVMStuck) {
				t.Fatal(err)
			}
			h := heldEntry(pf.d, "sb-1")
			vm.arm()
			done := make(chan struct{})
			go func() { tc.try(pf.d, sb); close(done) }()
			recvWithin(t, vm.entered, "the try in its kill")
			select {
			case h.turn <- struct{}{}:
				<-h.turn
				t.Fatal("a try changes a held VM outside its turn")
			default:
			}
			close(vm.release)
			recvWithin(t, done, "the try to end")
			if got := counter(metricFirecrackerStuckVMs); got != stuck {
				t.Fatalf("stuck %d, want %d", got, stuck)
			}
		})
	}
}

// A try waits only for its own VM's turn. While a retry's kill of one held
// VM hangs (a root helper that does not answer), a Destroy with nothing
// held, and one of another held sandbox, do not wait on it; and a Destroy
// of that same sandbox gives up when its caller does, still held.
func TestHeldVMTriesWaitOnlyForTheirOwnVM(t *testing.T) {
	pf := newHoldFixture(t, false)
	hung := newGatedKillVMM()
	sbHung, _ := pf.runningSandbox(t, "sb-hung", hung)
	other := &fakeVMM{shutdownErr: errors.New("no exit (fake)"), killErr: errors.New("no answer (fake)")}
	sbOther, otherSlot := pf.runningSandbox(t, "sb-other", other)
	if _, err := pf.tap.Allocate(context.Background(), "sb-stopped", time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, sb := range []*models.Sandbox{sbHung, sbOther} {
		if err := pf.d.Destroy(context.Background(), sb); !errors.Is(err, errVMStuck) {
			t.Fatal(err)
		}
	}
	hung.arm()
	retried := make(chan struct{})
	go func() { pf.d.retryHeld(context.Background(), time.Now().Add(time.Hour)); close(retried) }()
	recvWithin(t, hung.entered, "the retry in the hung kill")
	defer func() { close(hung.release); recvWithin(t, retried, "the retry to end") }()

	quick := func(what string, f func() error) error {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- f() }()
		select {
		case err := <-done:
			return err
		case <-time.After(5 * time.Second):
			t.Fatalf("%s waited on another VM's kill", what)
			return nil
		}
	}
	if err := quick("a Destroy with nothing held", func() error {
		return pf.d.Destroy(context.Background(), &models.Sandbox{ID: "sb-stopped"})
	}); err != nil {
		t.Fatal(err)
	}
	other.killErr = nil
	if err := quick("a Destroy of another held sandbox", func() error { return pf.d.Destroy(context.Background(), sbOther) }); err != nil {
		t.Fatal(err)
	}
	assertFreed(t, pf, "sb-other", otherSlot, other)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err := quick("a Destroy of the hung sandbox whose caller gave up", func() error { return pf.d.Destroy(ctx, sbHung) })
	if !errors.Is(err, errVMStuck) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a Destroy that gave up waiting: %v, want errVMStuck and the deadline", err)
	}
}

// A retry gives a held VM's slot back only with its address clear, and
// is done once the slot is free. A pool read or a rules clear that fails
// keeps the slot and the entry for the next try, so no address goes back
// still blocked or with the sandbox's lists. A step after them that fails
// (the TAP device) is logged, and the entry goes with the slot: a later
// try would free whatever slot a new claim under the ID took.
func TestHeldVMRetryFreesTheSlotOnlyWithItsAddressClear(t *testing.T) {
	for _, tc := range []struct {
		name string
		// fail breaks one step of the first retry after the kill works.
		fail func(pf *parkFixture)
		// kept: that retry keeps the slot and the entry.
		kept bool
	}{
		{name: "the pool read fails", fail: func(pf *parkFixture) {
			pf.tap.mu.Lock()
			pf.tap.getErr = errors.New("store busy (fake)")
			pf.tap.mu.Unlock()
		}, kept: true},
		{name: "the rules clear fails", fail: func(pf *parkFixture) { pf.rules.forgetErr = errors.New("nft: busy (fake)") }, kept: true},
		{name: "the TAP device removal fails", fail: func(pf *parkFixture) {
			pf.host.mu.Lock()
			pf.host.removeErr = errors.New("EBUSY (fake)")
			pf.host.mu.Unlock()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pf := newHoldFixture(t, false)
			vm := &fakeVMM{shutdownErr: errors.New("no exit (fake)"), killErr: errors.New("no answer (fake)")}
			sb, slot := pf.runningSandbox(t, "sb-1", vm)
			if err := pf.d.Destroy(context.Background(), sb); !errors.Is(err, errVMStuck) {
				t.Fatal(err)
			}
			vm.killErr = nil
			tc.fail(pf)
			retryDue(pf.d)
			if tc.kept {
				if s, _ := pf.tap.ownerSlot("sb-1"); s == nil || pf.rules.effective(slot.GuestIP) == "open" || heldEntry(pf.d, "sb-1") == nil {
					t.Fatalf("a retry whose %s gave the slot back (%+v) or dropped the entry", tc.name, s)
				}
				pf.tap.mu.Lock()
				pf.tap.getErr = nil
				pf.tap.mu.Unlock()
				pf.rules.forgetErr = nil
				retryDue(pf.d)
				assertFreed(t, pf, "sb-1", slot, vm)
				return
			}
			if s, _ := pf.tap.ownerSlot("sb-1"); s != nil || heldEntry(pf.d, "sb-1") != nil {
				t.Fatalf("slot %+v, entry %v: want both gone once the slot is free", s, heldEntry(pf.d, "sb-1"))
			}
			// A claim under the ID takes a new slot; no later try frees it.
			claimed, err := pf.tap.Allocate(context.Background(), "sb-1", time.Now())
			if err != nil {
				t.Fatal(err)
			}
			retryDue(pf.d)
			if s, _ := pf.tap.ownerSlot("sb-1"); s == nil || s.TapName != claimed.TapName {
				t.Fatalf("a later retry freed the new claim's slot: %+v", s)
			}
		})
	}
}

// A held VM's address is blocked, whatever its sandbox's policy was: a
// sandbox with no egress rules had open egress, and a VM that may still
// run must not keep it. The block goes with the rest once the VM is gone.
func TestHeldVMAddressIsBlocked(t *testing.T) {
	pf := newHoldFixture(t, false)
	vm := &fakeVMM{shutdownErr: errors.New("no exit (fake)"), killErr: errors.New("no answer (fake)")}
	slot, err := pf.tap.Allocate(context.Background(), "sb-open", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pf.d.register("sb-open", newFakeClient(), vm, slot.VsockCID, true, vmFacts{NestedVirt: firecracker.NestedVirtOff})
	if got := pf.rules.effective(slot.GuestIP); got != "open" {
		t.Fatalf("a sandbox with no policy starts at %q", got)
	}
	if err := pf.d.Destroy(context.Background(), &models.Sandbox{ID: "sb-open", ContainerIP: slot.GuestIP}); !errors.Is(err, errVMStuck) {
		t.Fatal(err)
	}
	if got := pf.rules.effective(slot.GuestIP); got != "blocked" {
		t.Fatalf("a held VM's address holds %q, want it blocked", got)
	}
	vm.killErr = nil
	retryDue(pf.d)
	assertFreed(t, pf, "sb-open", slot, vm)
}

// KVM, a template create with the warm pool on, under a held ID: the warm
// claim's TAP transfer refuses the ID (it holds a slot), and the create says
// why, with errVMStuck (503, retry shortly), as the cold path does. Before,
// it failed with a plain error (400). The held slot stays as it was.
func TestWarmCreateUnderAHeldIDSaysItIsHeld(t *testing.T) {
	f := newDriverFixture(t)
	f.driver.SetPool(strictTransferPool{f.pool})
	stageWarmFixture(t, f)
	stageWarmTemplate(t, f, false)
	if _, err := f.pool.Allocate(context.Background(), "sb-held", time.Now()); err != nil {
		t.Fatal(err)
	}
	stuckVM := &fakeVMM{shutdownErr: errors.New("no exit (fake)"), killErr: errors.New("no answer (fake)")}
	f.driver.register("sb-held", newFakeClient(), stuckVM, 3, true, vmFacts{NestedVirt: firecracker.NestedVirtOff})
	if err := f.driver.Destroy(context.Background(), &models.Sandbox{ID: "sb-held"}); !errors.Is(err, errVMStuck) {
		t.Fatal(err)
	}
	_, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
		Image: "alpine:3.20", CPU: 1, MemoryMB: 128, DiskGB: 1, TemplateID: "tpl-warm",
	}, "sb-held", "tok", nil)
	if !errors.Is(err, errVMStuck) || !errors.Is(err, capacity.ErrCapacityExceeded) {
		t.Fatalf("a warm create under a held ID: %v, want errVMStuck (a capacity error)", err)
	}
	if s, _ := f.pool.Get(context.Background(), "sb-held"); s == nil || s.TapName != "fctap-test" {
		t.Fatalf("the held slot is %+v, want fctap-test still sb-held's", s)
	}
}

// strictTransferPool moves slots as the store does: a transfer to an ID that
// holds another slot fails (store.TransferFirecrackerTapSlot).
type strictTransferPool struct{ *fakePool }

func (p strictTransferPool) Transfer(ctx context.Context, from, to string, now time.Time) (*TapSlot, error) {
	p.mu.Lock()
	target, src := p.slots[to], p.slots[from]
	p.mu.Unlock()
	if target != nil && (src == nil || target.TapName != src.TapName) {
		return nil, fmt.Errorf("transfer firecracker tap slot: target %q already owns %s", to, target.TapName)
	}
	return p.fakePool.Transfer(ctx, from, to, now)
}

// A cold create its caller gives up on mid-boot (a client that timed out)
// gives its slot back: the release runs on a context the cancel does not
// cut short. Before, the store refused the cancelled context and the slot
// stayed taken for good, with no row and no held VM to free it.
func TestCancelledColdCreateFreesItsSlot(t *testing.T) {
	for _, backend := range holdBackends {
		t.Run(backend.name, func(t *testing.T) {
			pf := newHoldFixture(t, backend.nitro)
			pf.d.SetPool(ctxPool{pf.tap})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			pf.rootfs.hook = func(context.Context, RootfsBuildRequest) error {
				cancel()
				return context.Canceled
			}
			if _, err := pf.create(t, ctx, "sb-cut", holdReq()); !errors.Is(err, context.Canceled) {
				t.Fatalf("create: %v, want the cancel", err)
			}
			if s, _ := pf.tap.Get(context.Background(), "sb-cut"); s != nil {
				t.Fatalf("a cancelled create left its slot %+v taken", s)
			}
		})
	}
}

// ownerSlot is id's slot as the pool holds it, past an injected getErr.
func (p *parkTapPool) ownerSlot(id string) (*TapSlot, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s, ok := p.owners[id]
	return s, ok
}

// A held VM's address stays shut: the lifts the service makes on it (the
// end of a network policy swap, new limits after a quota, a gateway
// attach's unblock, and ClearNetworkRules) are refused with errVMStuck,
// and the address keeps its block. Once the VM is gone the address is free
// again, and so are lifts on it.
func TestHeldVMAddressRefusesLifts(t *testing.T) {
	pf := newHoldFixture(t, false)
	vm := &fakeVMM{shutdownErr: errors.New("no exit (fake)"), killErr: errors.New("no answer (fake)")}
	sb, slot := pf.runningSandbox(t, "sb-1", vm)
	if err := pf.d.Destroy(context.Background(), sb); !errors.Is(err, errVMStuck) {
		t.Fatal(err)
	}
	if n := pf.d.held.blocked.Load(); n != 1 {
		t.Fatalf("held addresses counted %d, want 1", n)
	}
	for name, lift := range map[string]func(string) error{
		"ClearNetworkBlockEgress": pf.d.ClearNetworkBlockEgress,
		"ClearNetworkRules":       pf.d.ClearNetworkRules,
	} {
		if err := lift(slot.GuestIP); !errors.Is(err, errVMStuck) || !errors.Is(err, capacity.ErrCapacityExceeded) {
			t.Fatalf("%s on a held address: %v, want errVMStuck", name, err)
		}
	}
	if got := pf.rules.effective(slot.GuestIP); got != "blocked |10.0.0.0/8" {
		t.Fatalf("a refused lift left the held address at %q", got)
	}
	// Another address is not held.
	if err := pf.d.ClearNetworkBlockEgress("172.16.99.2"); err != nil {
		t.Fatalf("a lift on an address no VM holds: %v", err)
	}
	// The kill works but the address will not clear: the slot stays held,
	// and a lift is no longer refused, as nothing runs there any more.
	vm.killErr = nil
	pf.rules.forgetErr = errors.New("nft: busy (fake)")
	retryDue(pf.d)
	if heldEntry(pf.d, "sb-1") == nil {
		t.Fatal("a retry whose clear failed dropped the VM")
	}
	if err := pf.d.ClearNetworkBlockEgress(slot.GuestIP); err != nil {
		t.Fatalf("a lift once the VM is down: %v", err)
	}
	pf.rules.forgetErr = nil
	retryDue(pf.d)
	assertFreed(t, pf, "sb-1", slot, vm)
	if err := pf.d.ClearNetworkBlockEgress(slot.GuestIP); err != nil {
		t.Fatalf("a lift once the VM is gone: %v", err)
	}
	// Back to one atomic load per lift (heldAddressError).
	if n := pf.d.held.blocked.Load(); n != 0 {
		t.Fatalf("held addresses counted %d once the VM is gone, want 0", n)
	}
}

// hookPool calls afterRelease once a release has worked.
type hookPool struct {
	*parkTapPool
	afterRelease func(id string)
}

func (p *hookPool) Release(ctx context.Context, id string) error {
	err := p.parkTapPool.Release(ctx, id)
	if err == nil && p.afterRelease != nil {
		p.afterRelease(id)
	}
	return err
}

// Two tries at one held VM at once, where the first frees it: the second
// finds it gone once its turn comes, and does nothing. The count drops by
// exactly one, and the slot a new claim took under the ID right after the
// free, with its own rules, stays untouched. That is the "still current"
// check each try makes in its turn (retryHeldInTurn, retryHeldForDestroy).
func TestTwoTriesAtOnceFreeAHeldVMOnce(t *testing.T) {
	for _, tc := range []struct {
		name   string
		second func(d *Driver, sb *models.Sandbox)
	}{
		{name: "a second retry", second: func(d *Driver, _ *models.Sandbox) { d.retryHeld(context.Background(), time.Now().Add(2*time.Hour)) }},
		{name: "a Destroy's try", second: func(d *Driver, sb *models.Sandbox) {
			if err := d.retryHeldForDestroy(context.Background(), sb); err != nil {
				panic(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pf := newHoldFixture(t, false)
			hp := &hookPool{parkTapPool: pf.tap}
			pf.d.SetPool(hp)
			vm := newGatedKillVMM()
			sb, _ := pf.runningSandbox(t, "sb-1", vm)
			stuck := counter(metricFirecrackerStuckVMs)
			if err := pf.d.Destroy(context.Background(), sb); !errors.Is(err, errVMStuck) {
				t.Fatal(err)
			}
			// Right after the first try frees the slot, a new claim under
			// the same ID takes another, with rules of its own.
			var claimed *TapSlot
			hp.afterRelease = func(id string) {
				if id != "sb-1" || claimed != nil {
					return
				}
				s, err := pf.tap.Allocate(context.Background(), "sb-1", time.Now())
				if err != nil {
					panic(err)
				}
				_ = pf.rules.ApplyEgressPolicy(s.GuestIP, nil, holdDeny)
				claimed = s
			}
			var waits atomic.Int32
			saved := heldTryWaiting
			heldTryWaiting = func(h *heldVM) {
				if h.id == "sb-1" {
					waits.Add(1)
				}
			}
			vm.arm()
			first, second := make(chan struct{}), make(chan struct{})
			go func() { pf.d.retryHeld(context.Background(), time.Now().Add(time.Hour)); close(first) }()
			recvWithin(t, vm.entered, "the first try in its kill") // the first holds the VM's turn, in its kill
			go func() { tc.second(pf.d, sb); close(second) }()
			waitFor(t, func() bool { return waits.Load() == 2 }) // the second waits for the turn
			close(vm.release)
			recvWithin(t, first, "the first try")
			recvWithin(t, second, "the second try")
			heldTryWaiting = saved

			if got := counter(metricFirecrackerStuckVMs); got != stuck {
				t.Fatalf("stuck %d, want %d: the held VM was counted out %d times", got, stuck, stuck+1-got)
			}
			if vm.killCount() != 2 { // the Destroy's, then the first try's
				t.Fatalf("killed %d times, want 2", vm.killCount())
			}
			s, _ := pf.tap.ownerSlot("sb-1")
			if claimed == nil || s == nil || s.TapName != claimed.TapName || pf.rules.effective(claimed.GuestIP) != "open |10.0.0.0/8" {
				t.Fatalf("the new claim's slot %+v (claimed %+v) or its rules %q were touched", s, claimed, pf.rules.effective(claimed.GuestIP))
			}
		})
	}
}

// Past the parked pool's tries a sandbox's held VM waits heldLateBackoff
// between tries: a VM still there after nine minutes is rarely gone a minute
// later, and every failed try costs a root helper call and its log lines.
func TestHeldSandboxVMWaitsLongerPastTheParkedTries(t *testing.T) {
	saved := nitroParkedHeldTries
	nitroParkedHeldTries = 2
	t.Cleanup(func() { nitroParkedHeldTries = saved })
	pf := newHoldFixture(t, false)
	vm := &fakeVMM{shutdownErr: errors.New("no exit (fake)"), killErr: errors.New("no answer (fake)")}
	sb, _ := pf.runningSandbox(t, "sb-1", vm)
	if err := pf.d.Destroy(context.Background(), sb); !errors.Is(err, errVMStuck) {
		t.Fatal(err)
	}
	base := time.Now()
	for _, step := range []struct {
		at        time.Duration
		wantKills int
		wantNext  time.Duration // after base, 0: unchanged
	}{
		{at: 0, wantKills: 2, wantNext: 5 * time.Second},                     // try 1: the doubling backoff
		{at: time.Hour, wantKills: 3, wantNext: time.Hour + heldLateBackoff}, // try 2, the parked cap: the late wait
		{at: time.Hour + time.Minute, wantKills: 3},                          // not due a minute later
		{at: time.Hour + heldLateBackoff, wantKills: 4, wantNext: time.Hour + 2*heldLateBackoff},
	} {
		pf.d.retryHeld(context.Background(), base.Add(step.at))
		if vm.kills != step.wantKills {
			t.Fatalf("at +%s: killed %d times, want %d", step.at, vm.kills, step.wantKills)
		}
		if step.wantNext != 0 {
			if got := heldEntry(pf.d, "sb-1").nextTry.Sub(base); got != step.wantNext {
				t.Fatalf("at +%s: next try at +%s, want +%s", step.at, got, step.wantNext)
			}
		}
	}
	vm.killErr = nil
	retryDue(pf.d)
	if heldEntry(pf.d, "sb-1") != nil {
		t.Fatal("the VM was not freed once its kill worked")
	}
}

// A hold with no address to block says so: neither the pool nor the
// sandbox's row named one, so the VM keeps whatever egress it had.
func TestHoldWithNoAddressSaysSo(t *testing.T) {
	pf := newHoldFixture(t, false)
	var logs bytes.Buffer
	pf.d.logger = slog.New(slog.NewTextHandler(&logs, nil))
	vm := &fakeVMM{shutdownErr: errors.New("no exit (fake)"), killErr: errors.New("no answer (fake)")}
	pf.d.register("sb-noip", newFakeClient(), vm, 3, true, vmFacts{NestedVirt: firecracker.NestedVirtOff})
	if err := pf.d.Destroy(context.Background(), &models.Sandbox{ID: "sb-noip"}); !errors.Is(err, errVMStuck) {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "has no known address, so its address could not be blocked") || !strings.Contains(logs.String(), "sandbox_id=sb-noip") {
		t.Fatalf("logs %s: want the no-address line", logs.String())
	}
	if len(pf.rules.callsWith("block-egress")) != 0 {
		t.Fatalf("blocked %v with no address", pf.rules.callsWith("block-egress"))
	}
	vm.killErr = nil
	retryDue(pf.d)
}

// recvWithin receives from ch, or fails the test after 10 s: a break that
// leaves a try blocked fails here instead of hanging the package's run.
func recvWithin[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		var zero T
		return zero
	}
}
