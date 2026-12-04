package netns

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/network/cni"
	"github.com/aerol-ai/microvm/internal/network/nsbuild"
	"github.com/aerol-ai/microvm/internal/store"
)

// pinHost is a FakeHost that knows which namespaces a restart took: a path
// in gone holds no namespace until Realize builds it again.
type pinHost struct {
	*FakeHost
	mu        sync.Mutex
	gone      map[string]bool
	pinErr    error
	ips       []string // the addresses Realize gives next, in order
	realizes  int
	onRealize func()
	onRemove  func() // after a teardown that worked
	onPin     func() // after a pin check
}

// Remove is FakeHost's, then onRemove.
func (h *pinHost) Remove(ctx context.Context, slot Slot) error {
	if err := h.FakeHost.Remove(ctx, slot); err != nil {
		return err
	}
	h.mu.Lock()
	hook := h.onRemove
	h.mu.Unlock()
	if hook != nil {
		hook()
	}
	return nil
}

func newPinHost() *pinHost { return &pinHost{FakeHost: NewFakeHost(), gone: map[string]bool{}} }

func (h *pinHost) take(path string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.gone[path] = true
}

func (h *pinHost) PinLive(_ context.Context, slot Slot) (bool, error) {
	h.mu.Lock()
	live, err, hook := !h.gone[slot.NetnsPath], h.pinErr, h.onPin
	h.mu.Unlock()
	if hook != nil {
		hook()
	}
	return live, err
}

func (h *pinHost) Realize(ctx context.Context, slot Slot) (string, string, error) {
	// The CNI runner kills its plugin when the context ends.
	if err := ctx.Err(); err != nil {
		return "", "", fmt.Errorf("cni add: %w", err)
	}
	path, ip, err := h.FakeHost.Realize(ctx, slot)
	h.mu.Lock()
	h.realizes++
	hook := h.onRealize
	if err == nil {
		delete(h.gone, path)
		if len(h.ips) > 0 {
			ip, h.ips = h.ips[0], h.ips[1:]
		}
	}
	h.mu.Unlock()
	// After the namespace is there, before the row records it.
	if hook != nil && err == nil {
		hook()
	}
	return path, ip, err
}

func (h *pinHost) realizeCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.realizes
}

// heldSlot provisions sb-1 on a pinHost and returns its adopted slot.
func heldSlot(t *testing.T) (*RuntimeHandoff, *pinHost, *Slot) {
	t.Helper()
	host := newPinHost()
	p := testPool(t, 2)
	h := NewRuntimeHandoff(p, host)
	if _, _, err := h.Provision(context.Background(), "sb-1"); err != nil {
		t.Fatal(err)
	}
	slot, err := p.Get(context.Background(), "sb-1")
	if err != nil || slot == nil || slot.State != store.NetnsSlotStateAdopted {
		t.Fatalf("slot=%+v err=%v", slot, err)
	}
	return h, host, slot
}

// TestRenewBuildsAGoneNamespaceAgain: a sandbox made before a restart
// holds a slot whose path has no namespace. Its next start finds one built
// again at the same path, the old address given back (rules cleared, then
// the teardown) and the new one recorded; the sandbox keeps the slot. A
// second start finds it built and changes nothing.
func TestRenewBuildsAGoneNamespaceAgain(t *testing.T) {
	ctx := context.Background()
	h, host, old := heldSlot(t)
	host.take(old.NetnsPath)
	host.ips = []string{"10.88.0.77"}
	cl := &clearLog{t: t}

	path, ip, renewed, err := h.Renew(ctx, "sb-1", cl.clear)
	if err != nil || !renewed || path != old.NetnsPath || ip != "10.88.0.77" {
		t.Fatalf("Renew = %q %q %v %v, want %s 10.88.0.77 renewed", path, ip, renewed, err, old.NetnsPath)
	}
	if got := cl.got(); len(got) != 1 || got[0] != old.ContainerIP {
		t.Fatalf("cleared %v, want the old address %s", got, old.ContainerIP)
	}
	if rm := host.Removed(); len(rm) != 1 || rm[0] != old.netnsName() {
		t.Fatalf("removed %v, want one teardown of %s", rm, old.netnsName())
	}
	now, _ := h.pool.Get(ctx, "sb-1")
	if now == nil || now.SlotID != old.SlotID || now.State != store.NetnsSlotStateAdopted || now.ContainerIP != "10.88.0.77" || now.NetnsPath != old.NetnsPath {
		t.Fatalf("slot after renew = %+v", now)
	}

	path, ip, renewed, err = h.Renew(ctx, "sb-1", cl.clear)
	if err != nil || renewed || path != old.NetnsPath || ip != "10.88.0.77" {
		t.Fatalf("second Renew = %q %q %v %v, want the built slot, not renewed", path, ip, renewed, err)
	}
	if host.realizeCount() != 2 || len(cl.got()) != 1 || host.RemovedCount() != 1 {
		t.Fatalf("a second renew built again: realizes=%d clears=%v removes=%d", host.realizeCount(), cl.got(), host.RemovedCount())
	}
}

// A namespace that is there, a check that fails, a sandbox with no slot, a
// slot not built yet, a host that cannot tell (privilege mode split): no
// build, and no address given back.
func TestRenewLeavesALiveOrUnknownSlot(t *testing.T) {
	ctx := context.Background()
	cl := &clearLog{t: t}

	t.Run("live", func(t *testing.T) {
		h, host, old := heldSlot(t)
		path, ip, renewed, err := h.Renew(ctx, "sb-1", cl.clear)
		if err != nil || renewed || path != old.NetnsPath || ip != old.ContainerIP || host.realizeCount() != 1 {
			t.Fatalf("Renew = %q %q %v %v (realizes %d)", path, ip, renewed, err, host.realizeCount())
		}
	})
	t.Run("the check fails", func(t *testing.T) {
		h, host, old := heldSlot(t)
		host.take(old.NetnsPath)
		host.pinErr = errors.New("statfs boom")
		if _, _, renewed, err := h.Renew(ctx, "sb-1", cl.clear); err != nil || renewed || host.realizeCount() != 1 {
			t.Fatalf("renewed=%v err=%v realizes=%d", renewed, err, host.realizeCount())
		}
	})
	t.Run("no slot", func(t *testing.T) {
		h, _, _ := heldSlot(t)
		if path, ip, renewed, err := h.Renew(ctx, "sb-none", cl.clear); path != "" || ip != "" || renewed || err != nil {
			t.Fatalf("Renew = %q %q %v %v", path, ip, renewed, err)
		}
	})
	t.Run("reserved, not built", func(t *testing.T) {
		host := newPinHost()
		p := testPool(t, 1)
		if _, err := p.Reserve(ctx, "sb-r", time.Unix(1, 0).UTC()); err != nil {
			t.Fatal(err)
		}
		if _, _, renewed, err := NewRuntimeHandoff(p, host).Renew(ctx, "sb-r", cl.clear); renewed || err != nil || host.realizeCount() != 0 {
			t.Fatalf("renewed=%v err=%v realizes=%d", renewed, err, host.realizeCount())
		}
	})
	t.Run("a host with no check", func(t *testing.T) {
		host := NewFakeHost()
		h := NewRuntimeHandoff(testPool(t, 1), host)
		if _, _, err := h.Provision(ctx, "sb-1"); err != nil {
			t.Fatal(err)
		}
		if _, _, renewed, err := h.Renew(ctx, "sb-1", cl.clear); renewed || err != nil || host.RemovedCount() != 0 {
			t.Fatalf("renewed=%v err=%v", renewed, err)
		}
	})
	t.Run("nil", func(t *testing.T) {
		var h *RuntimeHandoff
		if _, _, renewed, err := h.Renew(ctx, "sb-1", nil); renewed || err != nil {
			t.Fatalf("renewed=%v err=%v", renewed, err)
		}
	})
	t.Run("the read fails", func(t *testing.T) {
		h, _, _ := heldSlot(t)
		_ = h.pool.st.Close()
		if _, _, renewed, err := h.Renew(ctx, "sb-1", cl.clear); renewed || err == nil {
			t.Fatalf("renewed=%v err=%v, want the read's error", renewed, err)
		}
	})
	if got := cl.got(); len(got) != 0 {
		t.Fatalf("an address was given back: %v", got)
	}
}

// Starts of the same sandbox at once build the namespace once. The others
// wait on the slot's lock and answer the new address: none may answer
// while the first is between its build and the row (a check before the
// lock would see the new namespace and the old row's address).
func TestRenewConcurrentStartsBuildOnce(t *testing.T) {
	ctx := context.Background()
	h, host, old := heldSlot(t)
	host.take(old.NetnsPath)
	host.ips = []string{"10.88.0.50", "10.88.0.51"}
	type res struct {
		path, ip string
		renewed  bool
		err      error
	}
	const n = 4
	out := make(chan res, n)
	renew := func() {
		path, ip, renewed, err := h.Renew(ctx, "sb-1", nil)
		out <- res{path, ip, renewed, err}
	}
	var once sync.Once
	host.onRealize = func() {
		once.Do(func() {
			for i := 1; i < n; i++ {
				go renew()
			}
			select {
			case r := <-out:
				t.Errorf("a start answered while the first was building: %+v", r)
				out <- r
			case <-time.After(200 * time.Millisecond):
			}
		})
	}
	go renew()
	renewed := 0
	for i := 0; i < n; i++ {
		r := <-out
		if r.err != nil || r.path != old.NetnsPath || r.ip != "10.88.0.50" {
			t.Fatalf("Renew = %+v, want %s 10.88.0.50", r, old.NetnsPath)
		}
		if r.renewed {
			renewed++
		}
	}
	if renewed != 1 || host.realizeCount() != 2 || host.RemovedCount() != 1 {
		t.Fatalf("renewed=%d realizes=%d removes=%d, want one build", renewed, host.realizeCount(), host.RemovedCount())
	}
}

// Each failure leaves a slot the next start can build again, and never a
// row that names an address the slot no longer has.
func TestRenewFailures(t *testing.T) {
	ctx := context.Background()

	t.Run("the teardown fails: the row names no address, and a retry builds it", func(t *testing.T) {
		h, host, old := heldSlot(t)
		host.take(old.NetnsPath)
		host.SetRemoveError(errors.New("cni del boom"))
		if _, _, renewed, err := h.Renew(ctx, "sb-1", nil); renewed || err == nil || !strings.Contains(err.Error(), "clear slot") {
			t.Fatalf("renewed=%v err=%v", renewed, err)
		}
		now, _ := h.pool.Get(ctx, "sb-1")
		if now == nil || now.SlotID != old.SlotID || now.ContainerIP != "" || host.realizeCount() != 1 {
			t.Fatalf("slot=%+v realizes=%d, want held with no address and no build", now, host.realizeCount())
		}
		host.SetRemoveError(nil)
		if _, ip, renewed, err := h.Renew(ctx, "sb-1", nil); err != nil || !renewed || ip == "" {
			t.Fatalf("retry = %q %v %v", ip, renewed, err)
		}
	})

	t.Run("the build fails: the holder keeps the slot, with no address, and a retry builds it", func(t *testing.T) {
		h, host, old := heldSlot(t)
		host.take(old.NetnsPath)
		host.SetRealizeError(errors.New("cni add boom"))
		if _, _, renewed, err := h.Renew(ctx, "sb-1", nil); renewed || err == nil || !strings.Contains(err.Error(), "build slot") {
			t.Fatalf("renewed=%v err=%v", renewed, err)
		}
		now, _ := h.pool.Get(ctx, "sb-1")
		if now == nil || now.SlotID != old.SlotID || now.State != store.NetnsSlotStateAdopted || now.ContainerIP != "" {
			t.Fatalf("slot after a failed build = %+v, want held with no address", now)
		}
		host.SetRealizeError(nil)
		cl := &clearLog{t: t}
		path, ip, renewed, err := h.Renew(ctx, "sb-1", cl.clear)
		if err != nil || !renewed || path != old.NetnsPath || ip == "" {
			t.Fatalf("retry = %q %q %v %v", path, ip, renewed, err)
		}
		if got := cl.got(); len(got) != 0 {
			t.Fatalf("the retry cleared %v; the slot had no address", got)
		}
	})

	t.Run("the row cannot record it: the build is undone", func(t *testing.T) {
		h, host, old := heldSlot(t)
		host.take(old.NetnsPath)
		host.onRealize = func() {
			// The row went (something outside the lock); the write
			// finds nothing to update.
			if err := h.pool.Release(ctx, "sb-1", time.Unix(5, 0).UTC()); err != nil {
				t.Error(err)
			}
		}
		if _, _, renewed, err := h.Renew(ctx, "sb-1", nil); renewed || err == nil || !strings.Contains(err.Error(), "record slot") {
			t.Fatalf("renewed=%v err=%v", renewed, err)
		}
		if rm := host.Removed(); len(rm) != 2 || host.RealizedCount() != 0 {
			t.Fatalf("removed=%v realized=%d, want the new build undone", rm, host.RealizedCount())
		}
	})

	t.Run("the row cannot record it and the undo fails: both are told", func(t *testing.T) {
		h, host, old := heldSlot(t)
		host.take(old.NetnsPath)
		host.onRealize = func() {
			if err := h.pool.Release(ctx, "sb-1", time.Unix(5, 0).UTC()); err != nil {
				t.Error(err)
			}
			host.SetRemoveError(errors.New("cni del boom"))
		}
		_, _, renewed, err := h.Renew(ctx, "sb-1", nil)
		if renewed || err == nil || !strings.Contains(err.Error(), "record slot") || !strings.Contains(err.Error(), "undo the build: cni del boom") {
			t.Fatalf("renewed=%v err=%v", renewed, err)
		}
	})

	// The store fails after the pin check, before the first change: the
	// read of the pool, or the write that forgets the address. Nothing is
	// cleared or torn down.
	for _, c := range []struct {
		desc, says string
		clear      bool
	}{
		{"the pool cannot be read: nothing changes", "read the pool", true},
		{"the row cannot forget the address: nothing is torn down", "forget slot", false},
	} {
		t.Run(c.desc, func(t *testing.T) {
			h, host, old := heldSlot(t)
			host.take(old.NetnsPath)
			host.onPin = func() { _ = h.pool.st.Close() }
			cl := &clearLog{t: t}
			var clear func(string)
			if c.clear {
				clear = cl.clear
			}
			if _, _, renewed, err := h.Renew(ctx, "sb-1", clear); renewed || err == nil || !strings.Contains(err.Error(), c.says) {
				t.Fatalf("renewed=%v err=%v, want %q", renewed, err, c.says)
			}
			if host.RemovedCount() != 0 || host.realizeCount() != 1 || len(cl.got()) != 0 {
				t.Fatalf("changed something: removes=%d realizes=%d clears=%v", host.RemovedCount(), host.realizeCount(), cl.got())
			}
		})
	}

	t.Run("the slot went while waiting for its lock", func(t *testing.T) {
		h, host, old := heldSlot(t)
		host.take(old.NetnsPath)
		renewAfterGet = func(string) {
			if err := h.pool.Release(ctx, "sb-1", time.Unix(5, 0).UTC()); err != nil {
				t.Error(err)
			}
		}
		t.Cleanup(func() { renewAfterGet = nil })
		cl := &clearLog{t: t}
		if _, _, renewed, err := h.Renew(ctx, "sb-1", cl.clear); renewed || err == nil || !strings.Contains(err.Error(), "no longer holds") {
			t.Fatalf("renewed=%v err=%v", renewed, err)
		}
		if host.RemovedCount() != 0 || host.realizeCount() != 1 || len(cl.got()) != 0 {
			t.Fatalf("a lost slot was touched: removes=%d realizes=%d clears=%v", host.RemovedCount(), host.realizeCount(), cl.got())
		}
	})
}

// errCrash ends a Renew from inside a host step, as if the process ended
// there: no later step runs, and nothing is undone.
var errCrash = errors.New("simulated crash")

// renewUntilCrash runs Renew for sb-1 and reports whether it ended at a
// simulated crash.
func renewUntilCrash(h *RuntimeHandoff, clear func(string)) (crashed bool) {
	defer func() { crashed = recover() == any(errCrash) }()
	_, _, _, _ = h.Renew(context.Background(), "sb-1", clear)
	return false
}

// A renew stopped part way, by a client that hung up or by the process
// ending, leaves the row naming the old address with its lease still held,
// or no address; never an address the teardown freed, nor one the
// namespace does not have. The next start builds the slot again, and the
// old address's rules are cleared once. (#1590 review: a start cancelled
// during CNI ADD left the row naming an address IPAM had freed, and a
// later start cleared every rule of it, by then another sandbox's.)
func TestRenewStoppedPartWay(t *testing.T) {
	t.Run("the client hangs up during the teardown: the build still runs", func(t *testing.T) {
		h, host, old := heldSlot(t)
		host.take(old.NetnsPath)
		host.ips = []string{"10.88.0.77"}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		host.onRemove = cancel
		_, ip, renewed, err := h.Renew(ctx, "sb-1", nil)
		if err != nil || !renewed || ip != "10.88.0.77" {
			t.Fatalf("Renew = %q %v %v, want the build done on a context the cancel does not reach", ip, renewed, err)
		}
		if now, _ := h.pool.Get(context.Background(), "sb-1"); now == nil || now.ContainerIP != "10.88.0.77" {
			t.Fatalf("slot = %+v", now)
		}
	})

	t.Run("the client hangs up and the build fails: the row names no address", func(t *testing.T) {
		h, host, old := heldSlot(t)
		host.take(old.NetnsPath)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		host.onRemove = cancel
		host.SetRealizeError(errors.New("cni add boom"))
		if _, _, renewed, err := h.Renew(ctx, "sb-1", nil); renewed || err == nil || !strings.Contains(err.Error(), "build slot") {
			t.Fatalf("renewed=%v err=%v", renewed, err)
		}
		if now, _ := h.pool.Get(context.Background(), "sb-1"); now == nil || now.SlotID != old.SlotID || now.ContainerIP != "" {
			t.Fatalf("row after a cancelled, failed build = %+v, want held with no address (not %s)", now, old.ContainerIP)
		}
		host.onRemove = nil
		host.SetRealizeError(nil)
		cl := &clearLog{t: t}
		if _, ip, renewed, err := h.Renew(context.Background(), "sb-1", cl.clear); err != nil || !renewed || ip == "" {
			t.Fatalf("next start = %q %v %v", ip, renewed, err)
		}
		if got := cl.got(); len(got) != 0 {
			t.Fatalf("the next start cleared %v, an address the slot no longer holds", got)
		}
	})

	for _, c := range []struct {
		desc    string
		at      func(*pinHost)
		removes int // teardowns by the time the next start is done
	}{
		{"a crash after CNI DEL", func(host *pinHost) { host.onRemove = func() { panic(errCrash) } }, 2},
		{"a crash after CNI ADD, before the row records it", func(host *pinHost) { host.onRealize = func() { panic(errCrash) } }, 2},
	} {
		t.Run(c.desc, func(t *testing.T) {
			h, host, old := heldSlot(t)
			host.take(old.NetnsPath)
			host.ips = []string{"10.88.0.77", "10.88.0.78"}
			cl := &clearLog{t: t}
			c.at(host)
			if !renewUntilCrash(h, cl.clear) {
				t.Fatal("Renew did not reach the crash")
			}
			now, _ := h.pool.Get(context.Background(), "sb-1")
			if now == nil || now.SlotID != old.SlotID || now.ContainerIP != "" {
				t.Fatalf("row after %s = %+v, want held with no address", c.desc, now)
			}
			host.onRemove, host.onRealize = nil, nil
			path, ip, renewed, err := h.Renew(context.Background(), "sb-1", cl.clear)
			if err != nil || !renewed || path != old.NetnsPath || ip == "" {
				t.Fatalf("next start = %q %q %v %v", path, ip, renewed, err)
			}
			now, _ = h.pool.Get(context.Background(), "sb-1")
			if now == nil || now.ContainerIP != ip {
				t.Fatalf("row after the next start = %+v, want %s", now, ip)
			}
			if got := cl.got(); len(got) != 1 || got[0] != old.ContainerIP {
				t.Fatalf("cleared %v, want the old address once", got)
			}
			if host.RemovedCount() != c.removes {
				t.Fatalf("teardowns = %d, want %d", host.RemovedCount(), c.removes)
			}
		})
	}
}

// An address another slot records is that slot's now (an IPAM state that
// did not outlive the restart gave it out again): a renew leaves its rules
// and still builds its own slot again.
func TestRenewLeavesTheRulesOfAnAddressAnotherSlotRecords(t *testing.T) {
	ctx := context.Background()
	h, host, old := heldSlot(t)
	if _, _, err := h.Provision(ctx, "sb-2"); err != nil {
		t.Fatal(err)
	}
	other, err := h.pool.Get(ctx, "sb-2")
	if err != nil || other == nil {
		t.Fatalf("sb-2 slot=%+v err=%v", other, err)
	}
	if err := h.pool.st.RenewContainerNetnsSlot(ctx, other.SlotID, "sb-2", other.NetnsPath, old.ContainerIP, time.Unix(5, 0).UTC()); err != nil {
		t.Fatal(err)
	}
	host.take(old.NetnsPath)
	host.ips = []string{"10.88.0.77"}
	cl := &clearLog{t: t}
	if _, ip, renewed, err := h.Renew(ctx, "sb-1", cl.clear); err != nil || !renewed || ip != "10.88.0.77" {
		t.Fatalf("Renew = %q %v %v", ip, renewed, err)
	}
	if got := cl.got(); len(got) != 0 {
		t.Fatalf("cleared %v, the address sb-2's slot records", got)
	}
	if now, _ := h.pool.Get(ctx, "sb-2"); now == nil || now.ContainerIP != old.ContainerIP {
		t.Fatalf("sb-2 slot = %+v", now)
	}
}

// After a restart, the boot reconcile keeps a held slot whose namespace is
// gone (its sandbox's next start builds it again) and rebuilds a warm one,
// never handing it out.
func TestReconcileAfterARestartTookTheNamespaces(t *testing.T) {
	ctx := context.Background()
	p := testPool(t, 3)
	host := newPinHost()
	if err := p.Prewarm(ctx, host, time.Unix(5, 0).UTC()); err != nil {
		t.Fatal(err)
	}
	held, err := NewBuilder(p, host).Build(ctx, "sb-live")
	if err != nil {
		t.Fatal(err)
	}
	slots, err := p.st.ListNonFreeContainerNetnsSlots(ctx)
	if err != nil {
		t.Fatal(err)
	}
	warm := ""
	for _, s := range slots {
		host.take(s.NetnsPath)
		if s.State == store.NetnsSlotStatePooled {
			warm = s.SlotID
		}
	}
	if warm == "" {
		t.Fatalf("no warm slot in %+v", slots)
	}
	live := func(context.Context, string) bool { return true }
	exists := func(string) bool { return true }
	reaped, err := p.Reconcile(ctx, host, live, exists, time.Unix(20, 0).UTC())
	if err != nil || reaped != 1 {
		t.Fatalf("reaped=%d err=%v, want the warm slot only", reaped, err)
	}
	if rm := host.Removed(); len(rm) != 1 || rm[0] != warm {
		t.Fatalf("removed %v, want only the warm slot %s", rm, warm)
	}
	if s, _ := p.Get(ctx, "sb-live"); s == nil || s.State != store.NetnsSlotStateAdopted || s.ContainerIP != held.ContainerIP {
		t.Fatalf("held slot after reconcile = %+v, want it kept as it was", s)
	}
}

// restartHost is a Host whose namespaces are plain files in a temp folder.
// A built one is "bound" until restart, which keeps the files and drops the
// binds, as a Kubernetes emptyDir does across a node restart. Its CNI DEL
// fails on a file with no namespace behind it, as the bridge plugin does
// before it frees the lease.
type restartHost struct {
	*Host
	cni   *cni.FakeRunner
	mu    sync.Mutex
	bound map[string]bool
	log   []string
}

func newRestartHost(t *testing.T) *restartHost {
	t.Helper()
	r := &restartHost{cni: cni.NewFakeRunner(), bound: map[string]bool{}}
	root := t.TempDir()
	r.Host = &Host{
		Runner:    staleDelRunner{r},
		NetnsRoot: root,
		addNetns: func(_ context.Context, name string) error {
			path := filepath.Join(root, name)
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				return err
			}
			r.note("bind " + name)
			r.mu.Lock()
			r.bound[path] = true
			r.mu.Unlock()
			return nil
		},
		delNetns: func(_ context.Context, name string) error {
			path := filepath.Join(root, name)
			r.mu.Lock()
			delete(r.bound, path)
			r.mu.Unlock()
			r.note("delete " + name)
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			return nil
		},
		loopbackUp: func(context.Context, string) error { return nil },
		readIPv4:   runnerAddrs(r.cni),
		pinAt: func(path string) (nsbuild.Pin, error) {
			r.mu.Lock()
			bound := r.bound[path]
			r.mu.Unlock()
			if bound {
				return nsbuild.PinLive, nil
			}
			return nsbuild.PinAt(path) // the real read: a plain file is stale
		},
	}
	return r
}

func (r *restartHost) note(s string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.log = append(r.log, s)
}

func (r *restartHost) restart() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bound = map[string]bool{}
	r.log = nil
}

type staleDelRunner struct{ r *restartHost }

func (s staleDelRunner) Add(ctx context.Context, netnsPath, containerID string) (cni.Result, error) {
	s.r.note("add " + containerID)
	return s.r.cni.Add(ctx, netnsPath, containerID)
}

func (s staleDelRunner) Del(ctx context.Context, netnsPath, containerID string) error {
	s.r.mu.Lock()
	bound := s.r.bound[netnsPath]
	s.r.mu.Unlock()
	if _, err := os.Stat(netnsPath); err == nil && !bound {
		return errors.New("failed to Statfs " + netnsPath + ": not a network namespace")
	}
	s.r.note("del " + containerID)
	return s.r.cni.Del(ctx, netnsPath, containerID)
}

// TestRenewHealsAStaleNetnsFile is the regression test for the restart
// bug, on the real Host: the slot's path keeps a plain file with no
// namespace behind it. The start removes the stale file before CNI DEL (so
// DEL frees the lease instead of failing), builds the namespace again at
// the same path, and the slot is live with a new address.
func TestRenewHealsAStaleNetnsFile(t *testing.T) {
	ctx := context.Background()
	r := newRestartHost(t)
	p := testPool(t, 2)
	h := NewRuntimeHandoff(p, r.Host)
	path, oldIP, err := h.Provision(ctx, "sb-1")
	if err != nil {
		t.Fatal(err)
	}
	r.restart()
	if live, err := r.Host.PinLive(ctx, Slot{NetnsPath: path}); err != nil || live {
		t.Fatalf("after the restart: live=%v err=%v, want a stale file", live, err)
	}

	got, ip, renewed, err := h.Renew(ctx, "sb-1", nil)
	if err != nil || !renewed || got != path || ip == "" || ip == oldIP {
		t.Fatalf("Renew = %q %q %v %v, want %s with a new address (old %s)", got, ip, renewed, err, path, oldIP)
	}
	name := filepath.Base(path)
	want := []string{"delete " + name, "del " + name, "delete " + name, "bind " + name, "add " + name}
	if strings.Join(r.log, ",") != strings.Join(want, ",") {
		t.Fatalf("host steps = %v, want %v", r.log, want)
	}
	if live, err := r.Host.PinLive(ctx, Slot{NetnsPath: path}); err != nil || !live {
		t.Fatalf("after renew: live=%v err=%v", live, err)
	}
	if s, _ := p.Get(ctx, "sb-1"); s == nil || s.ContainerIP != ip || s.State != store.NetnsSlotStateAdopted {
		t.Fatalf("slot = %+v", s)
	}

	// Why the stale file goes first: a teardown that does not see it
	// as stale gets CNI DEL's failure, and the lease stays.
	r.restart()
	r.Host.pinAt = func(string) (nsbuild.Pin, error) { return nsbuild.PinMissing, nil }
	if err := r.Host.Remove(ctx, Slot{SlotID: name, SandboxID: "sb-1", NetnsPath: path}); err == nil || !strings.Contains(err.Error(), "not a network namespace") {
		t.Fatalf("teardown over a stale file it did not see = %v, want CNI DEL's failure", err)
	}
}

func TestHostPinLive(t *testing.T) {
	ctx := context.Background()
	if _, err := (&Host{}).PinLive(ctx, Slot{}); err == nil {
		t.Fatal("a slot with no path must fail")
	}
	missing := filepath.Join(t.TempDir(), "aerol-netns-0")
	if live, err := (&Host{}).PinLive(ctx, Slot{NetnsPath: missing}); err != nil || live {
		t.Fatalf("missing path: live=%v err=%v", live, err)
	}
	for _, c := range []struct {
		pin  nsbuild.Pin
		err  error
		live bool
	}{
		{nsbuild.PinLive, nil, true},
		{nsbuild.PinStale, nil, false},
		{nsbuild.PinMissing, errors.New("statfs boom"), false},
	} {
		h := &Host{pinAt: func(string) (nsbuild.Pin, error) { return c.pin, c.err }}
		live, err := h.PinLive(ctx, Slot{NetnsPath: "/run/netns/x"})
		if live != c.live || !errors.Is(err, c.err) {
			t.Fatalf("pin %v: live=%v err=%v", c.pin, live, err)
		}
	}
}

// Remove deletes a stale file only at the slot name's own path, and fails
// before CNI DEL when it cannot.
func TestHostRemoveStaleFile(t *testing.T) {
	ctx := context.Background()
	stale := func(string) (nsbuild.Pin, error) { return nsbuild.PinStale, nil }
	var deleted []string
	runner := cni.NewFakeRunner()
	h := &Host{Runner: runner, NetnsRoot: "/run/netns", pinAt: stale,
		delNetns: func(_ context.Context, name string) error { deleted = append(deleted, name); return nil }}
	if err := h.Remove(ctx, Slot{SlotID: "aerol-netns-0", SandboxID: "sb", NetnsPath: "/elsewhere/aerol-netns-0"}); err != nil {
		t.Fatal(err)
	}
	if len(deleted) != 1 {
		t.Fatalf("deleted %v: a path that is not the name's own is left to the teardown", deleted)
	}
	h.delNetns = func(context.Context, string) error { return errors.New("unlink boom") }
	err := h.Remove(ctx, Slot{SlotID: "aerol-netns-0", SandboxID: "sb", NetnsPath: "/run/netns/aerol-netns-0"})
	if err == nil || !strings.Contains(err.Error(), "remove stale netns file") {
		t.Fatalf("err = %v", err)
	}
	if dels := runner.Dels(); len(dels) != 1 {
		t.Fatalf("CNI DEL ran after the stale file stayed: %v", dels)
	}
}
