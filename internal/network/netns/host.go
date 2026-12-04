package netns

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/network/cni"
	"github.com/aerol-ai/microvm/internal/network/hostnet"
	"github.com/aerol-ai/microvm/internal/network/nsbuild"
	"github.com/aerol-ai/microvm/internal/store"
)

// HostManager realizes reserved slots: create netns, CNI ADD, and inverse on
// Remove. Idempotent Ensure/Remove mirrors tap.HostManager.
type HostManager interface {
	Realize(ctx context.Context, slot Slot) (netnsPath string, ip string, err error)
	Remove(ctx context.Context, slot Slot) error
}

// Host is the production HostManager. NetnsRoot is typically /run/netns.
type Host struct {
	Runner    cni.Runner
	NetnsRoot string
	// mkdir is a test seam for the netns root dir; production leaves nil.
	mkdir func(path string, perm os.FileMode) error
	// addNetns/delNetns create and remove a REAL named network namespace.
	// Production leaves them nil and does it in-process, the way `ip netns
	// add/del` does (host_linux.go); tests stub them so unit tests need no
	// CAP_SYS_ADMIN.
	addNetns func(ctx context.Context, name string) error
	delNetns func(ctx context.Context, name string) error
	// loopbackUp flips `lo` up inside the named netns. Test seam like
	// addNetns/delNetns; production leaves it nil and sets it over netlink,
	// as `ip -n <name> link set lo up` does.
	loopbackUp func(ctx context.Context, name string) error
	// readIPv4 lists the IPv4 addresses inside the netns at a path. Test
	// seam like addNetns; production leaves it nil and reads them over
	// netlink (hostnet.NetnsIPv4Addrs).
	readIPv4 func(path string) ([]string, error)
	// pinAt reads what a netns path holds. Test seam like addNetns: a
	// stand-in build binds no namespace, so production's statfs would
	// call every one of them stale. Production leaves it nil
	// (nsbuild.PinAt).
	pinAt func(path string) (nsbuild.Pin, error)
}

func (h *Host) Realize(ctx context.Context, slot Slot) (string, string, error) {
	if h == nil || h.Runner == nil {
		return "", "", errors.New("netns host: runner is required")
	}
	if strings.TrimSpace(slot.SandboxID) == "" {
		return "", "", errors.New("netns host: sandbox_id is required")
	}
	root := h.netnsRoot()
	if err := h.ensureDir(root); err != nil {
		return "", "", err
	}
	// One name for the netns AND the CNI container id; Remove derives the same
	// name back from the recorded path (Slot.netnsName). The steps are
	// nsbuild's, which the root helper runs too (privilege mode split).
	return h.steps().Realize(ctx, slot.netnsName())
}

// steps are the build and teardown steps with this Host's own (test
// seams included).
func (h *Host) steps() nsbuild.Steps {
	return nsbuild.Steps{Runner: h.Runner, Root: h.netnsRoot(), Create: h.createNetns,
		LoopbackUp: h.bringLoopbackUp, Delete: h.deleteNetns, DisableIPv6: disableIPv6InNetns}
}

// disableIPv6InNetns turns IPv6 off inside a sandbox netns. A var because
// unit tests have no real netns to enter (TestMain stands in a no-op; the
// IPv6 tests record calls).
var disableIPv6InNetns = hostnet.DisableIPv6InNetns

// DisableIPv6 turns IPv6 off in an already-realized slot's netns.
// Reconcile runs it on every slot that survives a restart, so a warm slot
// an older daemon realized is not handed out with IPv6 on, and a running
// sandbox loses the link-local address it booted with. Idempotent.
func (h *Host) DisableIPv6(_ context.Context, slot Slot) error {
	path := strings.TrimSpace(slot.NetnsPath)
	if path == "" {
		return errors.New("netns host: slot has no netns path")
	}
	return disableIPv6InNetns(path)
}

// IPv4Addrs lists the IPv4 addresses inside an already-realized slot's
// netns: the address a task started there comes up at. Reconcile compares
// it with the address the slot's row records before a warm slot that
// outlived a restart is handed out again.
func (h *Host) IPv4Addrs(_ context.Context, slot Slot) ([]string, error) {
	path := strings.TrimSpace(slot.NetnsPath)
	if path == "" {
		return nil, errors.New("netns host: slot has no netns path")
	}
	if h.readIPv4 != nil {
		return h.readIPv4(path)
	}
	return hostnet.NetnsIPv4Addrs(path)
}

// PinLive reports whether a realized slot's netns path still holds a
// namespace. The boot reconcile and a held slot's renewal ask it: a
// restart takes every namespace, and where the netns folder outlives it
// (a Kubernetes emptyDir) the path keeps a file with none behind it.
func (h *Host) PinLive(_ context.Context, slot Slot) (bool, error) {
	path := strings.TrimSpace(slot.NetnsPath)
	if path == "" {
		return false, errors.New("netns host: slot has no netns path")
	}
	pin, err := h.pin(path)
	return pin == nsbuild.PinLive, err
}

func (h *Host) pin(path string) (nsbuild.Pin, error) {
	if h.pinAt != nil {
		return h.pinAt(path)
	}
	return nsbuild.PinAt(path)
}

// createNetns creates a persistent named netns (bind-mounted at
// <root>/<name>). Idempotent: an already-present netns is not an error.
// It used to fork `ip netns add`, and loopback another `ip`: two process
// starts on every namespace build, which is a create's own build on a warm
// queue miss (plan PR #1000, item L5). The in-process steps are the same
// ones iproute2 runs (host_linux.go).
func (h *Host) createNetns(ctx context.Context, name string) error {
	if h.addNetns != nil {
		return h.addNetns(ctx, name)
	}
	return createNamedNetns(h.netnsRoot(), name)
}

// bringLoopbackUp flips `lo` up inside the named netns created by
// createNetns. Idempotent: setting an up link up again changes nothing.
func (h *Host) bringLoopbackUp(ctx context.Context, name string) error {
	if h.loopbackUp != nil {
		return h.loopbackUp(ctx, name)
	}
	return loopbackUpIn(h.netnsPathFor(name))
}

// deleteNetns removes a named netns. Idempotent: a missing netns is not an error.
func (h *Host) deleteNetns(ctx context.Context, name string) error {
	if h.delNetns != nil {
		return h.delNetns(ctx, name)
	}
	return deleteNamedNetns(h.netnsRoot(), name)
}

// Remove deletes everything Realize created for slot: the CNI attachment
// (veth, host-local lease, masquerade chain), conntrack entries and the named
// netns. It uses the same identity Realize used (Slot.netnsName), whoever owns
// the slot now. Errors are joined, never swallowed: the pool keeps a slot out
// of circulation until Remove succeeds.
func (h *Host) Remove(ctx context.Context, slot Slot) error {
	if h == nil || h.Runner == nil {
		return nil
	}
	name := slot.netnsName()
	if name == "" {
		return nil
	}
	path := strings.TrimSpace(slot.NetnsPath)
	if path == "" {
		path = filepath.Join(h.netnsRoot(), name)
	}
	// A stale pin (nsbuild.PinStale) fails CNI DEL before DEL frees the
	// address lease: the bridge plugin frees it only once it has entered
	// the namespace or found nothing at the path. Deleted first, DEL finds
	// nothing and frees the lease in this pass, instead of failing and
	// parking the slot for the retry. Only the file at the name's own
	// path, the one Delete removes anyway.
	if pin, err := h.pin(path); err == nil && pin == nsbuild.PinStale && path == h.netnsPathFor(name) {
		if err := h.deleteNetns(ctx, name); err != nil {
			return fmt.Errorf("netns host: remove stale netns file %s: %w", path, err)
		}
	}
	return h.steps().Remove(ctx, name, path, slot.ContainerIP)
}

func (h *Host) netnsPathFor(name string) string {
	return filepath.Join(h.netnsRoot(), name)
}

func (h *Host) netnsRoot() string {
	if strings.TrimSpace(h.NetnsRoot) != "" {
		return h.NetnsRoot
	}
	return "/run/netns"
}

func (h *Host) ensureDir(path string) error {
	if h.mkdir != nil {
		return h.mkdir(path, 0o755)
	}
	return os.MkdirAll(path, 0o755)
}

// Builder sequences reserve → realize → adopt with LIFO teardown on failure.
type Builder struct {
	pool *Pool
	host HostManager
	now  func() time.Time
}

func NewBuilder(pool *Pool, host HostManager) *Builder {
	return &Builder{pool: pool, host: host, now: func() time.Time { return timeNow() }}
}

// Build runs the FSM for sandboxID. On failure, teardown runs in reverse order.
func (b *Builder) Build(ctx context.Context, sandboxID string) (*Slot, error) {
	if b == nil || b.pool == nil || b.host == nil {
		return nil, errors.New("netns builder: pool and host are required")
	}
	now := b.now()
	slot, err := b.pool.Reserve(ctx, sandboxID, now)
	if err != nil {
		return nil, err
	}
	// Keep the id: slot is reassigned from MarkRealized/Adopt below, which
	// return nil on error, and the deferred teardown must still name the slot
	// (it used to dereference that nil and panic on exactly this path).
	slotID := slot.SlotID
	unlock := b.pool.lockSlot(slotID)
	defer unlock()
	// Reserve is idempotent per sandbox, so a concurrent duplicate create gets
	// the same row and waits on the lock above. Re-read: if the first Build
	// already adopted it, hand that back instead of realizing a second time —
	// the second `ip netns add` would reuse the live netns, its CNI ADD would
	// fail as a duplicate, and the rollback would delete the live netns and
	// free the slot under the running sandbox.
	cur, err := b.pool.Get(ctx, sandboxID)
	if err != nil {
		return nil, err
	}
	if cur == nil || cur.SlotID != slotID {
		return nil, fmt.Errorf("netns builder: reservation of %s for %s was released concurrently", slotID, sandboxID)
	}
	if cur.State == store.NetnsSlotStateAdopted {
		return cur, nil
	}
	var (
		netnsPath string
		ip        string
		realized  bool
		adopted   bool
	)
	defer func() {
		if adopted {
			return
		}
		release := func() error { return b.pool.Release(ctx, sandboxID, b.now()) }
		if !realized {
			_ = release()
			return
		}
		teardown := Slot{
			SlotID:      slotID,
			SandboxID:   sandboxID,
			NetnsPath:   netnsPath,
			ContainerIP: ip,
		}
		_ = b.pool.teardown(ctx, b.host, teardown, sandboxID, release, b.now())
	}()

	netnsPath, ip, err = b.host.Realize(ctx, *slot)
	if err != nil {
		return nil, err
	}
	realized = true
	slot, err = b.pool.MarkRealized(ctx, sandboxID, netnsPath, ip, b.now())
	if err != nil {
		return nil, err
	}
	slot, err = b.pool.Adopt(ctx, sandboxID, b.now())
	if err != nil {
		return nil, err
	}
	adopted = true
	return slot, nil
}

// FakeHost records realize/remove calls for tests. Like Host, it keys host
// state by Slot.netnsName, so a test that releases under the wrong identity
// leaves the realized entry behind exactly as a real node would.
type FakeHost struct {
	mu         sync.Mutex
	realized   map[string]string // netns name -> ip
	removed    []string
	realizeErr error
	removeErr  error
}

func NewFakeHost() *FakeHost {
	return &FakeHost{realized: make(map[string]string)}
}

func (f *FakeHost) SetRealizeError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.realizeErr = err
}

func (f *FakeHost) SetRemoveError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removeErr = err
}

func (f *FakeHost) Realize(ctx context.Context, slot Slot) (string, string, error) {
	_ = ctx
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.realizeErr != nil {
		return "", "", f.realizeErr
	}
	name := slot.netnsName()
	ip := fmt.Sprintf("10.88.0.%d", len(f.realized)+2)
	f.realized[name] = ip
	return f.netnsPathFor(name), ip, nil
}

func (f *FakeHost) Remove(ctx context.Context, slot Slot) error {
	_ = ctx
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.removeErr != nil {
		return f.removeErr
	}
	name := slot.netnsName()
	f.removed = append(f.removed, name)
	delete(f.realized, name)
	return nil
}

func (f *FakeHost) netnsPathFor(name string) string { return "/run/netns/" + name }

func (f *FakeHost) RealizedCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.realized)
}

func (f *FakeHost) RemovedCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.removed)
}

// Removed returns the netns names Remove was called with, in order.
func (f *FakeHost) Removed() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.removed...)
}

// timeNow is overridden in tests.
var timeNow = func() time.Time {
	return time.Unix(0, 0).UTC()
}
