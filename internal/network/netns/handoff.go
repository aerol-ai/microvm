package netns

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/createtiming"
)

// RuntimeHandoff adapts the native netns pool to the containerd driver's
// NetnsHandoff seam: Provision runs the reserve→realize→adopt FSM; Release
// tears down host resources and returns the slot to the free pool.
type RuntimeHandoff struct {
	builder *Builder
	pool    *Pool
	host    HostManager
	now     func() time.Time
}

func NewRuntimeHandoff(pool *Pool, host HostManager) *RuntimeHandoff {
	return &RuntimeHandoff{
		builder: NewBuilder(pool, host),
		pool:    pool,
		host:    host,
		now:     func() time.Time { return timeNow() },
	}
}

func (h *RuntimeHandoff) Provision(ctx context.Context, sandboxID string) (netnsPath, containerIP string, err error) {
	if h == nil || h.builder == nil {
		return "", "", nil
	}
	// The create's containerd_netns stage: the real time, with whether the
	// warm queue served it ("hit": a claimed slot) or the create built the
	// namespace itself ("miss": reserve, CNI ADD, adopt). The wall clock, not
	// h.now, which tests pin. A park has no recorder on ctx and records no
	// stage. Boot-path (pr-review §2): one time.Now, one expvar add, and one
	// RecordStageDesc on a timed create.
	start := time.Now()
	now := h.now()
	// Treat a claim as a ready hit only when the slot is actually realized
	// (non-empty netns path AND IP). ClaimPooled/Reserve short-circuit on any
	// existing row for the sandbox regardless of state, so a crash-left
	// reserved/empty slot would otherwise be returned as a "hit" and the caller
	// would build a container with no netns pin and no IP. Falling through to
	// Build re-drives the FSM for the owned slot (Reserve returns it, then
	// Realize/Adopt).
	if slot, hit, err := h.pool.ClaimPooled(ctx, sandboxID, now); err != nil {
		return "", "", err
	} else if hit && slot != nil && slot.NetnsPath != "" && slot.ContainerIP != "" {
		metricHits.Add(1)
		createtiming.From(ctx).RecordStageDesc("containerd_netns", time.Since(start), "hit")
		return slot.NetnsPath, slot.ContainerIP, nil
	}
	metricMisses.Add(1)
	slot, err := h.builder.Build(ctx, sandboxID)
	if err != nil {
		return "", "", err
	}
	createtiming.From(ctx).RecordStageDesc("containerd_netns", time.Since(start), "miss")
	return slot.NetnsPath, slot.ContainerIP, nil
}

// Release tears down sandboxID's netns and returns the slot to the pool.
// Idempotent. It is ReleaseOwned with no address to match and no rules to
// clear: for a caller whose address has no rules of its own.
func (h *RuntimeHandoff) Release(ctx context.Context, sandboxID string) error {
	_, err := h.ReleaseOwned(ctx, sandboxID, "", nil)
	return err
}

// ReleaseOwned is the one way an address is given back: under the slot's
// lock it checks that sandboxID still holds the slot (and, when want is
// set, that the slot has that address), clears the address's rules with
// clear, then tears the slot down and returns it to the pool. It answers
// the address it gave back, or "" when there was nothing to do: no slot,
// another caller gave it back first, or the id holds another slot now.
//
// The check, the clear and the release are one step under the lock, so a
// second caller for the same id finds nothing, and no clear can land after
// the slot was freed and handed to another sandbox (whose rules it would
// remove). Rule clears used to run before Release, outside the lock.
//
// The host teardown uses the identity CNI ADD used (which is NOT sandboxID
// for a claimed prewarmed slot or an adopted warm-park slot). If it fails,
// the slot is parked as releasing and retried by the refiller rather than
// freed with its lease and NAT chain still on the node; ReleaseOwned still
// reports the address then, because the failure is owned by the retry from
// here on, and the rules are already gone.
func (h *RuntimeHandoff) ReleaseOwned(ctx context.Context, sandboxID, want string, clear func(ip string)) (string, error) {
	if h == nil || h.pool == nil {
		return "", nil
	}
	slot, err := h.pool.Get(ctx, sandboxID)
	if err != nil {
		return "", err
	}
	if slot == nil {
		return "", nil
	}
	locked := slot.SlotID
	if releaseAfterGet != nil {
		releaseAfterGet(locked)
	}
	unlock := h.pool.lockSlot(locked)
	defer unlock()
	// Re-read under the lock: a concurrent release for the same sandbox may
	// have freed the slot while we waited, and the refiller may already have
	// re-realized it for someone else. Only the current owner may clear and
	// tear down, and only the slot this lock covers.
	slot, err = h.pool.Get(ctx, sandboxID)
	if err != nil {
		return "", err
	}
	if slot == nil || slot.SlotID != locked || (want != "" && slot.ContainerIP != want) {
		return "", nil
	}
	if clear != nil && slot.ContainerIP != "" {
		clear(slot.ContainerIP)
	}
	free := func() error { return h.pool.Release(ctx, sandboxID, h.now()) }
	if h.host == nil {
		return slot.ContainerIP, free()
	}
	_ = h.pool.teardown(ctx, h.host, *slot, sandboxID, free, h.now())
	return slot.ContainerIP, nil
}

// Address is the address of the slot sandboxID holds, "" when it holds
// none. Read-only: the containerd driver asks it before it frees a slot a
// failed warm claim left under the sandbox id, so it frees only a slot
// that still has the address it remembered.
func (h *RuntimeHandoff) Address(ctx context.Context, sandboxID string) (string, error) {
	if h == nil || h.pool == nil {
		return "", nil
	}
	slot, err := h.pool.Get(ctx, sandboxID)
	if err != nil || slot == nil {
		return "", err
	}
	return slot.ContainerIP, nil
}

// AddressInPool reports whether any slot of the pool records ip: held,
// warm, or parked as releasing. The driver asks it only for a sandbox that
// holds no slot at all, to tell an address the pool never had (a sandbox
// made before the native pool was turned on: its address went with its
// container, and its rules are still the driver's to clear) from one the
// pool has, which only the slot's holder may clear (ReleaseOwned).
func (h *RuntimeHandoff) AddressInPool(ctx context.Context, ip string) (bool, error) {
	if h == nil || h.pool == nil || ip == "" {
		return false, nil
	}
	slots, err := h.pool.st.ListNonFreeContainerNetnsSlots(ctx)
	if err != nil {
		return false, err
	}
	for _, s := range slots {
		if s.ContainerIP == ip {
			return true, nil
		}
	}
	return false, nil
}

// AddressHolder answers who holds ip in the pool, from one read of the
// pool's slots: the id of the slot that records ip ("" when a warm or
// releasing slot records it, or none does), and whether any slot is being
// built for an owner (reserved: CNI ADD may be giving it an address the row
// does not record yet). Read-only; for the event path's owner check
// (containerd Driver.IPOwner), never for a create.
func (h *RuntimeHandoff) AddressHolder(ctx context.Context, ip string) (holder string, building bool, err error) {
	if h == nil || h.pool == nil || ip == "" {
		return "", false, nil
	}
	slots, err := h.pool.st.ListNonFreeContainerNetnsSlots(ctx)
	if err != nil {
		return "", false, err
	}
	for _, s := range slots {
		if s.ContainerIP == ip {
			holder = s.SandboxID
		}
		if s.State == store.NetnsSlotStateReserved && s.SandboxID != "" && s.ContainerIP == "" {
			building = true
		}
	}
	return holder, building, nil
}

// releaseAfterGet is set only by tests, to change the slot's ownership in the
// window between Release's first read and its lock.
var releaseAfterGet func(slotID string)

// renewAfterGet is releaseAfterGet for Renew.
var renewAfterGet func(slotID string)

// Renew makes sure the slot sandboxID holds still has its namespace, for a
// start of the sandbox's container, whose spec pins the slot's path. A
// restart takes every namespace; where the netns folder outlives it (a
// Kubernetes emptyDir) the path keeps a file with none behind it, and on a
// bare host it keeps nothing. A task made there fails in runc, so the
// sandbox could never start again. Renew builds the namespace again at the
// same path, under the slot's lock, and records the address CNI gave it.
//
// It answers the slot's path and address, and renewed=true only when it
// built them now: the address may have changed, and the caller reports the
// new one. A sandbox with no slot gets "", "", false, nil.
//
// The slot's old address is given back as a release gives it, in this
// order: its rules cleared with clear (nil in privilege mode split, whose
// teardown clears them; skipped when another slot records the address),
// the row's address set to "", then the teardown, whose CNI DEL frees the
// lease. Then CNI ADD builds the namespace and the row records the new
// address. Wherever this stops (an error, or the process ends), the row
// names the old address with its lease still held, or no address at all;
// never a freed one, nor one the namespace does not have. A held slot with
// no address is built again on its next start, so every stop converges.
// The steps after the first change run on a context the start's cancel
// does not reach, bounded by renewTimeout.
//
// Idempotent and safe beside a second start or a release of the same
// sandbox: the holder and the namespace are read and checked under the
// slot's lock, never before it, so a racing start waits, finds the
// namespace built and answers the new address (a check before the lock
// could see the new namespace and the old row). The row is written only
// while the sandbox still holds the slot. A build the row cannot record is
// undone, so a retry builds again. Hosts that cannot tell a live namespace
// (privilege mode split) renew nothing.
//
// Not on the create path: the driver asks only when it makes a task again
// for a stopped container. Then it is one row read, one slot lock nobody
// else holds, a second read and one open and statfs of the path; a
// rebuild adds one read of the pool's slots and two row writes.
func (h *RuntimeHandoff) Renew(ctx context.Context, sandboxID string, clear func(ip string)) (netnsPath, containerIP string, renewed bool, err error) {
	if h == nil || h.pool == nil || h.host == nil {
		return "", "", false, nil
	}
	if _, ok := h.host.(pinChecker); !ok {
		return "", "", false, nil
	}
	slot, err := h.pool.Get(ctx, sandboxID)
	if err != nil || slot == nil {
		return "", "", false, err
	}
	if !held(slot) {
		return slot.NetnsPath, slot.ContainerIP, false, nil
	}
	locked := slot.SlotID
	if renewAfterGet != nil {
		renewAfterGet(locked)
	}
	unlock := h.pool.lockSlot(locked)
	defer unlock()
	slot, err = h.pool.Get(ctx, sandboxID)
	if err != nil {
		return "", "", false, err
	}
	if slot == nil || slot.SlotID != locked {
		return "", "", false, fmt.Errorf("netns renew: %s no longer holds slot %s", sandboxID, locked)
	}
	if !renewable(ctx, h.host, slot) {
		return slot.NetnsPath, slot.ContainerIP, false, nil
	}
	// From the first change on, the steps run to their end on a context
	// the start's cancel does not reach (as a failed create's undo does,
	// containerd createUndoTimeout): the CNI runner kills its plugin on a
	// cancel, and a cancelled store write fails.
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), renewTimeout)
	defer cancel()
	old := slot.ContainerIP
	if old != "" {
		if clear != nil {
			// Another slot that records the address holds its lease and
			// its rules now: an IPAM state that did not outlive the
			// restart gave it out again. Those rules are not this slot's
			// to clear.
			elsewhere, err := h.addressElsewhere(wctx, slot.SlotID, old)
			if err != nil {
				return "", "", false, fmt.Errorf("netns renew: read the pool: %w", err)
			}
			if !elsewhere {
				clear(old)
			}
		}
		// The row stops naming the address before the teardown's CNI DEL
		// gives its lease back. A row that named a freed address would
		// let a later give-back clear the rules of the sandbox that gets
		// it next. With no address the slot stays its holder's, and the
		// next start builds it again (renewable), wherever this stops.
		if err := h.pool.st.RenewContainerNetnsSlot(wctx, slot.SlotID, sandboxID, slot.NetnsPath, "", h.now()); err != nil {
			return "", "", false, fmt.Errorf("netns renew: forget slot %s's address: %w", slot.SlotID, err)
		}
	}
	if err := h.host.Remove(wctx, *slot); err != nil {
		return "", "", false, fmt.Errorf("netns renew: clear slot %s: %w", slot.SlotID, err)
	}
	path, ip, err := h.host.Realize(wctx, *slot)
	if err != nil {
		return "", "", false, fmt.Errorf("netns renew: build slot %s: %w", slot.SlotID, err)
	}
	if err := h.pool.st.RenewContainerNetnsSlot(wctx, slot.SlotID, sandboxID, path, ip, h.now()); err != nil {
		// Nothing records the new build: undone, so a retry builds
		// again. An undo that fails leaves a namespace the row does not
		// name; the next start's teardown removes it.
		built := *slot
		built.NetnsPath, built.ContainerIP = path, ip
		if uerr := h.host.Remove(wctx, built); uerr != nil {
			err = errors.Join(err, fmt.Errorf("undo the build: %w", uerr))
		}
		return "", "", false, fmt.Errorf("netns renew: record slot %s: %w", slot.SlotID, err)
	}
	h.pool.log().Info("containerd netns: built a held slot's namespace again",
		"slot_id", slot.SlotID, "sandbox_id", sandboxID, "netns", path, "old_ip", old, "container_ip", ip)
	return path, ip, true, nil
}

// renewTimeout bounds a renew's steps after its first change: a teardown,
// a CNI ADD and two row writes.
const renewTimeout = 30 * time.Second

// addressElsewhere reports whether a slot other than slotID records ip.
// One read of the pool's slots; Renew asks it under the slot's lock.
func (h *RuntimeHandoff) addressElsewhere(ctx context.Context, slotID, ip string) (bool, error) {
	slots, err := h.pool.st.ListNonFreeContainerNetnsSlots(ctx)
	if err != nil {
		return false, err
	}
	for _, s := range slots {
		if s.SlotID != slotID && s.ContainerIP == ip {
			return true, nil
		}
	}
	return false, nil
}

// held: a slot built for its holder (realized or adopted).
func held(slot *Slot) bool {
	return slot.State == store.NetnsSlotStateRealized || slot.State == store.NetnsSlotStateAdopted
}

// renewable: a held slot to build again. Its namespace is gone, or its row
// names no address: a renew forgot the address and stopped before it
// recorded a new one (a failed or cut-off build), and whatever namespace
// is at the path may hold an address nothing records.
func renewable(ctx context.Context, host HostManager, slot *Slot) bool {
	return held(slot) && (slot.ContainerIP == "" || pinGone(ctx, host, slot))
}

// ReassignOwner transfers netns slot ownership from a park slot id to the
// adopted sandbox id (rename-free warm adopt).
func (h *RuntimeHandoff) ReassignOwner(ctx context.Context, fromSandboxID, toSandboxID string) error {
	if h == nil || h.pool == nil {
		return nil
	}
	return h.pool.ReassignOwner(ctx, fromSandboxID, toSandboxID, h.now())
}
