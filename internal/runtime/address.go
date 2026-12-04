package runtime

import (
	"context"
	"strings"
)

// AddressObserver is how a create learns its sandbox's address before the
// runtime finishes building the sandbox, and how anything keyed by that
// address is told before the runtime gives the address back.
//
// The egress gateway is the reason it exists. A hostname-filtered create
// attaches the sandbox to the gateway by address; a driver that knows the
// address early (a prepaid netns slot, a pause-netns slot, a Firecracker
// TAP slot) reports it so the attach overlaps the rest of the build instead
// of waiting for it (plans/egress-domain-filtering.md §8.2). A driver that
// learns the address only from the finished create (Docker's own IPAM)
// reports nothing, and the create attaches afterwards as before.
//
// It rides the create's (or destroy's) context, so drivers and callers that
// don't use it are untouched; a context without one makes both calls no-ops.
type AddressObserver interface {
	// AddressKnown reports the sandbox's address, at most once per create.
	// The driver calls it only after the request's network rules (the
	// block-all DROP of a hostname-filtered create) are installed on ip and
	// before the workload can run, and ip must be the address the create
	// returns: the observer may act on ip at once.
	AddressKnown(ip string)
	// ReleasingAddress is called once the workload can no longer send from
	// ip and before the driver gives ip back (a failed create's cleanup, a
	// destroy), so the address never reaches another sandbox while state
	// keyed by it for this one is left. It returns when that state is gone
	// or its removal is queued for retry.
	ReleasingAddress(ip string)
}

type addressObserverKey struct{}

// WithAddressObserver carries o on ctx for a runtime Create or Destroy.
func WithAddressObserver(ctx context.Context, o AddressObserver) context.Context {
	if o == nil {
		return ctx
	}
	return context.WithValue(ctx, addressObserverKey{}, o)
}

// AddressObserverFrom returns the observer ctx carries, or nil.
func AddressObserverFrom(ctx context.Context) AddressObserver {
	if ctx == nil {
		return nil
	}
	o, _ := ctx.Value(addressObserverKey{}).(AddressObserver)
	return o
}

// NotifyAddressKnown tells ctx's observer, if any, the sandbox's address.
func NotifyAddressKnown(ctx context.Context, ip string) {
	if ip = strings.TrimSpace(ip); ip == "" {
		return
	}
	if o := AddressObserverFrom(ctx); o != nil {
		o.AddressKnown(ip)
	}
}

// NotifyReleasingAddress tells ctx's observer, if any, that ip is about to
// be given back.
func NotifyReleasingAddress(ctx context.Context, ip string) {
	if ip = strings.TrimSpace(ip); ip == "" {
		return
	}
	if o := AddressObserverFrom(ctx); o != nil {
		o.ReleasingAddress(ip)
	}
}

// AddressGate is an AddressObserver that the driver waits on, once it has
// reported the address and before it starts the workload. It is for a
// sandbox that no driver-side rule keeps shut while the observer acts on
// its address: a pod-mode sandbox has no firewall of its own, and the
// egress gateway knows it only by its address. The cluster hands a freed
// address to the next pod, so until the gateway has taken the address over
// for this sandbox it may still hold an earlier sandbox's rules for it.
// Waiting means the workload's first packet meets this sandbox's own
// entry, shut or open, never another's.
type AddressGate interface {
	AddressObserver
	// AddressReady returns once the observer's work for the reported
	// address is done, or ctx ends. An error means the address is not
	// this sandbox's at the gateway: the driver must not start the
	// workload, and gives the address back.
	AddressReady(ctx context.Context) error
}

// NotifyAddressReady tells ctx's observer, if any, the sandbox's address,
// and waits for it when it is a gate. A gate's error is returned: the
// driver must not start the workload.
func NotifyAddressReady(ctx context.Context, ip string) error {
	NotifyAddressKnown(ctx, ip)
	if strings.TrimSpace(ip) == "" {
		return nil
	}
	if g, ok := AddressObserverFrom(ctx).(AddressGate); ok {
		return g.AddressReady(ctx)
	}
	return nil
}

// EgressOpener is an AddressObserver for a sandbox that must reach the
// network while the runtime's Create or Start is still running: a
// confidential guest on a KMS node calls STS and KMS itself during its
// measured boot, for its disk key, and that boot is inside the runtime's
// call. Without it the guest would meet the block-all its driver installs
// for a hostname-filtered sandbox (the gateway attach lifts that only after
// the runtime returns), and never boot.
//
// The driver calls OpenEgress after it reported the address and before the
// guest's first call out, and only for such a boot. The observer puts the
// sandbox's own egress policy on the address: the gateway takes the
// address, then the driver's block lifts. So the guest reaches what its
// policy allows (STS and KMS are always in it) and nothing else. An error
// means the policy is not in place: the driver fails the boot.
type EgressOpener interface {
	AddressObserver
	OpenEgress(ctx context.Context) error
}

// OpenEgress asks ctx's observer, when it is an EgressOpener, to put the
// sandbox's egress policy in place now. With no such observer it does
// nothing: the sandbox has no policy that shuts it while it boots.
func OpenEgress(ctx context.Context) error {
	if o, ok := AddressObserverFrom(ctx).(EgressOpener); ok {
		return o.OpenEgress(ctx)
	}
	return nil
}

// ParkedAddress is a warm pool's parked sandbox, not yet any sandbox's, at
// its address: pod mode's egress gateway holds each one shut, under ID, so
// no stale entry ever covers it while it waits (internal/runtime/kubepod
// warm.go).
type ParkedAddress struct {
	ID string
	IP string
}
