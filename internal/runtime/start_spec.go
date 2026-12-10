package runtime

import (
	"context"
	"time"
)

// StartSpec is what a start's runtime may need from the sandbox's record
// when it cannot bring the sandbox back as it stopped. A Firecracker KVM
// start restores the VM's memory, which holds all of this already; only a
// stop snapshot its binary cannot load is booted fresh from the kept disks
// instead, and then the boot needs the size, the template and the command
// the create had (plans/firecracker-v1.18-kvm.md §4.2). Any other runtime,
// and a start that restores, never reads it.
//
// The service sets it once for every start (Service.startSandboxLocked), so
// a user start, a wake, a restart on failure, a decommission's start and a
// moved-in start all carry it. It rides the start's context, as
// WithAddressObserver does, so no runtime interface changes.
type StartSpec struct {
	// CPU and MemoryMB are the record's size.
	CPU      float64
	MemoryMB int
	// TemplateID is the template the sandbox was made from; "" for one
	// made from an image.
	TemplateID string
	// ContainerCommand is the record's container_command; nil for none.
	ContainerCommand []string
	// CreatedAt is when the sandbox was made: a template rebuilt after it
	// no longer describes the sandbox's disks.
	CreatedAt time.Time
	// UnflushedFreshBoot, when set, is called once after a start that
	// booted fresh from disks the stop could not flush: writes made just
	// before that stop may be lost (D13). The service writes it to the
	// sandbox's own audit log. reason names the two snapshot formats.
	UnflushedFreshBoot func(reason string)
}

type startSpecKey struct{}

// WithStartSpec carries spec on ctx for a runtime start.
func WithStartSpec(ctx context.Context, spec StartSpec) context.Context {
	return context.WithValue(ctx, startSpecKey{}, &spec)
}

// StartSpecFrom returns the spec ctx carries, and false when it carries
// none.
func StartSpecFrom(ctx context.Context) (StartSpec, bool) {
	if ctx == nil {
		return StartSpec{}, false
	}
	spec, ok := ctx.Value(startSpecKey{}).(*StartSpec)
	if !ok || spec == nil {
		return StartSpec{}, false
	}
	return *spec, true
}
