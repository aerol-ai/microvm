package containerd

import (
	"context"
	"fmt"
	"strings"

	cntr "github.com/containerd/containerd/v2/client"
	"github.com/opencontainers/runtime-spec/specs-go"
)

// netnsRenewer builds a held slot's namespace again when it is gone
// (netns.RuntimeHandoff.Renew).
type netnsRenewer interface {
	Renew(ctx context.Context, sandboxID string, clear func(ip string)) (netnsPath, containerIP string, renewed bool, err error)
}

// renewNetns makes sure the namespace a stopped container's spec pins is
// there before its task is made again. A machine restart takes it, and the
// task would fail in runc ("can't get final child's PID from pipe"), so a
// sandbox made before the restart could never start again. The pool builds
// it again at the same path (Renew), and this answers the address to report
// for the start: the slot's new one when it was built now, else "" (the
// start reads it from the task as before).
//
// The old address goes back as a giveBack's does: every rule of it cleared
// in single mode, none here in privilege mode split, whose teardown clears
// them. The container's address label follows the slot, so a later start
// of a gVisor sandbox, whose address the task does not show, reports the
// new one.
func (d *Driver) renewNetns(ctx context.Context, container cntr.Container, spec *specs.Spec) (string, error) {
	r, ok := d.netns.(netnsRenewer)
	if !ok {
		return "", nil
	}
	pinned := specNetworkNamespacePath(spec)
	if pinned == "" {
		// A container made before the native pool: its namespace was
		// containerd's, made with each task.
		return "", nil
	}
	labels, err := container.Labels(ctx)
	if err != nil {
		return "", fmt.Errorf("load container labels: %w", err)
	}
	// The slot's holder: a warm-adopted sandbox keeps its park container
	// id, and its slot moved to its own id (ReassignOwner).
	owner := strings.TrimSpace(labels[sandboxIDLabelKey])
	if owner == "" {
		owner = container.ID()
	}
	clear := d.wholeAddress
	if d.clearsOnRelease() {
		clear = nil
	}
	path, ip, renewed, err := r.Renew(ctx, owner, clear)
	if err != nil {
		return "", fmt.Errorf("rebuild the sandbox's network namespace: %w", err)
	}
	if renewed && path != pinned {
		return "", fmt.Errorf("rebuilt the sandbox's network namespace at %s, but its container joins %s", path, pinned)
	}
	if ip != "" && labels[containerIPLabelKey] != ip {
		// Also when a start before this one renewed the slot and then
		// failed to write the label.
		if _, err := container.SetLabels(ctx, map[string]string{containerIPLabelKey: ip}); err != nil {
			return "", fmt.Errorf("record the sandbox's address: %w", err)
		}
	}
	if !renewed {
		return "", nil
	}
	return ip, nil
}
