package containerd

// allowed_ports.go hands a container's toolboxd its sandbox's exposed ports,
// the list toolboxd's /proxy/<port>/ route serves. PushAllowedPorts used to
// be a no-op that returned nil, so the list stayed empty and that route
// answered 403 on every containerd sandbox, runc and gVisor alike: the v1
// toolbox/proxy route, the proxy path under a sandbox's own URL, and on a
// server without a domain every port's only public URL.
//
// The list goes as Docker and Firecracker send it: POST /admin/allowed-ports
// with the toolbox token, to toolboxd at ContainerIP:ToolboxPort, where
// sandboxd already reaches it for exec and files.
//
// Service.syncAllowedPorts calls this on every expose, unexpose, start and
// reconcile pass, so a push goes only when the list differs from the one the
// toolboxd is known to hold (allowedports.Known): a create, a start or a
// reconcile of a sandbox with no exposed ports makes no HTTP call. What a
// container's toolboxd holds:
//
//   - after a create, a warm-pool claim among them: nothing. A parked
//     toolboxd was never sent a list.
//   - after a start that made a new task: nothing. The task runs a new
//     toolboxd; the old one's list went with it.
//   - after a start that found the task running: what it held before.
//   - after a gVisor move's restore: unknown (runsc restored the source's
//     memory, list and all), so the first sync pushes once.
//   - after a push the toolboxd acked: that list.
//   - after a destroy, a failed push, or a sandboxd restart: unknown.
//
// Best-effort: the service logs a failure and the next sync tries again.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/models"
)

// PushAllowedPorts sets the allow list of the toolboxd at containerIP to
// ports, unless it holds that list already.
func (d *Driver) PushAllowedPorts(ctx context.Context, containerIP, toolboxToken string, ports []int) error {
	if strings.TrimSpace(containerIP) == "" {
		return errors.New("containerd: push allowed ports: the sandbox has no address")
	}
	if err := d.allowed.Sync(ctx, containerIP, toolboxToken, d.toolboxAddrFor(containerIP), ports); err != nil {
		return fmt.Errorf("containerd: %w", err)
	}
	return nil
}

// toolboxAddrFor is where the toolboxd of the container at ip answers.
func (d *Driver) toolboxAddrFor(ip string) string {
	if d.toolboxAddr != nil {
		return d.toolboxAddr(ip)
	}
	return net.JoinHostPort(ip, strconv.Itoa(d.cfg.ToolboxPort))
}

// noteCreated records what the toolboxd of a create's container holds. A
// restore (a gVisor move) brings back the source's memory, so its list is
// unknown; any other create's toolboxd holds none.
func (d *Driver) noteCreated(ctx context.Context, state *models.SandboxRuntimeState, toolboxToken string) {
	if state == nil {
		return
	}
	if sbruntime.RestoreRequested(ctx) {
		d.allowed.Forget(state.ContainerIP)
		return
	}
	d.allowed.Fresh(state.ContainerIP, toolboxToken)
}
