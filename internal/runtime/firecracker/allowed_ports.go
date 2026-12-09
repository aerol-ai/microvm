package firecracker

// allowed_ports.go hands a guest's agent its sandbox's exposed ports, the
// list toolboxd's /proxy/<port>/ route serves (cmd/toolboxd handleProxy).
// Without it the list stayed empty and that route answered 403 on every
// Firecracker sandbox, KVM and Nitro: the v1 toolbox/proxy route, the
// /proxy/<port>/ path under a sandbox's own URL, and on a server without a
// domain every port's only public URL.
//
// The list goes as Docker sends it: POST /admin/allowed-ports with the
// sandbox's toolbox token, over TCP to the agent on the guest's address
// (the TAP), where sandboxd already reaches the agent for exec and files.
// No guest change: every agent serves that route, and a sealed confidential
// guest keeps it (cmd/toolboxd sealedRoute), dialing its own address, never
// loopback, for the proxy.
//
// Service.syncAllowedPorts calls PushAllowedPorts on every expose and
// unexpose, every start (on the sandbox's wake path) and every reconcile
// pass. So a push is sent only when the list differs from the one the agent
// is known to hold (allowedports.Known): a start, a reconcile or a create of
// a sandbox with no exposed ports makes no HTTP call. What the agent holds:
//
//   - after any create (cold boot, template, warm pool, Nitro): nothing. A
//     template's or warm VM's agent was never sent a list.
//   - after a push the agent acked: that list.
//   - after a KVM stop and start, or a move of a stopped VM: what the stop
//     recorded in the snapshot manifest (AllowedPorts), since the start
//     restores the agent's memory. A port unexposed while the sandbox was
//     stopped is still on that list, so the start's push takes it off; a
//     bare "no exposed ports, no push" rule would leave it served.
//   - after a Nitro start: nothing. The guest boots afresh from its disk.
//   - after a destroy, a failed push, or a sandboxd restart for a VM that
//     was running: unknown, so the next call pushes once.
//
// Best-effort, as on Docker: the service logs a failure and the next sync
// tries again; a start never fails on it.

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/runtime/allowedports"
	"github.com/aerol-ai/microvm/pkg/toolboxhttp"
)

// allowedPortsTimeout bounds one push. The agent's work is a map swap; the
// bound keeps a reconcile pass from waiting long on a guest that does not
// answer.
const allowedPortsTimeout = 2 * time.Second

// allowedPortsClient sends pushes on the toolbox transport (no pooled
// connections: a guest address passes to the next sandbox on its slot).
var allowedPortsClient = &http.Client{Transport: toolboxhttp.Transport, Timeout: allowedPortsTimeout}

// PushAllowedPorts sets the agent's allow list for the guest at containerIP
// to ports, unless it holds that list already.
func (d *Driver) PushAllowedPorts(ctx context.Context, containerIP, toolboxToken string, ports []int) error {
	if strings.TrimSpace(containerIP) == "" {
		return fmt.Errorf("firecracker runtime: push allowed ports: the sandbox has no guest address")
	}
	_, err := d.allowed.PushIfChanged(ctx, containerIP, toolboxToken, ports, func(ctx context.Context, ports []int) error {
		ctx, cancel := context.WithTimeout(ctx, allowedPortsTimeout)
		defer cancel()
		return allowedports.Push(ctx, allowedPortsClient, d.guestToolboxAddr(containerIP), toolboxToken, ports)
	})
	if err != nil {
		return fmt.Errorf("firecracker runtime: %w", err)
	}
	return nil
}

// guestToolboxAddr is where the agent of the guest at ip answers.
func (d *Driver) guestToolboxAddr(ip string) string {
	if d.toolboxAddr != nil {
		return d.toolboxAddr(ip)
	}
	return net.JoinHostPort(ip, strconv.Itoa(guestToolboxPort))
}
