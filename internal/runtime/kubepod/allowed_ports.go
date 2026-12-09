package kubepod

// allowed_ports.go hands a pod-mode sandbox's toolboxd its exposed ports,
// the list its /proxy/<port>/ route serves. The driver has no
// ContainerRuntime, so the service never sent the list and that route
// answered 403 on every pod-mode sandbox. The list goes on the pod's pinned
// mTLS link (ToolboxEndpoint), the only channel the pod's toolbox API
// answers on, with the toolbox token: never in clear.
//
// The service calls this on every expose, unexpose, start and reconcile
// pass, so a push goes only when the list differs from the one the pod's
// toolboxd is known to hold (allowedports.Known, by pod name). The pods run
// with restartPolicy Never, so a pod's toolboxd runs once: a new pod that
// takes a sandbox (a create, a start that made one, a warm-pool claim) does
// so through a hand-over, after which its toolboxd holds no list
// (handOverFresh). A start that finds the pod still running hands it over
// again, and its toolboxd keeps its list, so its record stays. A pod that
// goes (stopped, destroyed, gone) is forgotten with its link (forgetLink).
// A sandboxd restart forgets every pod, so the first sync of each pushes
// once.

import (
	"context"
	"fmt"

	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/internal/runtime/allowedports"
)

var _ sbruntime.SandboxPortsPusher = (*Driver)(nil)

// PushSandboxAllowedPorts is runtime.SandboxPortsPusher: it sets the allow
// list of the toolboxd in containerRef's pod to ports, unless it holds that
// list already.
func (d *Driver) PushSandboxAllowedPorts(ctx context.Context, containerRef, toolboxToken string, ports []int) error {
	name := d.podFor(containerRef)
	_, err := d.allowed.PushIfChanged(ctx, name, toolboxToken, ports, func(ctx context.Context, ports []int) error {
		ctx, cancel := context.WithTimeout(ctx, allowedports.Timeout)
		defer cancel()
		client, base, err := d.ToolboxEndpoint(ctx, containerRef)
		if err != nil {
			return err
		}
		return allowedports.PushURL(ctx, client, base, toolboxToken, ports)
	})
	if err != nil {
		return fmt.Errorf("kubepod: %w", err)
	}
	return nil
}

// handOverFresh is the hand-over (handOverFn) of a new pod to a sandbox,
// which then holds no port list: its toolboxd has just been adopted and was
// sent none. Only for a pod this call path made or claimed: a running pod
// handed over again keeps its list.
func (d *Driver) handOverFresh(ctx context.Context, p *Pod, ip, sandboxID, token string, env map[string]string) error {
	if err := d.handOverFn(ctx, p, ip, sandboxID, token, env); err != nil {
		return err
	}
	d.allowed.Fresh(p.Metadata.Name, token)
	return nil
}
