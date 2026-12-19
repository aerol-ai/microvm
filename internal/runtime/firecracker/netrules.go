package firecracker

import (
	"context"
	"errors"
	"net/netip"

	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/docker/netrules"
	"github.com/aerol-ai/microvm/pkg/egresspolicy"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Egress for Firecracker guests (plans/egress-domain-filtering.md Phase 4).
// A guest sits on a routed /30 behind its TAP device, so its traffic is
// forwarded by the host like a container's: the same per-IP host firewall
// the container engines use (pkg/docker/netrules, on its own chain with
// FORWARD accepts for the TAP subnet) keys block-all, CIDR allow/deny, the
// quota blocks and the fail-closed hold by the guest IP. The guest can't
// claim another slot's IP: rp_filter on its TAP drops a forged source.

// NetRules is the host firewall the driver keys by guest IP
// (*netrules.Manager).
type NetRules interface {
	BlockAllEgress(ip string) error
	ClearBlockAllEgress(ip string) error
	LiftBlockAllEgress(ip string) error
	ApplyEgressPolicy(ip string, allow, deny []string) error
	ClearEgressPolicy(ip string, allow, deny []string) error
	BlockAllIngress(ip string) error
	ClearBlockAllIngress(ip string) error
	HoldEgress(ip string) error
	ClearHoldEgress(ip string) error
	SetFloor(subnet netip.Prefix, cidrs []netip.Prefix) error
	ReassertFloor() (bool, error)
	SetNodeGuard(subnet netip.Prefix, allow []netrules.NodePort) error
	ReassertNodeGuard() (bool, error)
}

// SetNetRules wires the host firewall; without one, every network-rule
// method reports ErrRuntimeNotImplemented and egress options stay refused.
func (d *Driver) SetNetRules(r NetRules) { d.netRules = r }

// SetTapSubnet records the TAP pool's base CIDR, which the node-wide deny
// floor is scoped to.
func (d *Driver) SetTapSubnet(p netip.Prefix) { d.tapSubnet = p }

var _ sbruntime.NetRulesReporter = (*Driver)(nil)

// The service's policy retry needs both (runningAt, the stuck-VM refusal):
// losing either method must break the build, not quietly stop the retries.
var (
	_ sbruntime.InspectAddressReporter = (*Driver)(nil)
	_ sbruntime.StuckReporter          = (*Driver)(nil)
)

// NetRulesEnabled reports whether the driver can enforce egress policies.
func (d *Driver) NetRulesEnabled() bool { return d.netRules != nil }

// EgressTapSubnet returns the TAP pool's base CIDR when the guests have a
// firewall, so the egress gateway serves them too: hostname entries need
// the driver's block-all, and the hold, on the guest IP.
func (d *Driver) EgressTapSubnet() (netip.Prefix, bool) {
	return d.tapSubnet, d.netRules != nil && d.tapSubnet.IsValid()
}

func (d *Driver) rules(op string) (NetRules, error) {
	if d.netRules == nil {
		return nil, methodNotImplemented(op)
	}
	return d.netRules, nil
}

// applyCreateEgress installs a create's egress policy on the guest IP
// before the VM runs, so it never runs unfiltered. Gateway-mode creates
// arrive as block-all (the driver-facing copy); the gateway attach lifts
// it. A rule the firewall did not take is the node's failure, marked
// models.ErrHostFirewallUnavailable (a retryable 503); a driver with no
// firewall keeps its 501.
func (d *Driver) applyCreateEgress(guestIP string, req models.CreateSandboxRequest) error {
	if !req.NetworkBlockAll && len(req.NetworkAllowOut) == 0 && len(req.NetworkDenyOut) == 0 {
		return nil
	}
	r, err := d.rules("egress policy")
	if err != nil {
		return err
	}
	if req.NetworkBlockAll {
		return models.HostFirewallFailure(r.BlockAllEgress(guestIP))
	}
	return models.HostFirewallFailure(r.ApplyEgressPolicy(guestIP, req.NetworkAllowOut, req.NetworkDenyOut))
}

// clearGuestRules removes every rule keyed by a guest IP, on destroy and on
// a failed create, so a recycled slot starts clean. A gateway-mode guest's
// lists went to the gateway, never to the firewall, and a hostname handed
// to iptables would be resolved, so only a CIDR policy's lists are cleared.
func (d *Driver) clearGuestRules(guestIP string, allow, deny []string) error {
	if d.netRules == nil || guestIP == "" {
		return nil
	}
	if !firewallLists(allow, deny) {
		allow, deny = nil, nil
	}
	return errors.Join(
		d.netRules.ClearBlockAllEgress(guestIP),
		d.netRules.ClearBlockAllIngress(guestIP),
		d.netRules.ClearHoldEgress(guestIP),
		d.netRules.ClearEgressPolicy(guestIP, allow, deny),
	)
}

// ClearNetworkRules releases the per-IP block rules, as the Docker driver
// does.
func (d *Driver) ClearNetworkRules(ip string) error {
	if err := d.heldAddressError(ip); err != nil {
		return err
	}
	r, err := d.rules("ClearNetworkRules")
	if err != nil {
		return err
	}
	return errors.Join(r.ClearBlockAllEgress(ip), r.ClearBlockAllIngress(ip))
}

func (d *Driver) ApplyNetworkBlockAll(ip string) error {
	r, err := d.rules("ApplyNetworkBlockAll")
	if err != nil {
		return err
	}
	return r.BlockAllEgress(ip)
}

func (d *Driver) ApplyEgressPolicy(ip string, allow, deny []string) error {
	r, err := d.rules("ApplyEgressPolicy")
	if err != nil {
		return err
	}
	return r.ApplyEgressPolicy(ip, allow, deny)
}

func (d *Driver) ClearEgressPolicy(ip string, allow, deny []string) error {
	r, err := d.rules("ClearEgressPolicy")
	if err != nil {
		return err
	}
	return r.ClearEgressPolicy(ip, allow, deny)
}

func (d *Driver) ApplyNetworkBlockIngress(ip string) error {
	r, err := d.rules("ApplyNetworkBlockIngress")
	if err != nil {
		return err
	}
	return r.BlockAllIngress(ip)
}

func (d *Driver) ClearNetworkBlockIngress(ip string) error {
	r, err := d.rules("ClearNetworkBlockIngress")
	if err != nil {
		return err
	}
	return r.ClearBlockAllIngress(ip)
}

func (d *Driver) ClearNetworkBlockEgress(ip string) error {
	// A held VM's address stays shut until the VM is gone (vm_hold.go): a
	// policy change or a quota's end must not lift the hold block.
	if err := d.heldAddressError(ip); err != nil {
		return err
	}
	r, err := d.rules("ClearNetworkBlockEgress")
	if err != nil {
		return err
	}
	// The guest keeps its address: lift, don't forget.
	return r.LiftBlockAllEgress(ip)
}

// ApplyEgressHold implements runtime.EgressHolder: the fail-closed hold
// (CEO D16) for a gateway-mode guest.
func (d *Driver) ApplyEgressHold(ip string) error {
	r, err := d.rules("ApplyEgressHold")
	if err != nil {
		return err
	}
	return r.HoldEgress(ip)
}

// ClearEgressHold implements runtime.EgressHolder.
func (d *Driver) ClearEgressHold(ip string) error {
	r, err := d.rules("ClearEgressHold")
	if err != nil {
		return err
	}
	return r.ClearHoldEgress(ip)
}

var _ sbruntime.EgressFloorSetter = (*Driver)(nil)

// SetEgressFloor implements runtime.EgressFloorSetter for the TAP subnet
// (§5.10 PC-2).
func (d *Driver) SetEgressFloor(_ context.Context, cidrs []netip.Prefix) error {
	if d.netRules == nil {
		return sbruntime.ErrEgressFloorUnavailable
	}
	if !d.tapSubnet.IsValid() {
		return errors.New("firecracker: egress floor needs the TAP subnet")
	}
	return d.netRules.SetFloor(d.tapSubnet, cidrs)
}

// ReassertEgressFloor puts the floor back if something removed it.
func (d *Driver) ReassertEgressFloor(context.Context) (bool, error) {
	if d.netRules == nil {
		return false, nil
	}
	return d.netRules.ReassertFloor()
}

var _ sbruntime.NodeGuardSetter = (*Driver)(nil)

// SetNodeGuard default-denies the TAP subnet from the node itself, except
// allow (netrules ChainAerolvmNode): a guest reaches the host's address on
// its TAP, and through it every other address of the node.
func (d *Driver) SetNodeGuard(_ context.Context, allow []netrules.NodePort) error {
	if d.netRules == nil {
		return sbruntime.ErrNodeGuardUnavailable
	}
	if !d.tapSubnet.IsValid() {
		return errors.New("firecracker: node guard needs the TAP subnet")
	}
	return d.netRules.SetNodeGuard(d.tapSubnet, allow)
}

// ReassertNodeGuard puts the guard back if something removed it.
func (d *Driver) ReassertNodeGuard(context.Context) (bool, error) {
	if d.netRules == nil {
		return false, nil
	}
	return d.netRules.ReassertNodeGuard()
}

// firewallLists reports whether allow/deny is a CIDR policy, the kind the
// firewall enforces.
func firewallLists(allow, deny []string) bool {
	if len(allow) == 0 && len(deny) == 0 {
		return true
	}
	pol, err := egresspolicy.Compile(egresspolicy.Spec{AllowOut: allow, DenyOut: deny, MaxHostnames: egresspolicy.MaxUnionHostnames})
	return err == nil && !pol.GatewayMode()
}
