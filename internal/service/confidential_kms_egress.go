package service

import (
	"context"
	"fmt"

	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/models"
)

// kmsStartGate is the runtime.EgressOpener of a confidential sandbox's
// start on a KMS node. Its guest calls STS and KMS for its disk key during
// the measured boot, inside the runtime's Start. The stop shut the guest's
// address (shutStoppedGuest), and a start puts the egress policy back only
// after Start returns (enforceEgressOnStart), so the guest would wait on a
// shut address and never boot.
//
// So the driver reports the address and then calls OpenEgress, before the
// guest's first call out. The gate does here what the start would do after:
// the stored policy goes in (the block, the gateway attach, then the lift),
// so the guest reaches what the policy allows (STS and KMS are always in
// it) and nothing else. The start then skips that step.
//
// Rollback rule: a start that fails after the gate ran shuts the address
// again and lets the gateway go (undo), so the stopped guest's address is
// left as the stop left it. The driver stops the guest on a failed boot.
type kmsStartGate struct {
	s   *Service
	ctx context.Context
	cr  runtime.ContainerRuntime
	// sb is the sandbox; once ran, with the stored policy the gate put in.
	sb models.Sandbox
	ip string
	// ran: the gate put the policy in, so the start must not do it again.
	ran bool
}

var _ runtime.EgressOpener = (*kmsStartGate)(nil)

func (g *kmsStartGate) AddressKnown(ip string) { g.ip = ip }

// ReleasingAddress lets the gateway go before the runtime gives the
// address back (a start that failed after the gate ran).
func (g *kmsStartGate) ReleasingAddress(ip string) {
	if !g.ran {
		return
	}
	sb := g.sb
	g.s.detachSandboxEgress(context.WithoutCancel(g.ctx), &sb, ip, egress.AddressFreed)
}

// OpenEgress puts the sandbox's stored egress policy on the reported
// address. An error fails the boot: the guest has not called out yet.
func (g *kmsStartGate) OpenEgress(ctx context.Context) error {
	if g.ip == "" {
		return fmt.Errorf("%w: the runtime asked for the sandbox's egress before it reported the address", ErrEgressGatewayUnavailable)
	}
	if g.ran {
		return nil
	}
	g.ran = true
	sb := g.sb
	sb.ContainerIP, sb.Status = g.ip, models.SandboxStatusStarted
	ctx = context.WithoutCancel(ctx)
	if err := g.s.enforceEgressOnStart(ctx, g.cr, &sb); err != nil {
		return err
	}
	g.sb = sb
	// A gateway-mode start whose attach fails starts shut and held
	// (applyEgressOnStart). This guest cannot boot shut, so the boot fails
	// now, with the reason, instead of after the guest's AWS retries.
	if held, _ := g.s.egressHeld(ctx, &sb); held {
		return fmt.Errorf("%w: the sandbox's egress is held, so its guest cannot reach STS and KMS for its disk key", ErrEgressGatewayUnavailable)
	}
	return nil
}

// undo is the rollback rule above. A no-op when the gate never ran.
func (g *kmsStartGate) undo() {
	if g == nil || !g.ran {
		return
	}
	sb := g.sb
	sb.ContainerIP = g.ip
	g.s.shutStoppedGuest(g.cr, &sb)
	if g.s.gatewayRouted(&sb) {
		g.s.detachSandboxEgress(context.WithoutCancel(g.ctx), &sb, g.ip, egress.AddressFreed)
	}
}

// kmsStartGateFor returns the gate for a start of sb on rt, or nil: only a
// confidential sandbox on a KMS node boots through one.
func (s *Service) kmsStartGateFor(ctx context.Context, rt runtime.Runtime, sb *models.Sandbox) *kmsStartGate {
	if !s.confidentialKMS() || !s.isConfidentialSandbox(sb) {
		return nil
	}
	cr, ok := runtime.AsContainerRuntime(rt)
	if !ok {
		return nil
	}
	return &kmsStartGate{s: s, ctx: ctx, cr: cr, sb: *sb}
}
