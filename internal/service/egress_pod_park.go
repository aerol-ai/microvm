package service

// Pod mode's warm pool at the egress gateway (plans/security-gaps-m1-m4.md
// §6.2 "Warm pool", M4 PR 9; the driver side is internal/runtime/kubepod
// warm.go). A parked pod is no sandbox yet, but it holds an address the
// cluster may have just freed from another pod, and the gateway knows a
// pod only by its address. So each parked pod is held there SHUT, under
// its pod name, from the moment it runs:
//
//   - AttachParked at park time (the driver waits for it, and a failure
//     removes the pod);
//   - in every full Sync, beside the stored sandboxes (parkedEgressSpecs);
//   - DetachParked when the pool tears it down.
//
// A claim attaches the address for the claiming sandbox with its own
// policy, which takes it over from the parked entry in one Attach, before
// the adopt starts its command (the create's early attach,
// egress_early.go). So a parked pod's address is never unknown to the
// gateway, nor another sandbox's, while it waits.
//
// A stale entry must not take an address over in a full Sync either. A
// stored pod sandbox (its pod ended, the end event lost; review of #1553)
// or a parked pod (removed by Kubernetes before the driver saw it; review
// of #1557) whose address is held, in the driver's live view, only by
// other pods is left out; a stale row is refused an attach too
// (podAddressTaken). Reconcile settles the row; the driver drops the
// parked pod.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/models"
)

// podAddressView is what the pod-mode driver knows of its pods' addresses.
type podAddressView interface {
	// ParkedAddresses is the warm pool's parked pods with an address.
	ParkedAddresses() []runtime.ParkedAddress
	// AddressHolders maps each address to the names of the pods that hold
	// it (two during a fast reuse); false with no live view of the pods.
	AddressHolders() (map[string][]string, bool)
}

func (s *Service) podAddresses() podAddressView {
	if s == nil || !s.podGateway() {
		return nil
	}
	v, _ := s.kubepod.(podAddressView)
	return v
}

// AttachParked holds a parked pod's address at the gateway, shut, under
// the pod's name (never a sandbox ID: rootpolicy refuses IDs that start
// with "aerolvm-"). The Attach takes the address over from whatever entry
// the gateway still held for it. A no-op when sandbox pods have no
// gateway.
func (s *Service) AttachParked(ctx context.Context, name, ip string) error {
	if !s.podGateway() {
		return nil
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return fmt.Errorf("egress: parked pod %s: %w", name, err)
	}
	ctx, cancel := context.WithTimeout(ctx, egressAttachTimeout)
	defer cancel()
	if err := s.EnsureEgressGatewayReady(ctx); err != nil {
		return err
	}
	s.egressSyncMu.RLock()
	defer s.egressSyncMu.RUnlock()
	return s.egressGateway().Attach(ctx, egress.Spec{ID: name, IP: addr, Blocked: egress.BlockAll})
}

// DetachParked lets a parked pod's address go, before its pod is deleted.
// A Detach that fails leaves a shut entry at an address no tenant code
// runs at: the next Attach there takes it over, and the next full Sync
// drops it.
func (s *Service) DetachParked(ctx context.Context, name, ip string) {
	if !s.podGateway() {
		return
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, egressAttachTimeout)
	defer cancel()
	s.egressSyncMu.RLock()
	defer s.egressSyncMu.RUnlock()
	// Freed: no tenant code ran behind a parked entry, so it made no
	// flows worth keeping.
	if err := s.egressGateway().Detach(ctx, name, addr, egress.AddressFreed); err != nil && !errors.Is(err, egress.ErrNotAttached) {
		s.logger.Warn("egress: a parked pod's shut entry was not let go; the next attach or Sync drops it", "pod", name, "error", err)
	}
}

// parkedEgressSpecs is every parked pod's shut entry, for a full Sync
// beside sandboxes, the specs of the stored and in-flight sandboxes. It
// leaves out one whose address only other pods hold now (holders, the
// driver's live view; nil: unknown, and none is left out), and one whose
// address a sandbox in sandboxes claims, whatever the view says (M4 PR 10;
// review of #1557, P3). Both at one address, the Sync keeps one of the two
// at random, and a parked pod's entry is never worth a sandbox's: a parked
// pod runs no tenant code, so the worst a sandbox's rules do there is let a
// pod that sends nothing send; the parked entry winning shut a live
// sandbox off. The claim that takes the parked pod attaches its own sandbox
// at the address anyway, and a stale row is dropped by holders, then by
// reconcile.
func (s *Service) parkedEgressSpecs(holders map[string][]string, sandboxes []egress.Spec) []egress.Spec {
	v := s.podAddresses()
	if v == nil {
		return nil
	}
	claimed := make(map[netip.Addr]string, len(sandboxes))
	for _, sp := range sandboxes {
		if sp.IP.IsValid() {
			claimed[sp.IP.Unmap()] = sp.ID
		}
	}
	var out []egress.Spec
	for _, p := range v.ParkedAddresses() {
		addr, err := netip.ParseAddr(p.IP)
		if err != nil {
			continue
		}
		if id, ok := claimed[addr.Unmap()]; ok {
			s.logger.Warn("egress: a parked pod's address is a sandbox's in the gateway's state; its shut entry is left out",
				"pod", p.ID, "ip", p.IP, "sandbox_id", id)
			continue
		}
		if heldByOthers(holders, p.IP, p.ID) {
			s.logger.Warn("egress: a parked pod's address is another pod's now; its shut entry is left out of the gateway's state",
				"pod", p.ID, "ip", p.IP, "holders", holders[p.IP])
			continue
		}
		out = append(out, egress.Spec{ID: p.ID, IP: addr, Blocked: egress.BlockAll})
	}
	return out
}

// podAddressHolders is the driver's live map of addresses to pods, nil
// when there is none (no pod gateway, or no live view).
func (s *Service) podAddressHolders() map[string][]string {
	v := s.podAddresses()
	if v == nil {
		return nil
	}
	holders, live := v.AddressHolders()
	if !live {
		return nil
	}
	return holders
}

// errPodAddressTaken: a stored pod sandbox's address is another pod's now.
var errPodAddressTaken = errors.New("egress: another pod holds this sandbox's address now; its pod is gone")

// podAddressTaken reports a stored pod sandbox whose address only other
// pods of this worker hold, in holders (nil: unknown, and no). A row with
// no container yet (a create's early attach) is never taken, nor one whose
// own pod is among the holders (during a fast reuse an address has two).
func podAddressTaken(sb *models.Sandbox, holders map[string][]string) bool {
	if !isPodSandbox(sb) || sb.ContainerID == "" {
		return false
	}
	return heldByOthers(holders, sb.ContainerIP, sb.ContainerID)
}

// heldByOthers reports whether ip has holders and own is not one of them.
func heldByOthers(holders map[string][]string, ip, own string) bool {
	if holders == nil || ip == "" {
		return false
	}
	held := holders[ip]
	return len(held) > 0 && !slices.Contains(held, own)
}
