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
// A stale store row (its pod ended, the end event lost) must not take an
// address over either (review of #1553): a stored pod sandbox whose
// address another pod of this worker holds now, in the driver's live view,
// is left out of a full Sync and refused an attach (podAddressTaken).
// Reconcile settles the row.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/models"
)

// podAddressView is what the pod-mode driver knows of its pods' addresses.
type podAddressView interface {
	// ParkedAddresses is the warm pool's parked pods with an address.
	ParkedAddresses() []runtime.ParkedAddress
	// AddressHolders maps each address a running pod holds to the pod's
	// name; false with no live view of the pods.
	AddressHolders() (map[string]string, bool)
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
	if err := s.egressGateway().Detach(ctx, name, addr); err != nil && !errors.Is(err, egress.ErrNotAttached) {
		s.logger.Warn("egress: a parked pod's shut entry was not let go; the next attach or Sync drops it", "pod", name, "error", err)
	}
}

// parkedEgressSpecs is every parked pod's shut entry, for a full Sync.
func (s *Service) parkedEgressSpecs() []egress.Spec {
	v := s.podAddresses()
	if v == nil {
		return nil
	}
	var out []egress.Spec
	for _, p := range v.ParkedAddresses() {
		if addr, err := netip.ParseAddr(p.IP); err == nil {
			out = append(out, egress.Spec{ID: p.ID, IP: addr, Blocked: egress.BlockAll})
		}
	}
	return out
}

// podAddressHolders is the driver's live map of addresses to pods, nil
// when there is none (no pod gateway, or no live view).
func (s *Service) podAddressHolders() map[string]string {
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

// podAddressTaken reports a stored pod sandbox whose address another pod
// of this worker holds, in holders (nil: unknown, and no). A row with no
// container yet (a create's early attach) is never taken.
func podAddressTaken(sb *models.Sandbox, holders map[string]string) bool {
	if holders == nil || !isPodSandbox(sb) || sb.ContainerID == "" || sb.ContainerIP == "" {
		return false
	}
	holder, ok := holders[sb.ContainerIP]
	return ok && holder != sb.ContainerID
}
