package service

import (
	"context"
	"expvar"
	"os"

	"github.com/aerol-ai/microvm/pkg/ringwire"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// The data ring the operator manages on Kubernetes (Phase 4a.1, review
// P2-2; pkg/secrets/managed.go). A remote gateway's or worker's key file is
// a copy of the operator's Secret. sandboxd never rewraps it with the key
// store: it reports a stale wrapping instead, and takes the operator's
// next wrapping of the same ring from the Secret (the watch), so its next
// start opens with it.

var (
	// dataRingRewrapNeeded is 1 while the operator's copy of the data ring
	// is wrapped under a key version that is not the key store's current
	// one: the rewrap is the operator's Job (dataRing.rewrapGeneration),
	// never this node's (SandboxdDataRingRewrapNeeded).
	dataRingRewrapNeeded = expvar.NewInt("aerolvm_data_ring_rewrap_needed")
	// dataRingCopyRefused is 1 while the operator's Secret holds a wrapping
	// this node does not take: another ring, or one this node's key store
	// identity cannot open. The node keeps starting from the wrapping it
	// has (SandboxdDataRingCopyRefused).
	dataRingCopyRefused = expvar.NewInt("aerolvm_data_ring_copy_refused")
)

// managedRing reports a data ring the operator manages.
func (s *Service) managedRing() bool {
	return s.cfg.CredentialKeyWrappedSource != "" && s.cfg.CredentialKeyCustody == secrets.CustodyWrapped
}

// adoptManagedRing is the watch: it takes the operator's new wrapping of
// this node's ring into the key file. It runs before each re-check, so the
// re-check opens the file the node would start from next.
func (s *Service) adoptManagedRing(ctx context.Context) {
	if !s.managedRing() || s.keyStoreWrapper == nil {
		return
	}
	changed, err := secrets.AdoptManagedRing(ctx, s.keyStoreWrapper, s.cfg.CredentialKeyWrappedSource, s.cfg.CredentialKeyWrappedPath)
	if err != nil {
		dataRingCopyRefused.Set(1)
		s.logger.Warn("data ring: the operator's copy was not taken; this node keeps starting from its own wrapping", "source", s.cfg.CredentialKeyWrappedSource, "error", err)
		return
	}
	dataRingCopyRefused.Set(0)
	if changed {
		s.logger.Info("data ring: took the operator's new wrapping", "source", s.cfg.CredentialKeyWrappedSource)
	}
	s.noteDataRingWrapping()
}

// noteDataRingWrapping keeps the Wrapping of the key file for GET /health.
func (s *Service) noteDataRingWrapping() {
	if !s.managedRing() {
		return
	}
	raw, err := os.ReadFile(s.cfg.CredentialKeyWrappedPath)
	if err != nil {
		return
	}
	if id, err := ringwire.Parse(raw); err == nil {
		s.keyCustody.dataRingWrapping.Store(id.Wrapping)
	}
}

// DataRingWrapping is the Wrapping of the operator's data ring this node
// starts from, or "" when the operator does not manage it.
func (s *Service) DataRingWrapping() string {
	v, _ := s.keyCustody.dataRingWrapping.Load().(string)
	return v
}

// reportManagedRewrap is rewrapServerKeyFile on the operator's copy: it
// says whether the copy needs a rewrap and never does it.
func reportManagedRewrap(f secrets.WrappedKeyFile, current string) int {
	if f.StaleRingKeys(current) > 0 {
		dataRingRewrapNeeded.Set(1)
		return 1
	}
	dataRingRewrapNeeded.Set(0)
	return 0
}
