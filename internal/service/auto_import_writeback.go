package service

import (
	"context"
	"strings"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/models"
)

// MarkImported is the spec write-back invoked by the AutoImportReconciler
// after a successful import. It flips the replicated spec's distribution
// mode to `aocr_imported` and points ImageRegistryRef at the new cluster-
// side ref. No recreate pulls that ref yet (see AutoImportResult).
//
// It returns an error when the spec was not written, so the reconciler
// keeps the row pending and writes again on its next sweep; a write that
// changes nothing is skipped, so the retry is safe. A spec read that failed
// or found no spec is such an error: a worker that reaches no server reads
// "no spec", and must not have the import recorded as done. A spec that is
// really gone is found by the reconciler's own read on the next sweep,
// which drops the row. nil means the write landed or changed nothing, or
// there is no ref or no cluster: single-node mode (Noop) keeps no
// replicated spec by design. This is the AutoImportSpecMutator
// implementation referenced by the reconciler.
func (s *Service) MarkImported(ctx context.Context, sandboxID string, registryRef string) error {
	if s == nil {
		return nil
	}
	registryRef = strings.TrimSpace(registryRef)
	if registryRef == "" {
		return nil
	}
	c := s.Cluster()
	if _, standalone := c.(*cluster.Noop); c == nil || standalone {
		return nil
	}
	_, err := s.patchReplicatedSpec(ctx, c, sandboxID, true, func(spec *models.CreateSandboxRequest) {
		spec.ImageDistributionMode = models.ImageDistributionAOCRImported
		spec.ImageRegistryRef = registryRef
	}, nil)
	return err
}

// LookupReplicatedSpec reads sandboxID's replicated spec for a caller that
// must tell a read that failed (an error) from a sandbox with no spec (nil,
// nil): the auto-import reconciler drops a sandbox's pending flag for good
// on "no spec". Cluster.SpecOf answers nil for both. Single-node mode has no
// replicated spec: nil, nil.
func (s *Service) LookupReplicatedSpec(ctx context.Context, sandboxID string) (*models.CreateSandboxRequest, error) {
	c := s.Cluster()
	if c == nil {
		return nil, nil
	}
	if lc, ok := c.(cluster.SpecLookupClient); ok {
		spec, _, err := lc.LookupSpec(ctx, sandboxID)
		return spec, err
	}
	return c.SpecOf(sandboxID), nil
}
