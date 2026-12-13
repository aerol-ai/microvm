package service

import (
	"context"
	"strings"

	"github.com/aerol-ai/microvm/pkg/models"
)

// MarkImported is the spec write-back invoked by the AutoImportReconciler
// after a successful import. It flips the replicated spec's distribution
// mode to `aocr_imported` and points ImageRegistryRef at the new cluster-
// side ref. No recreate pulls that ref yet (see AutoImportResult).
//
// It returns the write's error, so the reconciler keeps the row pending and
// writes again on its next sweep; a write that changes nothing is skipped,
// so the retry is safe. nil also covers "nothing to write": no cluster, no
// spec, or an empty ref. This is the AutoImportSpecMutator implementation
// referenced by the reconciler.
func (s *Service) MarkImported(ctx context.Context, sandboxID string, registryRef string) error {
	if s == nil {
		return nil
	}
	registryRef = strings.TrimSpace(registryRef)
	if registryRef == "" {
		return nil
	}
	return s.replicateSpecPatchUnless(ctx, sandboxID, func(spec *models.CreateSandboxRequest) {
		spec.ImageDistributionMode = models.ImageDistributionAOCRImported
		spec.ImageRegistryRef = registryRef
	}, nil)
}
