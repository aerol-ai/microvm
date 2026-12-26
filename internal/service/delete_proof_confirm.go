package service

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"strings"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// This node's half of the delete proofs that wait for their nodes
// (internal/cluster/delete_proof_await.go). In a remote cell a delete's
// record stays until every node that may hold a copy says the copy is
// gone, so a node cut off for hours still finds the proof it needs to
// destroy a sandbox users deleted meanwhile. Each Reconcile pass, after
// the ownership replay, reads the records that wait for this node and
// confirms each one this node holds no copy of:
//
//	DeleteProofsAwaiting (pages of 500) ─► per row: the local row of that sandbox
//	    none, Destroyed, or another lifetime ─► confirm
//	    the same lifetime                    ─► keep waiting: the replay destroys it
//	                                            (settleUnplacedRow finds the record) and
//	                                            the next pass confirms
//	ConfirmDestroyed (one Raft write per page)
//
// It never destroys anything itself, so a wrong answer from the cell can
// only end a proof early, which is no worse than the 1 h grace without
// this. A pass that fails changes nothing and the next one asks again.

// deleteProofConfirmMaxPages bounds one pass: 100,000 rows. A node with
// more waits for the next pass.
const deleteProofConfirmMaxPages = 200

// Outcomes of the pass, in aerolvm_cluster_delete_proof_confirms_total.
const (
	deleteProofConfirmed = "confirmed"
	deleteProofCopyHere  = "copy_here"
	deleteProofFailed    = "failed"
)

var clusterDeleteProofConfirms = expvar.NewMap("aerolvm_cluster_delete_proof_confirms_total")

// confirmDeleteProofs runs the pass and logs a failure; Reconcile calls it.
func (s *Service) confirmDeleteProofs(ctx context.Context) {
	if err := s.confirmDeleteProofsOnce(ctx); err != nil {
		clusterDeleteProofConfirms.Add(deleteProofFailed, 1)
		if s.logger != nil {
			s.logger.Warn("cluster: could not tell the cell which deleted sandboxes this node no longer holds; will retry", "error", err)
		}
	}
}

func (s *Service) confirmDeleteProofsOnce(ctx context.Context) error {
	if !s.cfg.EnableCluster {
		return nil
	}
	dc, ok := s.Cluster().(cluster.DeleteProofConfirmer)
	if !ok || !dc.AwaitsDeleteConfirms() {
		return nil
	}
	var after cluster.DestroyedRow
	for range deleteProofConfirmMaxPages {
		page, err := dc.DeleteProofsAwaiting(ctx, after, cluster.MaxDestroyedConfirmRows)
		if err != nil {
			return fmt.Errorf("read the delete records that wait for this node: %w", err)
		}
		gone := make([]cluster.DestroyedRow, 0, len(page.Rows))
		for _, row := range page.Rows {
			here, err := s.holdsLifetime(ctx, row)
			if err != nil {
				return err
			}
			if here {
				clusterDeleteProofConfirms.Add(deleteProofCopyHere, 1)
				continue
			}
			gone = append(gone, row)
		}
		if len(gone) > 0 {
			if err := dc.ConfirmDestroyed(ctx, gone); err != nil {
				return fmt.Errorf("confirm %d destroyed copies: %w", len(gone), err)
			}
			clusterDeleteProofConfirms.Add(deleteProofConfirmed, int64(len(gone)))
		}
		if !page.More || len(page.Rows) == 0 {
			return nil
		}
		after = page.Rows[len(page.Rows)-1]
	}
	return nil
}

// releaseDeniedDeleteProofs asks this server, when it leads, to end the
// waits of deleted nodes that the deny's own apply left (it takes only a
// first batch). The maintenance tick runs it with the record prune, but
// whatever SB_AUDIT_DELETED_GRACE is: a waiting record outlives the grace.
func (s *Service) releaseDeniedDeleteProofs(ctx context.Context) {
	if s == nil || !s.cfg.EnableCluster {
		return
	}
	r, ok := s.Cluster().(cluster.DeniedDeleteProofReleaser)
	if !ok {
		return
	}
	n, err := r.ReleaseDeniedDeleteProofs(ctx)
	if err != nil && s.logger != nil {
		s.logger.Warn("cluster: could not end the delete-record waits of deleted nodes; will retry", "released", n, "error", err)
	}
	if n > 0 && s.logger != nil {
		s.logger.Info("cluster: ended the delete-record waits of deleted nodes", "released", n)
	}
}

// holdsLifetime reports whether this node still has a copy of row's
// lifetime: a local row of that sandbox, not destroyed, whose incarnation
// is row's or cannot be read. A row with no incarnation could be any
// lifetime, so it counts as a copy: confirming it could end the proof the
// replay needs.
func (s *Service) holdsLifetime(ctx context.Context, row cluster.DestroyedRow) (bool, error) {
	sb, err := s.store.Get(ctx, row.SandboxID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read local sandbox %s: %w", row.SandboxID, err)
	}
	if sb.Status == models.SandboxStatusDestroyed {
		return false, nil
	}
	inc, err := s.localSandboxAuditIncarnation(ctx, sb)
	if err != nil {
		return false, fmt.Errorf("read the incarnation of local sandbox %s: %w", row.SandboxID, err)
	}
	return inc == "" || inc == strings.TrimSpace(row.IncarnationID), nil
}
