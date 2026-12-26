package clustercreate

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
)

// A reservation lasts ReservationTTL from the edge's reserve, and nothing
// extended it while the target's create ran. A create longer than that (a
// cold pull of a large image) let a client's retry reserve the same id on
// another node over the expired row, and both copies ran until a later
// check caught one. The target now renews its reservation while the
// create and seal legs run (cluster reservation_owner_fence.go has the
// FSM half), and stops the create when a renew is refused.
var (
	// reservationRenewTTL is how far each renew moves the expiry: the
	// reservation's own TTL.
	reservationRenewTTL = ReservationTTL
	// reservationRenewEvery is a third of the TTL, so two renews can be
	// lost (a leader change) before the row can expire. A create shorter
	// than this sends none, and the boot path is unchanged.
	reservationRenewEvery = ReservationTTL / 3
	// reservationRenewRetry is how soon a renew that failed with no
	// verdict (no leader, a timeout) is sent again.
	reservationRenewRetry = 5 * time.Second
)

// holdReservation renews the reservation of sandboxID for incarnationID
// every reservationRenewEvery until stop is called. A refused renew (the
// row is gone, expired, placed, or another node's or lifetime's) means the
// id may already be another create's: the loop calls lost once and ends,
// and stop returns that error. So does a run of failed renews that reaches
// the time the row could expire (the legs' start plus the TTL, until a
// renew lands). Until every server applies a renew, the renew answers
// cluster.ErrReservationRenewUnavailable, sends nothing, and the create
// keeps today's behaviour.
//
// stop ends the loop and waits for it, so no renew is sent after it
// returns; the caller calls it when the legs join, before the promote.
func holdReservation(ctx context.Context, c cluster.Client, logger *slog.Logger, sandboxID, incarnationID string, lost func(error)) (stop func() error) {
	done := make(chan struct{})
	finished := make(chan struct{})
	var lostErr error
	// Read once, before the loop starts: tests change them between runs.
	ttl, every, retry, perRenew := reservationRenewTTL, reservationRenewEvery, reservationRenewRetry, overlapCommitTimeout
	go func() {
		defer close(finished)
		heldUntil := time.Now().Add(ttl)
		wait := every
		for {
			timer := time.NewTimer(wait)
			select {
			case <-done:
				timer.Stop()
				return
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			sent := time.Now()
			rctx, cancel := context.WithTimeout(ctx, perRenew)
			err := c.RenewReservation(rctx, sandboxID, incarnationID, ttl)
			cancel()
			switch {
			case err == nil:
				service.RecordReservationRenew("renewed")
				heldUntil, wait = sent.Add(ttl), every
				continue
			case errors.Is(err, cluster.ErrReservationRenewUnavailable):
				service.RecordReservationRenew("unavailable")
				wait = every
				continue
			case errors.Is(err, cluster.ErrReservationConflict), errors.Is(err, cluster.ErrIncarnationConflict):
				service.RecordReservationRenew("refused")
				lostErr = err
			case ctx.Err() != nil:
				// The create's own context ended: the leg fails on it, and
				// that is not a loss.
				return
			default:
				service.RecordReservationRenew("failed")
				if left := time.Until(heldUntil); left > 0 {
					if logger != nil {
						logger.Warn("cluster: reservation renew failed; retrying",
							"sandbox_id", sandboxID, "err", err, "held_for", left.Round(time.Second))
					}
					wait = min(retry, left)
					continue
				}
				lostErr = fmt.Errorf("no renew landed before the reservation could expire: %w", err)
			}
			if logger != nil {
				logger.Warn("cluster: reservation lost while its create ran; stopping the create",
					"sandbox_id", sandboxID, "err", lostErr)
			}
			lost(lostErr)
			return
		}
	}()
	var once sync.Once
	return func() error {
		once.Do(func() { close(done) })
		<-finished
		return lostErr
	}
}

// retractLostReservation undoes a create whose reservation was lost while
// it ran. Like retractReservedCreate it destroys the local copy first and
// marks it rollback-pending before. Unlike it, it never cancels the
// reservation and removes the seal of this create's own incarnation, not
// the authoritative row's: the id may already be another create's, and
// CancelReservation and DeleteClusterSecretsForAuthoritativePlacement act
// on whatever lifetime is current. DestroySandbox is safe either way: a
// local row whose placement moved is destroyed here alone
// (obsoleteLocalPlacement), and its placement delete is fenced on this
// node and incarnation.
func retractLostReservation(ctx context.Context, svc *service.Service, logger *slog.Logger, sandboxID, incarnationID string) {
	rbCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	result := "ok"
	markRollbackPending(rbCtx, svc, logger, sandboxID)
	destroyErr := svc.DestroySandbox(rbCtx, sandboxID)
	switch {
	case destroyErr == nil:
	case errors.Is(destroyErr, store.ErrNotFound):
		// The create leg stopped before it wrote a row. The seal leg may
		// have finished.
		if err := svc.DeleteClusterSecrets(rbCtx, sandboxID, incarnationID); err != nil {
			result = "delete_secrets_failed"
			if logger != nil {
				logger.Warn("cluster: DeleteClusterSecrets after a lost reservation failed",
					"sandbox_id", sandboxID, "err", err)
			}
		}
	default:
		result = "destroy_failed"
		if errors.Is(destroyErr, service.ErrClusterFinalizationUnavailable) {
			result = "delete_placement_failed"
		}
		if logger != nil {
			logger.Error("cluster: rollback destroy after a lost reservation failed",
				"sandbox_id", sandboxID, "err", destroyErr)
		}
	}
	service.RecordPromoteRetract(result)
}
