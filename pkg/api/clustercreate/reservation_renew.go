package clustercreate

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"strings"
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
	// reservationRenewMargin is how long before the row could expire the
	// loop gives up on failed renews. The leader's sweep cancels on its own
	// clock within 5 s of the expiry, and the first expiry the loop reads
	// is the edge's, so a loop that waited to the last second could keep
	// its create running after the row was cancelled.
	reservationRenewMargin = 10 * time.Second
	// renewJitter spreads each wait over ±10%: creates that started
	// together (a burst, a leader change) do not renew in step.
	renewJitter = func(d time.Duration) time.Duration {
		if d <= 0 {
			return d
		}
		return d - d/10 + rand.N(d/5+1)
	}
)

// reservationHeldUntil is when a reservation that expires at expiresUnix
// (0: no expiry was read) stops holding, as the renew loop first counts it.
func reservationHeldUntil(expiresUnix int64) time.Time {
	if expiresUnix > 0 {
		return time.Unix(expiresUnix, 0)
	}
	return time.Now().Add(reservationRenewTTL)
}

// holdReservation renews the reservation of sandboxID for incarnationID
// about every reservationRenewEvery until stop is called. heldUntil is the
// row's expiry when the legs start (reservationHeldUntil). A refused renew
// (the row is gone, expired, placed, or another node's or lifetime's)
// means the id may already be another create's: the loop calls lost once
// and ends, and stop returns that error. So does a run of failed renews
// that reaches reservationRenewMargin before the time the row could
// expire (heldUntil, then the last landed renew plus the TTL). Until every
// server applies a renew, the renew answers
// cluster.ErrReservationRenewUnavailable, sends nothing, and the create
// keeps today's behaviour.
//
// stop ends the loop and waits for it, so no renew is sent after it
// returns; the caller calls it when the legs join, before the promote.
func holdReservation(ctx context.Context, c cluster.Client, logger *slog.Logger, sandboxID, incarnationID string, heldUntil time.Time, lost func(error)) (stop func() error) {
	done := make(chan struct{})
	finished := make(chan struct{})
	var lostErr error
	// Read once, before the loop starts: tests change them between runs.
	ttl, every, retry, margin, jitter, perRenew := reservationRenewTTL, reservationRenewEvery, reservationRenewRetry,
		reservationRenewMargin, renewJitter, overlapCommitTimeout
	// The leader holds a renewed row at most MaxReservationRenewTTL past
	// the renew's entry, whatever this node asks.
	hold := min(ttl, cluster.MaxReservationRenewTTL)
	// left is how long failed renews may still be retried.
	left := func() time.Duration { return time.Until(heldUntil) - margin }
	go func() {
		defer close(finished)
		// A row that ends before the first period (a slow forward, the
		// edge's clock ahead of this one) is renewed sooner.
		wait := min(jitter(every), left())
		for {
			timer := time.NewTimer(max(wait, 0))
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
			err := c.RenewReservation(rctx, sandboxID, incarnationID, hold)
			cancel()
			switch {
			case err == nil:
				service.RecordReservationRenew("renewed")
				// The leader's entry comes after sent, so the row holds at
				// least this long.
				heldUntil = sent.Add(hold)
				wait = min(jitter(every), left())
				continue
			case errors.Is(err, cluster.ErrReservationRenewUnavailable):
				service.RecordReservationRenew("unavailable")
				// Nothing was sent and the row keeps its expiry: the create
				// runs as it did before renews, so no margin applies.
				wait = jitter(every)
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
				if l := left(); l > 0 {
					if logger != nil {
						logger.Warn("cluster: reservation renew failed; retrying",
							"sandbox_id", sandboxID, "err", err, "held_for", l.Round(time.Second))
					}
					wait = min(jitter(retry), l)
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
		if keep, reason := lostSealMoved(rbCtx, svc, sandboxID, incarnationID); keep {
			// Like destroyStaleLocalSandbox for a lifetime that moved: the
			// seal is this lifetime's, and its owner now is another node.
			// DeleteClusterSecrets would tomb it and send the delete to
			// every recipient, which takes the new owner's copy too. A read
			// that cannot say keeps it too: the periodic retirement scan
			// removes a seal once its placement is gone or another
			// lifetime's (prepareSecretRefanoutRecord), and a kept seal
			// costs less than a moved create that lost its credentials.
			result = reason
			if logger != nil {
				logger.Warn("cluster: kept the seal of a lost reservation's lifetime",
					"sandbox_id", sandboxID, "incarnation_id", incarnationID, "reason", reason)
			}
		} else if err := svc.DeleteClusterSecrets(rbCtx, sandboxID, incarnationID); err != nil {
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

// lostSealMoved says whether a lost reservation's seal must stay: a strict
// read shows incarnationID held by another node (the reservation moved,
// the WASM migration's reassign), or the read failed. A row that is gone,
// another lifetime's, or still this node's leaves the seal to this create.
func lostSealMoved(ctx context.Context, svc *service.Service, sandboxID, incarnationID string) (keep bool, reason string) {
	c := svc.Cluster()
	incarnationID = strings.TrimSpace(incarnationID)
	if c == nil || incarnationID == "" {
		return false, ""
	}
	placements, err := cluster.StrictPlacementsByIDs(ctx, c, []string{sandboxID})
	if err != nil {
		return true, "secrets_kept_read_failed"
	}
	p, ok := placements[sandboxID]
	if ok && strings.TrimSpace(p.IncarnationID) == incarnationID && strings.TrimSpace(p.OwnerNodeID) != strings.TrimSpace(c.SelfNodeID()) {
		return true, "secrets_kept_moved"
	}
	return false, ""
}
