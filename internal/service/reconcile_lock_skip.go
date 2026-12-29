package service

import (
	"errors"
	"expvar"
)

// reconcileLockSkips counts the Reconcile steps that found a sandbox's
// lifecycle lock busy and left that sandbox for the next pass, by step.
// A steady count for one step means something holds a sandbox's lock for
// longer than a pass (SB_RECONCILE_INTERVAL): a start, stop or delete that
// does not finish.
var reconcileLockSkips = expvar.NewMap("aerolvm_reconcile_lifecycle_lock_skips_total")

// The steps, as keys of aerolvm_reconcile_lifecycle_lock_skips_total.
const (
	// lockSkipUnprovenRecheck: the recheck of a remote cell's unproven
	// holds (closePlacedUnprovenHold).
	lockSkipUnprovenRecheck = "unproven_recheck"
	// lockSkipUnprovenHold: the ownership replay holds an unproven row
	// (holdUnprovenLocalSandbox).
	lockSkipUnprovenHold = "unproven_hold"
	// lockSkipUnplacedDestroy: the ownership replay destroys a row the
	// cluster has no placement for (destroyUnplacedLocalSandbox).
	lockSkipUnplacedDestroy = "unplaced_destroy"
	// lockSkipUnprovenStop: the recheck stops a held copy whose lifetime
	// the cell deleted (stopDeletedUnprovenCopy).
	lockSkipUnprovenStop = "unproven_stop"
)

// errLifecycleLockBusy is what the ownership replay's steps return for a
// row they skipped because another step held its lifecycle lock. The
// replay goes on to the next row, as for any row it could not settle, and
// reports the row: the boot replay then keeps retrying until it settles
// it, which matters with SB_AUTO_RECONCILE=false, where no Reconcile pass
// comes back. A Reconcile pass logs it, and its next pass tries again.
var errLifecycleLockBusy = errors.New("another step holds the sandbox's lifecycle lock; the next pass tries again")

// keepReplayErr is the error the replay keeps of prev (what it kept so
// far) and err (a row's): the first, unless the first is only a busy row
// and err is not. So a busy row never hides a real failure from the log.
func keepReplayErr(prev, err error) error {
	if prev == nil || (errors.Is(prev, errLifecycleLockBusy) && !errors.Is(err, errLifecycleLockBusy)) {
		return err
	}
	return prev
}

// onlyLockBusy reports whether err says nothing but that rows were left
// for a busy lock. A join counts only if every error in it does: the
// replay joins its kept error with AssertOwnership's.
func onlyLockBusy(err error) bool {
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		errs := j.Unwrap()
		for _, e := range errs {
			if !onlyLockBusy(e) {
				return false
			}
		}
		return len(errs) > 0
	}
	return errors.Is(err, errLifecycleLockBusy)
}

// tryReconcileLock takes id's lifecycle lock for a Reconcile step only if
// it is free. When another step holds it (a create, start, stop or delete,
// which can take seconds), the step skips id instead of waiting, counted
// under step, and reports false: the caller acts on nothing and returns.
// Waiting would hold up the rest of the pass for every
// other sandbox on the node, and none of these steps has to run now: the
// next pass tries id again (at boot, the replay's retry).
//
// A skip only ever leaves things as they are. It never releases a hold and
// never destroys: those happen only under the lock, after the checks the
// step makes there. Paths outside Reconcile (an API call, the admin's keep
// or delete) keep waiting for the lock.
func (s *Service) tryReconcileLock(id, step string) (func(), bool) {
	unlock, ok := s.lifecycleLocks.tryLock(id)
	if ok {
		return unlock, true
	}
	reconcileLockSkips.Add(step, 1)
	if s.logger != nil {
		s.logger.Debug("reconcile: another step holds this sandbox's lifecycle lock; the next pass tries again",
			"sandbox_id", id, "step", step)
	}
	return nil, false
}
