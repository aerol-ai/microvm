package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

const (
	defaultSecretAuditWitnessInterval = 30 * time.Second
	secretAuditWitnessShipTimeout     = 10 * time.Second
	secretAuditWitnessReceiptFile     = "witness_receipts.jsonl"
	secretAuditWitnessTipFile         = "witness_tip.json"
	secretAuditWitnessReceiptKeep     = 32
)

// secretAuditWitnessReadTimeout bounds the read before a ship. A var only so
// a test can shorten it.
var secretAuditWitnessReadTimeout = secretAuditWitnessShipTimeout

var (
	secretAuditWitnessHealthy  = expvar.NewInt("aerolvm_secret_audit_witness_healthy")
	secretAuditWitnessFailures = expvar.NewInt("aerolvm_secret_audit_witness_failures_total")
	// secretAuditBootWitnessProvisional counts boots that accepted a
	// witnessed head on the local receipt because it lay in the checkpoint's
	// trusted prefix; the background pass settles it.
	secretAuditBootWitnessProvisional = expvar.NewInt("aerolvm_secret_audit_boot_witness_provisional_total")
	// secretAuditWitnessForeignHeads counts ship-loop reads that found a
	// head this node neither shipped last nor holds now: another writer
	// used this node's witness key (D18).
	secretAuditWitnessForeignHeads = expvar.NewInt("aerolvm_secret_audit_witness_foreign_head_total")
)

type witnessReceiptRecord struct {
	HeadHex    string    `json:"head_hex"`
	EventID    string    `json:"event_id"`
	NodeID     string    `json:"node_id"`
	ReceiptID  string    `json:"receipt_id"`
	RecordedAt time.Time `json:"recorded_at"`
	ShippedAt  time.Time `json:"shipped_at"`
}

// SetWitness installs the control-plane audit witness used to ship hash-chain
// heads off-node. Open-source builds leave this nil/noop.
func (s *Service) SetWitness(w controlplane.Witness) {
	if s == nil {
		return
	}
	s.auditWitnessMu.Lock()
	s.auditWitness = w
	if (controlplane.Provider{Witness: w}).HasExternalWitness() {
		// Arm before the loop starts. The loop used to ship the local head
		// immediately, BEFORE the daemon validated it against the witness,
		// and a ship that finds the witness "behind" re-submits the local
		// head: a node booting against a disagreeing witness overwrote the
		// very head it was about to be refused for. The refusal held for
		// one boot and systemd's restart then booted cleanly (T18, UC-144).
		if s.witnessValidated == nil {
			s.witnessValidated = make(chan struct{})
		}
		s.witnessBootPending.Store(true)
	}
	s.auditWitnessMu.Unlock()
	s.ensureSecretAuditSink()
	s.startSecretAuditWitnessLoop()
}

// errSecretAuditWitnessBootPending is returned by every ship attempted before
// boot validation has passed. Retention treats it like any other ship failure
// and retries on its next pass.
var errSecretAuditWitnessBootPending = errors.New("secret audit witness: boot validation has not passed; nothing is shipped until it does")

// markSecretAuditWitnessValidated releases the ship gate once.
func (s *Service) markSecretAuditWitnessValidated() {
	s.witnessBootPending.Store(false)
	s.auditWitnessMu.Lock()
	ch := s.witnessValidated
	s.auditWitnessMu.Unlock()
	if ch != nil {
		s.witnessValidatedOnce.Do(func() { close(ch) })
	}
}

func (s *Service) witnessValidatedCh() <-chan struct{} {
	s.auditWitnessMu.Lock()
	defer s.auditWitnessMu.Unlock()
	return s.witnessValidated
}

func (s *Service) witness() controlplane.Witness {
	if s == nil {
		return nil
	}
	s.auditWitnessMu.Lock()
	defer s.auditWitnessMu.Unlock()
	return s.auditWitness
}

func (s *Service) startSecretAuditWitnessLoop() {
	if s == nil || s.secretAuditFile == nil {
		return
	}
	w := s.witness()
	if w == nil || !(controlplane.Provider{Witness: w}).HasExternalWitness() {
		return
	}

	s.secretAuditWitnessOnce.Do(func() {
		stop := make(chan struct{})
		// A pass stops with the node: a witness read or write in flight
		// is cancelled, not left to its 10s timeouts inside the pod's
		// grace. Nothing is lost: the stop path ships no head either way,
		// and the next start ships the current head as soon as boot
		// validation passes (the loop's first pass below).
		ctx, cancel := context.WithCancel(context.Background())
		s.secretAuditWitnessStop = stop
		s.secretAuditWitnessCancel = cancel
		s.secretAuditWitnessDone.Add(1)
		interval := s.cfg.SecretAuditWitnessInterval
		if interval <= 0 {
			interval = defaultSecretAuditWitnessInterval
		}
		go func() {
			defer s.secretAuditWitnessDone.Done()
			// First ship only once boot validation has passed (see SetWitness).
			if ch := s.witnessValidatedCh(); ch != nil {
				select {
				case <-stop:
					return
				case <-ch:
				}
			}
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			_ = s.shipSecretAuditHead(ctx)
			for {
				select {
				case <-stop:
					return
				case <-ticker.C:
					if ctx.Err() != nil {
						return
					}
					_ = s.shipSecretAuditHead(ctx)
				}
			}
		}()
	})
}

// stopSecretAuditWitnessLoop stops the loop and cancels a pass in flight,
// waiting for it at most secretAuditShutdownRetry, like the export loop.
func (s *Service) stopSecretAuditWitnessLoop() {
	if s == nil || s.secretAuditWitnessStop == nil {
		return
	}
	select {
	case <-s.secretAuditWitnessStop:
	default:
		close(s.secretAuditWitnessStop)
	}
	if cancel := s.secretAuditWitnessCancel; cancel != nil {
		cancel()
	}
	waitBounded(&s.secretAuditWitnessDone, secretAuditShutdownRetry, s.logger, "secret audit witness pass did not stop in time; leaving it")
	s.secretAuditWitnessStop = nil
}

func (s *Service) shipSecretAuditHead(ctx context.Context) error {
	if s == nil || s.secretAuditFile == nil {
		return nil
	}
	if s.witnessBootPending.Load() {
		return errSecretAuditWitnessBootPending
	}
	return s.shipSecretAuditHeadNow(ctx)
}

// shipSecretAuditHeadNow ships without consulting the boot gate. Only
// shipSecretAuditHead and the empty-witness bootstrap in
// ValidateSecretAuditWitness may call it.
func (s *Service) shipSecretAuditHeadNow(ctx context.Context) error {
	if s == nil || s.secretAuditFile == nil {
		return nil
	}
	s.auditWitnessShipMu.Lock()
	defer s.auditWitnessShipMu.Unlock()
	w := s.witness()
	if w == nil || !(controlplane.Provider{Witness: w}).HasExternalWitness() {
		return nil
	}
	// Sync drains accepted in-memory and spill events, fsyncs the JSONL, and
	// leaves chainTip at the verified writer head. This is O(1) after the flush;
	// rescanning the full retention file every witness interval does not scale.
	if err := s.secretAuditFile.Sync(); err != nil {
		secretAuditWitnessHealthy.Set(0)
		secretAuditWitnessFailures.Add(1)
		if s.logger != nil {
			s.logger.Warn("secret audit witness ship: sync failed", "err", err)
		}
		return err
	}
	head, eventID := s.secretAuditFile.chainTip()
	if head == "" || head == auditlog.GenesisPrevHash {
		// Nothing to witness is a healthy state, not an unknown one. This
		// branch used to return without touching the gauge, so it stayed at
		// its zero value forever on every node that never writes secret
		// audit — each ingress and each dedicated server. On the T18 hetero
		// run /v1/metrics answered from such a node with healthy=0: an
		// operator alert that fires permanently on half the fleet.
		secretAuditWitnessHealthy.Set(1)
		return nil
	}
	// A ship that lands is the freshest word on the witness, so it may
	// lower the estimate pins give up by, never raise it
	// (Service.moveAuditPinHold lists every path that writes it). It made
	// two witness calls, or one when it only read its head there, written
	// today: what an idle node's ships do, every interval.
	clock := s.pinClockFor()
	start := clock.Now()
	_, wrote, err := s.shipWitnessHeadLocked(ctx, w, head, eventID, nil)
	if err == nil {
		calls := 1
		if wrote {
			calls = 2
		}
		was := time.Duration(s.moveAuditPinHold.Load())
		if est := lowerPinHold(was, clock.Now().Sub(start), calls); est < was {
			s.moveAuditPinHold.Store(int64(est))
			// The witness answers fast again: stalled pins before this ship
			// say nothing about the next one (smoothPinHold).
			s.moveAuditPinStallRecent.Store(0)
		}
	}
	return err
}

// moveAuditPinBudget is what a handoff's ship to the witness may take, from
// when it has the ship lock. A move waits for its pin, and a draining node
// runs moves side by side: under the regular ship's own timeouts (a 10 s
// read, then a 10 s write) a witness that hung held each pin for 20 s, one
// after another. A ship that uses its whole budget is a witness failure.
const moveAuditPinBudget = 2500 * time.Millisecond

// moveAuditPinStallHold is the shortest hold that marks a stall for the
// hold estimate (smoothPinHold): half the budget. Normal tail latency on a
// healthy witness stays under it, so it cannot make the next stall count
// in full. A witness that slow on every pin still marks each one, so
// bursts give up after two.
const moveAuditPinStallHold = moveAuditPinBudget / 2

// The wait for the ship lock, apart from the budget, by the kind of move.
// A burst of moves queues its pins behind each other on a healthy witness,
// and the wait says nothing about the witness, so it never counts as a
// failure. A pin costs about three S3 calls (the read before the ship, the
// head, its note): 64 moves at 100 ms a call queue about 23 s for the last.
//
//   - moveAuditPinLockWait (30 s): KVM and disk moves, whose import alone
//     may take 15 minutes, so a longer wait costs them little.
//   - moveAuditCheckpointPinLockWait (10 s): gVisor checkpoint moves, whose
//     whole move has 60 s (internal/cluster snapshot_move.go), the
//     checkpoint included. The source's pin and the target's import head
//     each wait this, then ship within the budget: 25 s at most in all.
//
// Vars only so a test can shorten them; TestMoveAuditPinWaitsFitTheirMoves
// holds the real values to those two bounds.
var (
	moveAuditPinLockWait           = 30 * time.Second
	moveAuditCheckpointPinLockWait = 10 * time.Second
)

// moveAuditPinLockWaitFor is the wait for sb's kind of move.
func (s *Service) moveAuditPinLockWaitFor(sb *models.Sandbox) time.Duration {
	if s.isCheckpointMovable(sb) {
		return moveAuditCheckpointPinLockWait
	}
	return moveAuditPinLockWait
}

var (
	// errMoveAuditPinSkipped: the witness's last ship failed, so a pin
	// would only wait out its budget. The next regular ship that works
	// turns pins back on.
	errMoveAuditPinSkipped = errors.New("secret audit witness: the last ship failed; the record is not pinned")
	// errMoveAuditPinBusy: other ships held the lock for the whole wait.
	errMoveAuditPinBusy = errors.New("secret audit witness: other ships hold the lock past the pin's wait; the record is not pinned")
	// errMoveAuditPinQueued is errMoveAuditPinBusy decided at once: the pins
	// ahead would hold the lock well past the wait (moveAuditPinQueueTooLong).
	errMoveAuditPinQueued = fmt.Errorf("%w (the pins ahead would take longer than the wait)", errMoveAuditPinBusy)
)

// appendPinnedSecretAuditRecord appends ev durably and ships its own hash
// as this node's witnessed head: a move's handoff (audit_move_carry.go),
// whose hash a verifier must find in this node's witness once the node is
// gone. It is appendPinnedSecretAuditBatch with one record, pinned itself.
func (s *Service) appendPinnedSecretAuditRecord(ctx context.Context, ev SecretAuditEvent, note *controlplane.AuditHandoffNote, lockWait time.Duration) (pinnedAuditRecord, error) {
	return s.appendPinnedSecretAuditBatch(ctx, []SecretAuditEvent{ev}, pinFirstRecord, note, lockWait)
}

// pinHead picks the head a pin ships from its batch as written. prevID is
// the event id of the record right before the batch ("" when not known).
type pinHead func(linked []SecretAuditEvent, prevID string) (head, eventID string)

// pinFirstRecord pins the batch's first record: a handoff.
func pinFirstRecord(linked []SecretAuditEvent, _ string) (string, string) {
	return linked[0].EventHash, linked[0].EventID
}

// pinRecordBefore pins the record right before the batch: the one a move's
// import header follows, which a verifier must find named (pkg/auditlog
// stubProof). It is read from the batch as written. The tip read before
// the write may be behind by then: on a busy node other records land in
// between.
func pinRecordBefore(linked []SecretAuditEvent, prevID string) (string, string) {
	return linked[0].PrevHash, prevID
}

// appendPinnedSecretAuditBatch appends batch durably and in one piece, and
// ships the head pick names as this node's witnessed head. The ship lock
// is held across both, so no regular ship goes out between the write and
// the pin, and heads stay in chain order (a head older than one already
// shipped would read as a rollback). The lock holds back only other
// heads: records go to the writer, which never takes it. An import's head
// counts in the pins' queue like a handoff's: both hold the same lock.
//
// The pin is best effort: the records are written either way, and the move
// goes on. It waits for the lock at most lockWait (0: moveAuditPinLockWait),
// then ships within moveAuditPinBudget. pinned is false, with the reason in
// shipErr, when there is no witness (shipErr nil), its boot gate has not
// passed, its last ship failed (checked again once the lock is held, and a
// pin waiting for the lock wakes when that happens), the pins ahead of it
// would take well past its wait, by the average time a pin holds the lock
// (moveAuditPinQueueTooLong), other ships held the lock past it, or this
// ship failed. pinned is false with shipErr nil, too, when pick names
// nothing: the batch starts the log. Records that are not pinned are
// written after the lock is let go. err is the write's.
func (s *Service) appendPinnedSecretAuditBatch(ctx context.Context, batch []SecretAuditEvent, pick pinHead, note *controlplane.AuditHandoffNote, lockWait time.Duration) (pinnedAuditRecord, error) {
	if s == nil || s.secretAuditFile == nil {
		return pinnedAuditRecord{}, errors.New("this node has no audit log")
	}
	if lockWait <= 0 {
		lockWait = moveAuditPinLockWait
	}
	// queued: this pin counts in moveAuditPinsWaiting. It leaves the count
	// before an unpinned write, so a pin that gave up is not one later
	// pins wait behind.
	queued := false
	leaveQueue := func() {
		if queued {
			queued = false
			s.moveAuditPinsWaiting.Add(-1)
		}
	}
	defer leaveQueue()
	unpinned := func(why error) (pinnedAuditRecord, error) {
		leaveQueue()
		res := s.secretAuditFile.emitDurableBatch(batch)
		if res.err != nil {
			return pinnedAuditRecord{}, res.err
		}
		return pinnedAuditRecord{linked: res.events[0], shipErr: why}, nil
	}
	w := s.witness()
	switch {
	case w == nil || !(controlplane.Provider{Witness: w}).HasExternalWitness():
		return unpinned(nil)
	case s.witnessBootPending.Load():
		return unpinned(errSecretAuditWitnessBootPending)
	case s.witnessShipFailing.Load():
		return unpinned(errMoveAuditPinSkipped)
	}
	// Give up at once when the pins ahead would hold the lock well past the
	// wait: on a degraded witness the late ones would only wait it out.
	ahead := s.moveAuditPinsWaiting.Add(1) - 1
	queued = true
	if moveAuditPinQueueTooLong(ahead, time.Duration(s.moveAuditPinHold.Load()), lockWait) {
		return unpinned(errMoveAuditPinQueued)
	}
	clock := s.pinClockFor()
	wait, cancelWait := clock.WithTimeout(ctx, lockWait)
	locked, tripped := lockWithin(wait, &s.auditWitnessShipMu, s.witnessTrippedChan())
	cancelWait()
	switch {
	case locked:
	case tripped:
		return unpinned(errMoveAuditPinSkipped)
	case ctx.Err() != nil:
		return unpinned(ctx.Err())
	default:
		return unpinned(errMoveAuditPinBusy)
	}
	if s.witnessShipFailing.Load() {
		s.auditWitnessShipMu.Unlock()
		return unpinned(errMoveAuditPinSkipped)
	}
	held := clock.Now()
	defer s.releasePinLock(clock, held)
	res := s.secretAuditFile.emitDurableBatch(batch)
	if res.err != nil {
		return pinnedAuditRecord{}, res.err
	}
	got := pinnedAuditRecord{linked: res.events[0]}
	head, eventID := pick(res.events, res.prevEventID)
	if head == "" || head == auditlog.GenesisPrevHash {
		// The batch starts the log: no record before it to name.
		return got, nil
	}
	// The budget starts now, with the lock held: only the ship itself counts.
	budget, cancel := clock.WithTimeout(ctx, moveAuditPinBudget)
	defer cancel()
	receipt, _, shipErr := s.shipWitnessHeadLocked(budget, w, head, eventID, note)
	got.pinned, got.noted, got.shipErr = shipErr == nil, shipErr == nil && receipt.HandoffNoted, shipErr
	if shipErr != nil && ctx.Err() == nil && budget.Err() != nil {
		// The ship treats a done context as its caller stopping and counts
		// nothing; here the ship itself used its whole budget on a witness
		// that did not answer: a witness failure, and the next pins skip
		// until a regular ship works again.
		s.markWitnessShip(false)
		secretAuditWitnessFailures.Add(1)
		if s.logger != nil {
			s.logger.Warn("secret audit witness did not answer within a handoff pin's budget", "budget", moveAuditPinBudget)
		}
	}
	return got, nil
}

// releasePinLock lets go of the ship lock a pin took at held, by clock, and
// folds how long it held it into moveAuditPinHold. held is when the pin got
// the lock: the wait behind other pins says how many were queued, not how
// long a pin holds the lock.
func (s *Service) releasePinLock(clock pinClock, held time.Time) {
	recent := s.moveAuditPinStallRecent.Load()
	est, stalled := smoothPinHold(time.Duration(s.moveAuditPinHold.Load()), clock.Now().Sub(held), recent != 0)
	s.moveAuditPinHold.Store(int64(est))
	s.moveAuditPinStallRecent.Store(nextPinStallRecent(recent, stalled))
	s.auditWitnessShipMu.Unlock()
}

// smoothPinHold folds one pin's hold into the running average est (0: none
// yet), and reports whether the hold stalled. A pin's ship is cut at
// moveAuditPinBudget, so a longer hold is a stalled fsync, not the witness,
// and counts as the budget. Each hold moves the average a quarter of the
// way.
//
// A hold above twice est, the estimate in force when it ended, counts in
// full only when one of the two pins before it stalled (stallBefore).
// Otherwise it counts as twice est, so it lifts the average by at most a
// quarter. At the budget's full weight one stalled pin would lift a
// healthy average by about 600 ms, past the line where 64 KVM moves give
// up at once (63 ahead × 595 ms is the 37.5 s line). A hold stalled when
// it was above twice est and at least moveAuditPinStallHold: a healthy
// witness's tail latency stays under that, so it cannot make the next
// stall count in full. So after pins on a healthy witness, at most 300 ms
// each, one stalled pin cannot make the next burst give up: not 8 gVisor
// moves, and not 64 KVM moves. Two stalls in three pins lift it in full.
//
// With no estimate yet, after a restart or a latch clear, there is nothing
// to cut against. A first hold that stalled leaves the estimate unknown,
// so no pin gives up at once on it; the next hold sets it, in full.
func smoothPinHold(est, hold time.Duration, stallBefore bool) (next time.Duration, stalled bool) {
	hold = min(hold, moveAuditPinBudget)
	if est <= 0 {
		stalled = hold >= moveAuditPinStallHold
		if stalled && !stallBefore {
			return 0, true
		}
		return hold, stalled
	}
	long := hold > 2*est
	stalled = long && hold >= moveAuditPinStallHold
	if long && !stallBefore {
		hold = 2 * est
	}
	return est + (hold-est)/4, stalled
}

// nextPinStallRecent is moveAuditPinStallRecent after a pin whose hold
// stalled or not: bit 0 the pin that just let go, bit 1 the one before it.
func nextPinStallRecent(recent uint32, stalled bool) uint32 {
	recent = (recent << 1) & 0b10
	if stalled {
		recent |= 1
	}
	return recent
}

// lowerPinHold is the estimate est after a regular ship landed: its calls
// witness calls took shipHold. A pin makes three (the read, its head, its
// note), so a pin now would hold the lock about shipHold × 3/calls: × 3/2
// for a ship that wrote, × 3 for one that only read. That replaces a higher
// estimate at once: holds averaged on a slow witness that recovered
// without failing (so the latch never cleared them) would otherwise make
// healthy bursts give up. It never raises est, so 0 (nothing known) stays
// 0.
func lowerPinHold(est, shipHold time.Duration, calls int) time.Duration {
	return min(est, shipHold*3/time.Duration(calls))
}

// moveAuditPinQueueTooLong reports whether a pin with ahead pins before it,
// each holding the ship lock about hold, should give up at once rather
// than wait lockWait. It gives up only when they would take a quarter more
// than the wait: hold is an average, the pin holding the lock is counted
// whole, and a pin that would just make it should wait, not go unpinned.
// Nothing known yet (hold 0) never gives up.
func moveAuditPinQueueTooLong(ahead int64, hold, lockWait time.Duration) bool {
	return ahead > 0 && hold > 0 && time.Duration(ahead)*hold > lockWait+lockWait/4
}

// pinClock is the clock a handoff pin reads for its lock wait, its budget
// and its hold, and a regular ship for the time it feeds the hold estimate
// (lowerPinHold). The wall clock in production; a test swaps in one that
// moves only with its witness's calls, so the waits and the estimate it
// checks count the witness's time, not a loaded runner's fsyncs.
type pinClock interface {
	Now() time.Time
	WithTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc)
}

type wallPinClock struct{}

func (wallPinClock) Now() time.Time { return time.Now() }

func (wallPinClock) WithTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, d)
}

// pinClockFor is the clock pins and the hold estimate read:
// Service.testPinClock when a test set one, else the wall clock.
func (s *Service) pinClockFor() pinClock {
	if s.testPinClock != nil {
		return s.testPinClock
	}
	return wallPinClock{}
}

// pinnedAuditRecord is appendPinnedSecretAuditBatch's answer.
type pinnedAuditRecord struct {
	// linked is the batch's first record as written.
	linked SecretAuditEvent
	// pinned: the witness holds its hash. When it is false, shipErr says
	// why: nil with no witness; else the witness's boot gate has not
	// passed, its last ship failed, other ships held the lock past the
	// wait, or this ship failed.
	pinned  bool
	shipErr error
	// noted: the witness also stored the head's handoff note, where a
	// verifier finds it (controlplane.WitnessReceipt.HandoffNoted).
	noted bool
}

// lockWithin takes mu if it frees up before ctx ends or wake closes
// (woke). sync.Mutex has no timed lock, and polling TryLock starves behind
// the ship loop's Lock calls, so a helper waits in the mutex's own queue;
// when the wait ends first, the helper releases the lock as soon as it
// gets it.
func lockWithin(ctx context.Context, mu *sync.Mutex, wake <-chan struct{}) (locked, woke bool) {
	if mu.TryLock() {
		return true, false
	}
	got := make(chan struct{})
	go func() {
		mu.Lock()
		close(got)
	}()
	giveUp := func() {
		go func() {
			<-got
			mu.Unlock()
		}()
	}
	select {
	case <-got:
		return true, false
	case <-wake:
		giveUp()
		return false, true
	case <-ctx.Done():
		giveUp()
		return false, false
	}
}

// markWitnessShip records whether the last ship to the witness worked: the
// gauge operators alert on, and the latch a handoff's pin checks first.
// Tripping the latch closes the channel pins waiting for the lock watch
// (witnessTrippedChan), so they skip at once; clearing it starts a new one,
// since a closed channel cannot be closed again on the next trip. Clearing
// it also forgets moveAuditPinHold and which recent pins stalled: the
// holds were taken on a witness that then failed, and the one that works
// now may answer at once. Callers hold the ship lock.
func (s *Service) markWitnessShip(ok bool) {
	if ok {
		secretAuditWitnessHealthy.Set(1)
	} else {
		secretAuditWitnessHealthy.Set(0)
	}
	s.witnessLatchMu.Lock()
	defer s.witnessLatchMu.Unlock()
	was := s.witnessShipFailing.Swap(!ok)
	switch {
	case !ok && !was && s.witnessTripped != nil:
		close(s.witnessTripped)
	case ok && was:
		s.witnessTripped = nil
		s.moveAuditPinHold.Store(0)
		s.moveAuditPinStallRecent.Store(0)
	}
}

// witnessTrippedChan is closed once the latch trips (closed already when it
// is tripped).
func (s *Service) witnessTrippedChan() <-chan struct{} {
	s.witnessLatchMu.Lock()
	defer s.witnessLatchMu.Unlock()
	if s.witnessTripped == nil {
		s.witnessTripped = make(chan struct{})
		if s.witnessShipFailing.Load() {
			close(s.witnessTripped)
		}
	}
	return s.witnessTripped
}

// shipWitnessHeadLocked ships head as this node's newest witnessed head,
// with note when it is a move's pinned handoff. The caller holds
// auditWitnessShipMu and has made sure head is on the chain, at or after
// the last head shipped. wrote is whether it wrote head to the witness: a
// ship that reads head there, written today, writes nothing.
func (s *Service) shipWitnessHeadLocked(ctx context.Context, w controlplane.Witness, head, eventID string, note *controlplane.AuditHandoffNote) (receipt controlplane.WitnessReceipt, wrote bool, err error) {
	nodeID := s.witnessNodeID()
	last := s.lastWitnessShip()
	lastLocal := strings.TrimSpace(last.HeadHex)
	if ctx == nil {
		ctx = context.Background()
	}
	// Read the witness before every ship, not only when the head is
	// unchanged. A local receipt is not proof that the external store still
	// has the acknowledgment; and a node whose head changed every interval
	// used to ship without reading at all, so a head another writer put in
	// its place was buried by the node's own next ship and seen only by an
	// offline audit (D23). If the witness is missing or behind, the same
	// idempotent head is re-submitted below rather than repair being
	// suppressed forever.
	checkCtx, cancel := context.WithTimeout(ctx, secretAuditWitnessReadTimeout)
	remoteHead, remoteOK, verifyErr := w.LastWitnessedHead(checkCtx, nodeID)
	readTimedOut := verifyErr != nil && errors.Is(checkCtx.Err(), context.DeadlineExceeded)
	cancel()
	if ctx.Err() != nil {
		// The caller stopped (the node is stopping): no ship, and no
		// failure counted against the witness.
		return controlplane.WitnessReceipt{}, false, ctx.Err()
	}
	if readTimedOut && !s.witnessShipFailing.Load() {
		// A witness that does not answer a read will not answer the ship
		// either, and this ship holds the lock for one more timeout. Trip
		// the latch now, so handoff pins waiting for the lock skip at once
		// instead of waiting out both; the ship below still tries, and one
		// that lands clears it. A read is not a send, so it does not count
		// in aerolvm_secret_audit_witness_failures_total (failed sends, as
		// the docs and runbook say); the write counts if it fails too. The
		// latch (the healthy gauge) and this log line show it.
		s.markWitnessShip(false)
		if s.logger != nil {
			s.logger.Warn("secret audit witness did not answer a read; handoff pins skip it until a ship works", "timeout", secretAuditWitnessReadTimeout)
		}
	}
	remoteHead = strings.TrimSpace(remoteHead)
	if verifyErr == nil {
		switch {
		case lastLocal == head && remoteOK && remoteHead == head:
			if !shippedBeforeUTCDay(last.ShippedAt, time.Now()) {
				s.markWitnessShip(true)
				return controlplane.WitnessReceipt{}, false, nil
			}
			// The head is unchanged, but it was last written on an earlier
			// UTC day: write it again. A day-keyed witness then has today's
			// key, so an idle node's reads stay one GET instead of a missed
			// GET plus a listing every tick, and an offline audit can tell an
			// idle node from one that stopped shipping (D20).
		case witnessHeadIsForeign(lastLocal, head, remoteHead, remoteOK):
			// Nothing can delete from an Object Lock witness and its reads
			// are consistent, so a head this node neither shipped last nor
			// holds now was written by someone else: a shared node role, a
			// duplicated SB_NODE_ID, or tampering. Count it before the ship
			// below buries it (D18). A read error never gets here, so an S3
			// blip pages no one.
			secretAuditWitnessForeignHeads.Add(1)
			if s.logger != nil {
				s.logger.Warn("secret audit witness holds a head this node did not ship; re-shipping this node's head",
					"node_id", nodeID, "witness_head", remoteHead, "witness_has_head", remoteOK,
					"last_shipped_head", lastLocal, "local_head", head)
			}
		}
	}
	shipCtx, cancel := context.WithTimeout(ctx, secretAuditWitnessShipTimeout)
	defer cancel()
	receipt, err = w.WitnessHeads(shipCtx, []controlplane.AuditHead{{
		NodeID:   nodeID,
		HeadHex:  head,
		EventID:  eventID,
		Observed: time.Now().UTC(),
		Handoff:  note,
	}})
	if err != nil {
		if ctx.Err() != nil {
			return controlplane.WitnessReceipt{}, false, err
		}
		s.markWitnessShip(false)
		secretAuditWitnessFailures.Add(1)
		if s.logger != nil {
			s.logger.Warn("secret audit witness ship failed", "err", err)
		}
		return controlplane.WitnessReceipt{}, false, err
	}
	rec := witnessReceiptRecord{
		HeadHex:    head,
		EventID:    eventID,
		NodeID:     nodeID,
		ReceiptID:  receipt.ReceiptID,
		RecordedAt: receipt.RecordedAt,
		ShippedAt:  time.Now().UTC(),
	}
	if rec.RecordedAt.IsZero() {
		rec.RecordedAt = rec.ShippedAt
	}
	if err := persistWitnessReceipt(s.secretAuditWitnessPath(), s.secretAuditWitnessTipPath(), rec); err != nil {
		s.markWitnessShip(false)
		secretAuditWitnessFailures.Add(1)
		return controlplane.WitnessReceipt{}, true, err
	}
	s.markWitnessShip(true)
	return receipt, true, nil
}

// lastWitnessShip is this node's newest ship record: the tip sidecar when it
// names a head, else the newest receipt line.
func (s *Service) lastWitnessShip() witnessReceiptRecord {
	if tip, err := readWitnessTip(s.secretAuditWitnessTipPath()); err == nil && tip.HeadHex != "" {
		return tip
	}
	recs, _ := loadWitnessReceipts(s.secretAuditWitnessPath())
	if len(recs) == 0 {
		return witnessReceiptRecord{}
	}
	return recs[len(recs)-1]
}

// witnessHeadIsForeign reports whether the witness holds something other
// than what this node put there: neither its last shipped head nor its
// current one, including nothing at all after a ship. A node that never
// shipped has nothing to compare with.
func witnessHeadIsForeign(lastShipped, current, remote string, remoteOK bool) bool {
	if lastShipped == "" {
		return false
	}
	return !remoteOK || (remote != lastShipped && remote != current)
}

// shippedBeforeUTCDay reports whether a ship happened on an earlier UTC date
// than now. A zero time is unknown, never "earlier": only receipts this
// build wrote carry a ship time.
func shippedBeforeUTCDay(shipped, now time.Time) bool {
	const day = "2006-01-02"
	return !shipped.IsZero() && shipped.UTC().Format(day) < now.UTC().Format(day)
}

func (s *Service) secretAuditWitnessPath() string {
	if s == nil || s.secretAuditFile == nil {
		return ""
	}
	return filepath.Join(filepath.Dir(s.secretAuditFile.path), secretAuditWitnessReceiptFile)
}

func (s *Service) secretAuditWitnessTipPath() string {
	if s == nil || s.secretAuditFile == nil {
		return ""
	}
	return filepath.Join(filepath.Dir(s.secretAuditFile.path), secretAuditWitnessTipFile)
}

// VerifySecretAuditWitness recomputes the local hash chain (never trusting
// secrets.tip) and checks that an external witness head is an ancestor of the
// verified tip. Local tip may be ahead of the last ship — that is success.
//
// One pass, O(1) memory: the witnessed head is fetched first and the scan
// probes for it (and records the newest retention checkpoint's
// WitnessedThrough) instead of materializing every hash in the file.
func (s *Service) VerifySecretAuditWitness() (ok bool, localHead, witnessedHead string, err error) {
	if s == nil || s.secretAuditFile == nil {
		return true, "", "", nil
	}
	w := s.witness()
	hasExternal := w != nil && (controlplane.Provider{Witness: w}).HasExternalWitness()
	if !hasExternal {
		scan, scanErr := s.verifiedSecretAuditScan()
		if scanErr != nil {
			secretAuditWitnessHealthy.Set(0)
			return false, "", "", scanErr
		}
		return true, scan.head, "", nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), secretAuditWitnessShipTimeout)
	defer cancel()
	remoteHead, remoteOK, err := s.lastWitnessedHeadAny(ctx, w)
	if err != nil {
		secretAuditWitnessHealthy.Set(0)
		secretAuditWitnessFailures.Add(1)
		return false, "", "", err
	}
	remoteHead = strings.TrimSpace(remoteHead)
	scan, err := s.verifiedSecretAuditScan(remoteHead)
	if err != nil {
		secretAuditWitnessHealthy.Set(0)
		return false, "", "", err
	}
	localHead = scan.head
	// Empty chain has nothing to witness yet — unless something remembers a
	// chain that is now gone, in which case this is complete erasure and the
	// success return below would certify the tamper as healthy.
	if localHead == "" || localHead == auditlog.GenesisPrevHash || scan.records == 0 {
		if s.emptyLocalChainIsErasure(remoteHead, remoteOK) {
			secretAuditWitnessHealthy.Set(0)
			secretAuditWitnessFailures.Add(1)
			return false, localHead, remoteHead, nil
		}
		return true, localHead, "", nil
	}
	localReceipt, err := s.localWitnessReceiptHead()
	if err != nil {
		return false, localHead, "", err
	}
	return s.judgeWitnessAncestry(localHead, localReceipt, remoteHead, remoteOK, scan.found[remoteHead], scan.witnessedThrough)
}

// verifiedSecretAuditScan is one strict pass under the audit flock, probing
// for the given hashes.
func (s *Service) verifiedSecretAuditScan(probe ...string) (secretAuditChainScan, error) {
	var scan secretAuditChainScan
	err := s.secretAuditFile.withAuditFileLock(func() error {
		var scanErr error
		scan, scanErr = recomputeChain(s.secretAuditFile.path, probe...)
		return scanErr
	})
	return scan, err
}

// localWitnessReceiptHead is the head this node last recorded as shipped:
// the tip sidecar when present, else the newest receipt line.
func (s *Service) localWitnessReceiptHead() (string, error) {
	localReceipt, err := lastWitnessedHead(s.secretAuditWitnessPath())
	if err != nil {
		return "", err
	}
	if tip, tipErr := readWitnessTip(s.secretAuditWitnessTipPath()); tipErr == nil && tip.HeadHex != "" {
		localReceipt = tip.HeadHex
	}
	return strings.TrimSpace(localReceipt), nil
}

// emptyLocalChainIsErasure reports whether an empty local chain contradicts
// evidence that this node once had one. An empty chain is normal exactly once
// — before the first audited event — and after that it is the signature of
// the cheapest tamper there is: delete the log. Two independent witnesses to
// a prior chain exist, and either one is enough:
//
//   - the external witness still holds a head for this node;
//   - a local receipt records a head this node shipped.
//
// Returning true means verification must fail. It cannot be recovered by
// waiting, and an Object Lock witness cannot be told to forget the head: an
// operator who really did rebuild this node from scratch brings it back
// under a new SB_NODE_ID, which is the point — evidence loss is an event
// someone signs off on, and the old id's locked history stays as the record
// of it (D4).
func (s *Service) emptyLocalChainIsErasure(remoteHead string, remoteOK bool) bool {
	if remoteOK {
		if h := strings.TrimSpace(remoteHead); h != "" && h != auditlog.GenesisPrevHash {
			return true
		}
	}
	localReceipt, err := s.localWitnessReceiptHead()
	if err != nil {
		// An unreadable receipt file is not proof of erasure, but it is not
		// proof of health either; fail closed.
		return true
	}
	return localReceipt != "" && localReceipt != auditlog.GenesisPrevHash
}

// judgeWitnessAncestry applies the witness contract once the facts are in
// hand. Missing local receipts is failure when an external witness is
// required — never treat "no receipt file" as success. The witnessed head
// must be in the verified chain (or be the WitnessedThrough a retention
// checkpoint carried forward): ancestry, not tip equality, is the success
// criterion, since the local tip may be ahead of the last ship.
func (s *Service) judgeWitnessAncestry(localHead, localReceipt, remoteHead string, remoteOK, inChain bool, retentionThrough string) (bool, string, string, error) {
	if localReceipt == "" || !remoteOK || remoteHead == "" {
		secretAuditWitnessHealthy.Set(0)
		return false, localHead, "", nil
	}
	if !inChain && retentionThrough != "" && retentionThrough == remoteHead {
		inChain = true
	}
	if !inChain {
		secretAuditWitnessHealthy.Set(0)
		return false, localHead, remoteHead, nil
	}
	secretAuditWitnessHealthy.Set(1)
	return true, localHead, remoteHead, nil
}

// verifySecretAuditWitnessAtBoot answers the boot-time check from the pass
// the sink already made when it opened. That pass probed for the locally
// recorded witness tip, so when the external witness agrees with that tip
// (the normal case) nothing is read again. In checkpoint mode a tip that
// lies in the trusted prefix is accepted on the strength of the local
// receipt; the background full pass proves the chain behind it. Anything
// else falls back to one full probing pass.
func (s *Service) verifySecretAuditWitnessAtBoot(w controlplane.Witness) (ok bool, localHead, witnessedHead string, err error) {
	f := s.secretAuditFile
	ctx, cancel := context.WithTimeout(context.Background(), secretAuditWitnessShipTimeout)
	defer cancel()
	remoteHead, remoteOK, err := s.lastWitnessedHeadAny(ctx, w)
	if err != nil {
		secretAuditWitnessHealthy.Set(0)
		secretAuditWitnessFailures.Add(1)
		return false, "", "", err
	}
	remoteHead = strings.TrimSpace(remoteHead)
	localHead, _ = f.chainTip()
	if localHead == "" || localHead == auditlog.GenesisPrevHash || (f.bootScan.records == 0 && f.bootTrusted == 0) {
		// Same erasure rule as VerifySecretAuditWitness: booting with no
		// chain while the witness (or a local receipt) still remembers one is
		// the thing strict boot exists to catch.
		if s.emptyLocalChainIsErasure(remoteHead, remoteOK) {
			secretAuditWitnessHealthy.Set(0)
			secretAuditWitnessFailures.Add(1)
			return false, localHead, remoteHead, nil
		}
		return true, localHead, "", nil
	}
	localReceipt, err := s.localWitnessReceiptHead()
	if err != nil {
		return false, localHead, "", err
	}
	if remoteHead != "" && remoteHead == localReceipt {
		inChain := f.bootScan.found[remoteHead] || remoteHead == localHead
		if !inChain && f.bootTrusted > 0 {
			// The head was shipped by this node from a chain it had
			// verified; it precedes the checkpoint this boot trusted.
			inChain = true
			secretAuditBootWitnessProvisional.Add(1)
		}
		return s.judgeWitnessAncestry(localHead, localReceipt, remoteHead, remoteOK, inChain, f.bootScan.witnessedThrough)
	}
	// The witness holds a head this node did not record as its latest ship
	// (a receipt write lost to a crash, or an older ack): locate it.
	return s.VerifySecretAuditWitness()
}

// requireCurrentSecretAuditWitness gates retention on an exact current-head
// acknowledgment. An older witnessed ancestor is sufficient for ordinary
// integrity verification, but not for deleting a later prefix that was never
// independently anchored.
func (s *Service) requireCurrentSecretAuditWitness(ctx context.Context) (string, error) {
	if s == nil || s.secretAuditFile == nil {
		return "", errors.New("secret audit file is unavailable")
	}
	w := s.witness()
	if w == nil || !(controlplane.Provider{Witness: w}).HasExternalWitness() {
		return "", errors.New("external secret audit witness is unavailable")
	}
	if err := s.shipSecretAuditHead(ctx); err != nil {
		return "", err
	}
	head, _ := s.secretAuditFile.chainTip()
	if head == "" || head == auditlog.GenesisPrevHash {
		return head, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	checkCtx, cancel := context.WithTimeout(ctx, secretAuditWitnessShipTimeout)
	defer cancel()
	remoteHead, ok, err := s.lastWitnessedHeadAny(checkCtx, w)
	if err != nil {
		return "", err
	}
	if !ok || strings.TrimSpace(remoteHead) != head {
		return "", fmt.Errorf("current secret audit head is not witnessed (local=%q remote=%q)", head, strings.TrimSpace(remoteHead))
	}
	return head, nil
}

// witnessNodeID is the identity every witness lookup and every witness ship
// must agree on.
//
// It cannot come from the cluster handle. The Service is constructed with
// cluster.NewNoop("standalone", …) and the real cluster is attached later by
// AttachCluster, so a boot-time witness check that ran before the attach
// queried the witness under "standalone" while the periodic shipper — which
// always runs after — had stored the head under the real node id. The two
// never met, and an enterprise node fails CLOSED on that mismatch:
//
//	secret audit witness mismatch: local_head="7334bf03…" witnessed_head=""
//
// with the witness holding that exact head under the right key all along.
// It reproduced intermittently, which is worse than a hard failure: a node
// that refuses to start only sometimes reads as flake.
//
// cfg.NodeID is the same value the real cluster is built from (pkg/daemon
// passes it as cluster.Config.NodeID), so preferring it changes nothing on a
// healthy node and removes the window entirely. The cluster handle stays as
// the fallback for a Service configured without SB_NODE_ID, where
// "standalone" is the correct answer rather than a race.
func (s *Service) witnessNodeID() string {
	if s == nil {
		return ""
	}
	if id := strings.TrimSpace(s.cfg.NodeID); id != "" {
		return id
	}
	if c := s.Cluster(); c != nil {
		return c.SelfNodeID()
	}
	return ""
}

// witnessNodeIDCandidates lists every id this node's heads could be stored
// under, canonical one first.
//
// The canonical id is what ships from now on. The second exists purely for
// upgrade compatibility: a node that ran the older build shipped its heads
// under whatever the cluster handle returned — on a single-node box that is
// the Noop's "standalone", forever, because AttachCluster never runs there.
// Reading only under the new id would find nothing and fail the node CLOSED
// on its next boot, which would turn an intermittent bug into a certain one
// for exactly the deployments that already have audit history. That is a
// worse outcome than the bug.
//
// Accepting either is not a cross-node hole: both candidates are THIS node's
// own identities, so the only thing widened is which of its own past
// receipts it recognises.
func (s *Service) witnessNodeIDCandidates() []string {
	if s == nil {
		return nil
	}
	canonical := s.witnessNodeID()
	out := []string{canonical}
	if c := s.Cluster(); c != nil {
		if legacy := strings.TrimSpace(c.SelfNodeID()); legacy != "" && legacy != canonical {
			out = append(out, legacy)
		}
	}
	return out
}

// lastWitnessedHeadAny asks the witness under each candidate id and returns
// the first head it finds, so a pre-upgrade receipt still counts.
func (s *Service) lastWitnessedHeadAny(ctx context.Context, w controlplane.Witness) (string, bool, error) {
	var firstErr error
	for _, id := range s.witnessNodeIDCandidates() {
		head, ok, err := w.LastWitnessedHead(ctx, id)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if ok && strings.TrimSpace(head) != "" {
			return head, true, nil
		}
	}
	if firstErr != nil {
		return "", false, firstErr
	}
	return "", false, nil
}

// ValidateSecretAuditWitness fails closed when a real external witness is
// installed and the local chain does not contain a witnessed ancestor head.
// No-op when only the noop witness is present (daemon enforces
// SB_SECRET_AUDIT_EXTERNAL_WITNESS ⇒ non-noop Witness separately).
func (s *Service) ValidateSecretAuditWitness() error {
	if s == nil {
		return nil
	}
	w := s.witness()
	hasExternal := w != nil && (controlplane.Provider{Witness: w}).HasExternalWitness()
	if !hasExternal {
		return nil
	}
	if s.secretAuditFile == nil {
		s.ensureSecretAuditSink()
	}
	// Empty-witness bootstrap. A witness holding NOTHING for this node
	// contradicts nothing, so ship the current head and then validate.
	// Without this the boot gate deadlocked: a node restarted before its
	// first head ever shipped (fresh node, first audit records inside one
	// ship interval) was refused for having an unwitnessed chain, and could
	// never ship because nothing ships until validation passes — T18's KMS
	// scenario left worker-y down permanently. This is NOT the overwrite the
	// gate exists to stop: that needed a DISAGREEING head, and a present head
	// takes no part in this branch.
	//
	// Only for a node that has NEVER shipped (no local receipt). A node that
	// did ship and now finds the witness empty is looking at lost evidence,
	// and that still fails closed below.
	if localReceipt, rerr := s.localWitnessReceiptHead(); rerr == nil && localReceipt == "" {
		ctx, cancel := context.WithTimeout(context.Background(), secretAuditWitnessShipTimeout)
		remote, present, rerr := s.lastWitnessedHeadAny(ctx, w)
		cancel()
		if rerr == nil && (!present || strings.TrimSpace(remote) == "") {
			if serr := s.shipSecretAuditHeadNow(context.Background()); serr != nil {
				return fmt.Errorf("verify secret audit witness: bootstrap an empty witness: %w", serr)
			}
		}
	}
	var (
		ok               bool
		local, witnessed string
		err              error
	)
	if f := s.secretAuditFile; f != nil && f.bootScanCurrent() {
		ok, local, witnessed, err = s.verifySecretAuditWitnessAtBoot(w)
	} else {
		ok, local, witnessed, err = s.VerifySecretAuditWitness()
	}
	if err != nil {
		return fmt.Errorf("verify secret audit witness: %w", err)
	}
	if !ok {
		if local == "" || local == auditlog.GenesisPrevHash {
			return s.erasedChainError(witnessed)
		}
		return fmt.Errorf("secret audit witness mismatch: local_head=%q witnessed_head=%q", local, witnessed)
	}
	s.markSecretAuditWitnessValidated()
	return nil
}

// erasedChainError explains a boot refused for an empty local chain that a
// witness, or this node's own receipt, says once held records. The generic
// mismatch text sent operators to clear the witnessed head, which an Object
// Lock witness forbids for the lock period; the recovery that works is a new
// node identity (D4).
func (s *Service) erasedChainError(witnessed string) error {
	remembered := strings.TrimSpace(witnessed)
	if remembered == "" {
		remembered, _ = s.localWitnessReceiptHead()
	}
	return fmt.Errorf("secret audit witness mismatch: the local audit log is empty, but node %q has witnessed head %q before: "+
		"the log was deleted, or this node was rebuilt from an empty disk. The witness keeps every head it was sent, so a rebuilt "+
		"node must come back under a new SB_NODE_ID (setup/runbooks/secrets-and-audit.md, \"Rebuild a node under a new SB_NODE_ID\"); "+
		"if the log was deleted, treat it as tampering", s.witnessNodeID(), remembered)
}

// persistWitnessReceipt overwrites witness_tip.json and rewrites the receipts
// JSONL keeping only the last N records so ship cadence cannot grow unbounded.
func persistWitnessReceipt(receiptPath, tipPath string, rec witnessReceiptRecord) error {
	if tipPath != "" {
		if err := os.MkdirAll(filepath.Dir(tipPath), 0o700); err != nil {
			return err
		}
		raw, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		if err := writeFileAtomicDurable(tipPath, append(raw, '\n'), 0o600); err != nil {
			return err
		}
	}
	if receiptPath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(receiptPath), 0o700); err != nil {
		return err
	}
	prev, _ := loadWitnessReceipts(receiptPath)
	prev = append(prev, rec)
	if len(prev) > secretAuditWitnessReceiptKeep {
		prev = prev[len(prev)-secretAuditWitnessReceiptKeep:]
	}
	var buf bytes.Buffer
	for _, r := range prev {
		line, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if _, err := buf.Write(append(line, '\n')); err != nil {
			return err
		}
	}
	return writeFileAtomicDurable(receiptPath, buf.Bytes(), 0o600)
}

func appendWitnessReceipt(path string, rec witnessReceiptRecord) error {
	tip := ""
	if path != "" {
		tip = filepath.Join(filepath.Dir(path), secretAuditWitnessTipFile)
	}
	return persistWitnessReceipt(path, tip, rec)
}

func loadWitnessReceipts(path string) ([]witnessReceiptRecord, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []witnessReceiptRecord
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec witnessReceiptRecord
		if json.Unmarshal([]byte(line), &rec) != nil {
			continue
		}
		if rec.HeadHex != "" {
			out = append(out, rec)
		}
	}
	return out, nil
}

func lastWitnessedHead(path string) (string, error) {
	recs, err := loadWitnessReceipts(path)
	if err != nil {
		return "", err
	}
	if len(recs) == 0 {
		return "", nil
	}
	return recs[len(recs)-1].HeadHex, nil
}

func readWitnessTip(path string) (witnessReceiptRecord, error) {
	var zero witnessReceiptRecord
	if path == "" {
		return zero, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return zero, nil
		}
		return zero, err
	}
	var rec witnessReceiptRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return zero, err
	}
	return rec, nil
}
