package clustercreate

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// renewCluster is the leader as a target's renews see it: answer decides
// each renew (n counts from 1), and moved, once set, is what the
// authoritative read gives for the id (another create has it now).
type renewCluster struct {
	*clusterStub
	answer func(n int) error

	mu     sync.Mutex
	renews []renewCall
	moved  *cluster.Placement
	// strictErr, once set, fails every strict read.
	strictErr error
}

// StrictPlacementsByIDs is the authoritative read until strictErr is set.
func (c *renewCluster) StrictPlacementsByIDs(ctx context.Context, ids []string) (map[string]cluster.Placement, error) {
	c.mu.Lock()
	strictErr := c.strictErr
	c.mu.Unlock()
	if strictErr != nil {
		return nil, strictErr
	}
	return c.AuthoritativePlacementsByIDs(ctx, ids)
}

type renewCall struct {
	at              time.Time
	id, incarnation string
	ttl             time.Duration
}

func (c *renewCluster) RenewReservation(_ context.Context, id, incarnation string, ttl time.Duration) error {
	c.mu.Lock()
	c.renews = append(c.renews, renewCall{time.Now(), id, incarnation, ttl})
	n := len(c.renews)
	c.mu.Unlock()
	if c.answer == nil {
		return nil
	}
	return c.answer(n)
}

func (c *renewCluster) AuthoritativePlacementsByIDs(ctx context.Context, ids []string) (map[string]cluster.Placement, error) {
	c.mu.Lock()
	moved := c.moved
	c.mu.Unlock()
	out, err := c.clusterStub.AuthoritativePlacementsByIDs(ctx, ids)
	if moved != nil {
		if _, ok := out[moved.SandboxID]; ok {
			out[moved.SandboxID] = *moved
		}
	}
	return out, err
}

func (c *renewCluster) move(p cluster.Placement) {
	c.mu.Lock()
	c.moved = &p
	c.mu.Unlock()
}

func (c *renewCluster) failStrictReads(err error) {
	c.mu.Lock()
	c.strictErr = err
	c.mu.Unlock()
}

func (c *renewCluster) calls() []renewCall {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]renewCall(nil), c.renews...)
}

// fastRenews runs the loop at test speed: a renew every 20 ms, a retry
// after 10 ms, a hold of ttl, no margin and no jitter.
func fastRenews(t *testing.T, ttl time.Duration) {
	t.Helper()
	oldTTL, oldEvery, oldRetry := reservationRenewTTL, reservationRenewEvery, reservationRenewRetry
	oldMargin, oldJitter := reservationRenewMargin, renewJitter
	reservationRenewTTL, reservationRenewEvery, reservationRenewRetry = ttl, 20*time.Millisecond, 10*time.Millisecond
	reservationRenewMargin, renewJitter = 0, func(d time.Duration) time.Duration { return d }
	t.Cleanup(func() {
		reservationRenewTTL, reservationRenewEvery, reservationRenewRetry = oldTTL, oldEvery, oldRetry
		reservationRenewMargin, renewJitter = oldMargin, oldJitter
	})
}

// heldFor is the hold a loop starts with when the row expires ttl from now.
func heldFor(ttl time.Duration) time.Time { return time.Now().Add(ttl) }

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// renewCount reads one key of aerolvm_cluster_reservation_renews_total.
func renewCount(key string) int64 {
	m, _ := expvar.Get("aerolvm_cluster_reservation_renews_total").(*expvar.Map)
	if m == nil {
		return 0
	}
	v, _ := m.Get(key).(*expvar.Int)
	if v == nil {
		return 0
	}
	return v.Value()
}

// The loop renews the reservation of its own id and lifetime, by the TTL,
// until it is stopped, and sends nothing after.
func TestHoldReservationRenewsUntilStopped(t *testing.T) {
	fastRenews(t, time.Minute)
	c := &renewCluster{clusterStub: &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}}
	lost := make(chan error, 1)
	stop := holdReservation(context.Background(), c, quietLogger(), "sb-h", "inc-h", heldFor(time.Minute), func(err error) { lost <- err })
	time.Sleep(110 * time.Millisecond)
	if err := stop(); err != nil {
		t.Fatalf("stop = %v, want nil: every renew landed", err)
	}
	got := c.calls()
	if len(got) < 3 {
		t.Fatalf("%d renews in 110 ms at one per 20 ms", len(got))
	}
	for _, r := range got {
		if r.id != "sb-h" || r.incarnation != "inc-h" || r.ttl != time.Minute {
			t.Fatalf("renew %+v, want sb-h, inc-h, a minute", r)
		}
	}
	time.Sleep(60 * time.Millisecond)
	if n := len(c.calls()); n != len(got) {
		t.Fatalf("%d renews after stop", n-len(got))
	}
	select {
	case err := <-lost:
		t.Fatalf("lost called: %v", err)
	default:
	}
	if err := stop(); err != nil {
		t.Fatalf("a second stop = %v", err)
	}
}

// What a renew's answer does to the create: a verdict (gone, expired,
// another node or lifetime) loses the reservation at once; a failure with
// no verdict is tried again, and loses it only once the row could have
// expired with no renew landed; before every server applies renews, the
// create runs as it did; the create's own end is not a loss.
func TestHoldReservationAnswers(t *testing.T) {
	refused := fmt.Errorf("%w: sb-a is reserved for node node-b", cluster.ErrReservationConflict)
	cases := []struct {
		name   string
		ttl    time.Duration
		answer func(n int) error
		cancel bool
		// wantIs and wantText describe the loss; neither: kept.
		wantIs   error
		wantText string
		minCalls int
		// wait is how long to wait for a loss; 0 is 250 ms.
		wait time.Duration
	}{
		{name: "refused: lost at the first renew", ttl: time.Minute, answer: func(int) error { return refused },
			wantIs: cluster.ErrReservationConflict, minCalls: 1},
		{name: "another lifetime: lost", ttl: time.Minute,
			answer: func(int) error { return fmt.Errorf("%w: renew", cluster.ErrIncarnationConflict) },
			wantIs: cluster.ErrIncarnationConflict, minCalls: 1},
		{name: "no verdict, then a renew lands: kept", ttl: 200 * time.Millisecond,
			answer: func(n int) error {
				if n <= 2 {
					return errors.New("leader-forward: connection reset")
				}
				return nil
			}, minCalls: 3},
		{name: "no verdict until the row could expire: lost", ttl: 100 * time.Millisecond,
			answer:   func(int) error { return errors.New("leader-forward: connection reset") },
			wantText: "no renew landed", minCalls: 2},
		// Ten renews land (to about 200 ms), then none does. The hold runs
		// to the last landed renew plus the TTL (about 350 ms), so the
		// failures are retried for about 130 ms before the loss, not lost
		// at the first: the first expiry (150 ms) is long past by then.
		{name: "a landed renew moves the hold", ttl: 150 * time.Millisecond, wait: time.Second,
			answer: func(n int) error {
				if n <= 10 {
					return nil
				}
				return errors.New("leader-forward: connection reset")
			}, wantText: "no renew landed", minCalls: 13},
		{name: "not every server applies renews: kept, as before", ttl: 50 * time.Millisecond,
			answer: func(int) error { return cluster.ErrReservationRenewUnavailable }, minCalls: 3},
		{name: "the create's own end: not a loss", ttl: time.Minute, cancel: true, minCalls: 1},
		// The same end once the hold has run out: the renew's error is the
		// create's own context, not a renew that failed, so it is still not
		// a loss (a loss here would count a retract the create never had).
		{name: "the create's own end after the hold ran out: not a loss", ttl: time.Millisecond, cancel: true, minCalls: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fastRenews(t, tc.ttl)
			c := &renewCluster{clusterStub: &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}, answer: tc.answer}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.cancel {
				// The create ends while a renew is out.
				c.answer = func(int) error { cancel(); return context.Canceled }
			}
			lost := make(chan error, 1)
			stop := holdReservation(ctx, c, quietLogger(), "sb-a", "inc-a", heldFor(tc.ttl), func(err error) { lost <- err })
			wait := tc.wait
			if wait == 0 {
				wait = 250 * time.Millisecond
			}
			var got error
			select {
			case got = <-lost:
			case <-time.After(wait):
			}
			stopErr := stop()
			switch {
			case tc.wantIs == nil && tc.wantText == "":
				if got != nil || stopErr != nil {
					t.Fatalf("lost %v, stop %v; want the reservation kept", got, stopErr)
				}
			case got == nil || stopErr == nil || got.Error() != stopErr.Error():
				t.Fatalf("lost %v, stop %v; want both to report the loss", got, stopErr)
			case tc.wantIs != nil && !errors.Is(got, tc.wantIs):
				t.Fatalf("lost %v, want %v", got, tc.wantIs)
			case tc.wantText != "" && !strings.Contains(got.Error(), tc.wantText):
				t.Fatalf("lost %v, want it to say %q", got, tc.wantText)
			}
			if n := len(c.calls()); n < tc.minCalls {
				t.Fatalf("%d renews, want at least %d", n, tc.minCalls)
			}
		})
	}
}

type renewCreate struct {
	svc  *service.Service
	st   *store.Store
	c    *renewCluster
	rt   *fakeRuntime
	resp *models.CreateSandboxResponse
	err  error
}

// runRenewedCreate runs one reserved create of id whose create leg takes
// createFor, with c's renews answered by answer.
func runRenewedCreate(t *testing.T, id string, createFor time.Duration, createErr error, answer func(c *renewCluster, n int) error) *renewCreate {
	t.Helper()
	return runRenewedCreateOf(t, id, models.CreateSandboxRequest{Image: "alpine:3.20"}, createFor, createErr, answer)
}

// sealedRequest has a credential, so its create stores a seal.
func sealedRequest() models.CreateSandboxRequest {
	return models.CreateSandboxRequest{Image: "alpine:3.20", Env: map[string]string{"TOKEN": "secret-value"}}
}

// runRenewedCreateOf is runRenewedCreate of req.
func runRenewedCreateOf(t *testing.T, id string, req models.CreateSandboxRequest, createFor time.Duration, createErr error, answer func(c *renewCluster, n int) error) *renewCreate {
	t.Helper()
	stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	seedReservedPlacement(stub, id)
	c := &renewCluster{clusterStub: stub}
	if answer != nil {
		c.answer = func(n int) error { return answer(c, n) }
	}
	rt := newFakeRuntime()
	rt.createDelay, rt.createErr = createFor, createErr
	svc, st := newCreateServiceWithRuntime(t, c, rt, true)
	resp, err := OverlapCreateAndPromote(context.Background(), svc, quietLogger(), req, id, OverlapOptions{PromoteWithSpec: true})
	return &renewCreate{svc: svc, st: st, c: c, rt: rt, resp: resp, err: err}
}

// #2355 path 1: the create outlives a renew that is refused, because the
// id went to another create meanwhile. The create stops: no promote, its
// copy destroyed, and the reservation, now another create's, is not
// cancelled. The client gets the retryable "reservation gone" answer.
func TestOverlapStopsTheCreateWhenItsReservationIsLost(t *testing.T) {
	fastRenews(t, time.Minute)
	const id = "sb-renew-lost"
	refusedBefore, retractBefore := renewCount("refused"), promoteRetractCount("ok")
	r := runRenewedCreate(t, id, 150*time.Millisecond, nil, func(c *renewCluster, n int) error {
		c.move(cluster.Placement{SandboxID: id, OwnerNodeID: "node-b", IncarnationID: "inc-retry",
			State: cluster.PlacementStateReserved, ExpiresUnix: time.Now().Add(time.Minute).Unix()})
		return fmt.Errorf("%w: %s is reserved for node node-b", cluster.ErrReservationConflict, id)
	})
	of, ok := AsOverlapFailure(r.err)
	if !ok || of.Phase != OverlapPhaseCreate || !errors.Is(r.err, service.ErrReservedPlacementGone) {
		t.Fatalf("create = %+v, %v; want a create-phase failure wrapping ErrReservedPlacementGone (503, retry)", r.resp, r.err)
	}
	if len(r.c.recordCalls) != 0 {
		t.Fatalf("%d promotes after the reservation was lost", len(r.c.recordCalls))
	}
	if r.c.cancels != 0 || r.c.deletes != 0 {
		t.Fatalf("cancels %d, deletes %d: the id is another create's now, nothing of it may be undone", r.c.cancels, r.c.deletes)
	}
	if _, err := r.svc.GetSandbox(context.Background(), id); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the local copy is still here: %v", err)
	}
	if n := len(r.c.calls()); n != 1 {
		t.Fatalf("%d renews; want 1: the loop ends at the loss", n)
	}
	if d := renewCount("refused") - refusedBefore; d != 1 {
		t.Fatalf("refused renews counted %d, want 1", d)
	}
	if d := promoteRetractCount("ok") - retractBefore; d != 1 {
		t.Fatalf("retracts counted %d, want 1", d)
	}
}

// #2355 path 2 at this layer: an operator moved the reservation to node-b
// while node-a's create ran, and the leader refuses node-a's promote. The
// failed-promote path destroys node-a's copy only: node-b's reservation is
// neither cancelled nor deleted, so the move stands.
func TestOverlapPromoteRefusedForAMovedReservationKeepsTheMove(t *testing.T) {
	const id = "sb-moved"
	stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", ""),
		recordErr: fmt.Errorf("%w: %s is reserved for node node-b", cluster.ErrReservationConflict, id)}
	seedReservedPlacement(stub, id)
	c := &renewCluster{clusterStub: stub}
	stub.onRecord = func() {
		c.move(cluster.Placement{SandboxID: id, OwnerNodeID: "node-b", IncarnationID: "inc-" + id,
			State: cluster.PlacementStateReserved, ExpiresUnix: time.Now().Add(time.Minute).Unix()})
	}
	svc, _ := newCreateServiceWithRuntime(t, c, newFakeRuntime(), true)
	_, err := OverlapCreateAndPromote(context.Background(), svc, quietLogger(), models.CreateSandboxRequest{Image: "alpine:3.20"}, id, OverlapOptions{PromoteWithSpec: true})
	if of, ok := AsOverlapFailure(err); !ok || of.Phase != OverlapPhasePromote || !errors.Is(err, cluster.ErrReservationConflict) {
		t.Fatalf("create = %v; want the promote-phase refusal", err)
	}
	if stub.cancels != 0 || stub.deletes != 0 {
		t.Fatalf("cancels %d, deletes %d: node-b's reservation must stand", stub.cancels, stub.deletes)
	}
	if _, err := svc.GetSandbox(context.Background(), id); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("node-a's copy is still here: %v", err)
	}
}

// A retract that cannot finish is counted, with a logger or without, and
// it still never cancels the reservation.
func TestRetractLostReservationFailures(t *testing.T) {
	for _, logger := range []*slog.Logger{quietLogger(), nil} {
		stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
		rt := newFakeRuntime()
		rt.destroyErr = errors.New("destroy boom")
		svc, _ := newCreateServiceWithRuntime(t, stub, rt, true)
		if _, err := svc.CreateSandboxWithID(context.Background(), models.CreateSandboxRequest{Image: "alpine:3.20"}, "sb-lost-destroy"); err != nil {
			t.Fatalf("CreateSandboxWithID: %v", err)
		}
		before := promoteRetractCount("destroy_failed")
		retractLostReservation(context.Background(), svc, logger, "sb-lost-destroy", "inc-sb-lost-destroy")
		if got := promoteRetractCount("destroy_failed") - before; got != 1 {
			t.Fatalf("destroy_failed delta = %d, want 1", got)
		}

		// No row, and the seal delete fails (no incarnation to delete by).
		before = promoteRetractCount("delete_secrets_failed")
		retractLostReservation(context.Background(), svc, logger, "sb-lost-norow", "")
		if got := promoteRetractCount("delete_secrets_failed") - before; got != 1 {
			t.Fatalf("delete_secrets_failed delta = %d, want 1", got)
		}
		if stub.cancels != 0 {
			t.Fatalf("%d cancels from a lost-reservation retract", stub.cancels)
		}

		// The local copy goes, but the leader does not take the placement
		// delete: counted apart, as a retract the next reconcile finishes.
		placed := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", ""), deleteErr: errors.New("raft delete failed")}
		svc, _ = newCreateService(t, placed, true)
		seedReservedPlacement(placed, "sb-lost-placement")
		if _, err := svc.CreateSandboxWithID(context.Background(), models.CreateSandboxRequest{Image: "alpine:3.20"}, "sb-lost-placement"); err != nil {
			t.Fatalf("CreateSandboxWithID: %v", err)
		}
		before = promoteRetractCount("delete_placement_failed")
		retractLostReservation(context.Background(), svc, logger, "sb-lost-placement", "inc-sb-lost-placement")
		if got := promoteRetractCount("delete_placement_failed") - before; got != 1 {
			t.Fatalf("delete_placement_failed delta = %d, want 1", got)
		}
		if placed.deletes == 0 || placed.cancels != 0 {
			t.Fatalf("deletes %d, cancels %d: want the placement delete tried and no cancel", placed.deletes, placed.cancels)
		}
	}
}

// A create whose own context ends while the hold waits for its next renew
// stops the hold: no more renews, and no loss, since the leg fails on its
// own context.
func TestHoldReservationStopsWhenTheCreateEnds(t *testing.T) {
	fastRenews(t, time.Minute)
	c := &renewCluster{clusterStub: &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}}
	ctx, cancel := context.WithCancel(context.Background())
	lost := make(chan error, 1)
	stop := holdReservation(ctx, c, quietLogger(), "sb-end", "inc-end", heldFor(time.Minute), func(err error) { lost <- err })
	cancel()
	// Five renew periods before the join: a hold that waited for its
	// timer rather than the create's end would send renews meanwhile.
	time.Sleep(5 * 20 * time.Millisecond)
	done := make(chan error, 1)
	go func() { done <- stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("stop = %v, want nil: the create's own end is not a loss", err)
		}
	case <-time.After(time.Second):
		t.Fatal("the hold did not stop when its create's context ended")
	}
	if n := len(c.calls()); n != 0 {
		t.Fatalf("%d renews after the create's context ended before the first", n)
	}
	select {
	case err := <-lost:
		t.Fatalf("lost called: %v", err)
	default:
	}
}

// A lost reservation stops the create leg at once: a long image pull does
// not run on for an id that is another create's now.
func TestOverlapLostReservationStopsTheCreateLeg(t *testing.T) {
	fastRenews(t, time.Minute)
	const id = "sb-renew-stop"
	stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	seedReservedPlacement(stub, id)
	c := &renewCluster{clusterStub: stub, answer: func(int) error {
		return fmt.Errorf("%w: %s is reserved for node node-b", cluster.ErrReservationConflict, id)
	}}
	rt := newFakeRuntime()
	rt.createDelay, rt.createHonorsCtx = 10*time.Second, true
	svc, _ := newCreateServiceWithRuntime(t, c, rt, true)
	start := time.Now()
	_, err := OverlapCreateAndPromote(context.Background(), svc, quietLogger(), models.CreateSandboxRequest{Image: "alpine:3.20"}, id, OverlapOptions{PromoteWithSpec: true})
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("the create ran %v after its reservation was lost at the first renew (20 ms)", took)
	}
	if !errors.Is(err, service.ErrReservedPlacementGone) || len(stub.recordCalls) != 0 || stub.cancels != 0 {
		t.Fatalf("create = %v, %d promotes, %d cancels; want ErrReservedPlacementGone and neither", err, len(stub.recordCalls), stub.cancels)
	}
}

// The loss can come before the create leg wrote any row (it failed or
// stopped). Then the seal of this create's own lifetime is removed, and
// still nothing of the reservation is cancelled.
func TestOverlapLostBeforeTheRowExistsCleansOnlyItsOwnSeal(t *testing.T) {
	fastRenews(t, time.Minute)
	const id = "sb-renew-norow"
	// A credential, so there is a seal to remove; the row is still this
	// node's, so lostSealMoved leaves the seal to this create.
	r := runRenewedCreateOf(t, id, sealedRequest(), 80*time.Millisecond, errors.New("image pull: context canceled"), func(*renewCluster, int) error {
		return fmt.Errorf("%w: the reservation of %s expired before its renew", cluster.ErrReservationConflict, id)
	})
	if !errors.Is(r.err, service.ErrReservedPlacementGone) {
		t.Fatalf("create = %v; want ErrReservedPlacementGone", r.err)
	}
	if r.c.cancels != 0 || len(r.c.recordCalls) != 0 {
		t.Fatalf("cancels %d, promotes %d; want neither", r.c.cancels, len(r.c.recordCalls))
	}
	if rec, err := r.st.GetClusterSecretForSandboxIncarnation(context.Background(), id, "inc-"+id); err == nil && rec != nil {
		t.Fatalf("the seal of the lost create's lifetime is still stored: %+v", rec)
	}
}

// A create longer than a renew keeps its reservation and promotes as
// before; the loop sends nothing once the legs have joined.
func TestOverlapLongCreateRenewsThenPromotes(t *testing.T) {
	fastRenews(t, time.Minute)
	const id = "sb-renew-long"
	stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	seedReservedPlacement(stub, id)
	c := &renewCluster{clusterStub: stub}
	var promoteAt time.Time
	stub.onRecord = func() {
		promoteAt = time.Now()
		time.Sleep(80 * time.Millisecond)
	}
	rt := newFakeRuntime()
	rt.createDelay = 90 * time.Millisecond
	svc, _ := newCreateServiceWithRuntime(t, c, rt, true)
	resp, err := OverlapCreateAndPromote(context.Background(), svc, quietLogger(), models.CreateSandboxRequest{Image: "alpine:3.20"}, id, OverlapOptions{PromoteWithSpec: true})
	if err != nil || resp == nil || len(stub.recordCalls) != 1 {
		t.Fatalf("create = %v, %v, %d promotes; want one promote", resp, err, len(stub.recordCalls))
	}
	calls := c.calls()
	if len(calls) < 2 {
		t.Fatalf("%d renews during a 90 ms create at one per 20 ms", len(calls))
	}
	for _, r := range calls {
		if !r.at.Before(promoteAt) {
			t.Fatalf("a renew at %v, after the promote began at %v: the loop must end when the legs join", r.at, promoteAt)
		}
	}
}

// Before every server applies renews, a long create runs and promotes as
// it did: no renew lands, and that is not a loss.
func TestOverlapLongCreateWithoutRenewsKeepsTodaysBehaviour(t *testing.T) {
	fastRenews(t, 40*time.Millisecond)
	const id = "sb-renew-off"
	r := runRenewedCreate(t, id, 120*time.Millisecond, nil, func(*renewCluster, int) error {
		return cluster.ErrReservationRenewUnavailable
	})
	if r.err != nil || len(r.c.recordCalls) != 1 {
		t.Fatalf("create = %v, %d promotes; want it to promote as before", r.err, len(r.c.recordCalls))
	}
}

// P3-3: the loop counts from the row's own expiry, and gives up on failed
// renews reservationRenewMargin before it, not at it: the leader's sweep
// may cancel the row within seconds of the expiry, on its own clock.
func TestHoldReservationCountsFromTheRowsExpiry(t *testing.T) {
	failing := func(int) error { return errors.New("leader-forward: connection reset") }
	t.Run("a row that ends before the first period is renewed sooner", func(t *testing.T) {
		fastRenews(t, time.Minute)
		reservationRenewEvery = time.Minute
		c := &renewCluster{clusterStub: &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}}
		start := time.Now()
		stop := holdReservation(context.Background(), c, quietLogger(), "sb-soon", "inc-soon", start.Add(60*time.Millisecond), func(error) {})
		deadline := time.Now().Add(2 * time.Second)
		for len(c.calls()) == 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if err := stop(); err != nil {
			t.Fatal(err)
		}
		calls := c.calls()
		if len(calls) == 0 || calls[0].at.Sub(start) > time.Second {
			t.Fatalf("renews %+v; want the first well before the minute period, as the row ends in 60 ms", calls)
		}
	})
	t.Run("failed renews give up the margin before the hold ends", func(t *testing.T) {
		fastRenews(t, time.Minute)
		reservationRenewMargin = 150 * time.Millisecond
		c := &renewCluster{clusterStub: &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}, answer: failing}
		start := time.Now()
		heldUntil := start.Add(300 * time.Millisecond)
		lost := make(chan time.Time, 1)
		stop := holdReservation(context.Background(), c, quietLogger(), "sb-margin", "inc-margin", heldUntil, func(error) { lost <- time.Now() })
		var at time.Time
		select {
		case at = <-lost:
		case <-time.After(2 * time.Second):
			t.Fatal("no loss while every renew failed")
		}
		if err := stop(); err == nil || !strings.Contains(err.Error(), "no renew landed") {
			t.Fatalf("stop = %v", err)
		}
		// The loss comes at about 150 ms; without the margin, at 300 ms.
		if !at.Before(heldUntil.Add(-20 * time.Millisecond)) {
			t.Fatalf("lost %v after the start, the hold ends at %v: the margin was not kept", at.Sub(start), heldUntil.Sub(start))
		}
	})
	t.Run("a row inside the margin: one renew now, lost if it fails", func(t *testing.T) {
		fastRenews(t, time.Minute)
		reservationRenewMargin, reservationRenewEvery = time.Second, time.Minute
		c := &renewCluster{clusterStub: &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}, answer: failing}
		lost := make(chan error, 1)
		stop := holdReservation(context.Background(), c, quietLogger(), "sb-late", "inc-late", heldFor(500*time.Millisecond), func(err error) { lost <- err })
		select {
		case <-lost:
		case <-time.After(2 * time.Second):
			t.Fatal("a row inside the margin with a failed renew was not lost")
		}
		if err := stop(); err == nil || len(c.calls()) != 1 {
			t.Fatalf("stop = %v after %d renews; want the loss after one", err, len(c.calls()))
		}
	})
	t.Run("a failed renew is sent again after the retry wait, not a period", func(t *testing.T) {
		fastRenews(t, time.Minute)
		reservationRenewEvery = 400 * time.Millisecond
		c := &renewCluster{clusterStub: &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}, answer: func(n int) error {
			if n == 1 {
				return errors.New("leader-forward: connection reset")
			}
			return nil
		}}
		stop := holdReservation(context.Background(), c, quietLogger(), "sb-retry", "inc-retry", heldFor(time.Minute), func(error) {})
		deadline := time.Now().Add(3 * time.Second)
		for len(c.calls()) < 2 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if err := stop(); err != nil {
			t.Fatal(err)
		}
		calls := c.calls()
		if len(calls) < 2 {
			t.Fatalf("%d renews; want the failed one sent again", len(calls))
		}
		// The retry is 10 ms; a period is 400 ms.
		if gap := calls[1].at.Sub(calls[0].at); gap > 200*time.Millisecond {
			t.Fatalf("the failed renew was sent again after %v; want the retry wait (10 ms), not the period (400 ms)", gap)
		}
	})
	t.Run("a renew asks for no more than the leader holds", func(t *testing.T) {
		fastRenews(t, time.Hour)
		c := &renewCluster{clusterStub: &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}}
		stop := holdReservation(context.Background(), c, quietLogger(), "sb-cap", "inc-cap", heldFor(time.Hour), func(error) {})
		time.Sleep(50 * time.Millisecond)
		if err := stop(); err != nil {
			t.Fatal(err)
		}
		calls := c.calls()
		if len(calls) == 0 || calls[0].ttl != cluster.MaxReservationRenewTTL {
			t.Fatalf("renews %+v; want each to ask for %v", calls, cluster.MaxReservationRenewTTL)
		}
	})
	t.Run("the hold starts from the expiry read", func(t *testing.T) {
		at := time.Now().Add(time.Minute).Unix()
		if got := reservationHeldUntil(at); !got.Equal(time.Unix(at, 0)) {
			t.Fatalf("held until %v, want %v", got, time.Unix(at, 0))
		}
		before := time.Now()
		if got := reservationHeldUntil(0); got.Before(before.Add(reservationRenewTTL)) || got.After(time.Now().Add(reservationRenewTTL)) {
			t.Fatalf("with no expiry read, held until %v; want the TTL from now", got)
		}
	})
}

// The defaults: the edge's TTL fits under the leader's cap, and the
// longest jittered period plus a jittered retry fits twice inside the TTL
// less the margin. So a renew lost to a leader change, and the next one
// too, still leave the row held: the reason the period is a third of the
// TTL. A period of the whole TTL, or a jitter past its bound, fails here.
func TestReservationRenewDefaults(t *testing.T) {
	if ReservationTTL > cluster.MaxReservationRenewTTL {
		t.Fatalf("ReservationTTL %v is above the leader's renew cap %v: each renew would hold less than the loop counts", ReservationTTL, cluster.MaxReservationRenewTTL)
	}
	// The jitter's own bound, and the longest wait it gave in many draws:
	// a jitter that can go past the bound shows up in one or the other.
	longest := func(d time.Duration) time.Duration {
		worst := d + d/10
		for range 2000 {
			worst = max(worst, renewJitter(d))
		}
		return worst
	}
	period, retry := longest(reservationRenewEvery), longest(reservationRenewRetry)
	if room := ReservationTTL - reservationRenewMargin; 2*(period+retry) > room {
		t.Fatalf("longest period %v plus retry %v, twice, is %v: more than the TTL %v less the margin %v (%v)",
			period, retry, 2*(period+retry), ReservationTTL, reservationRenewMargin, room)
	}
}

// P3-5: each wait is jittered by at most 10% either way, so creates that
// started together spread their renews.
func TestRenewJitterStaysWithinTenPercent(t *testing.T) {
	seen := map[time.Duration]bool{}
	for range 200 {
		for _, d := range []time.Duration{40 * time.Second, 5 * time.Second} {
			got := renewJitter(d)
			if got < d-d/10 || got > d+d/10 {
				t.Fatalf("jitter(%v) = %v, outside ±10%%", d, got)
			}
			if d == 40*time.Second {
				seen[got] = true
			}
		}
	}
	if len(seen) < 10 {
		t.Fatalf("%d distinct waits in 200 draws: the jitter does not spread them", len(seen))
	}
	for _, d := range []time.Duration{0, -time.Second} {
		if got := renewJitter(d); got != d {
			t.Fatalf("jitter(%v) = %v, want it unchanged", d, got)
		}
	}

	// The loop draws its first wait, each renew period and each retry
	// from it.
	fastRenews(t, time.Minute)
	var mu sync.Mutex
	asked := map[time.Duration]int{}
	renewJitter = func(d time.Duration) time.Duration {
		mu.Lock()
		asked[d]++
		mu.Unlock()
		return d
	}
	c := &renewCluster{clusterStub: &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}, answer: func(n int) error {
		if n%2 == 0 {
			return errors.New("leader-forward: connection reset")
		}
		return nil
	}}
	stop := holdReservation(context.Background(), c, quietLogger(), "sb-jitter", "inc-jitter", heldFor(time.Minute), func(error) {})
	time.Sleep(100 * time.Millisecond)
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if asked[reservationRenewEvery] < 2 || asked[reservationRenewRetry] < 1 {
		t.Fatalf("jitter asked for %v; want the period (first wait and after a renew) and the retry", asked)
	}
}

// The overlap path starts the loop from the reservation's expiry, not from
// its own start: a row that ends in a second is lost then when no renew
// lands, even with a TTL of an hour.
func TestOverlapRenewsCountFromTheReservationsExpiry(t *testing.T) {
	fastRenews(t, time.Hour)
	const id = "sb-renew-expiry"
	stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	seedReservedPlacement(stub, id)
	p := stub.placements[id]
	p.ExpiresUnix = time.Now().Add(2 * time.Second).Unix()
	stub.placements[id] = p
	c := &renewCluster{clusterStub: stub, answer: func(int) error { return errors.New("leader-forward: connection reset") }}
	rt := newFakeRuntime()
	rt.createDelay, rt.createHonorsCtx = 10*time.Second, true
	svc, _ := newCreateServiceWithRuntime(t, c, rt, true)
	start := time.Now()
	_, err := OverlapCreateAndPromote(context.Background(), svc, quietLogger(), models.CreateSandboxRequest{Image: "alpine:3.20"}, id, OverlapOptions{PromoteWithSpec: true})
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("the create ran %v; its reservation ended within 2 s with no renew landed", took)
	}
	if !errors.Is(err, service.ErrReservedPlacementGone) || len(stub.recordCalls) != 0 {
		t.Fatalf("create = %v, %d promotes; want ErrReservedPlacementGone and no promote", err, len(stub.recordCalls))
	}
}

// A lost reservation's create that wrote no row removes its seal only when
// no other node holds the same lifetime: after a move (the WASM
// migration's reassign) the seal is the new owner's, and a read that
// cannot tell keeps it too.
func TestOverlapLostReservationKeepsAMovedSeal(t *testing.T) {
	for _, tc := range []struct {
		name       string
		lose       func(c *renewCluster, id string)
		wantKept   bool
		wantResult string
	}{
		{name: "moved with its lifetime: kept", wantKept: true, wantResult: "secrets_kept_moved",
			lose: func(c *renewCluster, id string) {
				c.move(cluster.Placement{SandboxID: id, OwnerNodeID: "node-b", IncarnationID: "inc-" + id,
					State: cluster.PlacementStateReserved, ExpiresUnix: time.Now().Add(time.Minute).Unix()})
			}},
		{name: "another lifetime holds the id: removed", wantResult: "ok",
			lose: func(c *renewCluster, id string) {
				c.move(cluster.Placement{SandboxID: id, OwnerNodeID: "node-b", IncarnationID: "inc-retry",
					State: cluster.PlacementStateReserved, ExpiresUnix: time.Now().Add(time.Minute).Unix()})
			}},
		{name: "no read to tell: kept", wantKept: true, wantResult: "secrets_kept_read_failed",
			lose: func(c *renewCluster, _ string) { c.failStrictReads(errors.New("no leader")) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fastRenews(t, time.Minute)
			id := "sb-lost-seal-" + strings.ReplaceAll(strings.SplitN(tc.name, ":", 2)[0], " ", "-")
			before := promoteRetractCount(tc.wantResult)
			// Two renews land, so the seal leg has stored the seal; the
			// third is refused after the row moved.
			r := runRenewedCreateOf(t, id, sealedRequest(), 150*time.Millisecond, errors.New("image pull: context canceled"), func(c *renewCluster, n int) error {
				if n < 3 {
					return nil
				}
				tc.lose(c, id)
				return fmt.Errorf("%w: %s is reserved for node node-b", cluster.ErrReservationConflict, id)
			})
			if !errors.Is(r.err, service.ErrReservedPlacementGone) || r.c.cancels != 0 || len(r.c.recordCalls) != 0 {
				t.Fatalf("create = %v, %d cancels, %d promotes; want ErrReservedPlacementGone and neither", r.err, r.c.cancels, len(r.c.recordCalls))
			}
			rec, err := r.st.GetClusterSecretForSandboxIncarnation(context.Background(), id, "inc-"+id)
			if kept := err == nil && rec != nil; kept != tc.wantKept {
				t.Fatalf("seal kept = %v (%+v, %v), want %v", kept, rec, err, tc.wantKept)
			}
			if d := promoteRetractCount(tc.wantResult) - before; d != 1 {
				t.Fatalf("retracts counted %q %d, want 1", tc.wantResult, d)
			}
		})
	}
}
