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

func (c *renewCluster) calls() []renewCall {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]renewCall(nil), c.renews...)
}

// fastRenews runs the loop at test speed: a renew every 20 ms, a retry
// after 10 ms, a hold of ttl.
func fastRenews(t *testing.T, ttl time.Duration) {
	t.Helper()
	oldTTL, oldEvery, oldRetry := reservationRenewTTL, reservationRenewEvery, reservationRenewRetry
	reservationRenewTTL, reservationRenewEvery, reservationRenewRetry = ttl, 20*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() {
		reservationRenewTTL, reservationRenewEvery, reservationRenewRetry = oldTTL, oldEvery, oldRetry
	})
}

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
	stop := holdReservation(context.Background(), c, quietLogger(), "sb-h", "inc-h", func(err error) { lost <- err })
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
			stop := holdReservation(ctx, c, quietLogger(), "sb-a", "inc-a", func(err error) { lost <- err })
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
	stub := &clusterStub{Noop: cluster.NewNoop("node-a", "http://node-a", "")}
	seedReservedPlacement(stub, id)
	c := &renewCluster{clusterStub: stub}
	if answer != nil {
		c.answer = func(n int) error { return answer(c, n) }
	}
	rt := newFakeRuntime()
	rt.createDelay, rt.createErr = createFor, createErr
	svc, st := newCreateServiceWithRuntime(t, c, rt, true)
	resp, err := OverlapCreateAndPromote(context.Background(), svc, quietLogger(), models.CreateSandboxRequest{Image: "alpine:3.20"}, id, OverlapOptions{PromoteWithSpec: true})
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
	stop := holdReservation(ctx, c, quietLogger(), "sb-end", "inc-end", func(err error) { lost <- err })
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
	r := runRenewedCreate(t, id, 80*time.Millisecond, errors.New("image pull: context canceled"), func(*renewCluster, int) error {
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
