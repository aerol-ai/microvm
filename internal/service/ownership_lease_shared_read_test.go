package service

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
)

// stepCluster answers like leaseCluster, but read n (from 1) first runs
// steps[n], if there is one; a step's error is that read's answer. It
// notes which create's context sent each read (senderKey).
type stepCluster struct {
	*leaseCluster
	calls   atomic.Int32
	steps   map[int32]func(ctx context.Context) error
	mu      sync.Mutex
	senders map[int32]string
}

type senderKey struct{}

func (c *stepCluster) AuthoritativePlacementsByIDs(ctx context.Context, ids []string) (map[string]cluster.Placement, error) {
	n := c.calls.Add(1)
	sender, _ := ctx.Value(senderKey{}).(string)
	c.mu.Lock()
	if c.senders == nil {
		c.senders = map[int32]string{}
	}
	c.senders[n] = sender
	c.mu.Unlock()
	if step := c.steps[n]; step != nil {
		if err := step(ctx); err != nil {
			return nil, err
		}
	}
	return c.leaseCluster.AuthoritativePlacementsByIDs(ctx, ids)
}

func (c *stepCluster) sender(n int32) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.senders[n]
}

// heldStep is a read that says it is out (entered), then waits for
// release; with honorCtx, its context's end stops it first.
func heldStep(entered, release chan struct{}, honorCtx bool) func(ctx context.Context) error {
	return func(ctx context.Context) error {
		close(entered)
		if !honorCtx {
			<-release
			return nil
		}
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// sharedReadService is a pod-mode lease service as StartOwnershipLease
// leaves it: its reads run under life, the daemon's context.
func sharedReadService(t *testing.T, life context.Context, steps map[int32]func(context.Context) error, placed ...cluster.Placement) (*Service, *stepCluster) {
	t.Helper()
	svc, _, lc := newLeaseService(t, newFreezeRuntime())
	lc.up(placed...)
	sc := &stepCluster{leaseCluster: lc, steps: steps}
	svc.AttachCluster(sc)
	svc.OnOwnershipRead(func() {})
	svc.ownership.mu.Lock()
	svc.ownership.base = life
	svc.ownership.mu.Unlock()
	return svc, sc
}

func waitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// Review of #2361, P2: the read a burst shares ran on the context of the
// create that sent it. When that create's client gave up while the read
// was out, every create the read carried was refused, as if the leader
// could not be reached. The read now runs on its own context: it answers
// the others, and the create that gave up returns its own context's error
// and never starts.
func TestSharedReadOutlivesTheSenderThatGaveUp(t *testing.T) {
	ids := []string{"sb-p-a", "sb-p-b", "sb-p-c"}
	holderIn, holderOut := make(chan struct{}), make(chan struct{})
	sharedIn, sharedOut := make(chan struct{}), make(chan struct{})
	placed := []cluster.Placement{selfPlacement("sb-holder")}
	for _, id := range ids {
		placed = append(placed, selfPlacement(id))
	}
	svc, sc := sharedReadService(t, context.Background(), map[int32]func(context.Context) error{
		1: heldStep(holderIn, holderOut, true),
		2: heldStep(sharedIn, sharedOut, true),
	}, placed...)
	held := make(chan struct{})
	go func() {
		defer close(held)
		_, _, _ = svc.readOwnershipSent(context.Background(), time.Now(), "sb-holder")
	}()
	waitClosed(t, holderIn, "the held read")

	ctxs := map[string]context.Context{}
	cancels := map[string]context.CancelFunc{}
	for _, id := range ids {
		ctxs[id], cancels[id] = context.WithCancel(context.WithValue(context.Background(), senderKey{}, id))
		defer cancels[id]()
	}
	results := startCreates(svc, ids, func(id string) context.Context { return ctxs[id] })
	waitForReadWaits(t, svc, len(ids))
	close(holderOut)
	<-held
	waitClosed(t, sharedIn, "the shared read")
	sender := sc.sender(2)
	if cancels[sender] == nil {
		t.Fatalf("the shared read was sent by %q, not one of the creates", sender)
	}
	cancels[sender]()
	// The read is still out after its sender gave up: nothing has
	// answered the creates yet.
	time.Sleep(50 * time.Millisecond)
	select {
	case r := <-results:
		t.Fatalf("%s returned while the shared read was still out: %v", r.id, r.err)
	default:
	}
	close(sharedOut)
	got := collect(t, results, len(ids))
	for _, id := range ids {
		err := got[id]
		if id == sender {
			// The sentinel is what the API answers without a WARN line
			// (apihttp.Classify).
			if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrCreateEndedBeforeOwnershipRead) || errors.Is(err, ErrOwnershipFenced) {
				t.Fatalf("%s, which gave up while its read was out: %v; want its own context's error, marked as the create's end, never a start", id, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s was refused because %s gave up: %v", id, sender, err)
		}
	}
	if n := sc.calls.Load(); n != 2 {
		t.Fatalf("%d reads; want 2: the held one and the shared one", n)
	}
}

// The other ways a read goes out take the same context: a confirm whose
// caller (a create's publishOwnershipFence) gives up mid-read still
// answers the creates its read carried.
func TestConfirmWhoseCallerGaveUpStillAnswersTheWaits(t *testing.T) {
	in, out := make(chan struct{}), make(chan struct{})
	svc, _ := sharedReadService(t, context.Background(), map[int32]func(context.Context) error{
		1: heldStep(in, out, true),
	}, selfPlacement("sb-w"))
	w, unregister := svc.waitForRead("sb-w")
	defer unregister()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- svc.confirmOwnershipNow(ctx) }()
	waitClosed(t, in, "the confirm's read")
	cancel()
	time.Sleep(20 * time.Millisecond)
	close(out)
	if err := <-done; err != nil {
		t.Fatalf("confirm: %v", err)
	}
	svc.ownership.mu.Lock()
	a := *w
	svc.ownership.mu.Unlock()
	if !a.answered || a.err != nil || !a.ok || a.p.OwnerNodeID != "worker-a" {
		t.Fatalf("the waiting create's answer: answered %v, err %v, owner %q; want the leader's answer", a.answered, a.err, a.p.OwnerNodeID)
	}
}

// A leader too slow to answer within the read's own timeout: the shared
// read times out once, and that answers every create it carried. They
// are refused together, after one timeout, and none sends a read of its
// own in turn.
func TestSlowLeaderTimeoutAnswersEveryWaiter(t *testing.T) {
	holderIn, holderOut := make(chan struct{}), make(chan struct{})
	ids := []string{"sb-s-0", "sb-s-1", "sb-s-2", "sb-s-3", "sb-s-4"}
	placed := []cluster.Placement{selfPlacement("sb-holder")}
	for _, id := range ids {
		placed = append(placed, selfPlacement(id))
	}
	svc, sc := sharedReadService(t, context.Background(), map[int32]func(context.Context) error{
		1: heldStep(holderIn, holderOut, false),
		2: func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() },
	}, placed...)
	// A 1 s lease: a pod-mode read times out after 200 ms.
	svc.cfg.ClusterDeadOwnerGrace = 2 * time.Second
	timeout := svc.ownershipReadTimeout()
	held := make(chan struct{})
	go func() {
		defer close(held)
		_, _, _ = svc.readOwnershipSent(context.Background(), time.Now(), "sb-holder")
	}()
	waitClosed(t, holderIn, "the held read")
	results := startCreates(svc, ids, nil)
	waitForReadWaits(t, svc, len(ids))
	start := time.Now()
	close(holderOut)
	<-held
	got := collect(t, results, len(ids))
	took := time.Since(start)
	for _, id := range ids {
		if err := got[id]; !errors.Is(err, ErrOwnershipFenced) || !strings.Contains(err.Error(), "deadline exceeded") {
			t.Fatalf("%s: %v; want refused with the shared read's timeout", id, err)
		}
	}
	if n := sc.calls.Load(); n != 2 {
		t.Fatalf("%d reads; want 2: the held one and the one shared read that timed out", n)
	}
	if took > 3*timeout {
		t.Fatalf("the burst took %v at a read timeout of %v; want about one timeout", took, timeout)
	}
}

// Shutdown ends a read that no caller's context reaches any more: the
// daemon's context stops it at once, not at its timeout.
func TestShutdownStopsADetachedRead(t *testing.T) {
	life, stop := context.WithCancel(context.Background())
	defer stop()
	in := make(chan struct{})
	svc, _ := sharedReadService(t, life, map[int32]func(context.Context) error{
		1: func(ctx context.Context) error { close(in); <-ctx.Done(); return ctx.Err() },
	}, selfPlacement("sb-x"))
	if timeout := svc.ownershipReadTimeout(); timeout < 2*time.Second {
		t.Fatalf("setup: read timeout %v is too short to tell a shutdown from it", timeout)
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := svc.readOwnershipSent(context.Background(), time.Now(), "sb-x")
		done <- err
	}()
	waitClosed(t, in, "the read")
	stop()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("read after shutdown: %v; want the daemon's context's end", err)
		}
	case <-time.After(time.Second):
		t.Fatal("shutdown did not stop the read in flight")
	}
}

// Review of #2361, P3-1 and the bound it protects: a create's own read is
// sent once the action lock is held, and its answer counts only if it came
// back within the bound of that send.
func TestCreateReadAgeIsFromItsOwnSend(t *testing.T) {
	const within = 150 * time.Millisecond

	t.Run("a read slower than the bound refuses the create", func(t *testing.T) {
		svc, _ := sharedReadService(t, context.Background(), map[int32]func(context.Context) error{
			1: func(context.Context) error { time.Sleep(2 * within); return nil },
		}, selfPlacement("sb-slow"))
		err := svc.requireFreshOwnershipWithin(context.Background(), "sb-slow", "", within)
		if !errors.Is(err, ErrOwnershipFenced) || !strings.Contains(err.Error(), "came back") {
			t.Fatalf("a create whose read took %v at a bound of %v: %v; want refused", 2*within, within, err)
		}
	})

	t.Run("a create behind a slow read starts on its own read", func(t *testing.T) {
		holderIn, holderOut := make(chan struct{}), make(chan struct{})
		svc, sc := sharedReadService(t, context.Background(), map[int32]func(context.Context) error{
			1: heldStep(holderIn, holderOut, false),
		}, selfPlacement("sb-holder"), selfPlacement("sb-late"))
		held := make(chan struct{})
		go func() {
			defer close(held)
			_, _, _ = svc.readOwnershipSent(context.Background(), time.Now(), "sb-holder")
		}()
		waitClosed(t, holderIn, "the held read")
		done := make(chan error, 1)
		go func() { done <- svc.requireFreshOwnershipWithin(context.Background(), "sb-late", "", within) }()
		waitForReadWaits(t, svc, 1)
		// It waits on the lock longer than its bound.
		time.Sleep(2 * within)
		close(holderOut)
		<-held
		if err := <-done; err != nil {
			t.Fatalf("a create that waited %v behind a read: %v; want it to start on its own read", 2*within, err)
		}
		if n := sc.calls.Load(); n != 2 {
			t.Fatalf("%d reads; want 2", n)
		}
	})

	// The loop's and the default timer's reads take their send time the
	// same way (readOwnershipNow). One that waited behind a slow read
	// answers the creates it carries with its real age, so they take its
	// answer rather than send one each.
	t.Run("the loop's read behind a slow read answers the creates it carries", func(t *testing.T) {
		holderIn, holderOut := make(chan struct{}), make(chan struct{})
		svc, sc := sharedReadService(t, context.Background(), map[int32]func(context.Context) error{
			1: heldStep(holderIn, holderOut, false),
		}, selfPlacement("sb-holder"), selfPlacement("sb-rider"))
		held := make(chan struct{})
		go func() {
			defer close(held)
			_, _, _ = svc.readOwnershipSent(context.Background(), time.Now(), "sb-holder")
		}()
		waitClosed(t, holderIn, "the held read")
		loop := make(chan error, 1)
		go func() { loop <- svc.confirmOwnershipNow(context.Background()) }()
		// The loop's read queues on the lock before the create does, so
		// it goes out next and carries the create.
		time.Sleep(50 * time.Millisecond)
		done := make(chan error, 1)
		go func() { done <- svc.requireFreshOwnershipWithin(context.Background(), "sb-rider", "", within) }()
		waitForReadWaits(t, svc, 1)
		time.Sleep(2 * within)
		close(holderOut)
		<-held
		if err := <-loop; err != nil {
			t.Fatalf("the loop's read: %v", err)
		}
		if err := <-done; err != nil {
			t.Fatalf("a create the loop's read carried: %v; want it to start on that answer", err)
		}
		if n := sc.calls.Load(); n != 2 {
			t.Fatalf("%d reads; want 2, the held one and the loop's: the create took the loop's answer", n)
		}
	})
}
