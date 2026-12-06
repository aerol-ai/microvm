package kubepod

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"
)

// readLoop is the service's ownership read as the pod lease sees it: a
// read every third of a lease that takes latency, each one that succeeds
// moving the worker's lease end and then calling onRead (in sandboxd,
// Service.OnOwnershipRead → Driver.RenewNow). fail says which reads fail
// (a leader election, say). immediate sends the first read at once, as a
// pod-mode worker does at start.
type readLoop struct {
	lease, latency time.Duration
	fail           func(n int) bool
	immediate      bool

	mu       sync.Mutex
	lastRead time.Time
}

func (r *readLoop) end(string) (time.Time, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.lastRead.IsZero() {
		return time.Time{}, false
	}
	return r.lastRead.Add(r.lease), true
}

func (r *readLoop) ownEnd() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastRead.Add(r.lease)
}

// create runs Create while r's reads keep succeeding, then marks a read just
// done. A 600 ms lease is short: on a loaded CI runner Create alone outlasted
// it, and the first grant then failed ("this worker's own lease has run out")
// before the code under test ran. These tests are about renewals after
// Create, and they time their reads from Create's return, so they still see
// the same start. This is test scaffolding: in sandboxd a read moves the
// lease end only on a worker that already holds another sandbox the read
// covers (any live one with SB_CLUSTER_OWNER_CACHE on, a worker's default;
// a recreate-policy one otherwise), so a first create on an empty worker
// gets no such help.
func (r *readLoop) create(t *testing.T, h *harness) {
	t.Helper()
	fresh := func() {
		r.mu.Lock()
		r.lastRead = time.Now()
		r.mu.Unlock()
	}
	fresh()
	done, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		tk := time.NewTicker(r.lease / 6)
		defer tk.Stop()
		for {
			select {
			case <-done:
				return
			case <-tk.C:
				fresh()
			}
		}
	}()
	_, err := h.d.Create(context.Background(), fencedReq(), testID, secretToken, nil)
	close(done)
	<-stopped
	if err != nil {
		t.Fatal(err)
	}
	fresh()
}

// run reads until ctx ends; started gets the first read's send time.
func (r *readLoop) run(ctx context.Context, onRead func(), started chan<- time.Time) {
	tk := time.NewTicker(r.lease / 3)
	defer tk.Stop()
	first := r.immediate
	for n := 1; ; n++ {
		if !first {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
			}
		}
		first = false
		sent := time.Now()
		if n == 1 && started != nil {
			started <- sent
		}
		time.Sleep(r.latency)
		if r.fail != nil && r.fail(n) {
			continue
		}
		r.mu.Lock()
		if sent.After(r.lastRead) {
			r.lastRead = sent
		}
		r.mu.Unlock()
		onRead()
	}
}

// watchMargins samples, until deadline, the least time left on the pod's
// lease and on the worker's own.
func watchMargins(h *harness, r *readLoop, deadline time.Time) (pod, own time.Duration) {
	pod, own = time.Hour, time.Hour
	for time.Now().Before(deadline) {
		now := time.Now()
		pod = min(pod, h.tb.leaseEndsAt().Sub(now))
		own = min(own, r.ownEnd().Sub(now))
		time.Sleep(500 * time.Microsecond)
	}
	return pod, own
}

// Review of #1530, blocker 1: renewals followed a timer of their own, a
// third of a lease, beside the reads' timer: the two keep their offset for
// the life of the process, so a pod could trail the worker's lease by up to
// a third of it, and one failed read then ended it. Renewals now follow the
// reads, so whatever the offset, one failed read leaves the pod about the
// worker's own margin.
func TestPodLeaseSurvivesOneFailedReadAtAnyOffset(t *testing.T) {
	const lease = 600 * time.Millisecond
	for _, offset := range []time.Duration{2 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond, 150 * time.Millisecond, 196 * time.Millisecond} {
		t.Run(offset.String(), func(t *testing.T) {
			r := &readLoop{lease: lease, latency: 15 * time.Millisecond, fail: func(n int) bool { return n == 3 }}
			h := newLeaseHarness(t, lease, &workerLease{})
			h.d.cfg.LeaseEnd = r.end
			r.create(t, h)
			// RunLease's own timer starts now; the reads' timer starts
			// offset later, and the two keep that offset from then on.
			ctx, cancel := context.WithCancel(context.Background())
			runDone := make(chan struct{})
			go func() { defer close(runDone); h.d.RunLease(ctx) }()
			time.Sleep(offset)
			started := make(chan time.Time, 1)
			readsDone := make(chan struct{})
			go func() { defer close(readsDone); r.run(ctx, h.d.RenewNow, started) }()
			<-started
			pod, own := watchMargins(h, r, time.Now().Add(4*lease))
			cancel()
			<-runDone
			<-readsDone
			// What the pod holds back: 1/64 of a lease for the clocks, and a
			// renewal's round trip. The old timer-only renewal trailed by up
			// to a third of a lease here, at some offset of every five.
			if pod < own-lease/8 {
				t.Fatalf("offset %s: the pod's least margin %s trails the worker's own %s by more than a renewal", offset, pod, own)
			}
			// The worker's own lease holds through one failed read unless
			// this machine stalled the test's read loop (seen on a loaded CI
			// runner); then only the margin above is the pod's to keep.
			if own > lease/8 && pod <= 0 {
				t.Fatalf("offset %s: the pod's lease ran out (least margin %s) while the worker's own kept %s", offset, pod, own)
			}
		})
	}
}

// Review of #1530, blocker 1, at a restart: a restarted worker granted
// nothing until its first read, a third of a lease after it started, and
// that grant waited for the next renewal tick. A pod-mode worker now reads
// at once and grants at once, so a short restart ends no fenced pod.
func TestPodLeaseSurvivesAWorkerRestart(t *testing.T) {
	const lease = 600 * time.Millisecond
	h := newLeaseHarness(t, lease, &workerLease{})
	before := &readLoop{lease: lease, latency: 5 * time.Millisecond}
	h.d.cfg.LeaseEnd = before.end
	before.create(t, h)
	ctx1, stop1 := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); before.run(ctx1, h.d.RenewNow, nil) }()
	go func() { defer wg.Done(); h.d.RunLease(ctx1) }()
	time.Sleep(2*lease + lease/3 - 10*time.Millisecond) // just before a read is due: the least left
	stop1()
	wg.Wait()
	died := time.Now()

	// The new process: no link, no renewal state, no read yet.
	time.Sleep(lease / 6)
	cfg := h.d.cfg
	after := &readLoop{lease: lease, latency: 5 * time.Millisecond, immediate: true}
	cfg.LeaseEnd = after.end
	d2, err := New(cfg, h.f.client(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	d2.pollMin, d2.pollMax = time.Millisecond, 5*time.Millisecond
	ctx2, stop2 := context.WithCancel(context.Background())
	defer func() { stop2(); wg.Wait() }()
	wg.Add(2)
	go func() { defer wg.Done(); after.run(ctx2, d2.RenewNow, nil) }()
	go func() { defer wg.Done(); d2.RunLease(ctx2) }()
	for time.Since(died) < 3*lease {
		if time.Until(h.tb.leaseEndsAt()) <= 0 {
			t.Fatalf("the pod's lease ran out %s after its worker restarted", time.Since(died).Round(time.Millisecond))
		}
		time.Sleep(time.Millisecond)
	}
}

// A worker that has just started grants nothing before its first read, so
// it makes no fenced pod before then, for a create or a start (the boot's
// own restarts included): none would take its adopt. Unfenced pods are not
// held back.
func TestNoFencedPodBeforeTheFirstRead(t *testing.T) {
	wl := &workerLease{}
	wl.set(time.Time{}, false)
	h := newLeaseHarness(t, 15*time.Second, wl)
	creates := func() int { return h.f.count("POST ") }
	if _, err := h.d.Create(context.Background(), fencedReq(), testID, secretToken, nil); !errors.Is(err, ErrNoLease) || creates() != 0 || hasSpec(h.d, testID) {
		t.Fatalf("fenced create before the first read = %v, pod creates %d, spec kept %v", err, creates(), hasSpec(h.d, testID))
	}
	// A stopped fenced sandbox, from before a restart: its start makes no pod.
	p, err := h.d.renderPod(fencedReq(), testID)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.d.specs.put(p); err != nil {
		t.Fatal(err)
	}
	if _, err := h.d.StartWithIdentityEnv(context.Background(), testPod, testID, secretToken, nil); !errors.Is(err, ErrNoLease) || creates() != 0 {
		t.Fatalf("fenced start before the first read = %v, pod creates %d", err, creates())
	}
	// The first read lands: both go through.
	wl.set(time.Now().Add(15*time.Second), true)
	if _, err := h.d.StartWithIdentityEnv(context.Background(), testPod, testID, secretToken, nil); err != nil || creates() != 1 {
		t.Fatalf("fenced start after the first read = %v, pod creates %d", err, creates())
	}
	// An unfenced create is not held back.
	h2 := newLeaseHarness(t, 15*time.Second, &workerLease{})
	h2.tb.leaseCap = 0 // an unfenced pod's toolboxd has no lease
	if _, err := h2.d.Create(context.Background(), testReq, testID, secretToken, nil); err != nil {
		t.Fatalf("unfenced create with nothing to grant = %v", err)
	}
}
