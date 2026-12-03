package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
)

// The pod-mode read cadence (ownership_lease_pod.go): a read every lease/5,
// a failed one tried again within lease/15, each read bounded by lease/5.
func TestPodReadTimes(t *testing.T) {
	cases := []struct {
		lease                 time.Duration
		every, retry, timeout time.Duration
	}{
		{15 * time.Second, 3 * time.Second, time.Second, 3 * time.Second},
		{30 * time.Second, 6 * time.Second, 2 * time.Second, 6 * time.Second},
		// A lease too short to divide keeps a floor, so the loop never spins.
		{30 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond},
	}
	for _, tc := range cases {
		every, retry, timeout := podReadTimes(tc.lease)
		if every != tc.every || retry != tc.retry || timeout != tc.timeout {
			t.Errorf("podReadTimes(%s) = %s, %s, %s; want %s, %s, %s", tc.lease, every, retry, timeout, tc.every, tc.retry, tc.timeout)
		}
	}
}

func TestNextPodRead(t *testing.T) {
	sent := time.Unix(1_000, 0)
	done := sent.Add(700 * time.Millisecond)
	every, retry := 3*time.Second, time.Second
	cases := []struct {
		name   string
		err    error
		jitter float64
		want   time.Time
	}{
		// A read that worked keeps the pace from its send, however long it took.
		{"worked", nil, 0.9, sent.Add(every)},
		// A failed one goes again within retry of its end, never sooner than
		// half of it: the jitter spreads a cell's workers.
		{"failed, no jitter", errors.New("no leader"), 0, done.Add(retry / 2)},
		{"failed, most jitter", errors.New("no leader"), 0.999, done.Add(retry/2 + time.Duration(0.999*float64(retry/2)))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := nextPodRead(sent, done, tc.err, every, retry, tc.jitter)
			if !got.Equal(tc.want) {
				t.Fatalf("nextPodRead = %v, want %v", got.Sub(sent), tc.want.Sub(sent))
			}
			if tc.err != nil && (got.Before(done) || got.Sub(done) >= retry) {
				t.Fatalf("a failed read's retry %v after it ended; want within [0, %s)", got.Sub(done), retry)
			}
		})
	}
}

// M4 PR 10, follow-up (a): a pod-mode worker's fenced pods outlive a
// control-plane outage that spans two of the default install's reads. Each
// pod's lease ends with the worker's last read (PodLeaseEnd), and its
// toolboxd then ends the sandbox for good, so the worker must land a read
// before then. With the default cadence (a read every third of a lease and
// none in between), an outage over two read ticks left PodLeaseEnd behind
// the clock: every fenced pod ended. Pod mode reads every fifth of a lease
// and tries a failed read again within a fifteenth.
func TestPodModeLeaseOutlivesAnOutageOverTwoDefaultReads(t *testing.T) {
	svc, st, lc := newLeaseService(t, newFreezeRuntime())
	// A 3 s lease: reads every 600 ms, retries within 200 ms. The default
	// cadence would read every 1 s.
	svc.cfg.ClusterDeadOwnerGrace = 6 * time.Second
	lease := cluster.OwnershipLease(svc.cfg)
	seedLeaseRow(t, st, "sb-ha", true, models.SandboxStatusStarted)
	lc.up(selfPlacement("sb-ha"))
	var renewals atomic.Int32
	svc.OnOwnershipRead(func() { renewals.Add(1) })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc.StartOwnershipLease(ctx)

	// Wait for a read that worked, then cut the control plane at once: the
	// outage starts right after a read.
	deadline := time.Now().Add(5 * time.Second)
	for renewals.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if renewals.Load() == 0 {
		t.Fatal("no read at start")
	}
	before := lc.readCount()
	lc.down()
	start := time.Now()
	// 70% of a lease: over two default read ticks (one a third of a lease
	// in, one two thirds in), and the next default read would be sent with
	// the lease already run out.
	outage := lease * 7 / 10
	for time.Since(start) < outage {
		if end, ok := svc.PodLeaseEnd("sb-ha"); !ok || !time.Now().Before(end) {
			t.Fatalf("%s into the outage the grant is %v, %v: every fenced pod would end", time.Since(start).Round(time.Millisecond), end, ok)
		}
		time.Sleep(10 * time.Millisecond)
	}
	tried := lc.readCount() - before
	lc.up(selfPlacement("sb-ha"))
	upAt := time.Now()
	moved := false
	for time.Since(upAt) < lease/3 {
		end, ok := svc.PodLeaseEnd("sb-ha")
		if !ok || !time.Now().Before(end) {
			t.Fatalf("after the outage the grant is %v, %v", end, ok)
		}
		if end.After(upAt) && end.Sub(upAt) > lease*9/10 {
			moved = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !moved {
		t.Fatalf("no read landed within a third of a lease of the control plane coming back (%d tried during the outage)", tried)
	}
	// The retries came well under a third of a lease apart.
	if min := int(outage/(lease/podRetryShare)) / 2; tried < min {
		t.Fatalf("%d reads tried in a %s outage; want at least %d (a retry within lease/%d)", tried, outage, min, podRetryShare)
	}
}

// The default install keeps its cadence: no read at start and none sooner
// than a third of a lease after a failed one.
func TestDefaultInstallKeepsItsReadCadence(t *testing.T) {
	svc, st, lc := newLeaseService(t, newFreezeRuntime())
	svc.cfg.ClusterDeadOwnerGrace = 6 * time.Second // reads every 1 s
	seedLeaseRow(t, st, "sb-ha", true, models.SandboxStatusStarted)
	lc.down()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc.StartOwnershipLease(ctx)
	time.Sleep(1500 * time.Millisecond)
	if got := lc.readCount(); got > 1 {
		t.Fatalf("%d reads in 1.5 s with every read failing; the default install reads every 1 s and never retries early", got)
	}
}

// M4 PR 10, follow-up (b) (found in the review of #1546): a recreate-policy
// create in flight is covered by every lease read. On a worker with no other
// recreate-policy sandbox no read went out while the create ran, so the
// lease stood still from the create's own first read.
func TestStartingRecreateIsCoveredByEachRead(t *testing.T) {
	ctx := context.Background()
	t0 := time.Unix(10_000, 0)
	const lease = 15 * time.Second
	recreate := &models.Failover{Policy: models.FailoverPolicyRecreate}

	t.Run("a create in flight keeps the reads going", func(t *testing.T) {
		svc, _, lc := newLeaseService(t, newFreezeRuntime())
		lc.up(selfPlacement("sb-new"))
		done, err := svc.requireOwnershipToStart(ctx, "sb-new", "", recreate)
		if err != nil {
			t.Fatal(err)
		}
		if got := svc.startingRecreates(); len(got) != 1 || got[0] != "sb-new" {
			t.Fatalf("starting = %v, want [sb-new]", got)
		}
		// The create's own check read just now (the wall clock): the reads
		// while it runs are later.
		t1 := time.Now().Add(5 * time.Second)
		reads := lc.readCount()
		if err := svc.confirmOwnership(ctx, t1); err != nil {
			t.Fatal(err)
		}
		if lc.readCount() != reads+1 {
			t.Fatal("no read went out while a recreate-policy create ran: the lease stands still")
		}
		if end, ok := svc.PodLeaseEnd("sb-new"); !ok || !end.Equal(t1.Add(lease)) {
			t.Fatalf("PodLeaseEnd = %v, %v; want the read's send time plus a lease", end, ok)
		}
		done()
		done() // a second call changes nothing
		reads = lc.readCount()
		if err := svc.confirmOwnership(ctx, t1.Add(5*time.Second)); err != nil {
			t.Fatal(err)
		}
		if lc.readCount() != reads || len(svc.startingRecreates()) != 0 {
			t.Fatalf("after the create ended: %d reads (want none), starting %v", lc.readCount()-reads, svc.startingRecreates())
		}
	})

	t.Run("each read covers a starting create once, beside its row", func(t *testing.T) {
		svc, st, lc := newLeaseService(t, newFreezeRuntime())
		seedLeaseRow(t, st, "sb-ha", true, models.SandboxStatusStarted)
		lc.up(selfPlacement("sb-ha"), selfPlacement("sb-new"))
		doneA, err := svc.requireOwnershipToStart(ctx, "sb-new", "", recreate)
		if err != nil {
			t.Fatal(err)
		}
		defer doneA()
		// Two creates of one ID (a retry while the first runs) are one entry.
		doneB, err := svc.requireOwnershipToStart(ctx, "sb-new", "", recreate)
		if err != nil {
			t.Fatal(err)
		}
		// And the ID whose row exists is not sent twice.
		doneC, err := svc.requireOwnershipToStart(ctx, "sb-ha", "", recreate)
		if err != nil {
			t.Fatal(err)
		}
		defer doneC()
		lc.mu.Lock()
		lc.batchSizes = nil
		lc.mu.Unlock()
		if _, err := svc.readOwnership(ctx, t0, "sb-new"); err != nil {
			t.Fatal(err)
		}
		lc.mu.Lock()
		sizes := append([]int(nil), lc.batchSizes...)
		lc.mu.Unlock()
		if len(sizes) != 1 || sizes[0] != 2 {
			t.Fatalf("read batches %v, want one of 2 (sb-ha, sb-new)", sizes)
		}
		doneB()
		if got := svc.startingRecreates(); len(got) != 2 {
			t.Fatalf("one of two creates of sb-new ended: starting = %v, want sb-new still there", got)
		}
	})

	t.Run("nothing is counted that needs no lease", func(t *testing.T) {
		svc, _, lc := newLeaseService(t, newFreezeRuntime())
		lc.up(selfPlacement("sb-new"))
		for name, f := range map[string]*models.Failover{"no failover": nil, "policy none": {Policy: models.FailoverPolicyNone}} {
			done, err := svc.requireOwnershipToStart(ctx, "sb-new", "", f)
			if err != nil || done == nil {
				t.Fatalf("%s: %v, done %v", name, err, done != nil)
			}
			done()
		}
		svc.cfg.EnableCluster = false
		done, err := svc.requireOwnershipToStart(ctx, "sb-new", "", recreate)
		if err != nil || done == nil {
			t.Fatalf("single node: %v, done %v", err, done != nil)
		}
		done()
		if got := svc.startingRecreates(); len(got) != 0 {
			t.Fatalf("starting = %v, want none", got)
		}
	})

	t.Run("a refused create is not counted", func(t *testing.T) {
		svc, _, lc := newLeaseService(t, newFreezeRuntime())
		lc.down()
		done, err := svc.requireOwnershipToStart(ctx, "sb-new", "", recreate)
		if !errors.Is(err, ErrOwnershipFenced) || done == nil {
			t.Fatalf("control plane down: %v, done %v; want ErrOwnershipFenced and a no-op done", err, done != nil)
		}
		done()
		if got := svc.startingRecreates(); len(got) != 0 {
			t.Fatalf("starting = %v, want none", got)
		}
	})
}

// everyIDCluster gives every sandbox it is asked about to this worker, as
// the leader does for a create's reservation.
type everyIDCluster struct{ *leaseCluster }

func (c everyIDCluster) AuthoritativePlacementsByIDs(ctx context.Context, ids []string) (map[string]cluster.Placement, error) {
	if _, err := c.leaseCluster.AuthoritativePlacementsByIDs(ctx, ids); err != nil {
		return nil, err
	}
	out := make(map[string]cluster.Placement, len(ids))
	for _, id := range ids {
		out[id] = cluster.Placement{SandboxID: id, OwnerNodeID: "worker-a", State: cluster.PlacementStateReserved}
	}
	return out, nil
}

// slowFirstPod is the pod driver's first fenced create as the service sees
// it (kubepod Create): the pod takes podStart to run (an image pull), and
// its first grant is then this worker's lease end (PodLeaseEnd), which must
// still be ahead (kubepod renew refuses one that ran out).
type slowFirstPod struct {
	*podRuntime
	svc      *Service
	podStart time.Duration
	granted  atomic.Bool
	reason   atomic.Value
}

func (p *slowFirstPod) Create(ctx context.Context, req models.CreateSandboxRequest, id, token string, binds []mounts.ContainerBind) (*models.SandboxRuntimeState, error) {
	if _, ok := p.svc.PodLeaseEnd(id); !ok {
		return nil, errors.New("kubepod: no pod is made before this worker has proved it owns the sandbox")
	}
	time.Sleep(p.podStart)
	end, ok := p.svc.PodLeaseEnd(id)
	if !ok || !time.Now().Before(end) {
		p.reason.Store(fmt.Sprintf("grant %v, %v at %v", end, ok, time.Now()))
		return nil, errors.New("kubepod: this worker's own lease has run out")
	}
	p.granted.Store(true)
	return p.podRuntime.Create(ctx, req, id, token, binds)
}

// The #1546 finding end to end: the first fenced create on a pod-mode
// worker with no other sandbox, whose pod takes three leases to start,
// still gets its first grant.
func TestPodModeFirstFencedCreateOutlivesASlowPodStart(t *testing.T) {
	ctx := context.Background()
	svc, _, lc := newLeaseService(t, newFreezeRuntime())
	svc.AttachCluster(everyIDCluster{lc})
	// A 750 ms lease: reads every 150 ms, each bounded by 150 ms, so a
	// loaded test runner does not fail them all.
	svc.cfg.ClusterDeadOwnerGrace = 1500 * time.Millisecond
	lease := cluster.OwnershipLease(svc.cfg)
	svc.cfg.ContainerEngine = models.ContainerEngineKubepod
	svc.admitter = nil
	pods := &slowFirstPod{podRuntime: &podRuntime{recordingRuntime: &recordingRuntime{}, transport: &recordingTransport{}}, svc: svc, podStart: 3 * lease}
	svc.SetKubepodRuntime(pods)
	svc.OnOwnershipRead(func() {})
	lctx, cancel := context.WithCancel(ctx)
	defer cancel()
	svc.StartOwnershipLease(lctx)

	_, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine:3.20",
		Failover: &models.Failover{Policy: models.FailoverPolicyRecreate}})
	if !pods.granted.Load() {
		t.Fatalf("the pod's first grant was refused after a start of %s (%v): %v", pods.podStart, pods.reason.Load(), err)
	}
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	if got := svc.startingRecreates(); len(got) != 0 {
		t.Fatalf("starting after the create = %v, want none", got)
	}
}

// Review of #1562, P3-1: a create in flight whose placement the leader moves
// while it runs is refused at its row, even on a read recent enough to need
// no new one: each read records what it answered for the create.
func TestStartingCreateRefusedWhenItsPlacementMoved(t *testing.T) {
	ctx := context.Background()
	recreate := &models.Failover{Policy: models.FailoverPolicyRecreate}
	t.Run("moved to another node", func(t *testing.T) {
		svc, _, lc := newLeaseService(t, newFreezeRuntime())
		lc.up(selfPlacement("sb-new"))
		done, err := svc.requireOwnershipToStart(ctx, "sb-new", "", recreate)
		if err != nil {
			t.Fatal(err)
		}
		defer done()
		// Still ours at the next read: the row may be written.
		if err := svc.confirmOwnership(ctx, time.Now()); err != nil {
			t.Fatal(err)
		}
		if err := svc.requireFreshOwnership(ctx, "sb-new", "inc-sb-new"); err != nil {
			t.Fatalf("still ours: %v", err)
		}
		// The leader hands it to worker-b; the next read sees it.
		moved := selfPlacement("sb-new")
		moved.OwnerNodeID = "worker-b"
		lc.up(moved)
		if err := svc.confirmOwnership(ctx, time.Now()); err != nil {
			t.Fatal(err)
		}
		reads := lc.readCount()
		err = svc.requireFreshOwnership(ctx, "sb-new", "inc-sb-new")
		if !errors.Is(err, ErrOwnershipFenced) || !strings.Contains(err.Error(), "worker-b") {
			t.Fatalf("moved while its create ran: %v; want ErrOwnershipFenced naming worker-b", err)
		}
		if lc.readCount() != reads {
			t.Fatal("the check sent a read; the recent one's answer is enough")
		}
	})
	t.Run("another lifetime of the same ID", func(t *testing.T) {
		svc, _, lc := newLeaseService(t, newFreezeRuntime())
		lc.up(selfPlacement("sb-new"))
		done, err := svc.requireOwnershipToStart(ctx, "sb-new", "", recreate)
		if err != nil {
			t.Fatal(err)
		}
		defer done()
		other := selfPlacement("sb-new")
		other.IncarnationID = "inc-later"
		lc.up(other)
		if err := svc.confirmOwnership(ctx, time.Now()); err != nil {
			t.Fatal(err)
		}
		if err := svc.requireFreshOwnership(ctx, "sb-new", "inc-sb-new"); !errors.Is(err, ErrOwnershipFenced) {
			t.Fatalf("another lifetime: %v; want ErrOwnershipFenced", err)
		}
	})
	t.Run("no answer for it is no refusal, and it is forgotten when the create ends", func(t *testing.T) {
		svc, _, lc := newLeaseService(t, newFreezeRuntime())
		lc.up(selfPlacement("sb-new"))
		done, err := svc.requireOwnershipToStart(ctx, "sb-new", "", recreate)
		if err != nil {
			t.Fatal(err)
		}
		lc.up() // the leader knows nothing of it (its placement comes with its row)
		if err := svc.confirmOwnership(ctx, time.Now()); err != nil {
			t.Fatal(err)
		}
		if err := svc.requireFreshOwnership(ctx, "sb-new", ""); err != nil {
			t.Fatalf("no answer for it: %v", err)
		}
		moved := selfPlacement("sb-new")
		moved.OwnerNodeID = "worker-b"
		lc.up(moved)
		if err := svc.confirmOwnership(ctx, time.Now()); err != nil {
			t.Fatal(err)
		}
		done()
		svc.ownership.mu.Lock()
		left := len(svc.ownership.startingSeen)
		svc.ownership.mu.Unlock()
		if left != 0 {
			t.Fatalf("%d answers kept after the create ended", left)
		}
	})
}

// hangingCluster takes an authoritative read and answers only when the
// caller gives up: a leader cut off mid-read.
type hangingCluster struct{ *leaseCluster }

func (c hangingCluster) AuthoritativePlacementsByIDs(ctx context.Context, ids []string) (map[string]cluster.Placement, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// Review of #1562, P3-2 and P3-3: a create's own leader read is bounded like
// the lease's reads (lease/5 in pod mode, lease/3 otherwise), so it never
// holds the lease's action lock past a read's timeout; and every failed read
// is counted.
func TestCreatesOwnReadIsBoundedAndCounted(t *testing.T) {
	recreate := &models.Failover{Policy: models.FailoverPolicyRecreate}
	for _, podMode := range []bool{false, true} {
		t.Run(map[bool]string{false: "default install: lease/3", true: "pod mode: lease/5"}[podMode], func(t *testing.T) {
			svc, _, lc := newLeaseService(t, newFreezeRuntime())
			svc.AttachCluster(hangingCluster{lc})
			svc.cfg.ClusterDeadOwnerGrace = 3 * time.Second // a 1.5 s lease
			want := 500 * time.Millisecond
			if podMode {
				svc.OnOwnershipRead(func() {})
				want = 300 * time.Millisecond
			}
			if got := svc.ownershipReadTimeout(); got != want {
				t.Fatalf("ownershipReadTimeout = %s, want %s", got, want)
			}
			failures := ownershipReadFailures.Value()
			start := time.Now()
			_, err := svc.requireOwnershipToStart(context.Background(), "sb-new", "", recreate)
			took := time.Since(start)
			if !errors.Is(err, ErrOwnershipFenced) {
				t.Fatalf("hanging leader: %v; want ErrOwnershipFenced", err)
			}
			if took > want+time.Second {
				t.Fatalf("the create's read took %s; want it bounded near %s", took, want)
			}
			if ownershipReadFailures.Value() != failures+1 {
				t.Fatalf("failed reads counted %d, want 1", ownershipReadFailures.Value()-failures)
			}
		})
	}
}
