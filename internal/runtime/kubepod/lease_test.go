package kubepod

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/podtrust"
	dockerpkg "github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// fencedReq is a failover.policy=recreate create: in cluster mode its pod
// gets the lease fence.
func fencedReq() models.CreateSandboxRequest {
	req := testReq
	req.Failover = &models.Failover{Policy: models.FailoverPolicyRecreate}
	return req
}

// workerLease is a worker's own ownership lease as the driver sees it
// (Config.LeaseEnd): an end that the test moves, or none.
type workerLease struct {
	mu   sync.Mutex
	end  time.Time
	ok   bool
	asks atomic.Int32
}

func (w *workerLease) set(end time.Time, ok bool) {
	w.mu.Lock()
	w.end, w.ok = end, ok
	w.mu.Unlock()
}

func (w *workerLease) get(string) (time.Time, bool) {
	w.asks.Add(1)
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.end, w.ok
}

// newLeaseHarness is the harness with the fence on: renewals of at most
// lease, granted up to the worker lease wl; the fake toolboxd is fenced.
func newLeaseHarness(t *testing.T, lease time.Duration, wl *workerLease) *harness {
	t.Helper()
	h := newHarnessWith(t, func(c *Config) {
		c.Lease = lease
		c.LeaseEnd = wl.get
	})
	h.tb.mu.Lock()
	h.tb.leaseCap = lease
	h.tb.mu.Unlock()
	return h
}

func envValue(p *Pod, name string) (string, bool) {
	for _, c := range p.Spec.Containers {
		for _, e := range c.Env {
			if c.Name == sandboxContainer && e.Name == name {
				return e.Value, true
			}
		}
	}
	return "", false
}

// The pod of a fenced create gets its lease before the adopt: who it is,
// then a reading of its clock, then the grant, then the token and env. The
// grant, mapped back onto the real clock, never runs past the worker's own
// lease, whatever the pod's clock says.
func TestFencedCreateGrantsBeforeTheAdopt(t *testing.T) {
	for _, offset := range []time.Duration{7 * time.Hour, -3 * time.Second, 0} {
		t.Run("pod clock offset "+offset.String(), func(t *testing.T) {
			wl := &workerLease{}
			end := time.Now().Add(10 * time.Second)
			wl.set(end, true)
			h := newLeaseHarness(t, 15*time.Second, wl)
			h.tb.clockOffset = offset
			if _, err := h.d.Create(context.Background(), fencedReq(), testID, secretToken, nil); err != nil {
				t.Fatalf("Create: %v", err)
			}
			calls, frames, _ := h.tb.snapshot()
			want := []string{podtrust.IdentityPath, podtrust.LeasePath, podtrust.LeasePath, podtrust.AdoptPath}
			if strings.Join(calls, " ") != strings.Join(want, " ") || len(frames) != 1 {
				t.Fatalf("calls = %v: want the proof, a reading, the grant, then the adopt", calls)
			}
			g := h.tb.grants()
			if g[0] != (podtrust.LeaseGrant{}) || g[1].Boot != "boot-1" {
				t.Fatalf("grants = %+v: a reading first, then a grant for that toolboxd", g)
			}
			ends := h.tb.leaseEndsAt()
			if ends.After(end) {
				t.Fatalf("the pod's lease ends %s after the worker's own", ends.Sub(end))
			}
			if end.Sub(ends) > time.Second {
				t.Fatalf("the pod's lease ends %s before the worker's own: too little given", end.Sub(ends))
			}
			p := h.f.get(testNS, testPod)
			if v, ok := envValue(p, podtrust.LeaseEnv); !ok || v != "15000" || p.Metadata.Annotations[AnnotationFailover] != models.FailoverPolicyRecreate {
				t.Fatalf("pod: lease env %q (%v), failover annotation %q", v, ok, p.Metadata.Annotations[AnnotationFailover])
			}
		})
	}
}

// Nothing to grant (the worker cannot prove it owns the sandbox): no adopt
// is sent, the create fails, and nothing is left.
func TestFencedCreateWithNoLeaseToGive(t *testing.T) {
	cases := []struct {
		name string
		end  func() (time.Time, bool)
	}{
		{"no read proved yet", func() (time.Time, bool) { return time.Time{}, false }},
		{"the worker's own lease already ran out", func() (time.Time, bool) { return time.Now().Add(-time.Second), true }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wl := &workerLease{}
			wl.set(tc.end())
			h := newLeaseHarness(t, 15*time.Second, wl)
			_, err := h.d.Create(context.Background(), fencedReq(), testID, secretToken, nil)
			if !errors.Is(err, ErrNoLease) {
				t.Fatalf("Create = %v, want ErrNoLease", err)
			}
			if _, frames, _ := h.tb.snapshot(); len(frames) != 0 {
				t.Fatal("a pod with no lease got the adopt")
			}
			if h.f.get(testNS, testPod) != nil || hasSpec(h.d, testID) {
				t.Fatal("the failed create left its pod or spec")
			}
		})
	}
}

// With the fence off (single-node mode), or for a sandbox the cluster never
// recreates elsewhere, a pod has no lease and nothing renews it: the pod is
// the same as before the fence existed.
func TestUnfencedPodsHaveNoLease(t *testing.T) {
	plain := testReq
	cases := []struct {
		name  string
		lease time.Duration
		req   models.CreateSandboxRequest
	}{
		{"single node, recreate policy", 0, fencedReq()},
		{"cluster mode, no recreate policy", 15 * time.Second, plain},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wl := &workerLease{}
			wl.set(time.Now().Add(time.Minute), true)
			h := newHarnessWith(t, func(c *Config) {
				c.Lease = tc.lease
				if tc.lease > 0 {
					c.LeaseEnd = wl.get
				}
			})
			if _, err := h.d.Create(context.Background(), tc.req, testID, secretToken, nil); err != nil {
				t.Fatal(err)
			}
			if calls, _, _ := h.tb.snapshot(); countOf(calls, podtrust.LeasePath) != 0 {
				t.Fatalf("calls = %v: an unfenced pod was leased", calls)
			}
			if _, ok := envValue(h.f.get(testNS, testPod), podtrust.LeaseEnv); ok {
				t.Fatal("an unfenced pod has the lease setting")
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			h.d.renewAll(ctx, time.Second)()
			if wl.asks.Load() != 0 {
				t.Fatal("the worker's lease was asked for an unfenced pod")
			}
		})
	}
	t.Run("the fence off: RunLease returns at once", func(t *testing.T) {
		h := newHarness(t)
		done := make(chan struct{})
		go func() { h.d.RunLease(context.Background()); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("RunLease runs with the fence off")
		}
	})
}

// A grant that reaches the pod late, or twice, never runs past the end the
// worker meant: the end is named on the pod's own clock.
func TestLateAndRepeatedGrantsNeverExtend(t *testing.T) {
	wl := &workerLease{}
	end := time.Now().Add(5 * time.Second)
	wl.set(end, true)
	h := newLeaseHarness(t, 15*time.Second, wl)
	if _, err := h.d.Create(context.Background(), fencedReq(), testID, secretToken, nil); err != nil {
		t.Fatal(err)
	}
	first := h.tb.leaseEndsAt()
	// The same grant again, held back a while on the way (a slow network,
	// a retransmit): the pod's end does not move.
	g := h.tb.grants()[1]
	h.tb.mu.Lock()
	h.tb.leaseHold = make(chan struct{})
	hold := h.tb.leaseHold
	h.tb.mu.Unlock()
	l, err := h.d.link(context.Background(), testPod, h.currentUID(), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := h.d.leaseCall(context.Background(), l, g)
		done <- err
	}()
	time.Sleep(300 * time.Millisecond)
	close(hold)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if again := h.tb.leaseEndsAt(); !again.Equal(first) || again.After(end) {
		t.Fatalf("a late repeat moved the pod's end from %s to %s (worker's end %s)", first, again, end)
	}
}

func TestRenewRefusals(t *testing.T) {
	cases := []struct {
		name    string
		prepare func(h *harness, wl *workerLease)
		want    error
		text    string
	}{
		{"the pod's lease ran out", func(h *harness, _ *workerLease) { h.tb.leaseStatus = 410 }, ErrPodLeaseEnded, ""},
		{"the pod refuses", func(h *harness, _ *workerLease) { h.tb.leaseStatus = 500 }, nil, "answered 500"},
		{"the answer is not a lease state", func(h *harness, _ *workerLease) {
			h.tb.leaseEdit = func(st *podtrust.LeaseState) { st.Boot = "" }
		}, nil, "not a lease state"},
		{"another toolboxd answered the grant", func(h *harness, _ *workerLease) {
			h.tb.leaseEdit = func(st *podtrust.LeaseState) { st.Boot = "boot-2" }
		}, nil, "toolboxd changed"},
		{"the grant is not taken", func(h *harness, _ *workerLease) {
			h.tb.leaseEdit = func(st *podtrust.LeaseState) { st.UntilMs = st.NowMs }
		}, ErrNoLease, "too late"},
		{"nothing to grant", func(_ *harness, wl *workerLease) { wl.set(time.Time{}, false) }, ErrNoLease, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wl := &workerLease{}
			wl.set(time.Now().Add(10*time.Second), true)
			h := newLeaseHarness(t, 15*time.Second, wl)
			if _, err := h.d.Create(context.Background(), fencedReq(), testID, secretToken, nil); err != nil {
				t.Fatal(err)
			}
			l, err := h.d.link(context.Background(), testPod, h.currentUID(), "127.0.0.1")
			if err != nil {
				t.Fatal(err)
			}
			h.tb.mu.Lock()
			tc.prepare(h, wl)
			h.tb.mu.Unlock()
			err = h.d.renew(context.Background(), l, testID)
			if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("renew = %v, want %v with %q", err, tc.want, tc.text)
			}
		})
	}
	t.Run("the first reading fails", func(t *testing.T) {
		wl := &workerLease{}
		wl.set(time.Now().Add(10*time.Second), true)
		h := newLeaseHarness(t, 15*time.Second, wl)
		h.tb.leaseStatus = 503
		if _, err := h.d.Create(context.Background(), fencedReq(), testID, secretToken, nil); err == nil || !strings.Contains(err.Error(), "503") {
			t.Fatalf("Create = %v", err)
		}
	})
}

// RunLease keeps a fenced pod's lease ahead of its clock while the worker
// holds its own lease; when the worker cannot prove ownership any more,
// renewals stop giving time and the pod's lease runs out by itself.
func TestRunLeaseRenewsThenLetsItRunOut(t *testing.T) {
	const lease = 300 * time.Millisecond
	wl := &workerLease{}
	h := newLeaseHarness(t, lease, wl)
	healthy := atomic.Bool{}
	healthy.Store(true)
	h.d.cfg.LeaseEnd = func(id string) (time.Time, bool) {
		if !healthy.Load() {
			return time.Time{}, false
		}
		// A worker whose reads succeed: its lease ends one lease from now.
		return time.Now().Add(lease), true
	}
	if _, err := h.d.Create(context.Background(), fencedReq(), testID, secretToken, nil); err != nil {
		t.Fatal(err)
	}
	// Pods the loop must leave alone, all at the fake toolboxd's address:
	// any call to one of them would show as another identity proof.
	other := podOf("worker-7", "sb-1111111111111111")
	other.Spec.Containers = []Container{{Name: sandboxContainer, Env: []EnvVar{{Name: podtrust.LeaseEnv, Value: "300"}}}}
	other.Status.PodIP = "127.0.0.1"
	unfenced := podOf("worker-0", "sb-2222222222222222")
	unfenced.Status.PodIP = "127.0.0.1"
	pending := withPhase(podOf("worker-0", "sb-3333333333333333"), PhasePending)
	pending.Spec.Containers = other.Spec.Containers
	stopping := podOf("worker-0", "sb-4444444444444444")
	stopping.Spec.Containers = other.Spec.Containers
	now := time.Now()
	stopping.Metadata.DeletionTimestamp = &now
	h.f.setKubelet(nil)
	for _, p := range []*Pod{other, unfenced, pending, stopping} {
		h.f.put(p)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.d.RunLease(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	// Several leases long: still running, because renewals keep up.
	deadline := time.Now().Add(4 * lease)
	for time.Now().Before(deadline) {
		if until := h.tb.leaseEndsAt(); time.Until(until) <= 0 {
			t.Fatalf("the lease ran out %s ago while the worker renewed it", -time.Until(until))
		}
		time.Sleep(lease / 10)
	}
	if n := len(h.tb.grants()); n < 6 {
		t.Fatalf("grants = %d over four leases, want a renewal every third of one", n)
	}
	if calls, _, _ := h.tb.snapshot(); countOf(calls, podtrust.IdentityPath) != 1 {
		t.Fatalf("identity proofs = %d: only the fenced, running pod of this worker is renewed, on its pinned link", countOf(calls, podtrust.IdentityPath))
	}
	// The worker loses its own lease: the pod's runs out on its own, no
	// later than the last grant plus a lease.
	healthy.Store(false)
	lost := time.Now()
	for time.Until(h.tb.leaseEndsAt()) > 0 {
		if time.Since(lost) > lease+lease/2 {
			t.Fatalf("the pod's lease still runs %s after the worker lost its own", time.Since(lost))
		}
		time.Sleep(lease / 20)
	}
	before := len(h.tb.grants())
	time.Sleep(lease)
	if after := len(h.tb.grants()); after != before {
		t.Fatalf("renewals sent with nothing to grant: %d", after-before)
	}
}

// A worker that restarted holds no link: its first renewal proves the pod
// again before it grants anything.
func TestRenewAfterAWorkerRestartProvesThePodAgain(t *testing.T) {
	wl := &workerLease{}
	wl.set(time.Now().Add(10*time.Second), true)
	h := newLeaseHarness(t, 15*time.Second, wl)
	if _, err := h.d.Create(context.Background(), fencedReq(), testID, secretToken, nil); err != nil {
		t.Fatal(err)
	}
	h.d.forgetLink(testPod) // as after a restart
	h.d.renewAll(context.Background(), 5*time.Second)()
	calls, _, _ := h.tb.snapshot()
	if countOf(calls, podtrust.IdentityPath) != 2 || calls[len(calls)-1] != podtrust.LeasePath {
		t.Fatalf("calls = %v: want the pod proved again, then leased", calls)
	}
}

// One pod whose renewal hangs holds up no other pass: a pass that comes
// while it runs starts no second renewal of that pod, but marks it to run
// once more when it ends (the pass may carry a newer read). A pod that is
// gone is forgotten.
func TestRenewAllFoldsAPassIntoARenewalInFlight(t *testing.T) {
	wl := &workerLease{}
	wl.set(time.Now().Add(10*time.Second), true)
	h := newLeaseHarness(t, 15*time.Second, wl)
	if _, err := h.d.Create(context.Background(), fencedReq(), testID, secretToken, nil); err != nil {
		t.Fatal(err)
	}
	h.tb.mu.Lock()
	h.tb.leaseHold = make(chan struct{})
	hold := h.tb.leaseHold
	h.tb.mu.Unlock()
	leaseCalls := func() int { calls, _, _ := h.tb.snapshot(); return countOf(calls, podtrust.LeasePath) }
	sent := leaseCalls()
	before := wl.asks.Load()
	wait := h.d.renewAll(context.Background(), 5*time.Second)
	// Wait until the renewal is held at the pod.
	deadline := time.Now().Add(5 * time.Second)
	for leaseCalls() == sent {
		if time.Now().After(deadline) {
			t.Fatal("no renewal reached the pod")
		}
		time.Sleep(time.Millisecond)
	}
	h.d.renewAll(context.Background(), 5*time.Second)()
	time.Sleep(50 * time.Millisecond)
	if got := leaseCalls() - sent; got != 1 {
		t.Fatalf("renewals at the pod while one was held = %d, want 1 (no second one in parallel)", got)
	}
	close(hold)
	wait()
	if got, asks := leaseCalls()-sent, wl.asks.Load()-before; got != 2 || asks != 2 {
		t.Fatalf("after the held renewal: %d renewals, %d asks; want the folded pass run once more (2, 2)", got, asks)
	}
	h.f.forceRemove(testNS, testPod)
	h.d.renewAll(context.Background(), 5*time.Second)()
	h.d.renewMu.Lock()
	_, kept := h.d.renewals[testPod]
	h.d.renewMu.Unlock()
	if kept {
		t.Fatal("a gone pod's renewal state is kept")
	}
}

// Review of #1530, blocker 2: with the API server down, the pods of the
// last list are still renewed over their pinned links (no list is needed
// for that, and the worker's own lease end bounds each grant). With no
// list ever made, nothing is.
func TestRenewWhileTheAPIServerIsDown(t *testing.T) {
	listURL := "GET /api/v1/namespaces/" + testNS + "/pods"
	t.Run("the last list's pods are renewed", func(t *testing.T) {
		wl := &workerLease{}
		wl.set(time.Now().Add(10*time.Second), true)
		h := newLeaseHarness(t, 15*time.Second, wl)
		if _, err := h.d.Create(context.Background(), fencedReq(), testID, secretToken, nil); err != nil {
			t.Fatal(err)
		}
		h.d.renewAll(context.Background(), time.Second)()
		h.f.setFail(listURL, 503, false)
		before, asks := leaseRenewFailures.Value(), wl.asks.Load()
		h.d.renewAll(context.Background(), time.Second)()
		h.d.renewAll(context.Background(), time.Second)()
		if leaseRenewFailures.Value() != before+2 || wl.asks.Load() != asks+2 {
			t.Fatalf("failures %d, asks %d: want each failed list counted and the pod renewed anyway",
				leaseRenewFailures.Value()-before, wl.asks.Load()-asks)
		}
		h.d.renewMu.Lock()
		failing := h.d.listFailing
		h.d.renewMu.Unlock()
		if !failing {
			t.Fatal("the failed list is not remembered (it is logged once a run)")
		}
		h.f.setFail(listURL, 0, false)
		h.d.renewAll(context.Background(), time.Second)()
		h.d.renewMu.Lock()
		failing = h.d.listFailing
		h.d.renewMu.Unlock()
		if failing {
			t.Fatal("still failing after the list came back")
		}
	})
	t.Run("no list ever made: nothing to renew", func(t *testing.T) {
		wl := &workerLease{}
		wl.set(time.Now().Add(10*time.Second), true)
		h := newLeaseHarness(t, 15*time.Second, wl)
		h.f.setFail(listURL, 500, false)
		h.d.renewAll(context.Background(), time.Second)()
		if wl.asks.Load() != 0 {
			t.Fatal("granted something with no pod known")
		}
	})
	t.Run("a healthy pod outlives an API server outage", func(t *testing.T) {
		const lease = 300 * time.Millisecond
		wl := &workerLease{}
		h := newLeaseHarness(t, lease, wl)
		h.d.cfg.LeaseEnd = func(string) (time.Time, bool) { return time.Now().Add(lease), true }
		if _, err := h.d.Create(context.Background(), fencedReq(), testID, secretToken, nil); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { h.d.RunLease(ctx); close(done) }()
		t.Cleanup(func() { cancel(); <-done })
		time.Sleep(2 * lease)
		h.f.setFail(listURL, 503, false)
		down := time.Now()
		for time.Since(down) < 4*lease {
			if time.Until(h.tb.leaseEndsAt()) <= 0 {
				t.Fatalf("the pod's lease ran out %s into an API server outage, its worker owning it all along", time.Since(down).Round(time.Millisecond))
			}
			time.Sleep(lease / 20)
		}
	})
}

// The worker that takes a sandbox over makes its pod only once the earlier
// one is gone (plan D17), and never removes by force a pod that may still
// run: only a fenced one, long after its lease surely ran out.
func TestTakeoverRetiresTheEarlierPod(t *testing.T) {
	const lease = 15 * time.Second
	fencedOld := func(stopping bool) *Pod {
		p := podOf("worker-7", testID)
		p.Spec.Containers = []Container{{Name: sandboxContainer, Env: []EnvVar{{Name: podtrust.LeaseEnv, Value: "15000"}}}}
		if stopping {
			now := time.Now()
			p.Metadata.DeletionTimestamp = &now
		}
		return p
	}
	unfencedStopping := podOf("worker-7", testID)
	now := time.Now()
	unfencedStopping.Metadata.DeletionTimestamp = &now
	notASandbox := podOf("worker-7", testID)
	notASandbox.Metadata.Labels = map[string]string{LabelWorker: "worker-7"}

	cases := []struct {
		name     string
		old      *Pod
		req      models.CreateSandboxRequest
		seenAgo  time.Duration // the first meeting, back-dated
		text     string
		deletes  []int64 // graces of the deletes sent
		wantGone bool
	}{
		{"running: Kubernetes is asked to stop it", fencedOld(false), fencedReq(), 0, "asked to stop", []int64{10}, false},
		{"stopping, fenced, lease not surely over", fencedOld(true), fencedReq(), lease, "removed by force once", nil, false},
		{"stopping, fenced, twice its lease since first met", fencedOld(true), fencedReq(), 2 * lease, "removed by force", []int64{0}, true},
		{"stopping, no fence: only its node can confirm it", unfencedStopping, fencedReq(), time.Hour, "no lease", nil, false},
		{"not a takeover (no recreate policy): left alone", fencedOld(false), testReq, 0, "belongs to worker", nil, false},
		{"not a sandbox pod: left alone", notASandbox, fencedReq(), 0, "belongs to worker", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAPI(t)
			f.setGoneAfter(-1) // a stopping pod stays until its node answers, or a force delete
			wl := &workerLease{}
			wl.set(time.Now().Add(lease), true)
			d := newTestDriver(t, f, func(c *Config) { c.Lease = lease; c.LeaseEnd = wl.get })
			f.put(tc.old)
			if tc.seenAgo > 0 {
				d.takeovers[testPod] = takeover{uid: f.get(testNS, testPod).Metadata.UID, seen: time.Now().Add(-tc.seenAgo), touched: time.Now()}
			}
			_, err := d.Create(context.Background(), tc.req, testID, "tok", nil)
			if !errors.Is(err, ErrOldPodPresent) || !errors.Is(err, models.ErrEarlierCopyPresent) || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("Create = %v, want ErrOldPodPresent (an earlier copy) with %q", err, tc.text)
			}
			var graces []int64
			for _, dc := range f.deleteCalls() {
				if dc.uid != tc.old.Metadata.UID {
					t.Fatalf("a delete without the old pod's UID as its precondition: %+v", dc)
				}
				graces = append(graces, dc.grace)
			}
			if fmt.Sprint(graces) != fmt.Sprint(tc.deletes) {
				t.Fatalf("deletes with graces %v, want %v", graces, tc.deletes)
			}
			if gone := f.get(testNS, testPod) == nil; gone != tc.wantGone {
				t.Fatalf("old pod gone = %v, want %v", gone, tc.wantGone)
			}
			if hasSpec(d, testID) {
				t.Fatal("a create that made no pod kept a spec")
			}
		})
	}

	t.Run("the wait is counted per pod: a new UID starts it over", func(t *testing.T) {
		f := newFakeAPI(t)
		f.setGoneAfter(-1)
		wl := &workerLease{}
		wl.set(time.Now().Add(lease), true)
		d := newTestDriver(t, f, func(c *Config) { c.Lease = lease; c.LeaseEnd = wl.get })
		d.takeovers[testPod] = takeover{uid: "uid-of-an-older-pod", seen: time.Now().Add(-time.Hour), touched: time.Now()}
		f.put(fencedOld(true))
		if _, err := d.Create(context.Background(), fencedReq(), testID, "tok", nil); !errors.Is(err, ErrOldPodPresent) {
			t.Fatal(err)
		}
		if len(f.deleteCalls()) != 0 {
			t.Fatal("a pod met for the first time was removed by force")
		}
	})
	t.Run("then the create goes through, and the meeting is forgotten", func(t *testing.T) {
		f := newFakeAPI(t)
		f.setGoneAfter(-1)
		f.setKubelet(runningKubelet)
		wl := &workerLease{}
		wl.set(time.Now().Add(lease), true)
		d := newTestDriver(t, f, func(c *Config) { c.Lease = lease; c.LeaseEnd = wl.get })
		f.put(fencedOld(true))
		d.takeovers[testPod] = takeover{uid: f.get(testNS, testPod).Metadata.UID, seen: time.Now().Add(-time.Hour), touched: time.Now()}
		if _, err := d.Create(context.Background(), fencedReq(), testID, "tok", nil); !errors.Is(err, ErrOldPodPresent) {
			t.Fatalf("the force delete's try = %v", err)
		}
		st, err := d.Create(context.Background(), fencedReq(), testID, "tok", nil)
		if err != nil || st.ContainerIP == "" {
			t.Fatalf("the next try = %+v, %v", st, err)
		}
		if _, ok := d.takeovers[testPod]; ok {
			t.Fatal("the takeover is still remembered")
		}
		if p := f.get(testNS, testPod); p.Metadata.Labels[LabelWorker] != "worker-0" {
			t.Fatalf("pod now belongs to %q", p.Metadata.Labels[LabelWorker])
		}
	})
	t.Run("a delete the API server refuses is an error, not a wait", func(t *testing.T) {
		for _, stopping := range []bool{false, true} {
			f := newFakeAPI(t)
			f.setGoneAfter(-1)
			wl := &workerLease{}
			wl.set(time.Now().Add(lease), true)
			d := newTestDriver(t, f, func(c *Config) { c.Lease = lease; c.LeaseEnd = wl.get })
			f.put(fencedOld(stopping))
			d.takeovers[testPod] = takeover{uid: f.get(testNS, testPod).Metadata.UID, seen: time.Now().Add(-time.Hour), touched: time.Now()}
			f.setFail("DELETE ", 500, false)
			if _, err := d.Create(context.Background(), fencedReq(), testID, "tok", nil); err == nil || errors.Is(err, ErrOldPodPresent) {
				t.Fatalf("stopping=%v: Create = %v, want a plain error", stopping, err)
			}
		}
	})
}

// A fenced sandbox started again gets its fence again from the kept spec,
// and its new pod is leased before its adopt.
func TestFencedStartLeasesTheNewPod(t *testing.T) {
	wl := &workerLease{}
	wl.set(time.Now().Add(10*time.Second), true)
	h := newLeaseHarness(t, 15*time.Second, wl)
	if _, err := h.d.Create(context.Background(), fencedReq(), testID, secretToken, nil); err != nil {
		t.Fatal(err)
	}
	if err := h.d.Stop(context.Background(), testPod); err != nil {
		t.Fatal(err)
	}
	h.tb.mu.Lock()
	h.tb.leaseUntil = 0 // the new pod's toolboxd starts with no lease
	h.tb.mu.Unlock()
	if _, err := h.d.StartWithIdentityEnv(context.Background(), testPod, testID, secretToken, nil); err != nil {
		t.Fatal(err)
	}
	if v, ok := envValue(h.f.get(testNS, testPod), podtrust.LeaseEnv); !ok || v != "15000" {
		t.Fatal("the started pod lost its fence")
	}
	if calls, _, _ := h.tb.snapshot(); calls[len(calls)-1] != podtrust.AdoptPath || calls[len(calls)-2] != podtrust.LeasePath {
		t.Fatalf("calls = %v: want the lease, then the adopt", calls)
	}
	// No lease to give: the start fails and the pod is stopped again.
	wl.set(time.Time{}, false)
	if err := h.d.Stop(context.Background(), testPod); err != nil {
		t.Fatal(err)
	}
	if _, err := h.d.StartWithIdentityEnv(context.Background(), testPod, testID, secretToken, nil); !errors.Is(err, ErrNoLease) {
		t.Fatalf("start with no lease = %v", err)
	}
	if h.f.get(testNS, testPod) != nil {
		t.Fatal("an unleased pod was left running")
	}
}

func TestLeaseConfig(t *testing.T) {
	end := func(string) (time.Time, bool) { return time.Time{}, false }
	cases := []struct {
		name string
		edit func(*Config)
		want string
	}{
		{"negative", func(c *Config) { c.Lease = -time.Second; c.LeaseEnd = end }, "out of range"},
		{"under a millisecond", func(c *Config) { c.Lease = time.Microsecond; c.LeaseEnd = end }, "out of range"},
		{"over the bound toolboxd takes", func(c *Config) { c.Lease = podtrust.MaxLease + time.Second; c.LeaseEnd = end }, "out of range"},
		{"no worker lease to grant from", func(c *Config) { c.Lease = time.Second }, "LeaseEnd"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig(t)
			tc.edit(&cfg)
			if _, err := New(cfg, newFakeAPI(t).client(), nil); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("New = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestLeaseOfAndTheFailoverAnnotation(t *testing.T) {
	withEnv := func(v string) *Pod {
		return &Pod{Spec: PodSpec{Containers: []Container{
			{Name: initContainer, Env: []EnvVar{{Name: podtrust.LeaseEnv, Value: "9"}}},
			{Name: sandboxContainer, Env: []EnvVar{{Name: "A", Value: "b"}, {Name: podtrust.LeaseEnv, Value: v}}},
		}}}
	}
	for v, want := range map[string]time.Duration{"15000": 15 * time.Second, "0": 0, "-1": 0, "x": 0} {
		if got := leaseOf(withEnv(v)); got != want {
			t.Errorf("leaseOf(%q) = %s, want %s", v, got, want)
		}
	}
	if leaseOf(&Pod{}) != 0 {
		t.Error("a pod with no containers has a lease")
	}

	d := newTestDriver(t, newFakeAPI(t), func(c *Config) {
		c.Lease = 15 * time.Second
		c.LeaseEnd = func(string) (time.Time, bool) { return time.Time{}, false }
	})
	p, err := d.renderPod(fencedReq(), testID)
	if err != nil {
		t.Fatal(err)
	}
	req, _, err := sandboxRequestOf(p)
	if err != nil || !req.ShouldRecreateOnFailover() {
		t.Fatalf("the failover policy does not round-trip: %+v, %v", req.Failover, err)
	}
	p.Metadata.Annotations[AnnotationFailover] = "sometimes"
	if _, _, err := sandboxRequestOf(p); err == nil || !strings.Contains(err.Error(), "failover") {
		t.Fatalf("an unknown failover annotation = %v", err)
	}
}

// A takeover that meets this worker's own live pod is a duplicate create,
// as before: the fence changes nothing there.
func TestTakeoverLeavesThisWorkersOwnPod(t *testing.T) {
	f := newFakeAPI(t)
	d := newTestDriver(t, f, func(c *Config) {
		c.Lease = 15 * time.Second
		c.LeaseEnd = func(string) (time.Time, bool) { return time.Now().Add(time.Minute), true }
	})
	f.put(podOf("worker-0", testID))
	if _, err := d.Create(context.Background(), fencedReq(), testID, "tok", nil); !errors.Is(err, dockerpkg.ErrSandboxContainerExists) {
		t.Fatalf("Create = %v", err)
	}
	if len(f.deleteCalls()) != 0 {
		t.Fatal("this worker's own pod was deleted")
	}
}

// Review of #1530: this worker's own fenced pod stuck stopping (its node
// cannot be reached) made a recreate wait for good. It is not renewed while
// stopping, so it is removed by force once twice its lease has passed since
// the recreate first met it. An unfenced one still waits for its node.
func TestTakeoverOfThisWorkersOwnStoppingPod(t *testing.T) {
	const lease = 15 * time.Second
	stopping := func(fenced bool) *Pod {
		p := podOf("worker-0", testID)
		if fenced {
			p.Spec.Containers = []Container{{Name: sandboxContainer, Env: []EnvVar{{Name: podtrust.LeaseEnv, Value: "15000"}}}}
		}
		now := time.Now()
		p.Metadata.DeletionTimestamp = &now
		return p
	}
	cases := []struct {
		name    string
		old     *Pod
		seenAgo time.Duration
		text    string
		graces  []int64
	}{
		{"fenced, first met now: waits", stopping(true), 0, "removed by force once", nil},
		{"fenced, twice its lease since first met: removed by force", stopping(true), 2 * lease, "removed by force", []int64{0}},
		{"not fenced: waits for its node", stopping(false), time.Hour, "still stopping", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAPI(t)
			f.setGoneAfter(-1)
			d := newTestDriver(t, f, func(c *Config) {
				c.Lease = lease
				c.LeaseEnd = func(string) (time.Time, bool) { return time.Now().Add(lease), true }
			})
			f.put(tc.old)
			if tc.seenAgo > 0 {
				d.takeovers[testPod] = takeover{uid: f.get(testNS, testPod).Metadata.UID, seen: time.Now().Add(-tc.seenAgo), touched: time.Now()}
			}
			_, err := d.Create(context.Background(), fencedReq(), testID, "tok", nil)
			if !errors.Is(err, models.ErrEarlierCopyPresent) || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("Create = %v, want a wait with %q", err, tc.text)
			}
			var graces []int64
			for _, dc := range f.deleteCalls() {
				graces = append(graces, dc.grace)
			}
			if fmt.Sprint(graces) != fmt.Sprint(tc.graces) {
				t.Fatalf("deletes with graces %v, want %v", graces, tc.graces)
			}
		})
	}
}

// A takeover nobody tries again (the recreate moved elsewhere, or was
// dropped) is forgotten after takeoverForget, and at once when the sandbox
// is destroyed here.
func TestAbandonedTakeoversAreForgotten(t *testing.T) {
	wl := &workerLease{}
	wl.set(time.Now().Add(time.Minute), true)
	h := newLeaseHarness(t, 15*time.Second, wl)
	h.d.renewMu.Lock()
	h.d.takeovers["sb-old"] = takeover{uid: "u1", seen: time.Now().Add(-time.Hour), touched: time.Now().Add(-takeoverForget - time.Second)}
	h.d.takeovers["sb-recent"] = takeover{uid: "u2", seen: time.Now().Add(-time.Hour), touched: time.Now()}
	h.d.takeovers[testPod] = takeover{uid: "u3", seen: time.Now(), touched: time.Now()}
	h.d.renewMu.Unlock()
	h.d.renewAll(context.Background(), time.Second)()
	h.d.renewMu.Lock()
	_, old := h.d.takeovers["sb-old"]
	_, recent := h.d.takeovers["sb-recent"]
	h.d.renewMu.Unlock()
	if old || !recent {
		t.Fatalf("after a pass: abandoned kept %v, recent kept %v; want only the recent one", old, recent)
	}
	if err := h.d.Destroy(context.Background(), &models.Sandbox{ID: testID}); err != nil {
		t.Fatal(err)
	}
	h.d.renewMu.Lock()
	_, kept := h.d.takeovers[testPod]
	h.d.renewMu.Unlock()
	if kept {
		t.Fatal("a destroyed sandbox's takeover is kept")
	}
}
