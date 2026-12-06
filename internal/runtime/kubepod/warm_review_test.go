package kubepod

import (
	"context"
	"crypto/tls"
	"errors"
	"expvar"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/podtrust"
	"github.com/aerol-ai/microvm/internal/podtrust/podtrusttest"
	"github.com/aerol-ai/microvm/internal/pool/kubepodpool"
	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	dockerpkg "github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A parked pod Kubernetes removes on its own (evicted, deleted, its node
// lost), or that ends, is no longer listed for the gateway's full Sync:
// the address goes back to the cluster, and a shut entry that outlived its
// pod would shut the next pod given it (review of #1557).
func TestRemovedOrEndedParkedPodIsNoLongerListed(t *testing.T) {
	for name, kill := range map[string]func(f *fakeAPI, pod string){
		"removed": func(f *fakeAPI, pod string) { f.forceRemove(testNS, pod) },
		"ended": func(f *fakeAPI, pod string) {
			f.change(testNS, pod, func(p *Pod) {
				p.Status = &PodStatus{Phase: PhaseFailed, PodIP: p.Status.PodIP, ContainerStatuses: []ContainerStatus{{
					Name: sandboxContainer, State: ContainerState{Terminated: &StateTerminated{ExitCode: 1}},
				}}}
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeAPI(t)
			f.setKubelet(uniqueIPKubelet())
			d, pool, _ := warmDriver(t, f, nil)
			f.runKubelet(time.Millisecond)
			startWatch(t, d)
			slot := park(t, d, pool, defaultKey(d))
			other := park(t, d, pool, defaultKey(d))
			waitFor(t, func() bool { p, found, _ := d.cache.lookup(slot.ContainerID); return found && p.Status != nil })
			f.setKubelet(nil)
			kill(f, slot.ContainerID)
			waitFor(t, func() bool {
				for _, a := range d.ParkedAddresses() {
					if a.ID == slot.ContainerID {
						return false
					}
				}
				return true
			})
			if got := d.ParkedAddresses(); len(got) != 1 || got[0].ID != other.ContainerID {
				t.Fatalf("ParkedAddresses = %+v; the other parked pod must stay", got)
			}
			// The pool's later teardown of the dead slot still converges.
			if err := d.WarmSpawner().DestroyParked(context.Background(), slot); err != nil {
				t.Fatalf("DestroyParked of a gone pod = %v", err)
			}
		})
	}
	// An earlier pod of the same name (another UID) going leaves the
	// parked one alone.
	d := newTestDriver(t, newFakeAPI(t), nil)
	d.parked[parkNamePrefix+"1"] = &parkedPod{uid: "now", ip: "10.0.0.1"}
	d.parkedGone(parkNamePrefix+"1", "earlier")
	d.parkedGone("sb-other", "now")
	if len(d.ParkedAddresses()) != 1 {
		t.Fatal("another pod's end dropped a parked pod")
	}
}

// A failover.policy=recreate create on a single node (no fence) never asks
// the pool: its pod carries the failover annotation no parked pod has, and
// taking one would only throw it away.
func TestUnfencedRecreateCreateLeavesTheParkedPod(t *testing.T) {
	f := newFakeAPI(t)
	f.setKubelet(uniqueIPKubelet())
	d, pool, _ := warmDriver(t, f, nil)
	slot := park(t, d, pool, defaultKey(d))
	reason := func() int64 {
		if v, ok := warmSkips.Get("failover_recreate").(*expvar.Int); ok {
			return v.Value()
		}
		return 0
	}
	before := reason()
	req := warmReq
	req.Failover = &models.Failover{Policy: models.FailoverPolicyRecreate}
	st, err := d.Create(context.Background(), req, testID, "tok", nil)
	if err != nil || st.ContainerID != testPod || st.AdoptedParkID != "" {
		t.Fatalf("Create = %+v, %v; want its own pod", st, err)
	}
	if reason() != before+1 {
		t.Fatal("the skip was not counted")
	}
	if f.get(testNS, slot.ContainerID) == nil || len(d.ParkedAddresses()) != 1 || !pool.HasReady(defaultKey(d)) {
		t.Fatal("the parked pod was taken or thrown away")
	}
}

// A parked pod that no longer takes this worker's handshake (made before
// the worker CA or certificate changed) is found before the claim reports
// its address: the create goes cold, and the slot is let go.
func TestClaimCheckFailureGoesCold(t *testing.T) {
	f := newFakeAPI(t)
	f.setKubelet(uniqueIPKubelet())
	d, pool, _ := warmDriver(t, f, nil)
	slot := park(t, d, pool, defaultKey(d))
	d.claimCheck = func(context.Context, string, string, string) error {
		return errors.New("remote error: tls: unknown certificate authority")
	}
	gate := &recGate{}
	st, err := d.Create(sbruntime.WithAddressObserver(context.Background(), gate), warmReq, testID, "tok", nil)
	if err != nil || st.ContainerID != testPod {
		t.Fatalf("Create = %+v, %v; want its own pod", st, err)
	}
	if got := gate.got(); len(got) == 0 || got[0] != "known "+st.ContainerIP || slices.Contains(got, "known "+slot.ContainerIP) {
		t.Fatalf("addresses reported = %v; the parked pod's must not be", got)
	}
	waitFor(t, func() bool { return f.get(testNS, slot.ContainerID) == nil })
	if _, claimed := d.claimOf(slot.ContainerID); claimed {
		t.Fatal("a pod that failed the check is claimed")
	}
}

// A second create of one sandbox while the first still runs here is a
// duplicate, whichever path the first takes: a warm claim's pod has the
// pool's name, so the API server's one pod per name cannot catch it.
func TestConcurrentDuplicateCreateIsRefused(t *testing.T) {
	f := newFakeAPI(t)
	f.setKubelet(uniqueIPKubelet())
	d, pool, _ := warmDriver(t, f, nil)
	park(t, d, pool, defaultKey(d))
	inAdopt := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	d.handOverFn = func(context.Context, *Pod, string, string, string, map[string]string) error {
		once.Do(func() { close(inAdopt) })
		<-release
		return nil
	}
	first := make(chan error, 1)
	go func() {
		_, err := d.Create(context.Background(), warmReq, testID, "tok", nil)
		first <- err
	}()
	<-inAdopt
	posts := f.count("POST ")
	if _, err := d.Create(context.Background(), warmReq, testID, "tok", nil); !errors.Is(err, dockerpkg.ErrSandboxContainerExists) {
		t.Fatalf("concurrent duplicate = %v", err)
	}
	if f.count("POST ") != posts {
		t.Fatal("the duplicate made a pod")
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatalf("first create = %v", err)
	}
	if !d.beginCreate(testID) {
		t.Fatal("the first create's mark outlived it")
	}
	d.endCreate(testID)
}

// A failed claim whose pod cannot be deleted keeps its capacity until the
// pod is gone: the pool retries the delete, and releases it then.
func TestFailedClaimKeepsCapacityUntilThePodIsGone(t *testing.T) {
	f := newFakeAPI(t)
	f.setKubelet(uniqueIPKubelet())
	d, pool, _ := warmDriver(t, f, nil)
	d.undoWait = 200 * time.Millisecond
	park(t, d, pool, defaultKey(d))
	released := expvarReleases(pool)
	f.setFail("DELETE ", 500, false)
	gate := &recGate{readyErr: errors.New("gateway down")}
	if _, err := d.Create(sbruntime.WithAddressObserver(context.Background(), gate), warmReq, testID, "tok", nil); err == nil {
		t.Fatal("Create succeeded")
	}
	if released() {
		t.Fatal("the slot's capacity was given back while its pod may still run")
	}
	if n, _ := pool.PendingDestroys(); n != 1 {
		t.Fatalf("pending teardowns = %d, want the pool to retry the delete", n)
	}
	d.warmMu.Lock()
	claims, claimed := len(d.claims), len(d.claimed)
	d.warmMu.Unlock()
	if claims != 0 || claimed != 0 {
		t.Fatal("the failed claim is still recorded")
	}
}

// A pod holds its address until it ends. A pod being deleted holds it only
// while no pod that is not being deleted has it: the cluster frees an
// address only once the old pod's network is gone, so once the address is
// another live pod's, the old pod, though still listed and not ended, runs
// nothing there. Counting it let a stale row or parked entry for it win the
// gateway's full Sync over the new pod's sandbox (review of #1557, P3).
func TestAddressHoldersCountsALeavingPodOnlyAlone(t *testing.T) {
	const ip = "10.244.3.3"
	at := func(name, phase string, deleting bool) *Pod {
		p := podOf("worker-0", name)
		p.Status.Phase = phase
		p.Status.PodIP = ip
		if deleting {
			now := time.Now()
			p.Metadata.DeletionTimestamp = &now
		}
		return p
	}
	cases := []struct {
		name string
		pods []*Pod
		want []string
	}{
		{"a leaving pod and the address's new pod: only the new one",
			[]*Pod{at("sb-old", PhaseRunning, true), at("sb-new", PhasePending, false), at("sb-gone", PhaseSucceeded, false)},
			[]string{podName("sb-new")}},
		{"a leaving pod alone still holds its address through its grace",
			[]*Pod{at("sb-old", PhaseRunning, true)},
			[]string{podName("sb-old")}},
		{"two leaving pods alone: both",
			[]*Pod{at("sb-old", PhaseRunning, true), at("sb-older", PhaseRunning, true)},
			[]string{podName("sb-old"), podName("sb-older")}},
		{"an ended pod never holds it",
			[]*Pod{at("sb-gone", PhaseFailed, false)},
			nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAPI(t)
			d := newTestDriver(t, f, nil)
			for _, p := range tc.pods {
				f.put(p)
			}
			startWatch(t, d)
			waitFor(t, func() bool {
				m, live := d.AddressHolders()
				got := slices.Sorted(slices.Values(m[ip]))
				return live && slices.Equal(got, tc.want)
			})
		})
	}
}

// The whole claim against a toolboxd that checks the worker's certificate:
// the park proves the pod with its own pod-bound token, the claim makes a
// fresh handshake, then adopts it with the sandbox's token, env and ID. A
// worker certificate the pod no longer takes sends the next create cold.
func TestWarmClaimOverTheRealLink(t *testing.T) {
	// The worker's certificate as its reloader serves it: what the test
	// swaps in later is what every new handshake presents.
	var certMu sync.Mutex
	var swapped *tls.Certificate
	h := newHarnessWith(t, func(c *Config) {
		orig := c.ClientCertificate
		c.ClientCertificate = func() (*tls.Certificate, error) {
			certMu.Lock()
			defer certMu.Unlock()
			if swapped != nil {
				return swapped, nil
			}
			return orig()
		}
	})
	const slotID = "park-00000000000000ab"
	parked := parkName(slotID)
	proving := parked
	h.tb.identity = func() string {
		uid := ""
		if p := h.f.get(testNS, proving); p != nil {
			uid = p.Metadata.UID
		}
		return h.tokenFor(uid, func(c map[string]any) {
			c["kubernetes.io"].(map[string]any)["pod"] = map[string]any{"name": proving, "uid": uid}
		})
	}
	pool := kubepodpool.New(nil)
	h.d.SetWarmPool(pool, nil)
	slot, err := h.d.WarmSpawner().Park(context.Background(), slotID, kubepodpool.KeyOf(warmReq, h.d.DefaultRuntime()))
	if err != nil {
		t.Fatalf("Park: %v", err)
	}
	pool.RecordLoaded(slot)
	req := warmReq
	req.Env = map[string]string{"BANK_SECRET": secretEnv}
	st, err := h.d.Create(context.Background(), req, testID, secretToken, nil)
	if err != nil || st.ContainerID != parked {
		t.Fatalf("Create = %+v, %v", st, err)
	}
	calls, frames, _ := h.tb.snapshot()
	if !slices.Equal(calls, []string{podtrust.IdentityPath, podtrust.IdentityPath, podtrust.AdoptPath}) {
		t.Fatalf("calls = %v: the proof at park, the claim's fresh handshake, then the adopt", calls)
	}
	if len(frames) != 1 || frames[0].SandboxID != testID || frames[0].Token != secretToken || frames[0].Env["BANK_SECRET"] != secretEnv {
		t.Fatalf("adopt = %+v", frames)
	}

	// The worker's certificate changes to one the parked pods' CA never
	// signed: the next parked pod fails the fresh handshake, and the create
	// goes cold instead of failing at the adopt.
	proving = parkName("park-00000000000000ac")
	slot2, err := h.d.WarmSpawner().Park(context.Background(), "park-00000000000000ac", kubepodpool.KeyOf(warmReq, h.d.DefaultRuntime()))
	if err != nil {
		t.Fatalf("second Park: %v", err)
	}
	stranger, _, _ := podtrusttest.NewCell(t).Node(t, "worker-0", "worker")
	certMu.Lock()
	swapped = &stranger
	certMu.Unlock()
	if err := h.d.freshHandshake(context.Background(), slot2.ContainerID, slot2.Handle.(parkHandle).uid, slot2.ContainerIP); err == nil {
		t.Fatal("a pod that refuses the worker's certificate passed the check")
	}
	if err := h.d.freshHandshake(context.Background(), slot2.ContainerID, "", ""); err == nil {
		t.Fatal("a pod with no address passed the check")
	}
}
