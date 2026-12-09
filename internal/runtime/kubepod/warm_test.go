package kubepod

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/pool/kubepodpool"
	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/createtiming"
	dockerpkg "github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// warmReq is a create the service has normalized: the size a parked pod
// of the default key has.
var warmReq = models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 1024, DiskGB: 10}

// uniqueIPKubelet runs every pod with an address of its own.
func uniqueIPKubelet() func(*Pod) {
	var mu sync.Mutex
	ips := map[string]string{}
	return func(p *Pod) {
		if p.Status != nil && p.Status.Phase != "" && p.Status.Phase != PhasePending {
			return
		}
		mu.Lock()
		ip, ok := ips[p.Metadata.UID]
		if !ok {
			ip = fmt.Sprintf("10.244.1.%d", len(ips)+2)
			ips[p.Metadata.UID] = ip
		}
		mu.Unlock()
		started := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
		p.Status = &PodStatus{Phase: PhaseRunning, PodIP: ip, ContainerStatuses: []ContainerStatus{{
			Name: sandboxContainer, State: ContainerState{Running: &StateRunning{StartedAt: &started}},
		}}}
	}
}

// recParkGW records the parked pods held at the gateway, in order.
type recParkGW struct {
	mu        sync.Mutex
	events    []string
	attachErr error
}

func (g *recParkGW) AttachParked(_ context.Context, name, ip string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.events = append(g.events, "attach "+name+" "+ip)
	return g.attachErr
}

func (g *recParkGW) DetachParked(_ context.Context, name, ip string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.events = append(g.events, "detach "+name+" "+ip)
}

func (g *recParkGW) got() []string { g.mu.Lock(); defer g.mu.Unlock(); return slices.Clone(g.events) }

// warmDriver is a driver with a real pool and a recording gateway. Its
// parked pods are proved by a recorder too: these tests run no toolboxd.
func warmDriver(t *testing.T, f *fakeAPI, edit func(*Config)) (*Driver, *kubepodpool.Pool, *recParkGW) {
	t.Helper()
	d := newTestDriver(t, f, edit)
	d.undoWait = 2 * time.Second
	pool := kubepodpool.New(nil)
	gw := &recParkGW{}
	d.SetWarmPool(pool, gw)
	d.parkProve = func(context.Context, string, string, string) error { return nil }
	d.claimCheck = func(context.Context, string, string, string) error { return nil }
	return d, pool, gw
}

func defaultKey(d *Driver) kubepodpool.Key {
	return kubepodpool.KeyOf(warmReq, d.DefaultRuntime())
}

// park parks one pod for key and queues it in pool.
func park(t *testing.T, d *Driver, pool *kubepodpool.Pool, key kubepodpool.Key) *kubepodpool.ParkedSlot {
	t.Helper()
	id, err := randomSlotID()
	if err != nil {
		t.Fatal(err)
	}
	slot, err := d.WarmSpawner().Park(context.Background(), id, key)
	if err != nil {
		t.Fatalf("Park: %v", err)
	}
	pool.RecordLoaded(slot)
	return slot
}

func randomSlotID() (string, error) {
	return fmt.Sprintf("park-%016x", time.Now().UnixNano()), nil
}

// A parked pod is the pod a create would get, with no sandbox in it: no
// sandbox ID, the pool's label, its address held shut at the gateway and
// the pod proved. It is nobody's sandbox: listed nowhere, inspected as
// gone, and its start is no sandbox's event.
func TestParkMakesAPodThatIsNoSandbox(t *testing.T) {
	f := newFakeAPI(t)
	f.setKubelet(uniqueIPKubelet())
	d, pool, gw := warmDriver(t, f, func(c *Config) { c.Egress = gatewayAt("10.96.0.40", nil) })
	var proved []string
	d.parkProve = func(_ context.Context, name, uid, ip string) error {
		proved = append(proved, name+" "+ip)
		return nil
	}
	f.runKubelet(time.Millisecond)
	startWatch(t, d)
	events := streamEvents(t, d)
	slot := park(t, d, pool, defaultKey(d))

	name := slot.ContainerID
	if !strings.HasPrefix(name, parkNamePrefix) || slot.ContainerIP == "" {
		t.Fatalf("slot = %+v", slot)
	}
	p := f.get(testNS, name)
	if p.Metadata.Labels[LabelWarmPool] != "true" || p.Metadata.Annotations[AnnotationSandboxID] != "" {
		t.Fatalf("labels %v annotations %v", p.Metadata.Labels, p.Metadata.Annotations)
	}
	if _, ok := envOf(p, sandboxContainer, "SB_SANDBOX_ID"); ok {
		t.Fatal("a parked pod names a sandbox")
	}
	if v, _ := envOf(p, sandboxContainer, "SB_POD_EGRESS_PROXY"); v != "http://10.96.0.40:3128" {
		t.Fatalf("parked pod proxy = %q", v)
	}
	if got := gw.got(); !slices.Equal(got, []string{"attach " + name + " " + slot.ContainerIP}) {
		t.Fatalf("gateway = %v", got)
	}
	if !slices.Equal(proved, []string{name + " " + slot.ContainerIP}) {
		t.Fatalf("proved = %v", proved)
	}
	if got := d.ParkedAddresses(); len(got) != 1 || got[0] != (sbruntime.ParkedAddress{ID: name, IP: slot.ContainerIP}) {
		t.Fatalf("ParkedAddresses = %+v", got)
	}
	if kept, _ := d.specs.has(name); kept {
		t.Fatal("a parked pod has a kept spec: it would be listed as a stopped sandbox")
	}
	waitFor(t, func() bool { p, found, _ := d.cache.lookup(name); return found && p.Status != nil })
	managed, err := d.ListManaged(context.Background())
	if err != nil || len(managed) != 0 {
		t.Fatalf("ListManaged = %v, %v", managed, err)
	}
	if _, err := d.Inspect(context.Background(), name); !errors.Is(err, sbruntime.ErrInstanceNotFound) {
		t.Fatalf("Inspect(parked) = %v", err)
	}
	if _, _, err := d.ToolboxChannel(context.Background(), name); err == nil {
		t.Fatal("a parked pod's toolbox is reachable as a sandbox's")
	}
	if err := d.Stop(context.Background(), name); err != nil || f.get(testNS, name) == nil {
		t.Fatalf("Stop(parked) = %v; the pod must stay", err)
	}
	if err := d.Destroy(context.Background(), &models.Sandbox{ID: name, ContainerID: name}); err != nil || f.get(testNS, name) == nil {
		t.Fatalf("Destroy(parked) = %v; the pod must stay", err)
	}
	if _, err := d.Start(context.Background(), name); !errors.Is(err, sbruntime.ErrInstanceNotFound) {
		t.Fatalf("Start(parked) = %v", err)
	}
	select {
	case ev := <-events:
		t.Fatalf("a parked pod's start was published: %+v", ev)
	case <-time.After(50 * time.Millisecond):
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("condition never held")
		}
		time.Sleep(time.Millisecond)
	}
}

// A create that matches a parked pod is served from it with no Kubernetes
// write: the claim is recorded first, the gateway takes the address for
// the claiming sandbox, then the adopt. The pod is that sandbox's from
// then on: listed, inspected and reported under its ID.
func TestWarmClaimMakesNoKubernetesWrite(t *testing.T) {
	f := newFakeAPI(t)
	f.setKubelet(uniqueIPKubelet())
	d, pool, gw := warmDriver(t, f, nil)
	f.runKubelet(time.Millisecond)
	startWatch(t, d)
	events := streamEvents(t, d)
	slot := park(t, d, pool, defaultKey(d))
	name, ip := slot.ContainerID, slot.ContainerIP

	gate := &recGate{}
	var adopted map[string]string
	d.handOverFn = func(_ context.Context, p *Pod, gotIP, sandboxID, token string, env map[string]string) error {
		if p.Metadata.Name != name || gotIP != ip || sandboxID != testID || token != "tok" {
			t.Errorf("hand-over to %s %s for %s", p.Metadata.Name, gotIP, sandboxID)
		}
		claimed, _ := d.claimOf(name)
		if claimed != testID {
			t.Error("the adopt ran before the claim was recorded")
		}
		adopted = env
		gate.add("adopt")
		return nil
	}
	writes := f.count("POST ") + f.count("DELETE ")
	req := warmReq
	req.Env = map[string]string{"CANARY": "1"}
	ctx, timing := createtiming.With(sbruntime.WithAddressObserver(context.Background(), gate))
	st, err := d.Create(ctx, req, testID, "tok", nil)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if n := f.count("POST ") + f.count("DELETE "); n != writes {
		t.Fatalf("a warm claim made %d Kubernetes writes", n-writes)
	}
	if st.SandboxID != testID || st.ContainerID != name || st.ContainerIP != ip || st.AdoptedParkID != slot.ID || st.Status != models.SandboxStatusStarted {
		t.Fatalf("state = %+v", st)
	}
	if got := gate.got(); !slices.Equal(got, []string{"known " + ip, "ready", "adopt"}) {
		t.Fatalf("order = %v", got)
	}
	if adopted["CANARY"] != "1" {
		t.Fatalf("env = %v", adopted)
	}
	// The spec's two steps, the pool's claim and the whole create: no
	// step of a cold create's (create_stages.go). The hand-over here is a
	// stand-in, so no kubepod_adopt.
	if got := stageNames(timing); !slices.Equal(got, []string{"kubepod_spec", "kubepod_egress_addr", "kubepod_pool", "kubepod_driver"}) {
		t.Fatalf("stages = %v", got)
	}
	if st := timing.Stages(); st[2].Desc != "hit" {
		t.Fatalf("stages = %+v", st)
	}
	// The pod in Kubernetes is as the pool made it.
	if p := f.get(testNS, name); p.Metadata.Annotations[AnnotationSandboxID] != "" || p.Metadata.Labels[LabelWarmPool] != "true" {
		t.Fatalf("the claim changed the pod: %+v", p.Metadata)
	}
	// This worker's record names the sandbox.
	kept, err := d.specs.get(name)
	if err != nil || kept.Metadata.Annotations[AnnotationSandboxID] != testID {
		t.Fatalf("kept spec = %+v, %v", kept, err)
	}
	if v, _ := envOf(kept, sandboxContainer, "SB_SANDBOX_ID"); v != testID {
		t.Fatalf("kept spec SB_SANDBOX_ID = %q", v)
	}
	if len(d.ParkedAddresses()) != 0 || len(gw.got()) != 1 {
		t.Fatalf("parked %v gateway %v: a claimed pod is the sandbox's at the gateway", d.ParkedAddresses(), gw.got())
	}
	managed, err := d.ListManaged(context.Background())
	if err != nil || managed[testID] == nil || managed[testID].ContainerID != name {
		t.Fatalf("ListManaged = %v, %v", managed, err)
	}
	if got, err := d.Inspect(context.Background(), name); err != nil || got.SandboxID != testID {
		t.Fatalf("Inspect = %+v, %v", got, err)
	}
	if got, err := d.Inspect(context.Background(), testID); err != nil || got.ContainerID != name {
		t.Fatalf("Inspect by sandbox ID = %+v, %v", got, err)
	}
	// A second create of the same sandbox is a duplicate.
	if _, err := d.Create(context.Background(), warmReq, testID, "tok", nil); !errors.Is(err, dockerpkg.ErrSandboxContainerExists) {
		t.Fatalf("second create = %v", err)
	}
	// The pod's end is the sandbox's.
	f.change(testNS, name, func(p *Pod) {
		fin := time.Now()
		p.Status = &PodStatus{Phase: PhaseFailed, PodIP: ip, ContainerStatuses: []ContainerStatus{{
			Name: sandboxContainer, State: ContainerState{Terminated: &StateTerminated{ExitCode: 3, FinishedAt: &fin}},
		}}}
	})
	select {
	case ev := <-events:
		if ev.Action != "die" || ev.SandboxID != testID || ev.ContainerID != name || ev.ExitCode != 3 {
			t.Fatalf("event = %+v", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no die event for the claimed pod")
	}
}

// A failed attach or adopt fails the create, as on a cold create: the pod
// is removed, the claim and its kept spec forgotten, the slot's capacity
// given back, and a retry of the sandbox may run.
func TestWarmClaimFailureStartsNothing(t *testing.T) {
	for _, tc := range []struct {
		name    string
		gateErr error
		hoErr   error
		want    []string
	}{
		{"attach fails", errors.New("gateway down"), nil, []string{"known", "ready", "releasing"}},
		{"adopt fails", nil, errors.New("adopt refused"), []string{"known", "ready", "adopt", "releasing"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAPI(t)
			f.setKubelet(uniqueIPKubelet())
			d, pool, _ := warmDriver(t, f, nil)
			slot := park(t, d, pool, defaultKey(d))
			released := expvarReleases(pool)
			gate := &recGate{readyErr: tc.gateErr}
			d.handOverFn = func(context.Context, *Pod, string, string, string, map[string]string) error {
				gate.add("adopt")
				return tc.hoErr
			}
			ctx := sbruntime.WithAddressObserver(context.Background(), gate)
			if _, err := d.Create(ctx, warmReq, testID, "tok", nil); err == nil {
				t.Fatal("Create succeeded")
			}
			var got []string
			for _, e := range gate.got() {
				got = append(got, strings.Fields(e)[0])
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("events = %v, want %v", got, tc.want)
			}
			if p := f.get(testNS, slot.ContainerID); p != nil {
				t.Fatal("the claimed pod is still there")
			}
			if kept, _ := d.specs.has(slot.ContainerID); kept {
				t.Fatal("the claim's kept spec is still there")
			}
			if _, claimed := d.claimOf(slot.ContainerID); claimed || d.podFor(testID) != testID {
				t.Fatal("the claim is still recorded")
			}
			if !released() {
				t.Fatal("the slot's capacity was not given back")
			}
			// A retry goes cold (the pool is empty) and works.
			d.handOverFn = func(context.Context, *Pod, string, string, string, map[string]string) error { return nil }
			if st, err := d.Create(context.Background(), warmReq, testID, "tok", nil); err != nil || st.ContainerID != testPod {
				t.Fatalf("retry = %+v, %v", st, err)
			}
		})
	}
}

// The warm pool times its own part (kubepod_pool), and a cold create's
// stages keep out of it (review of #1694): a claim that fails is in
// kubepod_pool;desc=claim_failed, not in the kubepod_fence of the cold
// create after it, and a warm adopt that fails records no kubepod_driver.
func TestWarmPathStages(t *testing.T) {
	t.Run("a failed claim, then a cold create", func(t *testing.T) {
		f := newFakeAPI(t)
		f.setKubelet(uniqueIPKubelet())
		d, pool, _ := warmDriver(t, f, nil)
		park(t, d, pool, defaultKey(d))
		d.claimCheck = func(context.Context, string, string, string) error {
			time.Sleep(30 * time.Millisecond)
			return errors.New("the parked pod does not answer")
		}
		ctx, timing := createtiming.With(context.Background())
		if st, err := d.Create(ctx, warmReq, testID, "tok", nil); err != nil || st.ContainerID != testPod {
			t.Fatalf("Create = %+v, %v: want a cold create", st, err)
		}
		want := []string{"kubepod_spec", "kubepod_egress_addr", "kubepod_pool", "kubepod_fence", "kubepod_keep",
			"kubepod_api_create", "kubepod_wait_schedule", "kubepod_wait_init", "kubepod_wait_run", "kubepod_wait",
			"kubepod_address", "kubepod_handover", "kubepod_driver"}
		if got := stageNames(timing); !slices.Equal(got, want) {
			t.Fatalf("stages\n got %v\nwant %v", got, want)
		}
		st := timing.Stages()[2]
		if st.Desc != "claim_failed" || st.DurMS < 30 {
			t.Fatalf("kubepod_pool = %+v, want claim_failed holding the 30 ms claim", st)
		}
		if fence := stageMS(timing)["kubepod_fence"]; fence >= 30 {
			t.Fatalf("kubepod_fence = %.1f ms: it holds the failed claim's 30 ms", fence)
		}
	})
	t.Run("a warm adopt that fails", func(t *testing.T) {
		f := newFakeAPI(t)
		f.setKubelet(uniqueIPKubelet())
		d, pool, _ := warmDriver(t, f, nil)
		park(t, d, pool, defaultKey(d))
		d.handOverFn = func(context.Context, *Pod, string, string, string, map[string]string) error {
			return errors.New("adopt refused")
		}
		ctx, timing := createtiming.With(context.Background())
		if _, err := d.Create(ctx, warmReq, testID, "tok", nil); err == nil {
			t.Fatal("Create succeeded")
		}
		if got := stageNames(timing); !slices.Equal(got, []string{"kubepod_spec", "kubepod_egress_addr", "kubepod_pool"}) {
			t.Fatalf("stages = %v: a failed warm create records no kubepod_driver", got)
		}
		if st := timing.Stages()[2]; st.Desc != "adopt_failed" {
			t.Fatalf("kubepod_pool = %+v, want adopt_failed", st)
		}
	})
}

// expvarReleases reports, once called, whether pool released a park
// reservation since: the pool calls its releaser.
func expvarReleases(pool *kubepodpool.Pool) func() bool {
	var mu sync.Mutex
	done := false
	pool.SetParkReleaser(func(string) { mu.Lock(); done = true; mu.Unlock() })
	return func() bool { mu.Lock(); defer mu.Unlock(); return done }
}

// A parked pod that is not exactly this create's pod, or that no longer
// runs, is let go before anything of the sandbox reaches it, and the
// create makes its own pod.
func TestUnclaimableParkedPodGoesCold(t *testing.T) {
	for _, tc := range []struct {
		name   string
		before func(f *fakeAPI, d *Driver, slot *kubepodpool.ParkedSlot, gwIP *string)
	}{
		{"gateway moved", func(_ *fakeAPI, _ *Driver, _ *kubepodpool.ParkedSlot, gwIP *string) { *gwIP = "10.96.0.41" }},
		{"pod ended", func(f *fakeAPI, _ *Driver, slot *kubepodpool.ParkedSlot, _ *string) {
			f.setKubelet(nil)
			f.setPhase(testNS, slot.ContainerID, PhaseFailed)
		}},
		{"pod replaced", func(f *fakeAPI, _ *Driver, slot *kubepodpool.ParkedSlot, _ *string) {
			f.change(testNS, slot.ContainerID, func(p *Pod) { p.Metadata.UID = "another" })
		}},
		{"not parked here", func(_ *fakeAPI, d *Driver, slot *kubepodpool.ParkedSlot, _ *string) {
			d.forgetParked(slot.ContainerID, nil)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAPI(t)
			f.setKubelet(uniqueIPKubelet())
			var mu sync.Mutex
			gwIP := "10.96.0.40"
			d, pool, gw := warmDriver(t, f, func(c *Config) {
				c.Egress = &EgressConfig{Addr: func(context.Context) (netip.Addr, error) {
					mu.Lock()
					defer mu.Unlock()
					return netip.MustParseAddr(gwIP), nil
				}}
			})
			slot := park(t, d, pool, defaultKey(d))
			mu.Lock()
			tc.before(f, d, slot, &gwIP)
			mu.Unlock()
			f.setKubelet(uniqueIPKubelet())
			gate := &recGate{}
			ctx := sbruntime.WithAddressObserver(context.Background(), gate)
			st, err := d.Create(ctx, warmReq, testID, "tok", nil)
			if err != nil || st.ContainerID != testPod || st.AdoptedParkID != "" {
				t.Fatalf("Create = %+v, %v; want the sandbox's own pod", st, err)
			}
			if got := gate.got(); len(got) == 0 || got[0] != "known "+st.ContainerIP {
				t.Fatalf("the parked pod's address was reported: %v", got)
			}
			// The parked pod is torn down in the background, its entry let
			// go. A pod of the name with another UID is not the one parked:
			// the delete by UID leaves it, and the sweep removes it.
			if tc.name != "pod replaced" {
				waitFor(t, func() bool { return f.get(testNS, slot.ContainerID) == nil })
			}
			if len(d.ParkedAddresses()) != 0 {
				t.Fatal("the slot is still parked")
			}
			if _, claimed := d.claimOf(slot.ContainerID); claimed {
				t.Fatal("a pod that was not used is recorded as claimed")
			}
			if tc.name != "not parked here" {
				waitFor(t, func() bool { return slices.Contains(gw.got(), "detach "+slot.ContainerID+" "+slot.ContainerIP) })
			}
		})
	}
}

// What a parked pod is made with that a claim cannot give it keeps a
// create off the pool, with a reason; an empty queue is a miss that
// teaches the pool the key.
func TestWarmSkipsAndMisses(t *testing.T) {
	f := newFakeAPI(t)
	f.setKubelet(uniqueIPKubelet())
	d, pool, _ := warmDriver(t, f, nil)
	skips := func(reason string) int64 {
		if v, ok := warmSkips.Get(reason).(*expvar.Int); ok {
			return v.Value()
		}
		return 0
	}
	before := skips("command")
	req := warmReq
	req.ContainerCommand = []string{"sleep", "1"}
	if _, err := d.Create(context.Background(), req, "sb-cmd", "tok", nil); err != nil {
		t.Fatal(err)
	}
	if skips("command") != before+1 {
		t.Fatal("a create with a command was not counted as a skip")
	}
	if got := pool.ListTargets(); len(got) != 0 {
		t.Fatalf("a skip taught the pool %v", got)
	}
	big := warmReq
	big.MemoryMB = 4096
	if _, err := d.Create(context.Background(), big, "sb-big", "tok", nil); err != nil {
		t.Fatal(err)
	}
	if got := pool.ListTargets(); len(got) != 1 || got[0].KeyString() != kubepodpool.KeyOf(big, d.DefaultRuntime()).KeyString() {
		t.Fatalf("targets after a miss = %+v", got)
	}

	// The fence: in cluster mode, a failover.policy=recreate sandbox.
	fd, fpool, _ := warmDriver(t, newFakeAPI(t), func(c *Config) {
		c.Lease = time.Minute
		c.LeaseEnd = func(string) (time.Time, bool) { return time.Now().Add(time.Minute), true }
	})
	fenced := warmReq
	fenced.Failover = &models.Failover{Policy: models.FailoverPolicyRecreate}
	if reason := fd.warmSkipReason(fenced); reason != "fenced" {
		t.Fatalf("fenced skip = %q", reason)
	}
	before = skips("fenced")
	fd.tryWarm(context.Background(), fenced, &Pod{}, "sb-fenced", "tok")
	if skips("fenced") != before+1 || len(fpool.ListTargets()) != 0 {
		t.Fatal("a fenced create asked the pool")
	}
	if reason := fd.warmSkipReason(warmReq); reason != "" {
		t.Fatalf("an unfenced create in cluster mode is skipped: %q", reason)
	}
}

// Two creates, one parked pod: the pool hands it to one; the other makes
// its own pod. Never both.
func TestTwoCreatesOneParkedPod(t *testing.T) {
	f := newFakeAPI(t)
	f.setKubelet(uniqueIPKubelet())
	d, pool, _ := warmDriver(t, f, nil)
	slot := park(t, d, pool, defaultKey(d))
	var wg sync.WaitGroup
	results := make([]*models.SandboxRuntimeState, 2)
	for i, id := range []string{"sb-aaaa", "sb-bbbb"} {
		wg.Add(1)
		go func(i int, id string) {
			defer wg.Done()
			st, err := d.Create(context.Background(), warmReq, id, "tok", nil)
			if err != nil {
				t.Errorf("Create %s: %v", id, err)
			}
			results[i] = st
		}(i, id)
	}
	wg.Wait()
	warm := 0
	for _, st := range results {
		if st != nil && st.ContainerID == slot.ContainerID {
			warm++
		}
	}
	if warm != 1 {
		t.Fatalf("%d creates got the one parked pod: %+v %+v", warm, results[0], results[1])
	}
}

// A warm sandbox keeps its pool pod's name for life: a stop deletes the
// pod, a start makes it again under that name (bound to the sandbox now),
// and a destroy forgets the claim.
func TestWarmSandboxStopStartDestroy(t *testing.T) {
	f := newFakeAPI(t)
	f.setKubelet(uniqueIPKubelet())
	d, pool, _ := warmDriver(t, f, nil)
	slot := park(t, d, pool, defaultKey(d))
	name := slot.ContainerID
	if _, err := d.Create(context.Background(), warmReq, testID, "tok", nil); err != nil {
		t.Fatal(err)
	}
	if err := d.Stop(context.Background(), name); err != nil || f.get(testNS, name) != nil {
		t.Fatalf("Stop = %v", err)
	}
	if st, err := d.Inspect(context.Background(), name); err != nil || st.Status != models.SandboxStatusStopped || st.SandboxID != testID {
		t.Fatalf("Inspect stopped = %+v, %v", st, err)
	}
	st, err := d.StartWithIdentityEnv(context.Background(), name, testID, "tok", nil)
	if err != nil || st.ContainerID != name {
		t.Fatalf("Start = %+v, %v", st, err)
	}
	p := f.get(testNS, name)
	if p.Metadata.Annotations[AnnotationSandboxID] != testID || p.Metadata.Labels[LabelWarmPool] != "" {
		t.Fatalf("restarted pod %+v", p.Metadata)
	}
	if v, _ := envOf(p, sandboxContainer, "SB_SANDBOX_ID"); v != testID {
		t.Fatalf("restarted pod SB_SANDBOX_ID = %q", v)
	}
	if err := d.Destroy(context.Background(), &models.Sandbox{ID: testID, ContainerID: name}); err != nil {
		t.Fatal(err)
	}
	if _, claimed := d.claimOf(name); claimed || d.podFor(testID) != testID || f.get(testNS, name) != nil {
		t.Fatal("destroy left the claim or the pod")
	}
}

// A restarted worker reads its claims back from the kept specs: a warm
// sandbox is still its sandbox, and a create of it is still a duplicate.
func TestRestartKeepsClaims(t *testing.T) {
	f := newFakeAPI(t)
	f.setKubelet(uniqueIPKubelet())
	d, pool, _ := warmDriver(t, f, nil)
	park(t, d, pool, defaultKey(d))
	st, err := d.Create(context.Background(), warmReq, testID, "tok", nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := d.cfg.SpecDir
	// An unreadable claim stays a claim: its pod is not swept.
	bad := parkNamePrefix + "0000000000000bad"
	if err := os.WriteFile(d.specs.path(bad), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	d2 := newTestDriver(t, f, func(c *Config) { c.SpecDir = dir })
	if got := d2.podFor(testID); got != st.ContainerID {
		t.Fatalf("after restart, sandbox %s is pod %s, want %s", testID, got, st.ContainerID)
	}
	if _, err := d2.Create(context.Background(), warmReq, testID, "tok", nil); !errors.Is(err, dockerpkg.ErrSandboxContainerExists) {
		t.Fatalf("create after restart = %v", err)
	}
	if d2.parkedOnly(bad) {
		t.Fatal("an unreadable claim reads as parked")
	}
	if _, err := d2.Inspect(context.Background(), bad); err == nil || errors.Is(err, sbruntime.ErrInstanceNotFound) {
		t.Fatalf("Inspect(unreadable claim) = %v, want an error that is not gone", err)
	}
	managed, err := d2.ListManaged(context.Background())
	if err != nil || managed[testID] == nil || managed[testID].ContainerID != st.ContainerID {
		t.Fatalf("ListManaged after restart = %v, %v", managed, err)
	}
}

// The sweep removes the pool pods no one holds (an earlier process's
// parked pods), and only them.
func TestSweepParkedRemovesOnlyLeftovers(t *testing.T) {
	f := newFakeAPI(t)
	f.setKubelet(uniqueIPKubelet())
	d, pool, gw := warmDriver(t, f, nil)
	if d.SweepParked(context.Background()) != 0 {
		t.Fatal("a sweep with no live view removed something")
	}
	kept := park(t, d, pool, defaultKey(d))
	claimed := park(t, d, pool, defaultKey(d))
	if _, err := d.Create(context.Background(), warmReq, testID, "tok", nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.claimOf(claimed.ContainerID); !ok {
		// The pool hands slots out oldest first.
		kept, claimed = claimed, kept
	}
	leftover := &Pod{Metadata: ObjectMeta{Name: parkNamePrefix + "00000000000000aa", Namespace: testNS,
		Labels:      map[string]string{LabelComponent: componentSandbox, LabelWorker: "worker-0", LabelWarmPool: "true"},
		Annotations: map[string]string{AnnotationRuntime: "gvisor"}}}
	f.put(leftover)
	// Not a pool pod: never swept.
	if _, err := d.Create(context.Background(), testReq, "sb-cold", "tok", nil); err != nil {
		t.Fatal(err)
	}
	other := podOf("worker-1", "sb-other")
	other.Metadata.Name = parkNamePrefix + "00000000000000bb"
	other.Metadata.Labels[LabelWarmPool] = "true"
	delete(other.Metadata.Annotations, AnnotationSandboxID)
	f.put(other)
	startWatch(t, d)
	waitFor(t, func() bool { _, found, _ := d.cache.lookup(leftover.Metadata.Name); return found })
	if n := d.SweepParked(context.Background()); n != 1 {
		t.Fatalf("swept %d, want 1", n)
	}
	for name, want := range map[string]bool{
		leftover.Metadata.Name: false, kept.ContainerID: true, claimed.ContainerID: true,
		podName("sb-cold"): true, other.Metadata.Name: true,
	} {
		if (f.get(testNS, name) != nil) != want {
			t.Errorf("pod %s present = %v, want %v", name, !want, want)
		}
	}
	_ = gw
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { d.RunParkedSweep(ctx, time.Millisecond); close(done) }()
	cancel()
	<-done
}

// The pool's teardown never removes a pod a create has claimed, and a
// teardown it retries only deletes.
func TestDestroyParked(t *testing.T) {
	f := newFakeAPI(t)
	f.setKubelet(uniqueIPKubelet())
	d, pool, gw := warmDriver(t, f, nil)
	a := park(t, d, pool, defaultKey(d))
	if _, err := d.Create(context.Background(), warmReq, testID, "tok", nil); err != nil {
		t.Fatal(err)
	}
	if err := d.WarmSpawner().DestroyParked(context.Background(), a); err != nil || f.get(testNS, a.ContainerID) == nil {
		t.Fatalf("DestroyParked(claimed) = %v; the sandbox's pod must stay", err)
	}
	b := park(t, d, pool, defaultKey(d))
	if err := d.WarmSpawner().DestroyParked(context.Background(), b); err != nil || f.get(testNS, b.ContainerID) != nil {
		t.Fatalf("DestroyParked = %v", err)
	}
	if !slices.Contains(gw.got(), "detach "+b.ContainerID+" "+b.ContainerIP) || len(d.ParkedAddresses()) != 0 {
		t.Fatalf("gateway %v parked %v", gw.got(), d.ParkedAddresses())
	}
	retry := *b
	retry.TeardownRetry = true
	if err := d.WarmSpawner().DestroyParked(context.Background(), &retry); err != nil {
		t.Fatalf("retry of a gone pod = %v", err)
	}
	c := park(t, d, pool, defaultKey(d))
	f.setFail("DELETE ", 500, true)
	if err := d.WarmSpawner().DestroyParked(context.Background(), c); err == nil {
		t.Fatal("a failed delete was not reported")
	}
}

// A park that cannot finish leaves nothing: no pod, no parked entry, no
// address held at the gateway.
func TestParkFailuresLeaveNothing(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(f *fakeAPI, d *Driver, gw *recParkGW)
		gwEnd []string
	}{
		{"create refused", func(f *fakeAPI, _ *Driver, _ *recParkGW) { f.setFail("POST ", 403, true) }, nil},
		{"never runs", func(f *fakeAPI, _ *Driver, _ *recParkGW) {
			f.setKubelet(func(p *Pod) {
				p.Status = &PodStatus{Phase: PhasePending, ContainerStatuses: []ContainerStatus{{Name: sandboxContainer,
					State: ContainerState{Waiting: &StateWaiting{Reason: "ErrImagePull"}}}}}
			})
		}, nil},
		{"attach fails", func(_ *fakeAPI, _ *Driver, gw *recParkGW) { gw.attachErr = errors.New("down") }, []string{"attach", "detach"}},
		{"proof fails", func(_ *fakeAPI, d *Driver, _ *recParkGW) {
			d.parkProve = func(context.Context, string, string, string) error { return ErrNotThisPod }
		}, []string{"attach", "detach"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAPI(t)
			f.setKubelet(uniqueIPKubelet())
			d, _, gw := warmDriver(t, f, nil)
			tc.setup(f, d, gw)
			if _, err := d.WarmSpawner().Park(context.Background(), "park-00000000000000cc", defaultKey(d)); err == nil {
				t.Fatal("Park succeeded")
			}
			if p := f.get(testNS, parkNamePrefix+"00000000000000cc"); p != nil {
				t.Fatal("the pod of a failed park is still there")
			}
			if len(d.ParkedAddresses()) != 0 || d.parkedOnly("x") {
				t.Fatal("a failed park is still parked")
			}
			var got []string
			for _, e := range gw.got() {
				got = append(got, strings.Fields(e)[0])
			}
			if !slices.Equal(got, tc.gwEnd) {
				t.Fatalf("gateway = %v, want %v", got, tc.gwEnd)
			}
		})
	}
	f := newFakeAPI(t)
	d, _, _ := warmDriver(t, f, nil)
	bad := defaultKey(d)
	bad.Variant = "nonsense"
	if _, err := d.WarmSpawner().Park(context.Background(), "park-00000000000000dd", bad); err == nil {
		t.Fatal("a key with no variant parked")
	}
	if _, err := d.WarmSpawner().Park(context.Background(), "park-"+strings.Repeat("x", 60), defaultKey(d)); err == nil {
		t.Fatal("a slot ID that makes no pod name parked")
	}
	if _, err := d.WarmSpawner().Park(context.Background(), "park-00000000000000ee", kubepodpool.KeyOf(warmReq, "kata")); err == nil {
		t.Fatal("a runtime with no RuntimeClass parked")
	}
	if n := f.count("POST "); n != 0 {
		t.Fatalf("refused parks made %d pods", n)
	}
}

func TestParkHandle(t *testing.T) {
	f := newFakeAPI(t)
	f.setKubelet(uniqueIPKubelet())
	d, pool, _ := warmDriver(t, f, nil)
	slot := park(t, d, pool, defaultKey(d))
	h := slot.Handle.(parkHandle)
	if !h.Alive() {
		t.Fatal("no live view: a handle must say alive")
	}
	startWatch(t, d)
	waitFor(t, func() bool { p, found, _ := d.cache.lookup(slot.ContainerID); return found && p.Status != nil })
	if !h.Alive() {
		t.Fatal("a running parked pod is not alive")
	}
	if (parkHandle{d: d, name: slot.ContainerID, uid: "other"}).Alive() {
		t.Fatal("another UID is alive")
	}
	if (parkHandle{d: d, name: "gone"}).Alive() {
		t.Fatal("a missing pod is alive")
	}
	if err := h.Adopt(context.Background(), "x", "y", "z"); err == nil || h.Close() != nil {
		t.Fatal("a parked handle adopts")
	}
}

// AddressHolders names the pod at each address in the live view, and
// nothing without one.
func TestAddressHolders(t *testing.T) {
	f := newFakeAPI(t)
	f.setKubelet(uniqueIPKubelet())
	d := newTestDriver(t, f, nil)
	if _, live := d.AddressHolders(); live {
		t.Fatal("no watch, yet a view")
	}
	st := mustCreate(t, d)
	startWatch(t, d)
	waitFor(t, func() bool { m, _ := d.AddressHolders(); return slices.Equal(m[st.ContainerIP], []string{testPod}) })
}

// The default runtime and the pool's absence.
func TestWarmPoolOff(t *testing.T) {
	f := newFakeAPI(t)
	f.setKubelet(uniqueIPKubelet())
	d := newTestDriver(t, f, nil)
	if d.DefaultRuntime() != models.RuntimeGvisor {
		t.Fatalf("DefaultRuntime = %q", d.DefaultRuntime())
	}
	if st, served, err := d.tryWarm(context.Background(), warmReq, &Pod{}, testID, "tok"); st != nil || served || err != nil {
		t.Fatal("no pool, yet served")
	}
	d.detachParked(context.Background(), "x", "10.0.0.1") // no gateway: a no-op
	if err := d.attachParked(context.Background(), "x", "10.0.0.1"); err != nil {
		t.Fatal(err)
	}
}
