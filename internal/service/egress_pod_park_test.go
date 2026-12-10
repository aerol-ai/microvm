package service

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/models"
)

// warmPodDriver is the pod driver with a warm pool: it reports its parked
// pods and which pod holds each address, as the kubepod driver does from
// its watch.
type warmPodDriver struct {
	*gatewayPodDriver
	vmu     sync.Mutex
	parked  []runtime.ParkedAddress
	holders map[string][]string // nil: no live view
}

func (w *warmPodDriver) ParkedAddresses() []runtime.ParkedAddress {
	w.vmu.Lock()
	defer w.vmu.Unlock()
	return append([]runtime.ParkedAddress(nil), w.parked...)
}

func (w *warmPodDriver) AddressHolders() (map[string][]string, bool) {
	w.vmu.Lock()
	defer w.vmu.Unlock()
	return w.holders, w.holders != nil
}

func (w *warmPodDriver) view(f func(w *warmPodDriver)) {
	w.vmu.Lock()
	defer w.vmu.Unlock()
	f(w)
}

func newWarmPodService(t *testing.T) (*Service, *realGateway, *warmPodDriver) {
	t.Helper()
	svc, rg, pod := newPodRealGatewayService(t)
	w := &warmPodDriver{gatewayPodDriver: pod}
	svc.SetKubepodRuntime(w)
	return svc, rg, w
}

const parkedName = "aerolvm-park-00000000000000aa"

// A parked pod's address is held shut at the gateway under its pod name,
// in a full Sync too; a claim's attach takes it over for the claiming
// sandbox before the adopt; the pool's later detach of the parked name
// does not undo the sandbox's entry.
func TestParkedPodIsHeldShutUntilAClaimTakesItOver(t *testing.T) {
	ctx := context.Background()
	svc, rg, pod := newWarmPodService(t)
	const ip = "10.244.7.7"
	if err := svc.AttachParked(ctx, parkedName, ip); err != nil {
		t.Fatalf("AttachParked: %v", err)
	}
	src, ok := rg.gw.Source(netip.MustParseAddr(ip))
	if !ok || src.Spec.ID != parkedName || src.Blocked&egress.BlockAll == 0 {
		t.Fatalf("source = %+v (%v): a parked pod must be held shut", src, ok)
	}
	// A full Sync keeps it, from the driver's list.
	pod.view(func(w *warmPodDriver) {
		w.parked = []runtime.ParkedAddress{{ID: parkedName, IP: ip}, {ID: "bad", IP: "not-an-ip"}}
	})
	if err := svc.ResyncEgressGateway(ctx); err != nil {
		t.Fatal(err)
	}
	if src, ok := rg.gw.Source(netip.MustParseAddr(ip)); !ok || src.Spec.ID != parkedName || src.Blocked&egress.BlockAll == 0 {
		t.Fatalf("after a full Sync: %+v (%v)", src, ok)
	}
	// The claim: the pool hands the parked pod's address to a create.
	pod.view(func(w *warmPodDriver) { w.parked = nil })
	pod.set(func(d *gatewayPodDriver) { d.nextIP = ip })
	sb, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine", NetworkAllowOut: []string{"pypi.org"}})
	if err != nil {
		t.Fatal(err)
	}
	if !pod.lastAtAdopt() {
		t.Fatal("the claimed pod's command would start before the gateway held its address for the sandbox")
	}
	src, _ = rg.gw.Source(netip.MustParseAddr(ip))
	if src.Spec.ID != sb.ID || src.Blocked != 0 {
		t.Fatalf("after the claim: %+v", src)
	}
	svc.DetachParked(ctx, parkedName, ip)
	if src, _ := rg.gw.Source(netip.MustParseAddr(ip)); src.Spec.ID != sb.ID {
		t.Fatalf("the parked name's detach undid the sandbox's entry: %+v", src)
	}
}

// The pool's teardown lets a parked pod's address go; without a pod
// gateway nothing is held anywhere.
func TestDetachParked(t *testing.T) {
	ctx := context.Background()
	svc, rg, _ := newWarmPodService(t)
	const ip = "10.244.7.8"
	if err := svc.AttachParked(ctx, parkedName, ip); err != nil {
		t.Fatal(err)
	}
	svc.DetachParked(ctx, parkedName, ip)
	if _, ok := rg.gw.Source(netip.MustParseAddr(ip)); ok {
		t.Fatal("still held after DetachParked")
	}
	// No tenant code ran behind the parked entry: it keeps no time at the
	// address for flows to be filed under.
	if held := rg.heldFor(parkedName); len(held) != 1 || held[0] != egress.AddressFreed {
		t.Fatalf("parked detach held flags %v, want one %v", held, egress.AddressFreed)
	}
	svc.DetachParked(ctx, parkedName, "not-an-ip")
	if err := svc.AttachParked(ctx, parkedName, "not-an-ip"); err == nil {
		t.Fatal("a bad address was attached")
	}
	rg.fakeGateway.attachErr = errors.New("gateway down")
	if err := svc.AttachParked(ctx, parkedName, ip); err == nil {
		t.Fatal("a failed attach was not reported: the park must fail")
	}

	off, _, _ := newServiceRuntimeHarnessAtPath(t, t.TempDir()+"/state.db", &recordingRuntime{})
	if err := off.AttachParked(ctx, parkedName, ip); err != nil {
		t.Fatalf("AttachParked with no pod gateway = %v", err)
	}
	off.DetachParked(ctx, parkedName, ip)
	if off.parkedEgressSpecs(nil, nil) != nil || off.podAddressHolders() != nil {
		t.Fatal("no pod gateway, yet a view")
	}
}

// A stored pod sandbox whose address another pod holds now (its own pod
// gone, the end event lost) is left out of a full Sync and refused an
// attach: it never takes a reused address over (review of #1553). With no
// live view nothing changes.
func TestStaleRowNeverTakesAReusedAddress(t *testing.T) {
	ctx := context.Background()
	svc, rg, pod := newWarmPodService(t)
	sb, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine", NetworkAllowOut: []string{"pypi.org"}})
	if err != nil {
		t.Fatal(err)
	}
	ip := pod.ip(sb.ID)
	row := mustGet(t, svc, sb.ID)
	// No live view: the row is in the Sync as before.
	if err := svc.ResyncEgressGateway(ctx); err != nil {
		t.Fatal(err)
	}
	if src, _ := rg.gw.Source(netip.MustParseAddr(ip)); src.Spec.ID != sb.ID {
		t.Fatalf("no view: %+v", src)
	}
	// Its own pod is the holder: still in.
	pod.view(func(w *warmPodDriver) { w.holders = map[string][]string{ip: {row.ContainerID}} })
	if err := svc.ResyncEgressGateway(ctx); err != nil {
		t.Fatal(err)
	}
	if src, _ := rg.gw.Source(netip.MustParseAddr(ip)); src.Spec.ID != sb.ID {
		t.Fatalf("own pod: %+v", src)
	}
	// The address went to a parked pod: the row is left out, the parked
	// pod's shut entry is in.
	pod.view(func(w *warmPodDriver) {
		w.holders = map[string][]string{ip: {parkedName}}
		w.parked = []runtime.ParkedAddress{{ID: parkedName, IP: ip}}
	})
	if err := svc.ResyncEgressGateway(ctx); err != nil {
		t.Fatal(err)
	}
	src, ok := rg.gw.Source(netip.MustParseAddr(ip))
	if !ok || src.Spec.ID != parkedName || src.Blocked&egress.BlockAll == 0 {
		t.Fatalf("after the stale row's Sync: %+v (%v)", src, ok)
	}
	// A live policy change on the stale row does not take it back.
	if _, _, err := svc.attachGateway(ctx, row, nil); !errors.Is(err, errPodAddressTaken) {
		t.Fatalf("attach of a stale row = %v", err)
	}
	if src, _ := rg.gw.Source(netip.MustParseAddr(ip)); src.Spec.ID != parkedName {
		t.Fatalf("the stale row took the address: %+v", src)
	}
}

func TestPodAddressTaken(t *testing.T) {
	pod := &models.Sandbox{ID: "sb-a", ContainerID: "sb-a", ContainerIP: "10.0.0.1", Engine: models.ContainerEngineKubepod}
	holders := map[string][]string{"10.0.0.1": {"aerolvm-park-1"}}
	if !podAddressTaken(pod, holders) {
		t.Fatal("another pod's address is not taken")
	}
	// During a fast reuse an address has two holders: one of them the
	// row's own pod, so it is not taken.
	if podAddressTaken(pod, map[string][]string{"10.0.0.1": {"aerolvm-park-1", "sb-a"}}) {
		t.Fatal("an address the row's own pod still holds is taken")
	}
	for name, sb := range map[string]*models.Sandbox{
		"own pod":     {ID: "sb-a", ContainerID: "aerolvm-park-1", ContainerIP: "10.0.0.1", Engine: models.ContainerEngineKubepod},
		"no holder":   {ID: "sb-a", ContainerID: "sb-a", ContainerIP: "10.0.0.2", Engine: models.ContainerEngineKubepod},
		"create":      {ID: "sb-a", ContainerIP: "10.0.0.1", Engine: models.ContainerEngineKubepod},
		"no address":  {ID: "sb-a", ContainerID: "sb-a", Engine: models.ContainerEngineKubepod},
		"a container": {ID: "sb-a", ContainerID: "sb-a", ContainerIP: "10.0.0.1", Engine: models.ContainerEngineContainerd},
	} {
		if podAddressTaken(sb, holders) {
			t.Errorf("%s: taken", name)
		}
	}
	if podAddressTaken(pod, nil) {
		t.Fatal("no view: taken")
	}
}

func TestNonRootRequired(t *testing.T) {
	svc, _, _ := newServiceRuntimeHarnessAtPath(t, t.TempDir()+"/state.db", &recordingRuntime{})
	if svc.NonRootRequired(models.RuntimeGvisor) {
		t.Fatal("no policy, yet non-root")
	}
	svc.SetCreatePolicy(createPolicyWatcher(t, "version: 1\nrequire_non_root: true\n"))
	if !svc.NonRootRequired(models.RuntimeGvisor) || svc.NonRootRequired(models.RuntimeWasm) {
		t.Fatal("require_non_root applies to container runtimes only")
	}
}

// A parked pod Kubernetes removed before the driver saw it stays in the
// driver's list for a moment; if its address went to a live sandbox's pod,
// a full Sync must keep the sandbox's entry, every time, and leave the
// parked one out (review of #1557: the gateway picked between the two at
// random, and shut the live sandbox in most Syncs).
func TestDeadParkedEntryNeverShutsALiveSandbox(t *testing.T) {
	ctx := context.Background()
	svc, rg, pod := newWarmPodService(t)
	sb, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine", NetworkAllowOut: []string{"pypi.org"}})
	if err != nil {
		t.Fatal(err)
	}
	ip := pod.ip(sb.ID)
	row := mustGet(t, svc, sb.ID)
	pod.view(func(w *warmPodDriver) {
		w.holders = map[string][]string{ip: {row.ContainerID}}
		w.parked = []runtime.ParkedAddress{{ID: parkedName, IP: ip}}
	})
	for i := 0; i < 40; i++ {
		if err := svc.ResyncEgressGateway(ctx); err != nil {
			t.Fatal(err)
		}
		src, ok := rg.gw.Source(netip.MustParseAddr(ip))
		if !ok || src.Spec.ID != sb.ID || src.Blocked != 0 {
			t.Fatalf("full Sync %d: the address is %+v (%v), want the live sandbox %s, open", i, src, ok, sb.ID)
		}
	}
	// With no live view nothing is left out: a parked pod at an address
	// no one else is known to hold keeps its shut entry.
	pod.view(func(w *warmPodDriver) {
		w.holders = nil
		w.parked = []runtime.ParkedAddress{{ID: parkedName, IP: "10.244.9.9"}}
	})
	if err := svc.ResyncEgressGateway(ctx); err != nil {
		t.Fatal(err)
	}
	if src, ok := rg.gw.Source(netip.MustParseAddr("10.244.9.9")); !ok || src.Spec.ID != parkedName {
		t.Fatalf("no view: %+v (%v)", src, ok)
	}
}

// M4 PR 10 (review of #1557, P3): with no live view of the pods (the
// driver's watch is down), a parked pod's entry the driver still lists at
// a stored sandbox's address must not win a full Sync. Both at one address,
// the gateway kept one at random, and a parked pod's shut entry shut the
// live sandbox off. The sandbox's entry wins every time: a parked pod runs
// no tenant code, and its claim attaches its own sandbox anyway.
func TestParkedEntryNeverWinsAStoredSandboxsAddress(t *testing.T) {
	ctx := context.Background()
	svc, rg, pod := newWarmPodService(t)
	sb, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine", NetworkAllowOut: []string{"pypi.org"}})
	if err != nil {
		t.Fatal(err)
	}
	ip := pod.ip(sb.ID)
	pod.view(func(w *warmPodDriver) {
		w.holders = nil
		w.parked = []runtime.ParkedAddress{{ID: parkedName, IP: ip}, {ID: "aerolvm-park-00000000000000bb", IP: "10.244.9.10"}}
	})
	for i := 0; i < 40; i++ {
		if err := svc.ResyncEgressGateway(ctx); err != nil {
			t.Fatal(err)
		}
		src, ok := rg.gw.Source(netip.MustParseAddr(ip))
		if !ok || src.Spec.ID != sb.ID || src.Blocked != 0 {
			t.Fatalf("full Sync %d with no view: the address is %+v (%v), want the sandbox %s, open", i, src, ok, sb.ID)
		}
	}
	// A parked pod at an address no sandbox claims keeps its shut entry.
	if src, ok := rg.gw.Source(netip.MustParseAddr("10.244.9.10")); !ok || src.Spec.ID != "aerolvm-park-00000000000000bb" || src.Blocked&egress.BlockAll == 0 {
		t.Fatalf("a parked pod nobody else claims: %+v (%v)", src, ok)
	}
}

// M4 PR 10 (review of #1557, P3): sandbox A's pod is being deleted, and the
// cluster has already given its address to sandbox B's new pod; A's row
// still says started (its pod's end not seen yet). The driver now counts a
// leaving pod as its address's holder only while no live pod has it
// (kubepod AddressHolders), so only B's pod holds it: A's row is left out of
// every full Sync, and B keeps its own rules. Before, both pods were
// holders, A's row was not taken as stale, and the Sync gave the address
// to A or B at random.
func TestLeavingPodsRowNeverWinsItsReusedAddress(t *testing.T) {
	ctx := context.Background()
	svc, rg, pod := newWarmPodService(t)
	a, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine", NetworkAllowOut: []string{"pypi.org"}})
	if err != nil {
		t.Fatal(err)
	}
	ip := pod.ip(a.ID)
	pod.set(func(d *gatewayPodDriver) { d.nextIP = ip })
	b, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine", NetworkAllowOut: []string{"example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	rowA, rowB := mustGet(t, svc, a.ID), mustGet(t, svc, b.ID)
	if rowA.ContainerIP != ip || rowB.ContainerIP != ip || rowA.Status != models.SandboxStatusStarted {
		t.Fatalf("setup: A %s %s, B %s", rowA.ContainerIP, rowA.Status, rowB.ContainerIP)
	}
	pod.view(func(w *warmPodDriver) { w.holders = map[string][]string{ip: {rowB.ContainerID}} })
	for i := 0; i < 40; i++ {
		if err := svc.ResyncEgressGateway(ctx); err != nil {
			t.Fatal(err)
		}
		if src, ok := rg.gw.Source(netip.MustParseAddr(ip)); !ok || src.Spec.ID != b.ID {
			t.Fatalf("full Sync %d: the address is %+v (%v), want B (%s)", i, src, ok, b.ID)
		}
	}
}
