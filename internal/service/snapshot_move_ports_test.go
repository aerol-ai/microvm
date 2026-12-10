package service

import (
	"context"
	"errors"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/caddy"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// portsMoverRuntime is the moving fake that records each allow-list push.
// onStart, if set, runs inside the start, with the lifecycle lock held.
type portsMoverRuntime struct {
	*fakeMoverRuntime
	mu      sync.Mutex
	pushes  [][]int
	onStart func()
}

func (r *portsMoverRuntime) Start(ctx context.Context, ref string) (*models.SandboxRuntimeState, error) {
	if r.onStart != nil {
		r.onStart()
	}
	return r.fakeMoverRuntime.Start(ctx, ref)
}

func (r *portsMoverRuntime) PushAllowedPorts(_ context.Context, _, _ string, ports []int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pushes = append(r.pushes, slices.Sorted(slices.Values(ports)))
	return nil
}

func (r *portsMoverRuntime) lastPush() []int {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.pushes) == 0 {
		return nil
	}
	return r.pushes[len(r.pushes)-1]
}

// portsCluster is the move stub as the leader would answer: AddExposedPort
// and RemoveExposedPort change the placement's ports (ports), as the FSM
// does, and are recorded. A test may still set ports directly, as a user's
// expose or unexpose elsewhere would. afterRead, if set, runs after each
// placement read, with its count, outside the stub's lock.
type portsCluster struct {
	*moveStubCluster
	mu        sync.Mutex
	added     map[int]cluster.ExposedPortRoute
	removed   []int
	removeErr error
	reads     int
	afterRead func(n int)
	// failReadsFrom, when set, fails every read from that count on (a
	// leader that stopped answering).
	failReadsFrom int
	// onRemove, if set, sees each RemoveExposedPort, the failed ones too.
	onRemove func(port int)
}

func (c *portsCluster) AddExposedPort(_ context.Context, _ string, port int, route cluster.ExposedPortRoute) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.added == nil {
		c.added = map[int]cluster.ExposedPortRoute{}
	}
	c.added[port] = route
	next := maps.Clone(c.ports)
	if next == nil {
		next = map[int]cluster.ExposedPortRoute{}
	}
	next[port] = route
	c.ports = next
	return nil
}

func (c *portsCluster) RemoveExposedPort(_ context.Context, _ string, port int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.onRemove != nil {
		c.onRemove(port)
	}
	if c.removeErr != nil {
		return c.removeErr
	}
	c.removed = append(c.removed, port)
	next := maps.Clone(c.ports)
	delete(next, port)
	c.ports = next
	return nil
}

func (c *portsCluster) PlacementOf(id string) (cluster.Placement, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.moveStubCluster.PlacementOf(id)
}

func (c *portsCluster) AuthoritativePlacementsByIDs(_ context.Context, ids []string) (map[string]cluster.Placement, error) {
	c.mu.Lock()
	out := make(map[string]cluster.Placement, len(ids))
	for _, id := range ids {
		out[id], _ = c.moveStubCluster.PlacementOf(id)
	}
	c.reads++
	n, hook, fail := c.reads, c.afterRead, c.failReadsFrom > 0 && c.reads >= c.failReadsFrom
	c.mu.Unlock()
	if hook != nil {
		hook(n)
	}
	if fail {
		return nil, errors.New("leader: no answer (fake)")
	}
	return out, nil
}

// recorded reports whether the placement has port now.
func (c *portsCluster) recorded(port int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.ports[port]
	return ok
}

// movedFirecracker moves a public Firecracker sandbox with ports exposed
// from worker-a to worker-b, up to the swap, and returns the target.
func movedFirecracker(t *testing.T, ports map[int]cluster.ExposedPortRoute) (*Service, *portsMoverRuntime, *portsCluster) {
	t.Helper()
	return movedFirecrackerSandbox(t, ports, true)
}

func movedFirecrackerSandbox(t *testing.T, ports map[int]cluster.ExposedPortRoute, public bool) (*Service, *portsMoverRuntime, *portsCluster) {
	t.Helper()
	ctx := context.Background()
	cipher, err := secrets.NewCipher("", filepath.Join(t.TempDir(), "cluster.key"))
	if err != nil {
		t.Fatal(err)
	}
	src, srcRT, _ := moveWorker(t, "worker-a", cipher)
	srcRT.snapshot = []byte("vm memory")
	if err := src.store.Create(ctx, &models.Sandbox{ID: "sb-vm", Name: "sb-vm", Image: "alpine", Runtime: models.RuntimeFirecracker,
		Status: models.SandboxStatusStarted, ContainerID: "vm", ToolboxToken: "guest-token", AllowPublicTraffic: &public}); err != nil {
		t.Fatal(err)
	}
	for port, route := range ports {
		if err := src.store.UpsertPort(ctx, models.ExposedPort{SandboxID: "sb-vm", Port: port, Protocol: route.Protocol,
			HostPort: route.HostPort, Visibility: route.Visibility}); err != nil {
			t.Fatal(err)
		}
	}
	srv := serveBundles(src, "worker-b")
	t.Cleanup(srv.Close)
	dst, dstRT, stub := moveWorker(t, "worker-b", cipher)
	dstC := &portsCluster{moveStubCluster: stub}
	dst.AttachCluster(dstC)
	rt := &portsMoverRuntime{fakeMoverRuntime: dstRT}
	dst.firecracker = rt
	// A moved start's replay never probes; a probe that is asked fails the
	// test instead of dialing 172.16.0.6 for real.
	dst.probeContainerPortFn = func(_ context.Context, _ string, port int) error {
		t.Errorf("port %d probed; a moved start's replay must not wait on its programs", port)
		return nil
	}
	dstC.srv = srv
	dstC.ports = ports
	if got := src.ReleaseForSnapshotMove(ctx, "sb-vm", "worker-b", "", "", ""); got != MoveReleased {
		t.Fatalf("release = %q", got)
	}
	if err := dst.ImportMove(ctx, "sb-vm", "worker-a", nil); err != nil {
		t.Fatalf("import: %v", err)
	}
	dstC.owner = "worker-b"
	return dst, rt, dstC
}

func portNumbers(t *testing.T, svc *Service) []int {
	t.Helper()
	got, err := svc.store.ListPorts(context.Background(), "sb-vm")
	if err != nil {
		t.Fatal(err)
	}
	var out []int
	for _, p := range got {
		out = append(out, p.Port)
	}
	slices.Sort(out)
	return out
}

// A Firecracker sandbox that moves keeps its exposed ports: the target has
// their rows (and so their routes) after the start, and the agent gets the
// list. Before, the target's store had none, its public URLs were gone, and
// the start's sync sent an empty list.
func TestSnapshotMoveKeepsExposedPorts(t *testing.T) {
	ctx := context.Background()
	dst, rt, _ := movedFirecracker(t, map[int]cluster.ExposedPortRoute{
		8080: {Protocol: models.ExposedPortProtocolHTTP},
		3000: {Protocol: models.ExposedPortProtocolHTTP},
	})
	if got := portNumbers(t, dst); len(got) != 0 {
		t.Fatalf("ports before the start = %v; the import writes the row only", got)
	}
	if err := dst.StartMoved(ctx, "sb-vm", "", nil); err != nil {
		t.Fatalf("start after the swap: %v", err)
	}
	if got := portNumbers(t, dst); !slices.Equal(got, []int{3000, 8080}) {
		t.Fatalf("ports after the start = %v, want [3000 8080]", got)
	}
	if got := rt.lastPush(); !slices.Equal(got, []int{3000, 8080}) {
		t.Fatalf("the agent's last list = %v, want [3000 8080]", got)
	}
	ports, err := dst.store.ListPorts(ctx, "sb-vm")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ports {
		if p.PublicURL == "" || !strings.Contains(p.PublicURL, "sb-vm") {
			t.Fatalf("port %d has public URL %q", p.Port, p.PublicURL)
		}
	}
	// The leader's retry of the start: nothing doubles.
	if err := dst.StartMoved(ctx, "sb-vm", "", nil); err != nil {
		t.Fatalf("second start: %v", err)
	}
	if got := portNumbers(t, dst); !slices.Equal(got, []int{3000, 8080}) {
		t.Fatalf("ports after a second start = %v", got)
	}
}

// A port that cannot be exposed again fails the start, so the leader tries
// it again; the ports that could be are kept, and the retry adds only what
// was missing.
func TestSnapshotMovePortReplayFailureIsRetried(t *testing.T) {
	ctx := context.Background()
	dst, _, dstC := movedFirecracker(t, map[int]cluster.ExposedPortRoute{
		8080: {Protocol: models.ExposedPortProtocolHTTP},
	})
	dstC.ports = map[int]cluster.ExposedPortRoute{
		8080: {Protocol: models.ExposedPortProtocolHTTP},
		9000: {Protocol: "sctp"},
	}
	err := dst.StartMoved(ctx, "sb-vm", "", nil)
	if err == nil || !strings.Contains(err.Error(), "its exposed ports") {
		t.Fatalf("start = %v, want the replay's error", err)
	}
	if row, _ := dst.store.Get(ctx, "sb-vm"); row.Status != models.SandboxStatusStarted {
		t.Fatalf("after a failed replay the sandbox is %s; the move already decided it runs here", row.Status)
	}
	if got := portNumbers(t, dst); !slices.Equal(got, []int{8080}) {
		t.Fatalf("ports after a failed replay = %v, want [8080]", got)
	}
	dstC.ports = map[int]cluster.ExposedPortRoute{8080: {Protocol: models.ExposedPortProtocolHTTP}}
	if err := dst.StartMoved(ctx, "sb-vm", "", nil); err != nil {
		t.Fatalf("retried start: %v", err)
	}
	if got := portNumbers(t, dst); !slices.Equal(got, []int{8080}) {
		t.Fatalf("ports after the retry = %v", got)
	}
}

// No ports, nothing replayed: a move of a sandbox with none is as before.
func TestSnapshotMoveWithoutPorts(t *testing.T) {
	dst, rt, _ := movedFirecracker(t, nil)
	if err := dst.StartMoved(context.Background(), "sb-vm", "", nil); err != nil {
		t.Fatalf("start: %v", err)
	}
	if got := portNumbers(t, dst); len(got) != 0 {
		t.Fatalf("ports = %v", got)
	}
	for _, p := range rt.pushes {
		if len(p) != 0 {
			t.Fatalf("pushes = %v; a sandbox with no ports got a list", rt.pushes)
		}
	}
}

// From the swap on, the target owns the sandbox, so a user's unexpose
// during the moved start lands here and leaves the leader's placement
// without the port. The replay reads the placement after the start, so the
// port stays gone; a copy read before the start brought it back (review of
// #1721, P2-1).
func TestSnapshotMoveUnexposeDuringTheStartStaysGone(t *testing.T) {
	ctx := context.Background()
	dst, rt, dstC := movedFirecracker(t, map[int]cluster.ExposedPortRoute{
		8080: {Protocol: models.ExposedPortProtocolHTTP},
		3000: {Protocol: models.ExposedPortProtocolHTTP},
	})
	rt.onStart = func() {
		// The v1 unexpose: UnexposePort removes the port from the leader's
		// placement itself, under the port's lock.
		if err := dst.UnexposePort(ctx, "sb-vm", 8080); err != nil {
			t.Errorf("unexpose: %v", err)
		}
	}
	if err := dst.StartMoved(ctx, "sb-vm", "", nil); err != nil {
		t.Fatalf("start after the swap: %v", err)
	}
	if got := portNumbers(t, dst); !slices.Equal(got, []int{3000}) {
		t.Fatalf("ports after the start = %v, want [3000]: the port unexposed during the start came back", got)
	}
	dstC.mu.Lock()
	_, readded := dstC.added[8080]
	dstC.mu.Unlock()
	if readded {
		t.Fatal("the replay wrote 8080 back to the leader's placement")
	}
	if got := rt.lastPush(); !slices.Equal(got, []int{3000}) {
		t.Fatalf("the agent's last list = %v, want [3000]", got)
	}
}

// tcpMoveTarget is a target with an L4 pool, in cluster mode as in
// production, so a TCP port's replay goes through allocateHostPort's
// preferred-port path (the cluster reservation, then the local one).
func tcpMoveTarget(dst *Service) {
	dst.cfg.EnableCluster = true
	dst.cfg.L4PortRangeStart = 30500
	dst.cfg.L4PortRangeEnd = 30510
}

// A moved TCP port keeps the host port its clients dial: the source's, from
// the placement, never another from the pool (review of #1721, P2-2).
func TestSnapshotMoveTCPPortKeepsItsHostPort(t *testing.T) {
	ctx := context.Background()
	dst, _, dstC := movedFirecracker(t, map[int]cluster.ExposedPortRoute{
		5432: {Protocol: models.ExposedPortProtocolTCP, HostPort: 30505, PublicURL: "tcp://sandbox.test:30505"},
		8080: {Protocol: models.ExposedPortProtocolHTTP},
	})
	tcpMoveTarget(dst)
	if err := dst.StartMoved(ctx, "sb-vm", "", nil); err != nil {
		t.Fatalf("start after the swap: %v", err)
	}
	row, err := dst.store.Get(ctx, "sb-vm")
	if err != nil {
		t.Fatal(err)
	}
	e := findExposure(row, 5432)
	if e == nil || e.Protocol != models.ExposedPortProtocolTCP || e.HostPort != 30505 {
		t.Fatalf("TCP port after the move = %+v, want host port 30505", e)
	}
	dstC.mu.Lock()
	defer dstC.mu.Unlock()
	if got := dstC.added[5432]; got.HostPort != 30505 {
		t.Fatalf("the placement's route for 5432 = %+v, want host port 30505", got)
	}
	if slices.Contains(dstC.removed, 5432) {
		t.Fatal("the placement lost 5432")
	}
}

// A moved TCP port whose host port another sandbox holds on the target is
// parked, not given another port (ErrPreferredHostPortUnavailable): the
// start fails so the leader tries again, the HTTP ports are still exposed,
// and the placement keeps 5432's entry with its host port.
func TestSnapshotMoveTCPHostPortTakenOnTheTarget(t *testing.T) {
	ctx := context.Background()
	dst, _, dstC := movedFirecracker(t, map[int]cluster.ExposedPortRoute{
		5432: {Protocol: models.ExposedPortProtocolTCP, HostPort: 30505, PublicURL: "tcp://sandbox.test:30505"},
		8080: {Protocol: models.ExposedPortProtocolHTTP},
	})
	tcpMoveTarget(dst)
	now := time.Now().UTC()
	if err := dst.store.Create(ctx, &models.Sandbox{ID: "sb-other", Image: "alpine", Status: models.SandboxStatusStarted,
		ContainerIP: "10.0.0.3", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if res, err := dst.store.TryReserveHostPort(ctx, "sb-other", 22, 30505, models.ExposedPortProtocolTCP, "tcp://sandbox.test:30505", now); err != nil || !res.Reserved {
		t.Fatalf("seed the other sandbox's host port: %+v, %v", res, err)
	}
	err := dst.StartMoved(ctx, "sb-vm", "", nil)
	if !errors.Is(err, ErrPreferredHostPortUnavailable) {
		t.Fatalf("start = %v, want ErrPreferredHostPortUnavailable", err)
	}
	if row, _ := dst.store.Get(ctx, "sb-vm"); row.Status != models.SandboxStatusStarted {
		t.Fatalf("the sandbox is %s; the move already decided it runs here", row.Status)
	}
	if got := portNumbers(t, dst); !slices.Equal(got, []int{8080}) {
		t.Fatalf("ports = %v, want [8080]: the HTTP port is exposed, 5432 parked", got)
	}
	other, err := dst.store.Get(ctx, "sb-other")
	if err != nil {
		t.Fatal(err)
	}
	if e := findExposure(other, 22); e == nil || e.HostPort != 30505 {
		t.Fatalf("the other sandbox's port = %+v; its host port must stay its own", e)
	}
	dstC.mu.Lock()
	defer dstC.mu.Unlock()
	if slices.Contains(dstC.removed, 5432) {
		t.Fatal("the placement lost 5432's entry; a park keeps it")
	}
	for port, route := range dstC.added {
		if port == 5432 && route.HostPort != 30505 {
			t.Fatalf("the placement's 5432 moved to host port %d", route.HostPort)
		}
	}
}

// A token-gated port stays gated after the move: its row, its route (the
// ingress proxy's, never the direct one), the placement's record, and the
// agent's allow list, which leaves it out (review of #1721, P2-2).
func TestSnapshotMoveTokenPortStaysGated(t *testing.T) {
	ctx := context.Background()
	dst, rt, dstC := movedFirecracker(t, map[int]cluster.ExposedPortRoute{
		3000: {Protocol: models.ExposedPortProtocolHTTP, Visibility: models.ExposedPortVisibilityToken},
		4000: {Protocol: models.ExposedPortProtocolHTTP},
	})
	dst.cfg.EnableCaddy = true
	dst.cfg.Domain = "sandbox.test"
	dst.caddy = caddy.New(dst.cfg)
	w := &gateRouteWriter{}
	dst.setRouteWriter(w)
	if err := dst.StartMoved(ctx, "sb-vm", "", nil); err != nil {
		t.Fatalf("start after the swap: %v", err)
	}
	row, err := dst.store.Get(ctx, "sb-vm")
	if err != nil {
		t.Fatal(err)
	}
	if e := findExposure(row, 3000); e == nil || !e.TokenGated() {
		t.Fatalf("port 3000 after the move = %+v, want token-gated", e)
	}
	if e := findExposure(row, 4000); e == nil || e.TokenGated() {
		t.Fatalf("port 4000 after the move = %+v, want public", e)
	}
	if w.shape(3000) != "ingress" || w.shape(4000) != "direct" {
		t.Fatalf("routes: 3000 %q, 4000 %q", w.shape(3000), w.shape(4000))
	}
	dstC.mu.Lock()
	vis := dstC.added[3000].Visibility
	dstC.mu.Unlock()
	if vis != models.ExposedPortVisibilityToken {
		t.Fatalf("the placement's 3000 visibility = %q", vis)
	}
	if got := rt.lastPush(); !slices.Equal(got, []int{4000}) {
		t.Fatalf("the agent's last list = %v, want [4000] (a token port goes through the ingress proxy only)", got)
	}
}

// A private sandbox (no ports) stays private after the move: nothing is
// replayed, so nothing flips it public (private by default).
func TestSnapshotMovePrivateSandboxStaysPrivate(t *testing.T) {
	ctx := context.Background()
	dst, _, _ := movedFirecrackerSandbox(t, nil, false)
	if err := dst.StartMoved(ctx, "sb-vm", "", nil); err != nil {
		t.Fatalf("start: %v", err)
	}
	row, err := dst.store.Get(ctx, "sb-vm")
	if err != nil {
		t.Fatal(err)
	}
	if sandboxAllowsPublicTraffic(row) {
		t.Fatal("a private sandbox came out of its move public")
	}
}

// The replay's own look at the placement, after the start, refuses as the
// start's does: if the placement no longer names this node, nothing is
// replayed here, and the start says why.
func TestSnapshotMovePlacementChangedDuringTheStart(t *testing.T) {
	ctx := context.Background()
	dst, _, dstC := movedFirecracker(t, map[int]cluster.ExposedPortRoute{
		8080: {Protocol: models.ExposedPortProtocolHTTP},
	})
	rt := dst.firecracker.(*portsMoverRuntime)
	rt.onStart = func() { dstC.owner = "worker-c" }
	err := dst.StartMoved(ctx, "sb-vm", "", nil)
	if !errors.Is(err, errMoveStartUnsettled) || !strings.Contains(err.Error(), "its exposed ports") {
		t.Fatalf("start = %v, want the replay's refusal", err)
	}
	if got := portNumbers(t, dst); len(got) != 0 {
		t.Fatalf("ports = %v; a placement that no longer names this node replays nothing", got)
	}
}

// A sandbox with external-storage mounts does not move with its memory:
// the target could not attach them again. Its release is refused before
// anything stops, as a move the leader may try elsewhere.
func TestSnapshotMoveRefusesASandboxWithMounts(t *testing.T) {
	ctx := context.Background()
	cipher, err := secrets.NewCipher("", filepath.Join(t.TempDir(), "cluster.key"))
	if err != nil {
		t.Fatal(err)
	}
	src, _, _ := moveWorker(t, "worker-a", cipher)
	if err := src.store.Create(ctx, &models.Sandbox{ID: "sb-mnt", Name: "sb-mnt", Image: "alpine", Runtime: models.RuntimeFirecracker,
		Status: models.SandboxStatusStarted, ContainerID: "vm"}); err != nil {
		t.Fatal(err)
	}
	if err := src.store.PutMounts(ctx, "sb-mnt", []byte(`[{"sealed":"x"}]`)); err != nil {
		t.Fatal(err)
	}
	got := src.ReleaseForSnapshotMove(ctx, "sb-mnt", "worker-b", "", "", "")
	if !strings.HasPrefix(got, cluster.MoveRefusedPrefix) {
		t.Fatalf("release = %q, want a refusal", got)
	}
	if row, _ := src.store.Get(ctx, "sb-mnt"); row.Status != models.SandboxStatusStarted {
		t.Fatalf("the refused sandbox is %s; a refusal stops nothing", row.Status)
	}
}
