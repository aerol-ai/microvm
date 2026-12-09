package service

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// portsMoverRuntime is the moving fake that records each allow-list push.
type portsMoverRuntime struct {
	*fakeMoverRuntime
	mu     sync.Mutex
	pushes [][]int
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

// movedFirecracker moves a Firecracker sandbox with ports exposed from
// worker-a to worker-b, up to the swap, and returns the target.
func movedFirecracker(t *testing.T, ports map[int]cluster.ExposedPortRoute) (*Service, *portsMoverRuntime, *moveStubCluster) {
	t.Helper()
	ctx := context.Background()
	cipher, err := secrets.NewCipher("", filepath.Join(t.TempDir(), "cluster.key"))
	if err != nil {
		t.Fatal(err)
	}
	src, srcRT, _ := moveWorker(t, "worker-a", cipher)
	srcRT.snapshot = []byte("vm memory")
	allowPublic := true
	if err := src.store.Create(ctx, &models.Sandbox{ID: "sb-vm", Name: "sb-vm", Image: "alpine", Runtime: models.RuntimeFirecracker,
		Status: models.SandboxStatusStarted, ContainerID: "vm", ToolboxToken: "guest-token", AllowPublicTraffic: &allowPublic}); err != nil {
		t.Fatal(err)
	}
	for port, route := range ports {
		if err := src.store.UpsertPort(ctx, models.ExposedPort{SandboxID: "sb-vm", Port: port, Protocol: route.Protocol}); err != nil {
			t.Fatal(err)
		}
	}
	srv := serveBundles(src, "worker-b")
	t.Cleanup(srv.Close)
	dst, dstRT, dstC := moveWorker(t, "worker-b", cipher)
	rt := &portsMoverRuntime{fakeMoverRuntime: dstRT}
	dst.firecracker = rt
	// The exposes below would probe 172.16.0.6 for real.
	dst.probeContainerPortFn = func(context.Context, string, int) error { return nil }
	dstC.srv = srv
	dstC.ports = ports
	if got := src.ReleaseForSnapshotMove(ctx, "sb-vm", "worker-b", "", ""); got != MoveReleased {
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
