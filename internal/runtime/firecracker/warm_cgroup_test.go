package firecracker

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	vmmpool "github.com/aerol-ai/microvm/internal/pool/vmm"
	"github.com/aerol-ai/microvm/pkg/createtiming"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// warmClaimRequest is a template create the warm fixture serves.
func warmClaimRequest() models.CreateSandboxRequest {
	return models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 128, DiskGB: 1, TemplateID: "tpl-warm"}
}

// resumed reports whether the claim has resumed the VM.
func (c *fakeClient) resumed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Contains(c.restOrder, "PatchVM:Resumed")
}

// A claimed warm VM moves into the sandbox's own group while the claim
// resumes it and talks to its guest (one move waits out an RCU grace
// period in the kernel: 30-55 ms of fc_register in a worker pod, M2 (a)
// run m2a-pod-1202c), and the create returns only once the move ended, so
// the lease fence can freeze the VM alone from then on. The wait is
// fc_warm_cgroup, the move's own time its desc, and register's parts are
// stages of their own after it.
func TestWarmClaimMovesTheVMBesideTheClaim(t *testing.T) {
	host := stubVMMHost(t)
	f := newDriverFixture(t)
	_, handle := stageWarmFixture(t, f)
	stageWarmTemplate(t, f, false)
	handle.pid = 4321

	started := make(chan struct{})
	var once sync.Once
	var mu sync.Mutex
	var calls []string
	sawResume, moveEnded := false, false
	moveVMMToCgroup = func(pid int, group string) error {
		mu.Lock()
		first := len(calls) == 0
		calls = append(calls, group)
		mu.Unlock()
		if first {
			once.Do(func() { close(started) })
			// The claim goes on while the move runs: it resumes the VM.
			for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) && !f.client.resumed(); {
				time.Sleep(time.Millisecond)
			}
			time.Sleep(20 * time.Millisecond)
			mu.Lock()
			sawResume, moveEnded = f.client.resumed(), true
			mu.Unlock()
		}
		host.mu.Lock()
		host.placed[pid] = group
		host.mu.Unlock()
		return nil
	}
	oldGroupOf := vmmGroupOfPID
	t.Cleanup(func() { vmmGroupOfPID = oldGroupOf })
	vmmGroupOfPID = func(pid int) (string, bool, error) { return host.placedIn(pid), true, nil }
	startedBeforeDrives := false
	f.client.patchDriveHook = func(string, firecracker.DrivePatch) error {
		select {
		case <-started:
			startedBeforeDrives = true
		case <-time.After(5 * time.Second):
		}
		return nil
	}

	ctx, timing := createtiming.With(context.Background())
	if _, err := f.driver.Create(ctx, warmClaimRequest(), "sb-warm-move", "tok", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !startedBeforeDrives {
		t.Fatal("the move did not start before the claim patched the drives: it is not beside the claim")
	}
	if !sawResume {
		t.Fatal("the claim waited for the move before it resumed the VM")
	}
	if !moveEnded {
		t.Fatal("the create returned before the VM's move into its own group ended")
	}
	if !slices.Equal(calls, []string{"sb-warm-move"}) {
		t.Fatalf("moves %v, want one, into the sandbox's group: register moves only after a failed early move", calls)
	}
	if got := host.placedIn(4321); got != "sb-warm-move" {
		t.Fatalf("VM in group %q at return, want sb-warm-move", got)
	}
	if err := f.driver.FenceReady("sb-warm-move"); err != nil {
		t.Fatalf("the lease fence cannot freeze the claimed VM alone at return: %v", err)
	}

	var order []string
	desc := ""
	for _, st := range timing.Stages() {
		switch st.Name {
		case "fc_resume", "fc_warm_cgroup", "fc_register_rss", "fc_register_cgroup", "fc_register_record":
			order = append(order, st.Name)
		}
		if st.Name == "fc_warm_cgroup" {
			desc = st.Desc
		}
	}
	want := []string{"fc_resume", "fc_warm_cgroup", "fc_register_rss", "fc_register_cgroup", "fc_register_record"}
	if !slices.Equal(order, want) {
		t.Fatalf("stages %v, want %v", order, want)
	}
	if !strings.HasPrefix(desc, "move_") || !strings.HasSuffix(desc, "ms") {
		t.Fatalf("fc_warm_cgroup desc %q, want the move's own time", desc)
	}
}

// A claim that fails after the move started waits for it, shuts the VM
// down and only then removes the sandbox's group, which the move made: no
// write to cgroup.procs races the VM's exit and no empty group is left.
// A claim with no pid to move removes nothing.
func TestWarmClaimRollbackWaitsForTheMove(t *testing.T) {
	stubVMMHost(t)
	f := newDriverFixture(t)
	_, handle := stageWarmFixture(t, f)
	stageWarmTemplate(t, f, false)
	handle.pid = 4322
	f.client.drivePatchErr = errors.New("synthetic PATCH drive failure")

	var mu sync.Mutex
	var events []string
	moveVMMToCgroup = func(int, string) error {
		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		events = append(events, "move")
		mu.Unlock()
		return nil
	}
	oldDrop := dropVMMGroup
	t.Cleanup(func() { dropVMMGroup = oldDrop })
	dropVMMGroup = func(group string) {
		handle.mu.Lock()
		down := handle.shutdowns
		handle.mu.Unlock()
		mu.Lock()
		events = append(events, "drop:"+group)
		if down != 1 {
			events = append(events, "drop before shutdown")
		}
		mu.Unlock()
	}

	if _, err := f.driver.Create(context.Background(), warmClaimRequest(), "sb-warm-undo", "tok", nil); err == nil {
		t.Fatal("Create returned nil on an injected PATCH drive failure")
	}
	mu.Lock()
	got := slices.Clone(events)
	mu.Unlock()
	if want := []string{"move", "drop:sb-warm-undo"}; !slices.Equal(got, want) {
		t.Fatalf("rollback %v, want %v", got, want)
	}

	// No pid: nothing moved, nothing removed.
	g := newDriverFixture(t)
	stageWarmFixture(t, g)
	stageWarmTemplate(t, g, false)
	g.client.drivePatchErr = errors.New("synthetic PATCH drive failure")
	mu.Lock()
	events = nil
	mu.Unlock()
	if _, err := g.driver.Create(context.Background(), warmClaimRequest(), "sb-warm-nopid", "tok", nil); err == nil {
		t.Fatal("Create returned nil on an injected PATCH drive failure")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(events) != 0 {
		t.Fatalf("a claim with no VM pid moved or removed a group: %v", events)
	}
}

// When the early move fails, register's placeVMM tries again, as before
// the move ran early, and the stage says it failed.
func TestWarmClaimRetriesAFailedEarlyMove(t *testing.T) {
	host := stubVMMHost(t)
	f := newDriverFixture(t)
	_, handle := stageWarmFixture(t, f)
	stageWarmTemplate(t, f, false)
	handle.pid = 4323
	var mu sync.Mutex
	calls := 0
	moveVMMToCgroup = func(pid int, group string) error {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		if n == 1 {
			return errors.New("synthetic cgroup write failure")
		}
		host.mu.Lock()
		host.placed[pid] = group
		host.mu.Unlock()
		return nil
	}

	ctx, timing := createtiming.With(context.Background())
	if _, err := f.driver.Create(ctx, warmClaimRequest(), "sb-warm-retry", "tok", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 2 || host.placedIn(4323) != "sb-warm-retry" {
		t.Fatalf("moves %d, group %q; want register's retry to place the VM", calls, host.placedIn(4323))
	}
	i := slices.IndexFunc(timing.Stages(), func(s createtiming.Stage) bool { return s.Name == "fc_warm_cgroup" })
	if i < 0 || timing.Stages()[i].Desc != "failed" {
		t.Fatalf("stages %v, want fc_warm_cgroup desc=failed", timing.Stages())
	}
}

// Nothing runs early where placeVMM would not move: no pid, or split mode,
// whose root helper starts each VM in its group. A nil placement's wait and
// join return at once, and a host that cannot move VMs is no failure.
func TestStartPlaceVMMSkips(t *testing.T) {
	stubVMMHost(t)
	moveVMMToCgroup = func(int, string) error { return errVMMAdoptionUnsupported }
	d, _, logs := adoptDriver(t)
	if d.startPlaceVMM("sb-x", 0) != nil {
		t.Fatal("a VM with no pid was moved")
	}
	var none *vmmPlacement
	none.wait()
	none.join(context.Background(), d, "sb-x")

	ctx, timing := createtiming.With(context.Background())
	p := d.startPlaceVMM("sb-x", 7)
	p.join(ctx, d, "sb-x")
	st := timing.Stages()
	if len(st) != 1 || st[0].Name != "fc_warm_cgroup" || !strings.HasPrefix(st[0].Desc, "move_") {
		t.Fatalf("stages %v, want one fc_warm_cgroup", st)
	}
	if logs.Len() != 0 {
		t.Fatalf("a host without cgroup v2 was logged as a failure: %s", logs)
	}

	s, _, _, _ := splitDriver(t, newFakeSplit(t))
	if s.startPlaceVMM("sb-x", 7) != nil {
		t.Fatal("a split VM was moved")
	}
}

// A create the pool did not serve records no fc_warm_acquire: an empty
// pool, and a slot loaded from an earlier snapshot of the template, which
// is let go (both take the cold path, with no fc_warm). A hit records it.
func TestWarmAcquireStageOnlyOnAHit(t *testing.T) {
	stage := func(timing *createtiming.CreateTiming) bool {
		return slices.ContainsFunc(timing.Stages(), func(s createtiming.Stage) bool { return s.Name == "fc_warm_acquire" })
	}
	miss := newDriverFixture(t)
	pool, _ := stageWarmFixture(t, miss)
	stageWarmTemplate(t, miss, false)
	pool.acquireEr = vmmpool.ErrNoLoadedSlot
	ctx, timing := createtiming.With(context.Background())
	if _, err := miss.driver.Create(ctx, warmClaimRequest(), "sb-acq-miss", "tok", nil); err != nil {
		t.Fatalf("Create on a miss: %v", err)
	}
	if stage(timing) {
		t.Fatalf("a pool miss recorded fc_warm_acquire: %v", timing.Stages())
	}

	stale := newDriverFixture(t)
	stageWarmFixture(t, stale)
	tpl, checksum := writableRootSnapshot(t)
	stale.driver.SetTemplateResolver(&fakeTemplateResolver{rootfsPath: tpl.rootfs, hasSnapshot: true, hasOverlay: true,
		snapshotMemoryPath: tpl.mem, snapshotStatePath: tpl.state, snapshotVsockCID: 200,
		snapshotChecksum: checksum, snapshotOverlayPath: tpl.overlay})
	ctx, timing = createtiming.With(context.Background())
	if _, err := stale.driver.Create(ctx, models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 128, TemplateID: "tpl-warm"},
		"sb-acq-stale", "tok", nil); err != nil {
		t.Fatalf("Create with a stale slot: %v", err)
	}
	if stage(timing) {
		t.Fatalf("a slot from an earlier snapshot recorded fc_warm_acquire: %v", timing.Stages())
	}

	hit := newDriverFixture(t)
	stageWarmFixture(t, hit)
	stageWarmTemplate(t, hit, false)
	ctx, timing = createtiming.With(context.Background())
	if _, err := hit.driver.Create(ctx, warmClaimRequest(), "sb-acq-hit", "tok", nil); err != nil {
		t.Fatalf("Create on a hit: %v", err)
	}
	if !stage(timing) {
		t.Fatalf("a hit recorded no fc_warm_acquire: %v", timing.Stages())
	}
}
