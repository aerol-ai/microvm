package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/caddy"
	"github.com/aerol-ai/microvm/pkg/models"
)

// routeLog records the route writes the tests here look at, in order.
type routeLog struct {
	noopRouteWriter
	mu  sync.Mutex
	ops []string
	// failUpsert, when set, fails every HTTP route write.
	failUpsert error
}

func (w *routeLog) add(op string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.ops = append(w.ops, op)
}

func (w *routeLog) list() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.ops)
}

func (w *routeLog) UpsertPortRoute(_ context.Context, _, _ string, port int, _ ...caddy.HTTPRouteOptions) error {
	w.add(fmt.Sprintf("http-upsert %d", port))
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.failUpsert
}

func (w *routeLog) DeletePortRoute(_ context.Context, _ string, port int) error {
	w.add(fmt.Sprintf("http-delete %d", port))
	return nil
}

func (w *routeLog) UpsertTCPRoute(_ context.Context, _, _ string, _, hostPort int) error {
	w.add(fmt.Sprintf("tcp-upsert %d", hostPort))
	return nil
}

func (w *routeLog) DeleteTCPRoute(_ context.Context, hostPort int) error {
	w.add(fmt.Sprintf("tcp-delete %d", hostPort))
	return nil
}

// An unexpose at any point of a moved sandbox's port replay ends with the
// port gone: no row, no record in the leader's placement, not in the
// agent's list. The replay looks the port up again under the port's lock
// and exposes it in the same locked step, and UnexposePort removes the
// record under that lock, so an unexpose lands before the look (the port is
// skipped) or after the expose (it removes it). Before, the replay exposed
// from a read made outside the lock, and the handler removed the record
// after the unexpose's lock, so an unexpose between the two came back
// after its 204 (review of #1721).
func TestUnexposeAtEachPointOfTheMovedReplay(t *testing.T) {
	for _, tc := range []struct {
		name string
		// arm sets the unexpose up; wait, if it returns one, is called
		// after the start, for an unexpose that runs on its own.
		arm func(t *testing.T, dst *Service, rt *portsMoverRuntime, dstC *portsCluster) (wait func())
	}{
		{
			name: "during the start, before the replay reads the placement",
			arm: func(t *testing.T, dst *Service, rt *portsMoverRuntime, _ *portsCluster) func() {
				rt.onStart = func() { unexposeOrFail(t, dst) }
				return nil
			},
		},
		{
			name: "after the replay read the placement, before the port's lock",
			arm: func(t *testing.T, dst *Service, _ *portsMoverRuntime, dstC *portsCluster) func() {
				dstC.afterReadFrom(2, func() { unexposeOrFail(t, dst) })
				return nil
			},
		},
		{
			name: "while the replay holds the port's lock",
			arm: func(t *testing.T, dst *Service, _ *portsMoverRuntime, dstC *portsCluster) func() {
				done := make(chan error, 1)
				dstC.afterReadFrom(3, func() {
					// The replay's own look, under the port's lock: the
					// unexpose must wait for the expose. 50 ms is long
					// enough for one that does not wait to finish first.
					go func() { done <- dst.UnexposePort(context.Background(), "sb-vm", 8080) }()
					time.Sleep(50 * time.Millisecond)
				})
				return func() {
					select {
					case err := <-done:
						if err != nil {
							t.Errorf("unexpose: %v", err)
						}
					case <-time.After(10 * time.Second):
						t.Fatal("the replay never looked the port up under its lock")
					}
				}
			},
		},
		{
			name: "after the replay",
			arm: func(*testing.T, *Service, *portsMoverRuntime, *portsCluster) func() {
				return nil
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			dst, rt, dstC := movedFirecracker(t, map[int]cluster.ExposedPortRoute{
				8080: {Protocol: models.ExposedPortProtocolHTTP},
			})
			wait := tc.arm(t, dst, rt, dstC)
			if err := dst.StartMoved(ctx, "sb-vm", "", nil); err != nil {
				t.Fatalf("start after the swap: %v", err)
			}
			if wait != nil {
				wait()
			}
			if tc.name == "after the replay" {
				if got := portNumbers(t, dst); !slices.Equal(got, []int{8080}) {
					t.Fatalf("ports after the replay = %v, want [8080]", got)
				}
				unexposeOrFail(t, dst)
			}
			if got := portNumbers(t, dst); len(got) != 0 {
				t.Fatalf("ports = %v: the unexposed port came back", got)
			}
			if dstC.recorded(8080) {
				t.Fatal("the leader's placement still records 8080: a recreate or a later move would bring it back")
			}
			if got := rt.lastPush(); len(got) != 0 {
				t.Fatalf("the agent's last list = %v, want []", got)
			}
		})
	}
}

func unexposeOrFail(t *testing.T, s *Service) {
	t.Helper()
	if err := s.UnexposePort(context.Background(), "sb-vm", 8080); err != nil {
		t.Errorf("unexpose: %v", err)
	}
}

// afterReadFrom runs hook once, after the nth placement read from now.
func (c *portsCluster) afterReadFrom(n int, hook func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	at := c.reads + n
	var once sync.Once
	c.afterRead = func(got int) {
		if got == at {
			once.Do(hook)
		}
	}
}

// An unexpose the leader cannot record fails (ErrPortRecordUnavailable, a
// 503) and leaves the port exposed everywhere, its route put back, instead
// of a 204 with the placement still holding the port for the next recreate
// to bring back. A retry removes it, and a recreate's replay then finds
// nothing to add (CLAUDE.md rule 4: the rollback rule is in UnexposePort's
// comment).
func TestUnexposeKeepsThePortWhenTheClusterCannotRecordIt(t *testing.T) {
	ctx := context.Background()
	dst, _, dstC := movedFirecracker(t, map[int]cluster.ExposedPortRoute{
		8080: {Protocol: models.ExposedPortProtocolHTTP},
	})
	w := &routeLog{}
	dst.setRouteWriter(w)
	if err := dst.StartMoved(ctx, "sb-vm", "", nil); err != nil {
		t.Fatalf("start: %v", err)
	}
	dstC.mu.Lock()
	dstC.removeErr = errors.New("no leader")
	dstC.mu.Unlock()
	before := len(w.list())
	err := dst.UnexposePort(ctx, "sb-vm", 8080)
	if !errors.Is(err, ErrPortRecordUnavailable) {
		t.Fatalf("unexpose with no leader = %v, want ErrPortRecordUnavailable", err)
	}
	if got := w.list()[before:]; !slices.Equal(got, []string{"http-delete 8080", "http-upsert 8080"}) {
		t.Fatalf("route writes = %v, want the route deleted, then put back", got)
	}
	if got := portNumbers(t, dst); !slices.Equal(got, []int{8080}) {
		t.Fatalf("ports after a failed unexpose = %v, want [8080] kept", got)
	}
	if !dstC.recorded(8080) {
		t.Fatal("the placement lost 8080 on a failed unexpose")
	}
	dstC.mu.Lock()
	dstC.removeErr = nil
	dstC.mu.Unlock()
	// The retry after the 503 is a plain unexpose: the route deleted once,
	// one removal, no route put back.
	before = len(w.list())
	dstC.mu.Lock()
	removedBefore := len(dstC.removed)
	dstC.mu.Unlock()
	if err := dst.UnexposePort(ctx, "sb-vm", 8080); err != nil {
		t.Fatalf("retried unexpose: %v", err)
	}
	if got := portNumbers(t, dst); len(got) != 0 || dstC.recorded(8080) {
		t.Fatalf("after the retry: ports %v, recorded %v", got, dstC.recorded(8080))
	}
	dstC.mu.Lock()
	removedByRetry := dstC.removed[removedBefore:]
	dstC.mu.Unlock()
	if got := w.list()[before:]; !slices.Equal(got, []string{"http-delete 8080"}) || !slices.Equal(removedByRetry, []int{8080}) {
		t.Fatalf("the retry wrote routes %v and removals %v, want one delete and one removal", got, removedByRetry)
	}
	// An unexpose of the port now gone succeeds and writes what an unexpose
	// of an unknown port always wrote: the legacy route delete (best effort)
	// and the idempotent placement removal the v1 handler sent before (a
	// no-op in the FSM). No route is put back and no row is written.
	before = len(w.list())
	if err := dst.UnexposePort(ctx, "sb-vm", 8080); err != nil {
		t.Fatalf("unexpose of a port already gone: %v", err)
	}
	if got := w.list()[before:]; !slices.Equal(got, []string{"http-delete 8080"}) {
		t.Fatalf("an unexpose of a gone port wrote routes %v", got)
	}
	if got := portNumbers(t, dst); len(got) != 0 || dstC.recorded(8080) {
		t.Fatalf("after a repeat: ports %v, recorded %v", got, dstC.recorded(8080))
	}
	// A failover recreate replays what the placement records: nothing.
	p, _ := dstC.PlacementOf("sb-vm")
	if err := dst.replayClusterExposedPorts(ctx, "sb-vm", cluster.ExposedPortRoutesForPlacement(p)); err != nil {
		t.Fatal(err)
	}
	if got := portNumbers(t, dst); len(got) != 0 {
		t.Fatalf("a recreate brought back %v", got)
	}
}

// CLAUDE.md rule 5: a TCP port's unexpose gives its host port back in the
// placement only after its route is gone, and locally (the row) last. If
// the placement cannot record it, the route is put back on the same host
// port and the host port stays this sandbox's: no other sandbox can take it.
func TestUnexposeTCPGivesTheHostPortBackAfterItsRoute(t *testing.T) {
	for _, fail := range []bool{false, true} {
		name := "the placement records it"
		if fail {
			name = "the placement cannot record it"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			dst, _, dstC := movedFirecracker(t, map[int]cluster.ExposedPortRoute{
				5432: {Protocol: models.ExposedPortProtocolTCP, HostPort: 30505, PublicURL: "tcp://sandbox.test:30505"},
			})
			tcpMoveTarget(dst)
			w := &routeLog{}
			dst.setRouteWriter(w)
			if err := dst.StartMoved(ctx, "sb-vm", "", nil); err != nil {
				t.Fatalf("start: %v", err)
			}

			dstC.mu.Lock()
			dstC.onRemove = func(port int) { w.add(fmt.Sprintf("cluster-remove %d", port)) }
			if fail {
				dstC.removeErr = errors.New("no leader")
			}
			dstC.mu.Unlock()
			before := len(w.list())
			err := dst.UnexposePort(ctx, "sb-vm", 5432)
			routes := w.list()[before:]
			now := time.Now().UTC()
			if err := dst.store.Create(ctx, &models.Sandbox{ID: "sb-other", Image: "alpine", Status: models.SandboxStatusStarted,
				ContainerIP: "10.0.0.3", CreatedAt: now, UpdatedAt: now}); err != nil {
				t.Fatal(err)
			}
			res, rerr := dst.store.TryReserveHostPort(ctx, "sb-other", 22, 30505, models.ExposedPortProtocolTCP, "tcp://sandbox.test:30505", now)
			if rerr != nil {
				t.Fatal(rerr)
			}
			if fail {
				if !errors.Is(err, ErrPortRecordUnavailable) {
					t.Fatalf("unexpose = %v, want ErrPortRecordUnavailable", err)
				}
				if !slices.Equal(routes, []string{"tcp-delete 30505", "cluster-remove 5432", "tcp-upsert 30505"}) {
					t.Fatalf("writes = %v, want the route deleted, the placement asked, then the route put back on 30505", routes)
				}
				row, _ := dst.store.Get(ctx, "sb-vm")
				if e := findExposure(row, 5432); e == nil || e.HostPort != 30505 {
					t.Fatalf("5432 after a failed unexpose = %+v, want it kept on 30505", e)
				}
				if res.Reserved {
					t.Fatal("another sandbox took 30505 while this one still holds it")
				}
				if !dstC.recorded(5432) {
					t.Fatal("the placement lost 5432")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpose: %v", err)
			}
			if !slices.Equal(routes, []string{"tcp-delete 30505", "cluster-remove 5432"}) {
				t.Fatalf("writes = %v, want the route deleted, then the placement told", routes)
			}
			if !res.Reserved {
				t.Fatal("30505 was not given back")
			}
		})
	}
}

// noopReads is the single-node cluster (cluster.Noop, what New attaches)
// that counts what it is asked.
type noopReads struct {
	*cluster.Noop
	mu      sync.Mutex
	reads   int
	removes int
}

func (c *noopReads) AuthoritativePlacementsByIDs(ctx context.Context, ids []string) (map[string]cluster.Placement, error) {
	c.mu.Lock()
	c.reads++
	c.mu.Unlock()
	return c.Noop.AuthoritativePlacementsByIDs(ctx, ids)
}

func (c *noopReads) PlacementOf(id string) (cluster.Placement, bool) {
	c.mu.Lock()
	c.reads++
	c.mu.Unlock()
	return c.Noop.PlacementOf(id)
}

func (c *noopReads) RemoveExposedPort(ctx context.Context, id string, port int) error {
	c.mu.Lock()
	c.removes++
	c.mu.Unlock()
	return c.Noop.RemoveExposedPort(ctx, id, port)
}

// On a single node (cluster mode off, the no-op cluster) an unexpose is as
// it was: it succeeds, deletes the route and the row, reads no placement,
// and has no new way to fail (the no-op cluster's removal answers nil).
func TestUnexposeOnASingleNodeIsUnchanged(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, _, _ := newServiceRuntimeHarness(t, rt)
	svc.probeContainerPortFn = func(context.Context, string, int) error { return nil }
	if svc.cfg.EnableCluster {
		t.Fatal("the harness runs in cluster mode")
	}
	c := &noopReads{Noop: cluster.NewNoop("self", "", "")}
	svc.AttachCluster(c)
	w := &routeLog{}
	svc.setRouteWriter(w)
	allow := true
	resp, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine:3.20", AllowPublicTraffic: &allow})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	if _, err := svc.ExposePort(ctx, resp.ID, 8080, "http"); err != nil {
		t.Fatal(err)
	}
	before := len(w.list())
	c.mu.Lock()
	readsBefore := c.reads
	c.mu.Unlock()
	if err := svc.UnexposePort(ctx, resp.ID, 8080); err != nil {
		t.Fatalf("unexpose: %v", err)
	}
	if got := w.list()[before:]; !slices.Equal(got, []string{"http-delete 8080"}) {
		t.Fatalf("route writes = %v, want the route deleted only", got)
	}
	sb, err := svc.store.Get(ctx, resp.ID)
	if err != nil {
		t.Fatal(err)
	}
	if findExposure(sb, 8080) != nil {
		t.Fatal("the row is still there")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reads != readsBefore {
		t.Fatalf("the unexpose read the placement %d times on a single node", c.reads-readsBefore)
	}
	if c.removes != 1 {
		t.Fatalf("no-op removals = %d, want the one call, which cannot fail", c.removes)
	}
}

// The moved replay stops at the first port whose lookup fails: every port
// asks the same leader under its own lock, so the rest would most likely
// wait out the same failure. The start fails (the leader tries it again),
// and no port is looked up after the failed one.
func TestMovedReplayStopsAtTheFirstFailedLookup(t *testing.T) {
	ctx := context.Background()
	dst, _, dstC := movedFirecracker(t, map[int]cluster.ExposedPortRoute{
		8080: {Protocol: models.ExposedPortProtocolHTTP},
		3000: {Protocol: models.ExposedPortProtocolHTTP},
	})
	dstC.mu.Lock()
	base := dstC.reads
	// Read 1 is the start's check, read 2 the replay's list of ports;
	// read 3, the first port's lookup, fails.
	dstC.failReadsFrom = base + 3
	dstC.mu.Unlock()
	err := dst.StartMoved(ctx, "sb-vm", "", nil)
	if !errors.Is(err, errPortLookup) {
		t.Fatalf("start = %v, want the failed lookup", err)
	}
	dstC.mu.Lock()
	reads := dstC.reads - base
	dstC.mu.Unlock()
	if reads != 3 {
		t.Fatalf("placement reads = %d, want 3: the replay must stop after the first failed lookup", reads)
	}
	if got := portNumbers(t, dst); len(got) != 0 {
		t.Fatalf("ports = %v", got)
	}
}

// removeRefusingCluster is the single node's no-op cluster whose removal of
// a port the leader refuses.
type removeRefusingCluster struct{ *cluster.Noop }

func (removeRefusingCluster) RemoveExposedPort(context.Context, string, int) error {
	return errors.New("no leader")
}

// A private sandbox with a port row left over (a crash between a privacy
// change and its route cleanup, which reconcile clears) whose unexpose the
// placement refuses gets no public route back: the rollback writes the
// route the sandbox's state asks for, none for a private one.
func TestRefusedUnexposeKeepsAPrivateSandboxPrivate(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, _, _ := newServiceRuntimeHarness(t, rt)
	w := &routeLog{}
	svc.setRouteWriter(w)
	resp, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine:3.20"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	sb, err := svc.store.Get(ctx, resp.ID)
	if err != nil {
		t.Fatal(err)
	}
	if sandboxAllowsPublicTraffic(sb) {
		t.Fatal("the sandbox is public by default")
	}
	if err := svc.store.UpsertPort(ctx, models.ExposedPort{SandboxID: resp.ID, Port: 8080, Protocol: models.ExposedPortProtocolHTTP,
		PublicURL: "https://leftover", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	svc.AttachCluster(removeRefusingCluster{Noop: cluster.NewNoop("self", "", "")})
	before := len(w.list())
	if err := svc.UnexposePort(ctx, resp.ID, 8080); !errors.Is(err, ErrPortRecordUnavailable) {
		t.Fatalf("unexpose = %v, want ErrPortRecordUnavailable", err)
	}
	for _, op := range w.list()[before:] {
		if op == "http-upsert 8080" {
			t.Fatalf("route writes = %v: a private sandbox got a public route back", w.list()[before:])
		}
	}
}

// A refused unexpose whose route cannot be put back either still answers
// ErrPortRecordUnavailable (the port's row and record are kept), and says
// in the log which port has no route until the next expose or unexpose.
func TestRefusedUnexposeWhoseRouteCannotComeBack(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, _, _ := newServiceRuntimeHarness(t, rt)
	svc.probeContainerPortFn = func(context.Context, string, int) error { return nil }
	logs := &lockedLog{}
	svc.logger = slog.New(slog.NewTextHandler(logs, nil))
	w := &routeLog{}
	svc.setRouteWriter(w)
	allow := true
	resp, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine:3.20", AllowPublicTraffic: &allow})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	if _, err := svc.ExposePort(ctx, resp.ID, 8080, "http"); err != nil {
		t.Fatal(err)
	}
	svc.AttachCluster(removeRefusingCluster{Noop: cluster.NewNoop("self", "", "")})
	w.mu.Lock()
	w.failUpsert = errors.New("caddy: down (fake)")
	w.mu.Unlock()
	if err := svc.UnexposePort(ctx, resp.ID, 8080); !errors.Is(err, ErrPortRecordUnavailable) {
		t.Fatalf("unexpose = %v, want ErrPortRecordUnavailable", err)
	}
	sb, err := svc.store.Get(ctx, resp.ID)
	if err != nil {
		t.Fatal(err)
	}
	if findExposure(sb, 8080) == nil {
		t.Fatal("the row went with a refused unexpose")
	}
	if !strings.Contains(logs.String(), "its route could not be put back") {
		t.Fatalf("no log names the port without a route:\n%s", logs.String())
	}
}

// lockedLog is a log sink safe for the goroutines a service starts.
type lockedLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
