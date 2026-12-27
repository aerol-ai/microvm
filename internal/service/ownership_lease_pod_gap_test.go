package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
)

// Regression tests for the v0.8.0 pod rehearsal's p5-podcut-90-drop FAIL:
// a pod-mode create started on a read too old for the pod's lease to ride
// out a cut, and nothing in the log said why.

// The rehearsal, replayed: a pod-mode worker's last recreate-policy sandbox
// was deleted just before its next read was due, so that read had nothing
// to send and moved nothing. A create a moment later passed its ownership
// check on the read before, 16 s old (the check took a read up to two
// thirds of a lease old), so its pod's first grant ran only 44 s of a 60 s
// lease, and the loop's next read was a whole lease/5 after the empty one.
// The cut that began 4 s after the create ended the pod 39 s in, not the
// lease - lease/5 = 48 s or more that a read every lease/5 promises.
func TestPodModeCreateAfterAnEmptyReadGetsAFullGrant(t *testing.T) {
	ctx := context.Background()
	svc, st, lc := newLeaseService(t, newFreezeRuntime())
	svc.cfg.ClusterDeadOwnerGrace = 120 * time.Second // a 60 s lease, as in the lab
	lease := cluster.OwnershipLease(svc.cfg)
	every, _, _ := podReadTimes(lease)
	svc.OnOwnershipRead(func() {})
	seedLeaseRow(t, st, "sb-old", true, models.SandboxStatusStarted)
	lc.up(selfPlacement("sb-old"), selfPlacement("sb-new"))

	now := time.Now()
	// The last read that sent anything.
	if err := svc.confirmOwnership(ctx, now.Add(-16*time.Second)); err != nil {
		t.Fatal(err)
	}
	// sb-old is deleted; the read due 12 s later has nothing to send.
	if err := st.Delete(ctx, "sb-old"); err != nil {
		t.Fatal(err)
	}
	reads := lc.readCount()
	if err := svc.confirmOwnership(ctx, now.Add(-4*time.Second)); err != nil || lc.readCount() != reads {
		t.Fatalf("setup: a read with no recreate-policy sandbox sent %d, %v", lc.readCount()-reads, err)
	}

	done, err := svc.requireOwnershipToStart(ctx, "sb-new", "", &models.Failover{Policy: models.FailoverPolicyRecreate})
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	end, ok := svc.PodLeaseEnd("sb-new")
	if left := time.Until(end); !ok || left < lease-every {
		t.Fatalf("the new pod's first grant runs %s more (%v); want at least lease - lease/5 = %s, the most a read every lease/5 leaves behind",
			left.Round(time.Second), ok, lease-every)
	}
}

// How old a read each of a create's two checks takes. The first gate
// (requireOwnershipToStart): lease/5 in pod mode, two thirds of a lease
// elsewhere, as before; a pod-mode create past lease/5 reads now and is
// refused if that read fails. The recheck at the row (persistSandboxCreate:
// requireFreshOwnership): two thirds of a lease in every mode, so a pod
// already made is not undone by a short blip. Single-node mode never reads
// (TestRequireFreshOwnershipSingleNode).
func TestRequireFreshOwnershipBound(t *testing.T) {
	recreate := &models.Failover{Policy: models.FailoverPolicyRecreate}
	for _, tc := range []struct {
		name     string
		row      bool // the recheck at the row, not the first gate
		pod      bool
		age      time.Duration // of the last read, on a 60 s lease
		down     bool          // the control plane answers no read
		wantRead bool          // the check sent a read
		fenced   bool          // the check refused (ErrOwnershipFenced)
	}{
		{name: "gate, pod mode, a read under lease/5 old", pod: true, age: 10 * time.Second},
		{name: "gate, pod mode, a read over lease/5 old", pod: true, age: 16 * time.Second, wantRead: true},
		{name: "gate, pod mode, a read over lease/5 old, and the new one fails", pod: true, age: 16 * time.Second, down: true, wantRead: true, fenced: true},
		{name: "gate, pod mode, a read over two thirds of a lease old", pod: true, age: 41 * time.Second, wantRead: true},
		{name: "gate, default install, a read over lease/5 old", age: 16 * time.Second},
		{name: "gate, default install, a read just under two thirds of a lease old, the control plane down", age: 39 * time.Second, down: true},
		{name: "gate, default install, a read over two thirds of a lease old", age: 41 * time.Second, wantRead: true},
		{name: "gate, default install, a read over two thirds of a lease old, and the new one fails", age: 41 * time.Second, down: true, wantRead: true, fenced: true},
		{name: "row, pod mode, a read over lease/5 old, the control plane down", row: true, pod: true, age: 16 * time.Second, down: true},
		{name: "row, pod mode, a read just under two thirds of a lease old, the control plane down", row: true, pod: true, age: 39 * time.Second, down: true},
		{name: "row, pod mode, a read over two thirds of a lease old", row: true, pod: true, age: 41 * time.Second, wantRead: true},
		{name: "row, pod mode, a read over two thirds of a lease old, and the new one fails", row: true, pod: true, age: 41 * time.Second, down: true, wantRead: true, fenced: true},
		{name: "row, default install, a read over lease/5 old, the control plane down", row: true, age: 16 * time.Second, down: true},
		{name: "row, default install, a read over two thirds of a lease old", row: true, age: 41 * time.Second, wantRead: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			svc, st, lc := newLeaseService(t, newFreezeRuntime())
			svc.cfg.ClusterDeadOwnerGrace = 120 * time.Second
			if tc.pod {
				svc.OnOwnershipRead(func() {})
			}
			seedLeaseRow(t, st, "sb-ha", true, models.SandboxStatusStarted)
			lc.up(selfPlacement("sb-ha"), selfPlacement("sb-new"))
			if err := svc.confirmOwnership(ctx, time.Now().Add(-tc.age)); err != nil {
				t.Fatal(err)
			}
			if tc.down {
				lc.down()
			}
			reads := lc.readCount()
			var err error
			if tc.row {
				err = svc.requireFreshOwnership(ctx, "sb-new", "")
			} else {
				var done func()
				done, err = svc.requireOwnershipToStart(ctx, "sb-new", "", recreate)
				done()
			}
			if sent := lc.readCount() > reads; sent != tc.wantRead {
				t.Fatalf("the check sent a read: %v, want %v", sent, tc.wantRead)
			}
			if errors.Is(err, ErrOwnershipFenced) != tc.fenced || (!tc.fenced && err != nil) {
				t.Fatalf("the check = %v, want fenced: %v", err, tc.fenced)
			}
		})
	}
}

// longStartPod is the pod driver's fenced create (kubepod Create, then
// handOver) with a start longer than lease/5, on a worker with no other
// recreate-policy sandbox, and the pod read loop's reads sent by hand at its
// cadence: one every lease/5 while the pod starts, then the first grant
// (kubepod renew: PodLeaseEnd), then a blip that fails the next read, so
// the create's row is written over lease/5 after the last read that worked.
type longStartPod struct {
	*podRuntime
	svc *Service
	lc  *leaseCluster

	gateReads   int           // reads sent before the pod was made: the create's own
	startReads  int           // reads the loop sent while the pod started
	lastSent    time.Time     // the last of them
	rtt         time.Duration // how long it took
	grantEnd    time.Time     // the first grant's end (PodLeaseEnd)
	grantLeft   time.Duration // what it left the pod when taken
	blipReads   int           // reads sent when the pod was handed back
	rowReadsAge time.Duration // the last working read's age then
}

func (p *longStartPod) Create(ctx context.Context, req models.CreateSandboxRequest, id, token string, binds []mounts.ContainerBind) (*models.SandboxRuntimeState, error) {
	if _, ok := p.svc.PodLeaseEnd(id); !ok { // kubepod requireGrant
		return nil, errors.New("kubepod: no pod is made before this worker has proved it owns the sandbox")
	}
	p.gateReads = p.lc.readCount()
	every, _, _ := podReadTimes(cluster.OwnershipLease(p.svc.cfg))
	for range 3 {
		time.Sleep(every)
		sent := time.Now()
		if err := p.svc.confirmOwnership(ctx, sent); err != nil {
			return nil, fmt.Errorf("a loop read while the pod started: %w", err)
		}
		p.lastSent, p.rtt = sent, time.Since(sent)
	}
	p.startReads = p.lc.readCount() - p.gateReads
	end, ok := p.svc.PodLeaseEnd(id) // kubepod renew, in handOver
	if !ok {
		return nil, errors.New("kubepod: this worker has no lease to give the sandbox's pod")
	}
	p.grantEnd, p.grantLeft = end, time.Until(end)
	// The blip: the loop's next read fails, and the row comes a quarter of
	// a cadence later.
	p.lc.down()
	time.Sleep(time.Until(p.lastSent.Add(every)))
	if err := p.svc.confirmOwnership(ctx, time.Now()); err == nil {
		return nil, errors.New("setup: a read worked with the control plane down")
	}
	time.Sleep(every / 4)
	p.blipReads, p.rowReadsAge = p.lc.readCount(), time.Since(p.lastSent)
	return p.podRuntime.Create(ctx, req, id, token, binds)
}

// Where a pod's first grant comes from, and why only a create's first gate
// takes lease/5. An idle pod-mode worker's create reads at its gate (its own
// read: no loop read went out with nothing to send). Its pod then takes
// three cadences to start; each loop read carries its id, so the first
// grant comes from the last of them: lease - lease/5 - one read's round
// trip at the least, as for any pod. A blip then fails the next read, and
// the row is written over lease/5 after the last read that worked: the
// recheck there takes two thirds of a lease, so it sends no read, and the
// create, its pod already made, succeeds.
func TestPodModeLongStartGrantComesFromTheLoopReads(t *testing.T) {
	ctx := context.Background()
	svc, _, lc := newLeaseService(t, newFreezeRuntime())
	svc.AttachCluster(everyIDCluster{lc})
	svc.cfg.ClusterDeadOwnerGrace = 6 * time.Second // a 3 s lease: reads every 600 ms
	lease := cluster.OwnershipLease(svc.cfg)
	every, _, _ := podReadTimes(lease)
	svc.cfg.ContainerEngine = models.ContainerEngineKubepod
	svc.admitter = nil
	pods := &longStartPod{podRuntime: &podRuntime{recordingRuntime: &recordingRuntime{}, transport: &recordingTransport{}}, svc: svc, lc: lc}
	svc.SetKubepodRuntime(pods)
	svc.OnOwnershipRead(func() {})

	_, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine:3.20",
		Failover: &models.Failover{Policy: models.FailoverPolicyRecreate}})
	if err != nil {
		t.Fatalf("CreateSandbox: %v (the row was written %s after the last read that worked)", err, pods.rowReadsAge.Round(time.Millisecond))
	}
	if pods.gateReads != 1 {
		t.Fatalf("the idle worker's create sent %d reads at its gate, want its own 1", pods.gateReads)
	}
	if pods.startReads != 3 {
		t.Fatalf("the loop sent %d reads while the pod started, want 3: each carries the starting id", pods.startReads)
	}
	if !pods.grantEnd.Equal(pods.lastSent.Add(lease)) {
		t.Fatalf("the first grant ends at %v, want the last loop read's %v + lease", pods.grantEnd, pods.lastSent)
	}
	if pods.grantLeft < lease-every-pods.rtt {
		t.Fatalf("the first grant left %s, want at least lease - lease/5 - one read's round trip = %s",
			pods.grantLeft, lease-every-pods.rtt)
	}
	if pods.rowReadsAge <= every {
		t.Fatalf("setup: the row came %s after the last read that worked, want over lease/5 = %s", pods.rowReadsAge, every)
	}
	if lc.readCount() != pods.blipReads {
		t.Fatalf("the recheck at the row sent %d reads, want none", lc.readCount()-pods.blipReads)
	}
}

// Not the cause, but the first suspect: after a long run of failed reads,
// one read that works puts the loop back on its cadence. The next read
// goes out a lease/5 after that one was sent, not at some backoff left
// over from the failures.
func TestPodReadsKeepTheirCadenceAfterALongFailureRun(t *testing.T) {
	svc, st, lc := newLeaseService(t, newFreezeRuntime())
	svc.cfg.ClusterDeadOwnerGrace = 6 * time.Second // a 3 s lease: reads every 600 ms
	every, _, _ := podReadTimes(cluster.OwnershipLease(svc.cfg))
	seedLeaseRow(t, st, "sb-ha", true, models.SandboxStatusStarted)
	var proven atomic.Int32
	svc.OnOwnershipRead(func() { proven.Add(1) })
	lc.down()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc.StartOwnershipLease(ctx)
	// Three leases of failures: many retries.
	time.Sleep(3 * cluster.OwnershipLease(svc.cfg))
	if lc.readCount() < 10 || proven.Load() != 0 {
		t.Fatalf("setup: %d reads tried, %d proven", lc.readCount(), proven.Load())
	}
	lc.up(selfPlacement("sb-ha"))
	deadline := time.Now().Add(2 * time.Second)
	for proven.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if proven.Load() == 0 {
		t.Fatal("no read worked after the control plane came back")
	}
	at, reads := time.Now(), lc.readCount()
	for lc.readCount() == reads && time.Since(at) < 3*every {
		time.Sleep(time.Millisecond)
	}
	if gap := time.Since(at); lc.readCount() == reads || gap > every+every/2 {
		t.Fatalf("the read after the one that worked went out %s later (sent %v); want within lease/5 = %s",
			gap.Round(time.Millisecond), lc.readCount() > reads, every)
	}
}

// A pod-mode worker with nothing to read counts each cadence read it
// skips, and sends none.
func TestPodReadsCountTheReadsTheySkip(t *testing.T) {
	svc, _, lc := newLeaseService(t, newFreezeRuntime())
	svc.cfg.ClusterDeadOwnerGrace = 6 * time.Second // reads every 600 ms
	svc.OnOwnershipRead(func() {})
	before := ownershipReadsSkipped.Value()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc.StartOwnershipLease(ctx)
	deadline := time.Now().Add(3 * time.Second)
	for ownershipReadsSkipped.Value()-before < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := ownershipReadsSkipped.Value() - before; got < 2 || lc.readCount() != 0 {
		t.Fatalf("%d reads skipped, %d sent; want at least 2 skipped and none sent", got, lc.readCount())
	}
}

// A run of failed reads is a WARN at its first failure, then at most one a
// minute, the rest at DEBUG; a read that works ends the run with one INFO
// line, and the next failure starts a new run with a WARN at once. A read
// with nothing to send is counted and leaves the run as it is.
func TestPodReadRunLog(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	lines := func() (warns, infos int) {
		for _, l := range strings.Split(buf.String(), "\n") {
			switch {
			case strings.Contains(l, "level=WARN") && strings.Contains(l, "ownership reads to the control plane are failing"):
				warns++
			case strings.Contains(l, "level=INFO") && strings.Contains(l, "ownership reads to the control plane recovered"):
				infos++
			}
		}
		return warns, infos
	}
	t0 := time.Unix(10_000, 0)
	failed := errors.New("cluster: the control cell cannot be reached over the link")
	var run podReadRun
	step := func(at time.Duration, read bool, err error, wantWarns, wantInfos int) {
		t.Helper()
		run.note(logger, t0.Add(at), t0.Add(at), read, err)
		if w, i := lines(); w != wantWarns || i != wantInfos {
			t.Fatalf("after the read at %s: %d WARN and %d INFO lines, want %d and %d:\n%s", at, w, i, wantWarns, wantInfos, buf.String())
		}
	}
	skipped := ownershipReadsSkipped.Value()
	step(0, true, failed, 1, 0)              // the run's first failure
	step(4*time.Second, true, failed, 1, 0)  // within the minute: DEBUG only
	step(30*time.Second, false, nil, 1, 0)   // nothing to send: no change to the run
	step(59*time.Second, true, failed, 1, 0) // still within the minute
	step(60*time.Second, true, failed, 2, 0) // a minute after the first WARN
	step(64*time.Second, true, failed, 2, 0) // DEBUG again
	step(70*time.Second, true, nil, 2, 1)    // recovered
	step(72*time.Second, true, nil, 2, 1)    // no run, no line
	step(80*time.Second, true, failed, 3, 1) // a new run: a WARN at once
	if got := ownershipReadsSkipped.Value() - skipped; got != 1 {
		t.Fatalf("%d skipped reads counted, want 1", got)
	}
	if !strings.Contains(buf.String(), "failed=5") {
		t.Fatalf("the recovery line does not count the run's 5 failures:\n%s", buf.String())
	}
	// How long each run had failed, from its first failed read (review of
	// #2350, P3-1: with the run's start lost, these printed 292 years).
	var logged []string
	for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		for _, f := range strings.Fields(l) {
			if strings.HasPrefix(f, "failing_for=") || strings.HasPrefix(f, "failed_for=") {
				logged = append(logged, f)
			}
		}
	}
	want := []string{"failing_for=0s", "failing_for=1m0s", "failed_for=1m10s", "failing_for=0s"}
	if strings.Join(logged, " ") != strings.Join(want, " ") {
		t.Fatalf("durations logged %v, want %v:\n%s", logged, want, buf.String())
	}
	var none podReadRun
	none.note(nil, t0, t0, true, failed) // no logger: no panic
}
