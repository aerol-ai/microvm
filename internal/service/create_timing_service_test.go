package service

import (
	"context"
	"expvar"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/caddy"
	"github.com/aerol-ai/microvm/pkg/createtiming"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The docker create path must attribute its persist tail (store writes +
// response re-read) as a Server-Timing stage so operators can separate
// container-boot time from bookkeeping time.
func TestCreateSandboxRecordsPersistStage(t *testing.T) {
	rt := &recordingRuntime{}
	svc, _, _ := newServiceRuntimeHarness(t, rt)
	svc.caddy = caddy.New(config.Config{EnableCaddy: false, HTTPClientTimeout: time.Second})

	ctx, timing := createtiming.With(context.Background())
	resp, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{
		Image:    "alpine:3.20",
		CPU:      1,
		MemoryMB: 256,
		DiskGB:   5,
	})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	if resp == nil || resp.Sandbox.ID == "" {
		t.Fatal("CreateSandbox returned nil or empty sandbox")
	}

	found := false
	for _, st := range timing.Stages() {
		if st.Name == "svc_persist" {
			found = true
		}
	}
	if !found {
		t.Fatalf("stages = %+v, want svc_persist recorded", timing.Stages())
	}
}

// The Firecracker create path records svc_persist too: its store writes
// and read back are not hidden in the gap between the driver's stages and
// the create's total (M2 (a), run m2a-pod-1202: create 119.1 ms against
// fc_driver 111.3 ms).
func TestFirecrackerCreateRecordsPersistStage(t *testing.T) {
	svc, _, rt := newPolicyHarness(t)
	svc.cfg.EnableFirecracker = true
	svc.admitter = nil
	svc.SetFirecrackerRuntime(rt)
	ctx, timing := createtiming.With(context.Background())
	if _, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, Image: "docker://alpine"}); err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	for _, st := range timing.Stages() {
		if st.Name == "svc_persist" {
			return
		}
	}
	t.Fatalf("stages = %+v, want svc_persist recorded", timing.Stages())
}

// svc_persist's parts on the Firecracker path, back to back and in order,
// all of them before svc_persist itself and inside it: a warm KVM create
// spent ~10 ms in svc_persist with sandboxd at 500m (M2 (a), kind and EKS)
// and no stage said which part. svc_persist_insert, the store write, comes
// inside svc_persist_row. The audit line's time must land in
// svc_persist_log and in no other part: a mark in the wrong place moves
// it. The handler notes which parts were marked when the line was
// written, so the test sees where the line ran without timing the other
// parts. It used to check that each other part took less than the slow
// line's 100 ms, and a store read slowed by a loaded runner broke that
// (svc_persist_read 268 ms in CI on #1968, with svc_persist_log right).
func TestFirecrackerCreateSplitsPersistStage(t *testing.T) {
	svc, _, rt := newPolicyHarness(t)
	svc.cfg.EnableFirecracker = true
	svc.admitter = nil
	svc.SetFirecrackerRuntime(rt)
	const slow = 100 * time.Millisecond
	ctx, timing := createtiming.With(context.Background())
	audit := slowAuditLine{Handler: slog.NewTextHandler(io.Discard, nil), delay: slow, timing: timing, marked: &[]string{}}
	svc.logger = slog.New(audit)
	if _, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, Image: "docker://alpine"}); err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	durs := map[string]float64{}
	var order []string
	for _, st := range timing.Stages() {
		if strings.HasPrefix(st.Name, "svc_persist") {
			order = append(order, st.Name)
			durs[st.Name] = st.DurMS
		}
	}
	want := []string{"svc_persist_insert", "svc_persist_row", "svc_persist_domains", "svc_persist_egress", "svc_persist_log", "svc_persist_read", "svc_persist"}
	if strings.Join(order, " ") != strings.Join(want, " ") {
		t.Fatalf("svc_persist stages = %v, want %v", order, want)
	}
	// Each duration is cut to the microsecond, so the parts may sum to a
	// microsecond past the whole, never more.
	parts := 0.0
	for _, name := range want[1:6] {
		parts += durs[name]
	}
	if parts > durs["svc_persist"]+0.002 {
		t.Errorf("the parts sum to %.3f ms, past svc_persist's %.3f ms: %v", parts, durs["svc_persist"], durs)
	}
	if durs["svc_persist_insert"] > durs["svc_persist_row"]+0.001 {
		t.Errorf("svc_persist_insert %.3f ms is past svc_persist_row %.3f ms", durs["svc_persist_insert"], durs["svc_persist_row"])
	}
	// The line ran after svc_persist_egress was marked and before
	// svc_persist_log was: its time is in svc_persist_log, and only there,
	// as the parts are back to back.
	if got, want := strings.Join(*audit.marked, " "), strings.Join(want[:4], " "); got != want {
		t.Errorf("parts marked when the audit line was written: %q, want %q", got, want)
	}
	// A lower bound only: the sleep cannot take less than slow, whatever
	// the runner's load.
	if durs["svc_persist_log"] < float64(slow.Milliseconds()) {
		t.Errorf("svc_persist_log %.3f ms, want the slow audit line's %v in it: %v", durs["svc_persist_log"], slow, durs)
	}
}

// The store write is timed where every create path writes its row, so the
// container path's svc_persist has its svc_persist_insert too.
func TestCreateSandboxRecordsPersistInsertStage(t *testing.T) {
	rt := &recordingRuntime{}
	svc, _, _ := newServiceRuntimeHarness(t, rt)
	svc.caddy = caddy.New(config.Config{EnableCaddy: false, HTTPClientTimeout: time.Second})
	ctx, timing := createtiming.With(context.Background())
	if _, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 256, DiskGB: 5}); err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	var order []string
	for _, st := range timing.Stages() {
		if strings.HasPrefix(st.Name, "svc_persist") {
			order = append(order, st.Name)
		}
	}
	if got := strings.Join(order, " "); got != "svc_persist_insert svc_persist" {
		t.Fatalf("svc_persist stages = %q, want svc_persist_insert then svc_persist", got)
	}
}

// The store's three parts of the row write (store_insert_wait, _exec,
// _commit) come on a timed Firecracker create, in that order, just before
// svc_persist_insert, and together are no more than it: they are its
// parts, so a live run can say whether the insert's time is the wait for
// the one writer connection, the statements or the commit.
func TestFirecrackerCreateSplitsTheInsert(t *testing.T) {
	svc, _, rt := newPolicyHarness(t)
	svc.cfg.EnableFirecracker = true
	svc.admitter = nil
	svc.SetFirecrackerRuntime(rt)
	ctx, timing := createtiming.With(context.Background())
	if _, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, Image: "docker://alpine"}); err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	var order []string
	durs := map[string]float64{}
	for _, st := range timing.Stages() {
		if strings.HasPrefix(st.Name, "store_insert_") || st.Name == "svc_persist_insert" {
			order = append(order, st.Name)
			durs[st.Name] = st.DurMS
		}
	}
	if got := strings.Join(order, " "); got != "store_insert_wait store_insert_exec store_insert_commit svc_persist_insert" {
		t.Fatalf("stages %q, want the store's three parts then svc_persist_insert", got)
	}
	// Each is cut to the microsecond: the parts may be a few past the whole.
	if parts := durs["store_insert_wait"] + durs["store_insert_exec"] + durs["store_insert_commit"]; parts > durs["svc_persist_insert"]+0.003 {
		t.Errorf("the parts sum to %.3f ms, past svc_persist_insert's %.3f ms", parts, durs["svc_persist_insert"])
	}
}

// persistStageNames are svc_persist and its parts.
var persistStageNames = []string{"svc_persist_insert", "svc_persist_row", "svc_persist_domains", "svc_persist_egress", "svc_persist_log", "svc_persist_read", "svc_persist"}

// stageObservations is how many times the create-stage metric
// (aerolvm_create_stage_latency_seconds_bucket) has seen name, over all
// its buckets. Every recorded stage is counted there.
func stageObservations(t *testing.T, name string) int64 {
	t.Helper()
	root, ok := expvar.Get("aerolvm_create_stage_latency_seconds_bucket").(*expvar.Map)
	if !ok {
		t.Fatal("no aerolvm_create_stage_latency_seconds_bucket in expvar")
	}
	sub, _ := root.Get(name).(*expvar.Map)
	if sub == nil {
		return 0
	}
	var n int64
	sub.Do(func(kv expvar.KeyValue) {
		if v, ok := kv.Value.(*expvar.Int); ok {
			n += v.Value()
		}
	})
	return n
}

// A create nobody times (no recorder on its context) records no persist
// stage: its clocks are nil and their marks read no time, so the stage
// metric, which counts every recorded stage, does not move. The package's
// tests run one at a time, so no other create records in between.
func TestFirecrackerCreateUntimedRecordsNoStage(t *testing.T) {
	svc, _, rt := newPolicyHarness(t)
	svc.cfg.EnableFirecracker = true
	svc.admitter = nil
	svc.SetFirecrackerRuntime(rt)
	// One timed create first, so each name's counter exists and the check
	// below reads a real count, not a missing one.
	ctx, _ := createtiming.With(context.Background())
	if _, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, Image: "docker://alpine"}); err != nil {
		t.Fatalf("timed CreateSandbox: %v", err)
	}
	before := map[string]int64{}
	for _, name := range persistStageNames {
		if before[name] = stageObservations(t, name); before[name] == 0 {
			t.Fatalf("%s was never counted, even for the timed create", name)
		}
	}
	resp, err := svc.CreateSandbox(context.Background(), models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, Image: "docker://alpine"})
	if err != nil || resp == nil || resp.Sandbox.ID == "" {
		t.Fatalf("CreateSandbox: %v, %+v", err, resp)
	}
	for _, name := range persistStageNames {
		if after := stageObservations(t, name); after != before[name] {
			t.Errorf("%s counted %d times before the untimed create, %d after", name, before[name], after)
		}
	}
}

// The seal of the sandbox's env is made slow here (the testDuringSealEnv
// hook): its time must land in svc_persist_row on the Firecracker path
// and in svc_persist on the container path, never in svc_persist_insert,
// the store write alone. An insert clock started before the seal would
// take it in.
//
// The check reads where the seal's time is, not how long the store write
// took. The insert runs inside the parent stage, and so does the seal, so
// with the seal outside the insert the parent is at least the insert plus
// the seal, however slow the store is. The test used to check that the
// insert took less than the seal's 100 ms, and a commit slowed by a
// loaded box broke that (store_insert_commit 268 ms, #1983).
func TestPersistInsertLeavesOutTheSeal(t *testing.T) {
	const slow = 100 * time.Millisecond
	slowMS := float64(slow.Milliseconds())
	for _, tc := range []struct {
		name, parent string
		create       func(t *testing.T) *createtiming.CreateTiming
	}{
		{"firecracker", "svc_persist_row", func(t *testing.T) *createtiming.CreateTiming {
			svc, _, rt := newPolicyHarness(t)
			svc.cfg.EnableFirecracker = true
			svc.admitter = nil
			svc.SetFirecrackerRuntime(rt)
			svc.testDuringSealEnv = func() { time.Sleep(slow) }
			ctx, timing := createtiming.With(context.Background())
			if _, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, Image: "docker://alpine"}); err != nil {
				t.Fatalf("CreateSandbox: %v", err)
			}
			return timing
		}},
		{"container", "svc_persist", func(t *testing.T) *createtiming.CreateTiming {
			svc, _, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
			svc.caddy = caddy.New(config.Config{EnableCaddy: false, HTTPClientTimeout: time.Second})
			svc.testDuringSealEnv = func() { time.Sleep(slow) }
			ctx, timing := createtiming.With(context.Background())
			if _, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 256, DiskGB: 5}); err != nil {
				t.Fatalf("CreateSandbox: %v", err)
			}
			return timing
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			timing := tc.create(t)
			durs := map[string]float64{}
			for _, st := range timing.Stages() {
				durs[st.Name] = st.DurMS
			}
			if durs[tc.parent] < slowMS {
				t.Errorf("%s %.3f ms, want the slow seal's %v in it: %v", tc.parent, durs[tc.parent], slow, durs)
			}
			insert, ok := durs["svc_persist_insert"]
			if !ok {
				t.Fatalf("no svc_persist_insert: %v", durs)
			}
			// Less 2 µs: each stage is cut to whole microseconds.
			if outside := durs[tc.parent] - insert; outside < slowMS-0.002 {
				t.Errorf("%s holds %.3f ms outside svc_persist_insert, want the slow seal's %v there: the insert holds the seal's time: %v",
					tc.parent, outside, slow, durs)
			}
		})
	}
}

// The gateway's attach is slow here (the early-attach harness), and the
// Firecracker create waits for it at the join: that wait must land in
// svc_persist_egress, with svc_egress_join inside it, and in no other
// part. A mark moved above the join would hand the wait to
// svc_persist_log.
func TestFirecrackerPersistEgressHoldsTheGatewayWait(t *testing.T) {
	h := newEarlyHarness(t, shapeFirecracker)
	h.gw.attachDelay = 200 * time.Millisecond
	ctx, timing := createtiming.With(context.Background())
	if _, err := h.svc.CreateSandbox(ctx, h.request()); err != nil {
		t.Fatal(err)
	}
	join, ok := stageMS(timing, "svc_egress_join")
	if !ok || join < 50*time.Millisecond {
		t.Fatalf("svc_egress_join %v (recorded %v): the create did not wait at the join, so this test proves nothing", join, ok)
	}
	durs := map[string]float64{}
	for _, st := range timing.Stages() {
		durs[st.Name] = st.DurMS
	}
	joinMS := float64(join.Microseconds()) / 1000
	if durs["svc_persist_egress"]+0.001 < joinMS {
		t.Errorf("svc_persist_egress %.3f ms is under svc_egress_join's %.3f ms: the wait is not in it: %v", durs["svc_persist_egress"], joinMS, durs)
	}
	for _, name := range []string{"svc_persist_row", "svc_persist_domains", "svc_persist_log", "svc_persist_read"} {
		if durs[name] >= joinMS/2 {
			t.Errorf("%s %.3f ms holds the gateway wait (%.3f ms): %v", name, durs[name], joinMS, durs)
		}
	}
}

// The pending-image-GC refresh is deferred off the response path but must
// still land: a create for an image with a pending GC row eventually pushes
// its deadline forward.
func TestCreateSandboxRefreshesPendingImageGCAsync(t *testing.T) {
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	svc.caddy = caddy.New(config.Config{EnableCaddy: false, HTTPClientTimeout: time.Second})
	svc.cfg.ImageBuildGCEnabled = true

	ctx := context.Background()
	staleAt := time.Now().Add(-24 * time.Hour).UTC()
	if err := st.SchedulePendingImageGC(ctx, "", "alpine:3.20", staleAt); err != nil {
		t.Fatalf("seed pending gc: %v", err)
	}

	if _, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{
		Image:    "alpine:3.20",
		CPU:      1,
		MemoryMB: 256,
		DiskGB:   5,
	}); err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		due, err := st.ListPendingImageGCDue(ctx, staleAt.Add(time.Minute), 10)
		if err != nil {
			t.Fatalf("list pending gc: %v", err)
		}
		// The stale row is refreshed once its scheduled_at moves past the
		// seeded timestamp — it stops showing up as due at the old cutoff.
		if len(due) == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("pending image GC row was not refreshed by the deferred create-path update")
}

// slowAuditLine is a log handler that takes delay over the create's audit
// line, so a test can see which stage holds it. With timing set, it also
// keeps in marked the svc_persist parts already recorded when the line
// came.
type slowAuditLine struct {
	slog.Handler
	delay  time.Duration
	timing *createtiming.CreateTiming
	marked *[]string
}

func (h slowAuditLine) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == "audit sandbox created" {
		if h.timing != nil {
			for _, st := range h.timing.Stages() {
				if strings.HasPrefix(st.Name, "svc_persist") {
					*h.marked = append(*h.marked, st.Name)
				}
			}
		}
		time.Sleep(h.delay)
	}
	return h.Handler.Handle(ctx, r)
}
