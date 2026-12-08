package service

import (
	"context"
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
// inside svc_persist_row. The audit line is made slow here, so its time
// must land in svc_persist_log and in no other part: a mark in the wrong
// place moves it.
func TestFirecrackerCreateSplitsPersistStage(t *testing.T) {
	svc, _, rt := newPolicyHarness(t)
	svc.cfg.EnableFirecracker = true
	svc.admitter = nil
	svc.SetFirecrackerRuntime(rt)
	const slow = 100 * time.Millisecond
	svc.logger = slog.New(slowAuditLine{Handler: slog.NewTextHandler(io.Discard, nil), delay: slow})
	ctx, timing := createtiming.With(context.Background())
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
	slowMS := float64(slow.Milliseconds())
	if durs["svc_persist_log"] < slowMS {
		t.Errorf("svc_persist_log %.3f ms, want the slow audit line's %v in it: %v", durs["svc_persist_log"], slow, durs)
	}
	for _, name := range []string{"svc_persist_row", "svc_persist_domains", "svc_persist_egress", "svc_persist_read"} {
		if durs[name] >= slowMS {
			t.Errorf("%s %.3f ms holds the audit line's time: %v", name, durs[name], durs)
		}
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

// A create nobody times records nothing and still succeeds: the clocks are
// nil, and their marks read no time.
func TestFirecrackerCreateUntimedRecordsNoStage(t *testing.T) {
	svc, _, rt := newPolicyHarness(t)
	svc.cfg.EnableFirecracker = true
	svc.admitter = nil
	svc.SetFirecrackerRuntime(rt)
	resp, err := svc.CreateSandbox(context.Background(), models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, Image: "docker://alpine"})
	if err != nil || resp == nil || resp.Sandbox.ID == "" {
		t.Fatalf("CreateSandbox: %v, %+v", err, resp)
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
// line, so a test can see which stage holds it.
type slowAuditLine struct {
	slog.Handler
	delay time.Duration
}

func (h slowAuditLine) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == "audit sandbox created" {
		time.Sleep(h.delay)
	}
	return h.Handler.Handle(ctx, r)
}
