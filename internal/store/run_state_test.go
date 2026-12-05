package store

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
)

// TestWriteRunStateLeavesTheRestOfTheRow: a lifecycle step records its run
// state from a read taken before another writer changed the row, and every
// one of those changes is kept.
func TestWriteRunStateLeavesTheRestOfTheRow(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	sb := sampleSandbox("sb-run")
	if err := st.Create(ctx, sb); err != nil {
		t.Fatal(err)
	}
	read, err := st.Get(ctx, sb.ID)
	if err != nil {
		t.Fatal(err)
	}

	active := time.Now().UTC().Add(time.Hour).Round(time.Millisecond)
	writes := []struct {
		name  string
		write func() error
	}{
		{"policy", func() error {
			return st.WriteNetworkPolicy(ctx, sb.ID, NetworkPolicyWrite{AllowOut: []string{"b.example.com"}})
		}},
		{"tags", func() error { return st.UpdateTags(ctx, sb.ID, map[string]string{"team": "blue"}) }},
		{"lifecycle", func() error { return st.UpdateLifecycle(ctx, sb.ID, models.Lifecycle{StopIfIdleFor: time.Hour}) }},
		{"byte limits", func() error { return st.SetNetworkLimits(ctx, sb.ID, 4096, 8192) }},
		{"fleet suspend", func() error { return st.SetFleetSuspended(ctx, sb.ID, true) }},
		{"resize", func() error { return st.SetResources(ctx, sb.ID, "", 4, 4096, 40, time.Now()) }},
		{"activity", func() error { return st.Touch(ctx, sb.ID, active) }},
		{"public traffic", func() error { return st.SetAllowPublicTraffic(ctx, sb.ID, false, "") }},
		{"auto import", func() error { return st.SetAutoImportPending(ctx, sb.ID, true) }},
	}
	for _, w := range writes {
		if err := w.write(); err != nil {
			t.Fatalf("%s: %v", w.name, err)
		}
	}

	read.Status, read.StatusReason = models.SandboxStatusStopped, models.StatusReasonUserStop
	read.ContainerIP, read.LastError, read.WakeArmed = "", "stopped badly", true
	if err := st.WriteRunState(ctx, sb.ID, RunStateOf(read)); err != nil {
		t.Fatal(err)
	}

	got, err := st.Get(ctx, sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != models.SandboxStatusStopped || got.StatusReason != models.StatusReasonUserStop ||
		got.ContainerIP != "" || got.LastError != "stopped badly" || !got.WakeArmed {
		t.Fatalf("run state not written: %s %q ip=%q err=%q armed=%v", got.Status, got.StatusReason, got.ContainerIP, got.LastError, got.WakeArmed)
	}
	checks := []struct {
		name string
		ok   bool
	}{
		{"policy", !got.NetworkBlockAll && slices.Equal(got.NetworkAllowOut, []string{"b.example.com"})},
		{"tags", got.Tags["team"] == "blue"},
		{"lifecycle", got.Lifecycle.StopIfIdleFor == time.Hour},
		{"byte limits", got.NetworkBytesInLimit == 4096 && got.NetworkBytesOutLimit == 8192},
		{"fleet suspend", got.FleetSuspended},
		{"resize", got.CPU == 4 && got.MemoryMB == 4096 && got.DiskGB == 40},
		{"activity", got.LastActiveAt.Equal(active)},
		{"public traffic", got.AllowPublicTraffic != nil && !*got.AllowPublicTraffic && got.PublicURL == ""},
		{"auto import", got.AutoImportPending},
	}
	for _, c := range checks {
		if !c.ok {
			t.Errorf("%s written before the run state was lost: %+v", c.name, got)
		}
	}
}

// TestWriteRunStateStatusRules: the reason and exit code go with a status
// change only, a move to started counts a run and clears the program's
// exit, and the caller's run count is never written. Upsert's rules.
func TestWriteRunStateStatusRules(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	sb := sampleSandbox("sb-rules")
	if err := st.Create(ctx, sb); err != nil {
		t.Fatal(err)
	}
	if ok, err := st.RecordProgramExit(ctx, sb.ID, 0, time.Now(), 0); err != nil || !ok {
		t.Fatalf("record exit: %v %v", ok, err)
	}
	steps := []struct {
		name       string
		status     models.SandboxStatus
		reason     string
		exit       *int
		wantReason string
		wantExit   *int
		wantGen    int64
		wantExited bool
	}{
		{"stop names its reason", models.SandboxStatusStopped, models.StatusReasonCrashed, exitPtr(3), models.StatusReasonCrashed, exitPtr(3), 0, true},
		{"same-status write keeps it", models.SandboxStatusStopped, models.StatusReasonReconcile, nil, models.StatusReasonCrashed, exitPtr(3), 0, true},
		{"start clears it and counts a run", models.SandboxStatusStarted, "", nil, "", nil, 1, false},
		{"a write that keeps it started counts none", models.SandboxStatusStarted, models.StatusReasonUserStop, nil, "", nil, 1, false},
		{"next stop names its own", models.SandboxStatusStopped, models.StatusReasonUserStop, nil, models.StatusReasonUserStop, nil, 1, false},
		{"start again", models.SandboxStatusStarted, "", nil, "", nil, 2, false},
	}
	for _, step := range steps {
		row := *sb
		row.Status, row.StatusReason, row.ExitCode = step.status, step.reason, step.exit
		row.RunGeneration = 99
		if err := st.WriteRunState(ctx, sb.ID, RunStateOf(&row)); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		got, err := st.Get(ctx, sb.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != step.status {
			t.Fatalf("%s: status %q, want %q", step.name, got.Status, step.status)
		}
		assertReason(t, got, step.wantReason, step.wantExit)
		if got.RunGeneration != step.wantGen {
			t.Fatalf("%s: run_generation %d, want %d", step.name, got.RunGeneration, step.wantGen)
		}
		if (got.ProgramExitedAt != nil) != step.wantExited {
			t.Fatalf("%s: program_exited_at %v, want set=%v", step.name, got.ProgramExitedAt, step.wantExited)
		}
	}
}

// TestWriteRunStateOptionalColumns: activity, the public URL and the
// checkpoint path are written only when the step sets them, and the URL
// only while public traffic is still what it was made for.
func TestWriteRunStateOptionalColumns(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	sb := sampleSandbox("sb-optional")
	sb.CheckpointPath = "/ckpt/one"
	if err := st.Create(ctx, sb); err != nil {
		t.Fatal(err)
	}
	read, err := st.Get(ctx, sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	public, private := true, false
	later := read.LastActiveAt.Add(time.Hour)
	empty := ""
	url := "https://new.example.com"
	cases := []struct {
		name  string
		set   func(*RunState)
		check func(*models.Sandbox) bool
	}{
		{"activity kept when unset", func(*RunState) {}, func(g *models.Sandbox) bool { return g.LastActiveAt.Equal(read.LastActiveAt) }},
		{"activity written when set", func(r *RunState) { r.LastActiveAt = &later }, func(g *models.Sandbox) bool { return g.LastActiveAt.Equal(later) }},
		{"checkpoint kept when unset", func(*RunState) {}, func(g *models.Sandbox) bool { return g.CheckpointPath == "/ckpt/one" }},
		{"url written for the stored allow", func(r *RunState) { r.PublicURL, r.PublicURLAllow = &url, &public }, func(g *models.Sandbox) bool { return g.PublicURL == url }},
		{"url not written after allow changed", func(r *RunState) { r.PublicURL, r.PublicURLAllow = &empty, &private }, func(g *models.Sandbox) bool { return g.PublicURL == url }},
		{"checkpoint cleared when set", func(r *RunState) { r.CheckpointPath = &empty }, func(g *models.Sandbox) bool { return g.CheckpointPath == "" }},
	}
	for _, c := range cases {
		run := RunStateOf(read)
		c.set(&run)
		if err := st.WriteRunState(ctx, sb.ID, run); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got, err := st.Get(ctx, sb.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !c.check(got) {
			t.Fatalf("%s: %+v", c.name, got)
		}
	}
}

// TestRowWritersDoNotBringBackAGoneRow: a step whose row was destroyed
// during it, or replaced by a later sandbox with the same ID, writes
// nothing. A whole-row write inserted the row again.
func TestRowWritersDoNotBringBackAGoneRow(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	sb := sampleSandbox("sb-gone")
	sb.AuditIncarnationID = "inc-1"
	if err := st.Create(ctx, sb); err != nil {
		t.Fatal(err)
	}
	read, err := st.Get(ctx, sb.ID)
	if err != nil {
		t.Fatal(err)
	}

	other := *read
	other.AuditIncarnationID = "inc-0"
	other.Status = models.SandboxStatusStopped
	if err := st.WriteRunState(ctx, sb.ID, RunStateOf(&other)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("write for an earlier sandbox with the same ID: %v, want ErrNotFound", err)
	}
	if got, _ := st.Get(ctx, sb.ID); got.Status != models.SandboxStatusStarted {
		t.Fatalf("the later sandbox was written: %s", got.Status)
	}

	if err := st.Delete(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.WriteRunState(ctx, sb.ID, RunStateOf(read)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("run state of a gone row: %v, want ErrNotFound", err)
	}
	if err := st.SetResources(ctx, sb.ID, "", 1, 512, 5, time.Now()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("resources of a gone row: %v, want ErrNotFound", err)
	}
	if _, err := st.Get(ctx, sb.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the row came back: %v", err)
	}
}

// TestSetResourcesWritesOnlyTheSize: a resize keeps a stop written since
// its read.
func TestSetResourcesWritesOnlyTheSize(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	sb := sampleSandbox("sb-size")
	if err := st.Create(ctx, sb); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateStatusWithReason(ctx, sb.ID, models.SandboxStatusStopped, "", models.StatusReasonUserStop, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.SetResources(ctx, sb.ID, "", 4, 4096, 40, time.Now()); err != nil {
		t.Fatal(err)
	}
	got, err := st.Get(ctx, sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.CPU != 4 || got.MemoryMB != 4096 || got.DiskGB != 40 {
		t.Fatalf("size %v/%d/%d, want 4/4096/40", got.CPU, got.MemoryMB, got.DiskGB)
	}
	if got.Status != models.SandboxStatusStopped || got.StatusReason != models.StatusReasonUserStop {
		t.Fatalf("status %s %q, want stopped user_stop", got.Status, got.StatusReason)
	}
}

// TestSetResourcesKeepsALaterSandboxsSize: a resize whose sandbox was
// destroyed and created again with the same ID while it ran does not write
// its size onto the new sandbox. Its own sandbox's row is still written.
func TestSetResourcesKeepsALaterSandboxsSize(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	sb := sampleSandbox("sb-size-inc")
	sb.AuditIncarnationID = "inc-1"
	sb.CPU, sb.MemoryMB, sb.DiskGB = 1, 512, 5
	if err := st.Create(ctx, sb); err != nil {
		t.Fatal(err)
	}
	if err := st.SetResources(ctx, sb.ID, "inc-0", 4, 4096, 40, time.Now()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("size for an earlier sandbox with the same ID: %v, want ErrNotFound", err)
	}
	if got, _ := st.Get(ctx, sb.ID); got.CPU != 1 || got.MemoryMB != 512 || got.DiskGB != 5 {
		t.Fatalf("the later sandbox's size was written: %v/%d/%d, want 1/512/5", got.CPU, got.MemoryMB, got.DiskGB)
	}
	if err := st.SetResources(ctx, sb.ID, "inc-1", 2, 1024, 10, time.Now()); err != nil {
		t.Fatalf("size for the sandbox's own incarnation: %v", err)
	}
	if got, _ := st.Get(ctx, sb.ID); got.CPU != 2 || got.MemoryMB != 1024 || got.DiskGB != 10 {
		t.Fatalf("size %v/%d/%d, want 2/1024/10", got.CPU, got.MemoryMB, got.DiskGB)
	}
}

// TestRowWritersReportAStoreError: a write the store refuses is an error,
// not a row reported gone.
func TestRowWritersReportAStoreError(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	sb := sampleSandbox("sb-closed")
	if err := st.Create(ctx, sb); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := st.WriteRunState(ctx, sb.ID, RunStateOf(sb)); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("run state on a closed store: %v", err)
	}
	if err := st.SetResources(ctx, sb.ID, "", 1, 512, 5, time.Now()); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("resources on a closed store: %v", err)
	}
}
