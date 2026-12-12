package service

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/caddy"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

var _ cluster.SnapshotFormatConverter = (*Service)(nil)

// convertRuntime is the move fake as the Firecracker driver behaves across
// a conversion: a stop keeps the VM's own format, and a start boots it
// fresh in the node's format (its stop snapshot is one the node's binary
// cannot load), unless keepFormat.
type convertRuntime struct {
	*formatMoverRuntime
	mu         sync.Mutex
	starts     int
	startErr   error
	stopErr    error
	keepFormat bool
	// onStart runs at the start of each start, before it changes anything.
	onStart func()
	// onFormat runs after each read of the sandbox's format.
	onFormat func()
}

func (r *convertRuntime) SandboxSnapshotFormat(context.Context, string) (firecracker.SnapshotFormat, bool, error) {
	r.mu.Lock()
	r.asked++
	own, running, err := r.own, r.running, r.ownErr
	r.mu.Unlock()
	if r.onFormat != nil {
		r.onFormat()
	}
	return own, running, err
}

func (r *convertRuntime) Start(context.Context, string) (*models.SandboxRuntimeState, error) {
	if r.onStart != nil {
		r.onStart()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.starts++
	if r.startErr != nil {
		return nil, r.startErr
	}
	r.running = true
	if !r.keepFormat {
		r.own = r.node
	}
	return &models.SandboxRuntimeState{ContainerID: "vm", ContainerIP: "172.16.0.6", Status: models.SandboxStatusStarted}, nil
}

func (r *convertRuntime) Stop(context.Context, string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stops++
	if r.stopErr != nil {
		return r.stopErr
	}
	r.running = false
	return nil
}

func (r *convertRuntime) counts() (starts, stops int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.starts, r.stops
}

// isRunning reports whether the fake's VM runs.
func (r *convertRuntime) isRunning() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.running
}

// vmRuns makes the fake's VM run, whatever the row says.
func vmRuns(_ *Service, rt *convertRuntime) {
	rt.mu.Lock()
	rt.running = true
	rt.mu.Unlock()
}

// confidentialConvertRuntime is convertRuntime on a confidential node.
type confidentialConvertRuntime struct{ *convertRuntime }

func (confidentialConvertRuntime) Confidential() bool { return true }

// convertNode is worker-a, which owns sb-vm, a KVM sandbox in snapshot
// format v9.0.0 on a node that writes v12.0.0; its audit records go to
// the sink returned.
func convertNode(t *testing.T) (*Service, *convertRuntime, *decomCaptureSink) {
	t.Helper()
	svc, base := formatWorker(t)
	rt := &convertRuntime{formatMoverRuntime: base}
	rt.node, rt.own = "v12.0.0", "v9.0.0"
	svc.firecracker = rt
	sink := &decomCaptureSink{}
	svc.secretAudit = sink
	oldRetry, oldNoEffect := conversionRetryAfter, conversionNoEffectWait
	t.Cleanup(func() { conversionRetryAfter, conversionNoEffectWait = oldRetry, oldNoEffect })
	return svc, rt, sink
}

// lastActive is the LastActiveAt every test sandbox starts with: a
// conversion must not move it.
var lastActive = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// putVM stores sb-vm in status with reason, its runtime running or not.
func putVM(t *testing.T, svc *Service, rt *convertRuntime, status models.SandboxStatus, reason string, edit func(*models.Sandbox)) {
	t.Helper()
	sb := &models.Sandbox{ID: "sb-vm", Name: "sb-vm", Image: "alpine", Runtime: models.RuntimeFirecracker, CPU: 1, MemoryMB: 128,
		Status: status, StatusReason: reason, ContainerID: "vm", AuditIncarnationID: "inc-1", LastActiveAt: lastActive,
		LastError: "an older error"}
	if edit != nil {
		edit(sb)
	}
	if err := svc.store.Create(context.Background(), sb); err != nil {
		t.Fatal(err)
	}
	if sb.ConversionRestore != nil {
		if err := svc.store.SetConversionRestore(context.Background(), "sb-vm", sb.ConversionRestore); err != nil {
			t.Fatal(err)
		}
	}
	rt.mu.Lock()
	rt.running = status == models.SandboxStatusStarted
	rt.mu.Unlock()
}

// convert asks for sb-vm's conversion and waits for any run it began.
func convert(t *testing.T, svc *Service, lifetime string) string {
	t.Helper()
	got := svc.ConvertForMove(context.Background(), "sb-vm", lifetime)
	svc.conversions.wait()
	return got
}

func vmRow(t *testing.T, svc *Service) *models.Sandbox {
	t.Helper()
	sb, err := svc.store.Get(context.Background(), "sb-vm")
	if err != nil {
		t.Fatal(err)
	}
	return sb
}

// conversionRecords is the sink's conversion records.
func conversionRecords(sink *decomCaptureSink) []SecretAuditEvent {
	var out []SecretAuditEvent
	for _, ev := range sink.evs {
		if ev.Kind == KindSnapshotFormatConversion {
			out = append(out, ev)
		}
	}
	return out
}

// A running sandbox in a format no node loads is stopped with reason
// format_conversion and booted fresh in the node's format. It ends running,
// as it began, with its idle clock and last error as they were. One audit
// record names both formats; the stop and the start are counted. Asked
// again, there is nothing to do, and its release goes through.
func TestConvertForMoveRunningSandbox(t *testing.T) {
	ctx := context.Background()
	svc, rt, sink := convertNode(t)
	putVM(t, svc, rt, models.SandboxStatusStarted, "", nil)
	var atStart *models.Sandbox
	rt.onStart = func() { atStart = vmRow(t, svc) }
	stops := expvarMapInt(t, "aerolvm_sandbox_stops_total", models.StatusReasonFormatConversion)
	starts := expvarMapInt(t, "aerolvm_sandbox_starts_total", startKindFormatConversion)
	done := expvarMapInt(t, "aerolvm_firecracker_format_conversions_total", "running")

	if got := convert(t, svc, "inc-1"); got != cluster.MoveConverting {
		t.Fatalf("convert = %q, want converting", got)
	}
	if atStart == nil || atStart.Status != models.SandboxStatusStopped || atStart.StatusReason != models.StatusReasonFormatConversion || atStart.ConversionRestore != nil {
		t.Fatalf("at its start the row was %+v, want stopped for format_conversion with nothing saved", atStart)
	}
	row := vmRow(t, svc)
	if row.Status != models.SandboxStatusStarted || !row.LastActiveAt.Equal(lastActive) || row.LastError != "an older error" || row.ConversionRestore != nil {
		t.Fatalf("after: status %s, last active %s, last error %q, saved %+v", row.Status, row.LastActiveAt, row.LastError, row.ConversionRestore)
	}
	if s, p := rt.counts(); s != 1 || p != 1 {
		t.Fatalf("starts %d stops %d, want one each", s, p)
	}
	if got := expvarMapInt(t, "aerolvm_sandbox_stops_total", models.StatusReasonFormatConversion) - stops; got != 1 {
		t.Fatalf("format_conversion stops counted %d", got)
	}
	if got := expvarMapInt(t, "aerolvm_sandbox_starts_total", startKindFormatConversion) - starts; got != 1 {
		t.Fatalf("format_conversion starts counted %d", got)
	}
	if got := expvarMapInt(t, "aerolvm_firecracker_format_conversions_total", "running") - done; got != 1 {
		t.Fatalf("conversions counted %d", got)
	}
	recs := conversionRecords(sink)
	if len(recs) != 1 || recs[0].SandboxID != "sb-vm" || !strings.Contains(recs[0].Reason, "(v9.0.0)") ||
		!strings.Contains(recs[0].Reason, "(v12.0.0)") || !strings.Contains(recs[0].Reason, "running programs restarted") {
		t.Fatalf("records = %+v", recs)
	}

	if got := convert(t, svc, "inc-1"); got != cluster.MoveConverted {
		t.Fatalf("convert again = %q, want converted", got)
	}
	if s, p := rt.counts(); s != 1 || p != 1 || len(conversionRecords(sink)) != 1 {
		t.Fatalf("a repeat started %d, stopped %d, recorded %d", s, p, len(conversionRecords(sink)))
	}
	if got := svc.ReleaseForSnapshotMove(ctx, "sb-vm", "worker-b", "inc-1", "tok-1", "v12.0.0"); got != MoveReleased {
		t.Fatalf("release after = %q", got)
	}
}

// A stopped sandbox is booted fresh and stopped again, as it was: its
// reason, exit code and wake setting are saved in conversion_restore
// before the start, put back by the second stop, and the column cleared.
// The run is billed as stopped. A lifecycle stop with wake armed is armed
// again; a user's stop is not.
func TestConvertForMoveStoppedSandbox(t *testing.T) {
	ctx := context.Background()
	code := 137
	for _, tc := range []struct {
		name   string
		reason string
		exit   *int
		wake   bool
	}{
		{"a user's stop", models.StatusReasonUserStop, nil, false},
		{"an idle stop with wake armed", models.StatusReasonIdle, nil, true},
		{"an out-of-memory exit", models.StatusReasonOutOfMemory, &code, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, rt, sink := convertNode(t)
			svc.cfg.EnableServerless = true
			public := true
			putVM(t, svc, rt, models.SandboxStatusStopped, tc.reason, func(sb *models.Sandbox) {
				sb.ExitCode, sb.WakeArmed = tc.exit, tc.wake
				sb.AllowPublicTraffic = &public
				sb.Lifecycle = models.Lifecycle{Serverless: tc.wake}
			})
			var atStart *models.Sandbox
			rt.onStart = func() {
				atStart = vmRow(t, svc)
				// The usage sweep bills the run as stopped.
				running := *atStart
				running.Status = models.SandboxStatusStarted
				if billedAs(&running).Status != models.SandboxStatusStopped {
					t.Error("a stopped sandbox's conversion run is billed as running")
				}
			}
			if got := convert(t, svc, "inc-1"); got != cluster.MoveConverting {
				t.Fatalf("convert = %q, want converting", got)
			}
			saved := atStart.ConversionRestore
			if saved == nil || saved.Reason != tc.reason || saved.WakeArmed != tc.wake || (saved.ExitCode == nil) != (tc.exit == nil) || saved.SavedAt.IsZero() {
				t.Fatalf("saved before the start: %+v", saved)
			}
			row := vmRow(t, svc)
			if row.Status != models.SandboxStatusStopped || row.StatusReason != tc.reason || row.WakeArmed != tc.wake || row.ConversionRestore != nil {
				t.Fatalf("after: status %s reason %q wake %v saved %+v", row.Status, row.StatusReason, row.WakeArmed, row.ConversionRestore)
			}
			if (row.ExitCode == nil) != (tc.exit == nil) || tc.exit != nil && *row.ExitCode != *tc.exit {
				t.Fatalf("exit code %v, want %v", row.ExitCode, tc.exit)
			}
			if !row.LastActiveAt.Equal(lastActive) || row.LastError != "an older error" {
				t.Fatalf("last active %s, last error %q", row.LastActiveAt, row.LastError)
			}
			if s, p := rt.counts(); s != 1 || p != 1 {
				t.Fatalf("starts %d stops %d", s, p)
			}
			if recs := conversionRecords(sink); len(recs) != 1 || !strings.Contains(recs[0].Reason, "stopped again") {
				t.Fatalf("records = %+v", recs)
			}
			if got := convert(t, svc, "inc-1"); got != cluster.MoveConverted {
				t.Fatalf("convert again = %q", got)
			}
			if got := svc.ReleaseForSnapshotMove(ctx, "sb-vm", "worker-b", "inc-1", "tok-1", "v12.0.0"); got != MoveReleased {
				t.Fatalf("release after = %q", got)
			}
		})
	}
}

// A crash part way leaves the row saying how far it got, and the next
// convert (from this leader or a new one: the source keeps no leader
// memory) finishes from there. Until then the release answers converting.
// Repeated converts at each step end in the same state.
func TestConvertForMoveFinishesAfterACrash(t *testing.T) {
	ctx := context.Background()
	saved := &models.ConversionRestore{Reason: models.StatusReasonIdle, SavedAt: time.Now().UTC()}
	for _, tc := range []struct {
		name         string
		status       models.SandboxStatus
		reason       string
		saved        *models.ConversionRestore
		own          firecracker.SnapshotFormat
		wantStatus   models.SandboxStatus
		wantReason   string
		starts, stop int
	}{
		{"after a running sandbox's stop", models.SandboxStatusStopped, models.StatusReasonFormatConversion, nil, "v9.0.0",
			models.SandboxStatusStarted, "", 1, 0},
		{"after a stopped sandbox's start", models.SandboxStatusStarted, "", saved, "v12.0.0",
			models.SandboxStatusStopped, models.StatusReasonIdle, 0, 1},
		{"after its state was saved, before the start", models.SandboxStatusStopped, models.StatusReasonIdle, saved, "v9.0.0",
			models.SandboxStatusStopped, models.StatusReasonIdle, 1, 1},
		{"after the second stop, before the state was put back", models.SandboxStatusStopped, models.StatusReasonFormatConversion, saved, "v12.0.0",
			models.SandboxStatusStopped, models.StatusReasonIdle, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, rt, _ := convertNode(t)
			putVM(t, svc, rt, tc.status, tc.reason, func(sb *models.Sandbox) { sb.ConversionRestore = tc.saved })
			rt.own = tc.own
			if got := svc.ReleaseForSnapshotMove(ctx, "sb-vm", "worker-b", "inc-1", "tok-1", "v12.0.0"); got != cluster.MoveConverting {
				t.Fatalf("release part way = %q, want converting", got)
			}
			for i := range 3 {
				got := convert(t, svc, "inc-1")
				want := cluster.MoveConverted
				if i == 0 && (tc.starts > 0 || tc.stop > 0) {
					want = cluster.MoveConverting
				}
				if got != want {
					t.Fatalf("convert %d = %q, want %q", i+1, got, want)
				}
				row := vmRow(t, svc)
				if row.Status != tc.wantStatus || row.StatusReason != tc.wantReason || row.ConversionRestore != nil {
					t.Fatalf("convert %d: status %s reason %q saved %+v", i+1, row.Status, row.StatusReason, row.ConversionRestore)
				}
			}
			if s, p := rt.counts(); s != tc.starts || p != tc.stop {
				t.Fatalf("starts %d stops %d, want %d %d", s, p, tc.starts, tc.stop)
			}
			if got := svc.ReleaseForSnapshotMove(ctx, "sb-vm", "worker-b", "inc-1", "tok-1", "v12.0.0"); got != MoveReleased {
				t.Fatalf("release after = %q", got)
			}
		})
	}
	// The step after a running sandbox's stop needs only that no VM runs:
	// a stop whose format cannot be read is booted again all the same.
	t.Run("after a running sandbox's stop, its format unreadable", func(t *testing.T) {
		svc, rt, _ := convertNode(t)
		putVM(t, svc, rt, models.SandboxStatusStopped, models.StatusReasonFormatConversion, nil)
		rt.ownErr = errors.New("no snapshot to read")
		rt.onStart = func() {
			rt.mu.Lock()
			rt.ownErr = nil
			rt.mu.Unlock()
		}
		if got := convert(t, svc, "inc-1"); got != cluster.MoveConverting {
			t.Fatalf("convert = %q", got)
		}
		if row := vmRow(t, svc); row.Status != models.SandboxStatusStarted || row.StatusReason != "" {
			t.Fatalf("after: status %s reason %q", row.Status, row.StatusReason)
		}
	})
}

// A user's start or stop between steps wins: it clears the saved state,
// and a later convert neither stops the sandbox nor changes its reason.
func TestUserStartOrStopWinsOverAConversion(t *testing.T) {
	ctx := context.Background()
	saved := &models.ConversionRestore{Reason: models.StatusReasonIdle, SavedAt: time.Now().UTC()}
	for _, tc := range []struct {
		name       string
		status     models.SandboxStatus
		reason     string
		saved      *models.ConversionRestore
		own        firecracker.SnapshotFormat
		user       func(*Service) error
		wantStatus models.SandboxStatus
		wantReason string
	}{
		{"a start of a started sandbox with its state saved", models.SandboxStatusStarted, "", saved, "v12.0.0",
			func(s *Service) error { _, err := s.StartSandbox(ctx, "sb-vm"); return err }, models.SandboxStatusStarted, ""},
		{"a stop of a started sandbox with its state saved", models.SandboxStatusStarted, "", saved, "v12.0.0",
			func(s *Service) error { _, err := s.StopSandbox(ctx, "sb-vm"); return err }, models.SandboxStatusStopped, models.StatusReasonUserStop},
		{"a stop of a sandbox a conversion stopped", models.SandboxStatusStopped, models.StatusReasonFormatConversion, nil, "v12.0.0",
			func(s *Service) error { _, err := s.StopSandbox(ctx, "sb-vm"); return err }, models.SandboxStatusStopped, models.StatusReasonUserStop},
		{"a start of a sandbox a conversion stopped", models.SandboxStatusStopped, models.StatusReasonFormatConversion, nil, "v9.0.0",
			func(s *Service) error { _, err := s.StartSandbox(ctx, "sb-vm"); return err }, models.SandboxStatusStarted, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, rt, _ := convertNode(t)
			putVM(t, svc, rt, tc.status, tc.reason, func(sb *models.Sandbox) { sb.ConversionRestore = tc.saved })
			rt.own = tc.own
			if err := tc.user(svc); err != nil {
				t.Fatalf("the user's call: %v", err)
			}
			if row := vmRow(t, svc); row.ConversionRestore != nil || row.Status != tc.wantStatus || row.StatusReason != tc.wantReason {
				t.Fatalf("after the user's call: status %s reason %q saved %+v", row.Status, row.StatusReason, row.ConversionRestore)
			}
			starts, stops := rt.counts()
			if got := convert(t, svc, "inc-1"); got != cluster.MoveConverted {
				t.Fatalf("convert after = %q, want converted", got)
			}
			if s, p := rt.counts(); s != starts || p != stops {
				t.Fatalf("the convert started %d and stopped %d", s-starts, p-stops)
			}
			if row := vmRow(t, svc); row.Status != tc.wantStatus || row.StatusReason != tc.wantReason {
				t.Fatalf("after the convert: status %s reason %q", row.Status, row.StatusReason)
			}
		})
	}
}

// A convert for another lifetime of the sandbox touches neither it nor
// its saved state; nor does one for a sandbox this node no longer has or
// owns, or one it cannot convert. Nothing runs, and nothing is recorded.
func TestConvertForMoveRefusals(t *testing.T) {
	saved := &models.ConversionRestore{Reason: models.StatusReasonIdle, SavedAt: time.Now().UTC()}
	for _, tc := range []struct {
		name     string
		lifetime string
		edit     func(*Service, *convertRuntime)
		sbEdit   func(*models.Sandbox)
		want     string // a part of the answer
	}{
		{"another lifetime", "inc-0", nil, nil, MoveGone},
		{"another lifetime, its state saved", "inc-0", nil, func(sb *models.Sandbox) { sb.ConversionRestore = saved }, MoveGone},
		{"owned by another node", "inc-1", func(s *Service, _ *convertRuntime) { s.Cluster().(*moveStubCluster).owner = "worker-b" }, nil, "error: this node no longer owns it"},
		{"not a KVM sandbox", "inc-1", nil, func(sb *models.Sandbox) { sb.Runtime = models.RuntimeDocker }, "error: only a KVM Firecracker sandbox"},
		{"a confidential node", "inc-1", func(s *Service, rt *convertRuntime) { s.firecracker = confidentialConvertRuntime{rt} }, nil, "error: only a KVM Firecracker sandbox"},
		{"a node with no format", "inc-1", func(_ *Service, rt *convertRuntime) { rt.node = "" }, nil, "error: this node's Firecracker snapshot format is unknown"},
		{"a format it cannot tell", "inc-1", func(_ *Service, rt *convertRuntime) { rt.ownErr = errors.New("describe timed out") }, nil, "error: describe timed out"},
		{"neither running nor stopped", "inc-1", nil, func(sb *models.Sandbox) { sb.Status = models.SandboxStatusError }, "error: it is error"},
		{"its state saved, in error", "inc-1", nil, func(sb *models.Sandbox) {
			sb.Status, sb.ConversionRestore = models.SandboxStatusError, saved
		}, "error: it is error with its stop state saved"},
		// A start that failed after its VM booted, with no rollback that
		// stopped it: whatever the row says was under way.
		{"its row says stopped while its VM runs", "inc-1", vmRuns, nil, "error: its row says stopped, but its VM runs"},
		{"its row says stopped while its VM runs, its state saved", "inc-1", vmRuns, func(sb *models.Sandbox) { sb.ConversionRestore = saved },
			"error: its row says stopped, but its VM runs"},
		{"its row says a conversion stopped it while its VM runs", "inc-1", vmRuns, func(sb *models.Sandbox) { sb.StatusReason = models.StatusReasonFormatConversion },
			"error: its row says stopped, but its VM runs"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, rt, sink := convertNode(t)
			putVM(t, svc, rt, models.SandboxStatusStopped, models.StatusReasonIdle, tc.sbEdit)
			if tc.edit != nil {
				tc.edit(svc, rt)
			}
			before := vmRow(t, svc)
			if got := convert(t, svc, tc.lifetime); !strings.Contains(got, tc.want) {
				t.Fatalf("convert = %q, want %q", got, tc.want)
			}
			after := vmRow(t, svc)
			if after.Status != before.Status || after.StatusReason != before.StatusReason || (after.ConversionRestore == nil) != (before.ConversionRestore == nil) {
				t.Fatalf("the row changed: %+v, was %+v", after, before)
			}
			if s, p := rt.counts(); s != 0 || p != 0 || len(conversionRecords(sink)) != 0 {
				t.Fatalf("starts %d stops %d records %d", s, p, len(conversionRecords(sink)))
			}
		})
	}
	svc, _, _ := convertNode(t)
	if got := svc.ConvertForMove(context.Background(), "sb-none", ""); got != MoveGone {
		t.Fatalf("a sandbox this node does not have = %q", got)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	unlock := svc.lifecycleLocks.lock("sb-vm")
	cancel()
	if got := svc.ConvertForMove(cancelled, "sb-vm", ""); !strings.HasPrefix(got, "error: ") {
		t.Fatalf("a convert that could not take the lock = %q", got)
	}
	unlock()
}

// One conversion runs at a time on a node, under the sandbox's lock: a
// repeat while it runs answers converting at once and starts nothing, a
// release answers converting without waiting for the lock, and another
// sandbox's convert waits. With no room to boot a stopped sandbox, nothing
// changes and the answer says so.
func TestConvertForMoveOneAtATimeAndRoom(t *testing.T) {
	ctx := context.Background()
	svc, rt, _ := convertNode(t)
	putVM(t, svc, rt, models.SandboxStatusStarted, "", nil)
	if err := svc.store.Create(ctx, &models.Sandbox{ID: "sb-two", Name: "sb-two", Image: "alpine", Runtime: models.RuntimeFirecracker,
		Status: models.SandboxStatusStopped, StatusReason: models.StatusReasonIdle, CPU: 1, MemoryMB: 128}); err != nil {
		t.Fatal(err)
	}
	inStart, release := make(chan struct{}), make(chan struct{})
	rt.onStart = func() {
		close(inStart)
		<-release
	}
	if got := svc.ConvertForMove(ctx, "sb-vm", "inc-1"); got != cluster.MoveConverting {
		t.Fatalf("convert = %q", got)
	}
	<-inStart
	if got := svc.ConvertForMove(ctx, "sb-vm", "inc-1"); got != cluster.MoveConverting {
		t.Fatalf("a repeat while it runs = %q", got)
	}
	if got := svc.ReleaseForSnapshotMove(ctx, "sb-vm", "worker-b", "inc-1", "tok-1", "v12.0.0"); got != cluster.MoveConverting {
		t.Fatalf("a release while it runs = %q", got)
	}
	if got := svc.ConvertForMove(ctx, "sb-two", ""); !strings.HasPrefix(got, cluster.MoveConvertWaitPrefix+"another sandbox's conversion runs") {
		t.Fatalf("another sandbox's convert = %q", got)
	}
	close(release)
	svc.conversions.wait()
	if s, p := rt.counts(); s != 1 || p != 1 {
		t.Fatalf("starts %d stops %d, want one each", s, p)
	}

	// No room: sb-vm and another sandbox hold the node's 8 CPUs. The fake
	// has one format for every sandbox: now sb-two's, a stop in v9.0.0.
	rt.onStart = nil
	rt.mu.Lock()
	rt.own, rt.running = "v9.0.0", false
	rt.mu.Unlock()
	if err := svc.admitter.Admit("sb-big", capacityRequestFromSandbox(&models.Sandbox{ID: "sb-big", Runtime: models.RuntimeFirecracker, CPU: 7, MemoryMB: 128})); err != nil {
		t.Fatal(err)
	}
	starts, _ := rt.counts()
	got := svc.ConvertForMove(ctx, "sb-two", "")
	svc.conversions.wait()
	if !strings.HasPrefix(got, cluster.MoveConvertWaitPrefix+"no room on this node to boot it") {
		t.Fatalf("convert with no room = %q", got)
	}
	if s, _ := rt.counts(); s != starts {
		t.Fatal("a convert with no room started something")
	}
	if row, _ := svc.store.Get(ctx, "sb-two"); row.Status != models.SandboxStatusStopped || row.StatusReason != models.StatusReasonIdle || row.ConversionRestore != nil {
		t.Fatalf("a convert with no room changed the row: %+v", row)
	}
	svc.admitter.Release("sb-big")
	if got := svc.ConvertForMove(ctx, "sb-two", ""); got != cluster.MoveConverting {
		t.Fatalf("convert once there is room = %q", got)
	}
	svc.conversions.wait()
}

// A failed step is kept: the next converts answer that it waits, until
// conversionRetryAfter, and then it runs again from what the row says. A
// boot that left the snapshot in a format the node cannot load waits
// conversionNoEffectWait, as each try restarts its programs.
func TestConvertForMoveFailures(t *testing.T) {
	failed := func(t *testing.T) int64 {
		return expvarMapInt(t, "aerolvm_firecracker_format_conversions_total", "failed")
	}
	t.Run("a failed start", func(t *testing.T) {
		svc, rt, sink := convertNode(t)
		putVM(t, svc, rt, models.SandboxStatusStarted, "", nil)
		before := failed(t)
		rt.startErr = errors.New("boot failed")
		if got := convert(t, svc, "inc-1"); got != cluster.MoveConverting {
			t.Fatalf("convert = %q", got)
		}
		if got := failed(t) - before; got != 1 {
			t.Fatalf("failures counted %d", got)
		}
		if got := convert(t, svc, "inc-1"); !strings.HasPrefix(got, cluster.MoveConvertWaitPrefix+"its last conversion failed: boot it again: ") {
			t.Fatalf("convert after a failure = %q", got)
		}
		// Another lifetime's convert is told it is gone, not this one's
		// failure.
		if got := convert(t, svc, "inc-0"); got != MoveGone {
			t.Fatalf("another lifetime's convert after a failure = %q", got)
		}
		if row := vmRow(t, svc); row.Status != models.SandboxStatusStopped || row.StatusReason != models.StatusReasonFormatConversion {
			t.Fatalf("after a failed start: status %s reason %q", row.Status, row.StatusReason)
		}
		if len(conversionRecords(sink)) != 0 {
			t.Fatal("a failed start was recorded as a conversion")
		}
		rt.startErr = nil
		svc.conversions.mu.Lock()
		fl := svc.conversions.failed["sb-vm"]
		fl.until = time.Now()
		svc.conversions.failed["sb-vm"] = fl
		svc.conversions.mu.Unlock()
		if got := convert(t, svc, "inc-1"); got != cluster.MoveConverting {
			t.Fatalf("convert after the wait = %q", got)
		}
		if row := vmRow(t, svc); row.Status != models.SandboxStatusStarted {
			t.Fatalf("after the retry: status %s", row.Status)
		}
		if got := convert(t, svc, "inc-1"); got != cluster.MoveConverted {
			t.Fatalf("convert once done = %q", got)
		}
	})
	t.Run("a failed stop", func(t *testing.T) {
		svc, rt, _ := convertNode(t)
		putVM(t, svc, rt, models.SandboxStatusStarted, "", nil)
		rt.stopErr = errors.New("stop failed")
		convert(t, svc, "inc-1")
		if got := convert(t, svc, "inc-1"); !strings.Contains(got, "stop it: ") {
			t.Fatalf("convert after a failed stop = %q", got)
		}
		if row := vmRow(t, svc); row.Status != models.SandboxStatusStarted {
			t.Fatalf("after a failed stop: status %s", row.Status)
		}
	})
	t.Run("a failed start of a stopped sandbox keeps its saved state", func(t *testing.T) {
		svc, rt, _ := convertNode(t)
		putVM(t, svc, rt, models.SandboxStatusStopped, models.StatusReasonIdle, nil)
		rt.startErr = errors.New("boot failed")
		convert(t, svc, "inc-1")
		row := vmRow(t, svc)
		if row.Status != models.SandboxStatusStopped || row.ConversionRestore == nil || row.ConversionRestore.Reason != models.StatusReasonIdle {
			t.Fatalf("after a failed start: status %s saved %+v", row.Status, row.ConversionRestore)
		}
		if got := svc.admitter.Snapshot().ReservedCPU; got != 0 {
			t.Fatalf("a failed start kept %g CPU reserved", got)
		}
	})
	t.Run("a boot that changed nothing", func(t *testing.T) {
		svc, rt, _ := convertNode(t)
		putVM(t, svc, rt, models.SandboxStatusStarted, "", nil)
		rt.keepFormat = true
		convert(t, svc, "inc-1")
		svc.conversions.mu.Lock()
		fl := svc.conversions.failed["sb-vm"]
		svc.conversions.mu.Unlock()
		if !strings.Contains(fl.why, "still in snapshot format") || time.Until(fl.until) < conversionNoEffectWait-time.Minute {
			t.Fatalf("failure %+v, want the long wait", fl)
		}
	})
	// The other steps' failures: each is kept, says which step failed,
	// leaves no room reserved, and leaves the row at its step.
	for _, tc := range []struct {
		name       string
		status     models.SandboxStatus
		reason     string
		saved      *models.ConversionRestore
		own        firecracker.SnapshotFormat
		edit       func(*Service, *convertRuntime)
		why        string
		wantStatus models.SandboxStatus
		wantSaved  bool
	}{
		{"its stop state cannot be saved", models.SandboxStatusStopped, models.StatusReasonIdle, nil, "v9.0.0",
			func(s *Service, rt *convertRuntime) {
				// The row goes away between the step's read and the save.
				rt.onFormat = func() { _ = s.store.Delete(context.Background(), "sb-vm") }
			}, "save its stop state: ", "", false},
		{"a failed start after its state was saved", models.SandboxStatusStopped, models.StatusReasonIdle,
			&models.ConversionRestore{Reason: models.StatusReasonIdle}, "v9.0.0",
			func(_ *Service, rt *convertRuntime) { rt.startErr = errors.New("boot failed") },
			"boot it again: ", models.SandboxStatusStopped, true},
		// The start gives up before its own admission (here the row is
		// gone), so only the conversion can free the room it holds.
		{"a start that fails before it admits", models.SandboxStatusStopped, models.StatusReasonIdle,
			&models.ConversionRestore{Reason: models.StatusReasonIdle}, "v9.0.0",
			func(s *Service, rt *convertRuntime) {
				rt.onFormat = func() { _ = s.store.Delete(context.Background(), "sb-vm") }
			}, "boot it again: ", "", false},
		{"a failed second stop", models.SandboxStatusStarted, "",
			&models.ConversionRestore{Reason: models.StatusReasonIdle}, "v12.0.0",
			func(_ *Service, rt *convertRuntime) { rt.stopErr = errors.New("stop failed") },
			"stop it again: ", models.SandboxStatusStarted, true},
		{"a format it cannot read after the boot", models.SandboxStatusStarted, "", nil, "v9.0.0",
			func(_ *Service, rt *convertRuntime) {
				rt.onStart = func() {
					rt.mu.Lock()
					rt.ownErr = errors.New("describe timed out")
					rt.mu.Unlock()
				}
			}, "read its snapshot format after booting it again: ", models.SandboxStatusStarted, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, rt, sink := convertNode(t)
			putVM(t, svc, rt, tc.status, tc.reason, func(sb *models.Sandbox) { sb.ConversionRestore = tc.saved })
			rt.own = tc.own
			tc.edit(svc, rt)
			if got := convert(t, svc, "inc-1"); got != cluster.MoveConverting {
				t.Fatalf("convert = %q", got)
			}
			rt.onFormat = nil
			svc.conversions.mu.Lock()
			fl := svc.conversions.failed["sb-vm"]
			svc.conversions.mu.Unlock()
			if !strings.Contains(fl.why, "its last conversion failed: "+tc.why) {
				t.Fatalf("failure %q, want %q", fl.why, tc.why)
			}
			if got := svc.admitter.Snapshot().ReservedCPU; got != 0 && tc.status == models.SandboxStatusStopped {
				t.Fatalf("a failed conversion kept %g CPU reserved", got)
			}
			if tc.wantStatus == "" {
				return
			}
			row := vmRow(t, svc)
			if row.Status != tc.wantStatus || (row.ConversionRestore != nil) != tc.wantSaved {
				t.Fatalf("after: status %s saved %+v", row.Status, row.ConversionRestore)
			}
			if tc.name == "a failed second stop" && len(conversionRecords(sink)) != 0 {
				t.Fatal("a conversion that made no start was recorded")
			}
		})
	}
}

// A run ends, and keeps its failure, before it lets go of the sandbox's
// lock. So whoever takes the lock next sees the failure and no run, and
// cannot begin a second run inside the retry wait.
func TestAConversionEndsBeforeItLetsGoOfTheLock(t *testing.T) {
	svc, rt, _ := convertNode(t)
	putVM(t, svc, rt, models.SandboxStatusStarted, "", nil)
	booting, boot := make(chan struct{}), make(chan struct{})
	rt.startErr = errors.New("boot failed")
	rt.onStart = func() { close(booting); <-boot }
	if got := svc.ConvertForMove(context.Background(), "sb-vm", "inc-1"); got != cluster.MoveConverting {
		t.Fatalf("convert = %q", got)
	}
	<-booting
	// Held here, the run's end waits for it, and so must the lock.
	svc.conversions.mu.Lock()
	locked, done := make(chan struct{}), make(chan struct{})
	var sawRun bool
	var why string
	go func() {
		defer close(done)
		unlock, err := svc.lifecycleLocks.lockCtx(context.Background(), "sb-vm")
		if err != nil {
			t.Error(err)
			return
		}
		defer unlock()
		close(locked)
		sawRun = svc.conversions.runs("sb-vm")
		why, _ = svc.conversions.failure("sb-vm", time.Now())
	}()
	close(boot)
	select {
	case <-locked:
		t.Error("the run let go of the lock before it ended")
	case <-time.After(time.Second):
	}
	svc.conversions.mu.Unlock()
	<-done
	svc.conversions.wait()
	if sawRun || !strings.HasPrefix(why, "its last conversion failed: boot it again: ") {
		t.Fatalf("the next holder of the lock saw a run %v, failure %q", sawRun, why)
	}
}

// failingRoutes fails every public route write while fail is set: a
// start's route sync then fails after its runtime booted the VM.
type failingRoutes struct {
	noopRouteWriter
	fail atomic.Bool
}

func (w *failingRoutes) err() error {
	if w.fail.Load() {
		return errors.New("caddy admin api down")
	}
	return nil
}

func (w *failingRoutes) DeleteSandboxRoute(context.Context, string) error { return w.err() }

func (w *failingRoutes) UpsertSandboxRoute(context.Context, string, string, int, []caddy.CustomHostnameRoute) error {
	return w.err()
}

func (w *failingRoutes) UpsertFencedSandboxRoute(context.Context, string, []string) error {
	return w.err()
}

// A stopped sandbox's conversion whose start fails after its VM booted
// (the route sync fails). The VM's room goes with the VM: held while it
// runs, let go once it does not. While the row says stopped and the VM
// runs, a convert answers an error, never converted, and a release does
// not fence it; once reconcile makes the row say started, the next convert
// finishes. A start whose rollback stops the VM (#1783) leaves no VM and
// no room, and the next convert puts the sandbox back; one whose rollback
// cannot stop it keeps the VM and its room, like a start with no rollback.
func TestAConversionStartThatFailsAfterItsVMBooted(t *testing.T) {
	for _, tc := range []struct {
		name      string
		stopFails bool
	}{
		{"stops work", false},
		{"stops fail", true},
	} {
		t.Run(tc.name, func(t *testing.T) { conversionStartFailsAfterItsVMBooted(t, tc.stopFails) })
	}
}

func conversionStartFailsAfterItsVMBooted(t *testing.T, stopFails bool) {
	ctx := context.Background()
	svc, rt, _ := convertNode(t)
	routes := &failingRoutes{}
	svc.setRouteWriter(routes)
	putVM(t, svc, rt, models.SandboxStatusStopped, models.StatusReasonIdle, nil)
	conversionRetryAfter = 0

	routes.fail.Store(true)
	if stopFails {
		rt.mu.Lock()
		rt.stopErr = errors.New("stop failed")
		rt.mu.Unlock()
	}
	if got := convert(t, svc, "inc-1"); got != cluster.MoveConverting {
		t.Fatalf("convert = %q", got)
	}
	routes.fail.Store(false)
	rt.mu.Lock()
	rt.stopErr = nil
	rt.mu.Unlock()
	running := rt.isRunning()
	t.Logf("after the failed start the VM runs: %v (false once the start's rollback stops it)", running)
	if stopFails && !running {
		t.Fatal("a VM no stop could stop is gone")
	}
	if reserved := svc.admitter.Snapshot().ReservedMemoryMB; running != (reserved > 0) {
		t.Fatalf("after the failed start the VM runs %v with %d MiB reserved: the room must go with the VM", running, reserved)
	}
	got := convert(t, svc, "inc-1")
	if running {
		if !strings.HasPrefix(got, "error: its row says stopped, but its VM runs") {
			t.Fatalf("convert while the VM runs behind a stopped row = %q", got)
		}
	} else if got != cluster.MoveConverted {
		t.Fatalf("convert after the start's rollback = %q", got)
	}
	if rel := svc.ReleaseForSnapshotMove(ctx, "sb-vm", "worker-b", "inc-1", "tok-1", "v12.0.0"); rel == MoveReleased && rt.isRunning() {
		t.Fatal("a release fenced a sandbox whose VM still runs here")
	}
	if !running {
		return
	}
	// Reconcile finds the VM: the row says started, with its stop state
	// still saved, and the next convert stops it again as it was.
	if err := svc.store.UpdateStatus(ctx, "sb-vm", models.SandboxStatusStarted, ""); err != nil {
		t.Fatal(err)
	}
	if got := convert(t, svc, "inc-1"); got != cluster.MoveConverting {
		t.Fatalf("convert once the row says started = %q", got)
	}
	row := vmRow(t, svc)
	if row.Status != models.SandboxStatusStopped || row.StatusReason != models.StatusReasonIdle || row.ConversionRestore != nil || rt.isRunning() {
		t.Fatalf("after: status %s reason %q saved %+v, VM runs %v", row.Status, row.StatusReason, row.ConversionRestore, rt.isRunning())
	}
	if got := svc.admitter.Snapshot().ReservedMemoryMB; got != 0 {
		t.Fatalf("a stopped sandbox holds %d MiB", got)
	}
}

// A sandbox released for a move is the move's: a convert that lands after
// the release (a deposed leader's late poll, or one built before it)
// saves nothing on its row, starts nothing and takes no room. That holds
// while its fence holds (the row keeps it, so a restart changes nothing),
// and for a sandbox the release stopped until a start with the leader's
// proof runs it again. A stopped sandbox whose fence lapsed is its user's
// again, and a later drain pass may still convert it.
func TestAConvertLeavesASandboxReleasedForAMove(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		status  models.SandboxStatus
		reason  string
		release bool          // released by this process
		fence   time.Duration // the fence's length; 0 for the default
		want    string
	}{
		{"a stopped sandbox, its fence holding", models.SandboxStatusStopped, models.StatusReasonIdle, true, 0, "error: released for a move"},
		{"a running sandbox, its fence holding", models.SandboxStatusStarted, "", true, 0, "error: released for a move"},
		{"a running sandbox whose fence lapsed, not yet started again", models.SandboxStatusStarted, "", true, time.Millisecond, "error: released for a move"},
		{"a stopped sandbox released before a restart, the row's fence holding", models.SandboxStatusStopped, statusReasonMoveReleasedStopped, false, 0, "error: released for a move"},
		{"a stopped sandbox whose fence lapsed", models.SandboxStatusStopped, models.StatusReasonIdle, true, time.Millisecond, cluster.MoveConverting},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, rt, sink := convertNode(t)
			svc.moveTimings.fenceTTL = tc.fence
			// The row's fence counts from its last write.
			putVM(t, svc, rt, tc.status, tc.reason, func(sb *models.Sandbox) { sb.UpdatedAt = time.Now().UTC() })
			if tc.release {
				// A target of the sandbox's own format: released, fenced.
				if got := svc.ReleaseForSnapshotMove(ctx, "sb-vm", "worker-b", "inc-1", "tok-1", "v9.0.0"); got != MoveReleased {
					t.Fatalf("release = %q", got)
				}
			}
			time.Sleep(5 * tc.fence)
			before := vmRow(t, svc)
			starts, stops := rt.counts()
			if got := convert(t, svc, "inc-1"); got != tc.want {
				t.Fatalf("convert = %q, want %q", got, tc.want)
			}
			after := vmRow(t, svc)
			if tc.want == cluster.MoveConverting {
				// Booted and stopped again, its move reason kept.
				if after.Status != models.SandboxStatusStopped || after.StatusReason != before.StatusReason || after.ConversionRestore != nil {
					t.Fatalf("after its conversion: status %s reason %q saved %+v", after.Status, after.StatusReason, after.ConversionRestore)
				}
				return
			}
			s, p := rt.counts()
			if after.ConversionRestore != nil || after.StatusReason != before.StatusReason || s != starts || p != stops || len(conversionRecords(sink)) != 0 {
				t.Fatalf("the convert changed it: saved %+v, reason %q (was %q), started %d, stopped %d", after.ConversionRestore, after.StatusReason, before.StatusReason, s-starts, p-stops)
			}
			if got := svc.admitter.Snapshot().ReservedMemoryMB; got != 0 {
				t.Fatalf("the convert took %d MiB", got)
			}
		})
	}
}

// Any start but the conversion's own wins over a conversion part way: a
// lapsed move's resume (a restart, not a call) clears the saved stop state
// too, so the sandbox it runs is billed as running.
func TestALapsedMovesResumeDropsTheSavedStopState(t *testing.T) {
	ctx := context.Background()
	svc, rt, _ := convertNode(t)
	// A late convert from before this check left the column on a
	// released row.
	putVM(t, svc, rt, models.SandboxStatusStopped, statusReasonMoveReleased, func(sb *models.Sandbox) {
		sb.ConversionRestore = &models.ConversionRestore{Reason: models.StatusReasonIdle}
	})
	svc.moves.set("sb-vm", time.Now().Add(-time.Second), "")
	if !svc.resumeLapsedMove(ctx, "sb-vm") {
		t.Fatal("the lapsed move's resume did not start it")
	}
	row := vmRow(t, svc)
	if row.Status != models.SandboxStatusStarted || row.ConversionRestore != nil || billedAs(row).Status != models.SandboxStatusStarted {
		t.Fatalf("after the resume: status %s saved %+v billed as %s", row.Status, row.ConversionRestore, billedAs(row).Status)
	}
}

// Outside a drain, reconcile finishes a conversion a crash or an ended
// drain left part way, from the rows it read: a running sandbox the
// conversion stopped runs again, and a stopped one is stopped again as it
// was, its saved state put back without a boot when none ran. Each is
// finished once. A user's start or stop since the read wins; a drained
// node leaves them to the drain; with no row part way nothing is read.
func TestReconcileFinishesAConversionLeftPartWay(t *testing.T) {
	ctx := context.Background()
	saved := &models.ConversionRestore{Reason: models.StatusReasonIdle, SavedAt: time.Now().UTC()}
	finish := func(t *testing.T, svc *Service, rows ...*models.Sandbox) {
		t.Helper()
		svc.finishStrandedConversions(ctx, rows)
		svc.conversions.wait()
	}
	for _, tc := range []struct {
		name          string
		status        models.SandboxStatus
		reason        string
		saved         *models.ConversionRestore
		own           firecracker.SnapshotFormat
		wantStatus    models.SandboxStatus
		wantReason    string
		starts, stops int
	}{
		{"a running sandbox's, after its stop", models.SandboxStatusStopped, models.StatusReasonFormatConversion, nil, "v9.0.0",
			models.SandboxStatusStarted, "", 1, 0},
		{"a stopped sandbox's, after its start", models.SandboxStatusStarted, "", saved, "v12.0.0",
			models.SandboxStatusStopped, models.StatusReasonIdle, 0, 1},
		{"a stopped sandbox's, before its start", models.SandboxStatusStopped, models.StatusReasonIdle, saved, "v9.0.0",
			models.SandboxStatusStopped, models.StatusReasonIdle, 0, 0},
		{"a stopped sandbox's, after its second stop", models.SandboxStatusStopped, models.StatusReasonFormatConversion, saved, "v12.0.0",
			models.SandboxStatusStopped, models.StatusReasonIdle, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, rt, _ := convertNode(t)
			putVM(t, svc, rt, tc.status, tc.reason, func(sb *models.Sandbox) { sb.ConversionRestore = tc.saved })
			rt.own = tc.own
			for range 2 {
				finish(t, svc, vmRow(t, svc))
			}
			row := vmRow(t, svc)
			if row.Status != tc.wantStatus || row.StatusReason != tc.wantReason || row.ConversionRestore != nil {
				t.Fatalf("after: status %s reason %q saved %+v", row.Status, row.StatusReason, row.ConversionRestore)
			}
			if s, p := rt.counts(); s != tc.starts || p != tc.stops {
				t.Fatalf("starts %d stops %d, want %d %d", s, p, tc.starts, tc.stops)
			}
		})
	}
	t.Run("a user's start or stop since the read wins", func(t *testing.T) {
		for _, user := range []struct {
			name       string
			status     models.SandboxStatus
			reason     string
			saved      *models.ConversionRestore
			call       func(*Service) error
			wantStatus models.SandboxStatus
		}{
			{"a start", models.SandboxStatusStopped, models.StatusReasonFormatConversion, nil,
				func(s *Service) error { _, err := s.StartSandbox(ctx, "sb-vm"); return err }, models.SandboxStatusStarted},
			{"a stop", models.SandboxStatusStarted, "", saved,
				func(s *Service) error { _, err := s.StopSandbox(ctx, "sb-vm"); return err }, models.SandboxStatusStopped},
		} {
			svc, rt, _ := convertNode(t)
			putVM(t, svc, rt, user.status, user.reason, func(sb *models.Sandbox) { sb.ConversionRestore = user.saved })
			read := vmRow(t, svc)
			if err := user.call(svc); err != nil {
				t.Fatalf("%s: %v", user.name, err)
			}
			starts, stops := rt.counts()
			finish(t, svc, read)
			row := vmRow(t, svc)
			if s, p := rt.counts(); s != starts || p != stops || row.Status != user.wantStatus || row.ConversionRestore != nil {
				t.Fatalf("%s: the finish started %d, stopped %d; status %s saved %+v", user.name, s-starts, p-stops, row.Status, row.ConversionRestore)
			}
		}
	})
	t.Run("a drained node leaves them to the drain", func(t *testing.T) {
		svc, rt, _ := convertNode(t)
		svc.Cluster().(*moveStubCluster).drained = true
		putVM(t, svc, rt, models.SandboxStatusStopped, models.StatusReasonFormatConversion, nil)
		finish(t, svc, vmRow(t, svc))
		if s, _ := rt.counts(); s != 0 || vmRow(t, svc).Status != models.SandboxStatusStopped {
			t.Fatalf("a drained node's reconcile started it (%d starts)", s)
		}
	})
	t.Run("no row part way", func(t *testing.T) {
		svc, rt, _ := convertNode(t)
		putVM(t, svc, rt, models.SandboxStatusStopped, models.StatusReasonIdle, nil)
		// Held here: a finish that took the sandbox's lock would wait out
		// its context.
		unlock := svc.lifecycleLocks.lock("sb-vm")
		defer unlock()
		short, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		start := time.Now()
		svc.finishStrandedConversions(short, []*models.Sandbox{vmRow(t, svc)})
		if took := time.Since(start); took > time.Second || rt.asked != 0 {
			t.Fatalf("a reconcile with no conversion part way took %s and read a format %d times", took, rt.asked)
		}
	})
	t.Run("through a reconcile pass", func(t *testing.T) {
		svc, rt, _ := convertNode(t)
		putVM(t, svc, rt, models.SandboxStatusStopped, models.StatusReasonFormatConversion, nil)
		if err := svc.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
		svc.conversions.wait()
		if row := vmRow(t, svc); row.Status != models.SandboxStatusStarted {
			t.Fatalf("after a reconcile pass: status %s reason %q", row.Status, row.StatusReason)
		}
	})
}

// A deadline stop of a sandbox a conversion runs on waits for the
// conversion, which holds the sandbox's lock, and then stops it: the
// deadline stops what did not move. It never answers converting, which is
// a release's answer.
func TestADeadlineStopWaitsForTheConversionAndStopsIt(t *testing.T) {
	ctx := context.Background()
	svc, rt, _ := convertNode(t)
	putVM(t, svc, rt, models.SandboxStatusStarted, "", nil)
	inStart, release := make(chan struct{}), make(chan struct{})
	rt.onStart = func() {
		close(inStart)
		<-release
	}
	if got := svc.ConvertForMove(ctx, "sb-vm", "inc-1"); got != cluster.MoveConverting {
		t.Fatalf("convert = %q", got)
	}
	<-inStart
	answered := make(chan string, 1)
	go func() {
		answered <- svc.StopForDecommission(ctx, []string{"sb-vm"}, map[string]string{"sb-vm": "inc-1"})["sb-vm"]
	}()
	select {
	case got := <-answered:
		t.Fatalf("the deadline stop answered %q while the conversion ran", got)
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	if got := <-answered; got != MoveStopped {
		t.Fatalf("the deadline stop = %q, want stopped", got)
	}
	svc.conversions.wait()
	if row := vmRow(t, svc); row.Status != models.SandboxStatusStopped || rt.isRunning() {
		t.Fatalf("after the deadline stop: status %s, VM runs %v", row.Status, rt.isRunning())
	}
}

// A deleted sandbox's kept failure goes with it.
func TestADeletedSandboxsConversionFailureIsForgotten(t *testing.T) {
	ctx := context.Background()
	svc, rt, _ := convertNode(t)
	putVM(t, svc, rt, models.SandboxStatusStarted, "", nil)
	rt.startErr = errors.New("boot failed")
	convert(t, svc, "inc-1")
	if _, ok := svc.conversions.failure("sb-vm", time.Now()); !ok {
		t.Fatal("no failure kept")
	}
	if err := svc.DestroySandbox(ctx, "sb-vm"); err != nil {
		t.Fatal(err)
	}
	svc.conversions.mu.Lock()
	_, kept := svc.conversions.failed["sb-vm"]
	svc.conversions.mu.Unlock()
	if kept {
		t.Fatal("a deleted sandbox's failure is still kept")
	}
}

// A stop whose format is unknown is converted, and its record says so.
func TestConversionOfAStopOfUnknownFormat(t *testing.T) {
	svc, rt, sink := convertNode(t)
	putVM(t, svc, rt, models.SandboxStatusStopped, models.StatusReasonIdle, nil)
	rt.own = firecracker.SnapshotFormatUnknown
	if got := convert(t, svc, "inc-1"); got != cluster.MoveConverting {
		t.Fatalf("convert = %q", got)
	}
	if recs := conversionRecords(sink); len(recs) != 1 || !strings.Contains(recs[0].Reason, "an unknown format") {
		t.Fatalf("records = %+v", recs)
	}
	if row := vmRow(t, svc); row.Status != models.SandboxStatusStopped || row.StatusReason != models.StatusReasonIdle {
		t.Fatalf("after: status %s reason %q", row.Status, row.StatusReason)
	}
}

// A conversion's start is the node's work, not the tenant's: a team over
// its quota, whose own start is refused, is still booted again.
func TestConversionStartSkipsTheTeamQuota(t *testing.T) {
	ctx := context.Background()
	svc, rt, _ := convertNode(t)
	putVM(t, svc, rt, models.SandboxStatusStopped, models.StatusReasonIdle, func(sb *models.Sandbox) { sb.OwnerRef = "team:risk" })
	if err := svc.store.Create(ctx, &models.Sandbox{ID: "sb-other", Name: "sb-other", Image: "alpine", OwnerRef: "team:risk",
		Status: models.SandboxStatusStarted, CPU: 1, MemoryMB: 128}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.store.PutTeamQuota(ctx, "risk", models.TeamQuotaRequest{MaxSandboxes: 1}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StartSandbox(ctx, "sb-vm"); !errors.Is(err, models.ErrTeamQuotaExceeded) {
		t.Fatalf("the team's own start = %v, want ErrTeamQuotaExceeded", err)
	}
	if got := convert(t, svc, "inc-1"); got != cluster.MoveConverting {
		t.Fatalf("convert = %q", got)
	}
	if s, p := rt.counts(); s != 1 || p != 1 {
		t.Fatalf("starts %d stops %d", s, p)
	}
	if row := vmRow(t, svc); row.Status != models.SandboxStatusStopped || row.StatusReason != models.StatusReasonIdle {
		t.Fatalf("after: status %s reason %q", row.Status, row.StatusReason)
	}
}

// The convert action reaches the service through the cluster's
// RunMoveAction, with the lifetime the leader names.
func TestConvertActionReachesTheService(t *testing.T) {
	svc, rt, _ := convertNode(t)
	putVM(t, svc, rt, models.SandboxStatusStarted, "", nil)
	out, err := cluster.RunMoveAction(context.Background(), svc, cluster.MoveAction{Action: "convert", IDs: []string{"sb-vm"}, Incarnations: map[string]string{"sb-vm": "inc-0"}})
	if err != nil || out.Results["sb-vm"] != MoveGone {
		t.Fatalf("a stale convert = %+v %v", out, err)
	}
	out, err = cluster.RunMoveAction(context.Background(), svc, cluster.MoveAction{Action: "convert", IDs: []string{"sb-vm"}, Incarnations: map[string]string{"sb-vm": "inc-1"}})
	svc.conversions.wait()
	if err != nil || out.Results["sb-vm"] != cluster.MoveConverting {
		t.Fatalf("convert = %+v %v", out, err)
	}
}

// The usage sweep bills a started row with its stop state saved as
// stopped (its disk only), and every other row as it is. The row itself is
// not changed.
func TestUsageBillsAConversionRunAsStopped(t *testing.T) {
	saved := &models.ConversionRestore{Reason: models.StatusReasonIdle}
	t1 := time.Unix(1_700_000_000, 0).UTC()
	for _, tc := range []struct {
		name    string
		status  models.SandboxStatus
		saved   *models.ConversionRestore
		running bool
	}{
		{"a stopped sandbox booted for its conversion", models.SandboxStatusStarted, saved, false},
		{"a running sandbox", models.SandboxStatusStarted, nil, true},
		{"a stopped sandbox with its state saved", models.SandboxStatusStopped, saved, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &captureReporter{}
			s := newUsageService(r)
			sb := &models.Sandbox{ID: "sb", OwnerRef: "acme", Status: tc.status, ConversionRestore: tc.saved, CPU: 1, MemoryMB: 512, DiskGB: 5, CreatedAt: t1.Add(-time.Hour)}
			s.emitReservedUsageAt(context.Background(), []*models.Sandbox{sb}, t1)
			got := byKind(r.all())
			if _, ok := got[usageKindDiskReserved]; !ok {
				t.Fatalf("no disk sample: %+v", got)
			}
			if _, ok := got[usageKindUptime]; ok != tc.running {
				t.Fatalf("uptime billed %v, want %v", ok, tc.running)
			}
			if sb.Status != tc.status {
				t.Fatalf("the sweep changed the row to %s", sb.Status)
			}
		})
	}
}

// A snapshot in an unknown format needs converting only when the sandbox
// is stopped: a running VM's format is read at its stop. A known one needs
// it when this node's binary cannot load it.
func TestSnapshotNeedsConversion(t *testing.T) {
	unknown := firecracker.SnapshotFormatUnknown
	for _, tc := range []struct {
		node, own firecracker.SnapshotFormat
		running   bool
		want      bool
	}{
		{"v12.0.0", unknown, true, false},
		{"v12.0.0", unknown, false, true},
		{"v12.0.0", "v9.0.0", true, true},
		{"v12.0.0", "v9.0.0", false, true},
		{"v12.0.0", "v12.0.0", false, false},
		{"v12.1.0", "v12.0.0", true, false},
		{"v12.0.0", "v12.1.0", false, true},
	} {
		if got := snapshotNeedsConversion(tc.node, tc.own, tc.running); got != tc.want {
			t.Errorf("node %s own %q running %v: %v, want %v", tc.node, tc.own, tc.running, got, tc.want)
		}
	}
}
