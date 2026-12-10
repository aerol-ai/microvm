package service

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// formatMoverRuntime is the move fake with the Firecracker driver's format
// getters: the node's format, and each sandbox's own.
type formatMoverRuntime struct {
	*fakeMoverRuntime
	node    firecracker.SnapshotFormat
	own     firecracker.SnapshotFormat
	running bool
	ownErr  error
	asked   int // SandboxSnapshotFormat calls
	stops   int
}

func (f *formatMoverRuntime) SnapshotFormat() firecracker.SnapshotFormat { return f.node }

func (f *formatMoverRuntime) SandboxSnapshotFormat(context.Context, string) (firecracker.SnapshotFormat, bool, error) {
	f.asked++
	return f.own, f.running, f.ownErr
}

func (f *formatMoverRuntime) Stop(context.Context, string) error {
	f.stops++
	return nil
}

func formatWorker(t *testing.T) (*Service, *formatMoverRuntime) {
	t.Helper()
	cipher, err := secrets.NewCipher("", filepath.Join(t.TempDir(), "cluster.key"))
	if err != nil {
		t.Fatal(err)
	}
	svc, base, _ := moveWorker(t, "worker-a", cipher)
	rt := &formatMoverRuntime{fakeMoverRuntime: base}
	svc.firecracker = rt
	return svc, rt
}

// A release names the target's snapshot format, and the source checks the
// sandbox's own against it under the lifecycle lock, before the fence and
// the stop: a target that cannot load it gets cluster.
// MoveNeedsConversionPrefix and the sandbox's format, and nothing about the
// sandbox changes (no stop, no fence, no target named, status and reason
// as they were). An old VM and an old stop are both older than their node.
// A running VM recorded without a format goes on: its stop writes the file
// the export describes, and the import judges it. A stopped one without a
// format cannot be shown to load anywhere. A target that reports no format
// is not checked here (the import checks it).
func TestReleaseChecksTheSandboxsOwnSnapshotFormat(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name         string
		status       models.SandboxStatus
		own          firecracker.SnapshotFormat
		running      bool
		ownErr       error
		targetFormat string
		want         string // the release's answer
		asked        bool
	}{
		{"the same format", models.SandboxStatusStarted, "v9.0.0", true, nil, "v9.0.0", MoveReleased, true},
		{"a target of a newer minor", models.SandboxStatusStarted, "v9.0.0", true, nil, "v9.1.0", MoveReleased, true},
		{"an old VM", models.SandboxStatusStarted, "v9.0.0", true, nil, "v12.0.0", cluster.MoveNeedsConversionPrefix + "v9.0.0", true},
		{"an old stop", models.SandboxStatusStopped, "v9.0.0", false, nil, "v12.0.0", cluster.MoveNeedsConversionPrefix + "v9.0.0", true},
		{"a stop newer than the target", models.SandboxStatusStopped, "v9.1.0", false, nil, "v9.0.0", cluster.MoveNeedsConversionPrefix + "v9.1.0", true},
		{"a stop of unknown format", models.SandboxStatusStopped, "", false, nil, "v9.0.0", cluster.MoveNeedsConversionPrefix + cluster.MoveSnapshotFormatUnknown, true},
		{"a running VM recorded without a format", models.SandboxStatusStarted, "", true, nil, "v9.0.0", MoveReleased, true},
		{"a format the source cannot tell now", models.SandboxStatusStopped, "", false, errors.New("describe timed out"), "v9.0.0", "error: describe timed out", true},
		{"a target that reports none", models.SandboxStatusStarted, "v9.0.0", true, nil, "", MoveReleased, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, rt := formatWorker(t)
			rt.own, rt.running, rt.ownErr = tc.own, tc.running, tc.ownErr
			sb := &models.Sandbox{ID: "sb-vm", Name: "sb-vm", Image: "alpine", Runtime: models.RuntimeFirecracker,
				Status: tc.status, StatusReason: "idle", ContainerID: "vm"}
			if err := svc.store.Create(ctx, sb); err != nil {
				t.Fatal(err)
			}
			got := svc.ReleaseForSnapshotMove(ctx, "sb-vm", "worker-b", "", "tok-1", " "+tc.targetFormat+" ")
			if got != tc.want {
				t.Fatalf("release = %q, want %q", got, tc.want)
			}
			if (rt.asked > 0) != tc.asked {
				t.Fatalf("asked for the sandbox's format %d times, want asked=%v", rt.asked, tc.asked)
			}
			if got == MoveReleased {
				if !svc.moveFenced("sb-vm") || svc.moveTargets.get("sb-vm") != "worker-b" {
					t.Fatal("a released sandbox is not fenced for its target")
				}
				return
			}
			if rt.stops != 0 || svc.moveFenced("sb-vm") || svc.moveTargets.get("sb-vm") != "" {
				t.Fatalf("a refused release stopped %d, fenced %v, named %q", rt.stops, svc.moveFenced("sb-vm"), svc.moveTargets.get("sb-vm"))
			}
			row, err := svc.store.Get(ctx, "sb-vm")
			if err != nil || row.Status != tc.status || row.StatusReason != "idle" {
				t.Fatalf("a refused release changed the row: %+v %v", row, err)
			}
		})
	}
}

// Only a snapshot move's release checks the format: a decommission's stop
// at the deadline stops whatever the sandbox's format.
func TestDecommissionStopChecksNoFormat(t *testing.T) {
	ctx := context.Background()
	svc, rt := formatWorker(t)
	rt.own, rt.running = "v9.0.0", true
	if err := svc.store.Create(ctx, &models.Sandbox{ID: "sb-vm", Name: "sb-vm", Image: "alpine", Runtime: models.RuntimeFirecracker,
		Status: models.SandboxStatusStarted, ContainerID: "vm"}); err != nil {
		t.Fatal(err)
	}
	out := svc.StopForDecommission(ctx, []string{"sb-vm"}, nil)
	if out["sb-vm"] != MoveStopped || rt.asked != 0 || rt.stops != 1 {
		t.Fatalf("stop = %v, asked %d, stops %d", out, rt.asked, rt.stops)
	}
}

// The node's format rides its capacity heartbeat, read off the driver's
// latch; a node without KVM Firecracker reports none.
func TestCapacityCarriesTheSnapshotFormat(t *testing.T) {
	svc, rt := formatWorker(t)
	rt.node = "v9.0.0"
	if got := svc.Capacity().FirecrackerSnapshotFormat; got != "v9.0.0" {
		t.Fatalf("capacity format = %q, want v9.0.0", got)
	}
	if got := svc.FirecrackerSnapshotFormat(); got != "v9.0.0" {
		t.Fatalf("format = %q", got)
	}
	svc.firecracker = rt.fakeMoverRuntime
	if got := svc.Capacity().FirecrackerSnapshotFormat; got != "" {
		t.Fatalf("a runtime with no format getter reports %q", got)
	}
	svc.firecracker = nil
	if got := svc.FirecrackerSnapshotFormat(); got != "" {
		t.Fatalf("no Firecracker reports %q", got)
	}
}

// Any other sandbox is not checked: its runtime keeps no memory snapshot
// of a Firecracker format.
func TestMoveFormatAnswerSkipsOtherSandboxes(t *testing.T) {
	ctx := context.Background()
	svc, rt := formatWorker(t)
	rt.own = "v9.0.0"
	for _, sb := range []*models.Sandbox{
		{ID: "sb-gv", Runtime: models.RuntimeGvisor},
		{ID: "sb-dk", Runtime: models.RuntimeDocker},
	} {
		if got := svc.moveFormatAnswer(ctx, sb, "v12.0.0"); got != "" {
			t.Fatalf("%s: %q", sb.Runtime, got)
		}
	}
	svc.firecracker = rt.fakeMoverRuntime
	if got := svc.moveFormatAnswer(ctx, &models.Sandbox{ID: "sb-vm", Runtime: models.RuntimeFirecracker}, "v12.0.0"); got != "" {
		t.Fatalf("a runtime that cannot say: %q", got)
	}
	if rt.asked != 0 {
		t.Fatalf("asked %d times", rt.asked)
	}
	if !strings.HasPrefix(cluster.MoveNeedsConversionPrefix, "needs_conversion") {
		t.Fatal("the answer's wire prefix changed")
	}
}
