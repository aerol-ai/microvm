package firecracker

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/aerol-ai/microvm/pkg/createtiming"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// startCommandArgv is the argv each start_command carried, nil for one with
// no data (a guest booted with the command).
func startCommandArgv(t *testing.T, v *opVsockDialer) [][]string {
	t.Helper()
	v.mu.Lock()
	defer v.mu.Unlock()
	var out [][]string
	for _, raw := range v.payloads[guestCommandOp] {
		if len(raw) == 0 {
			out = append(out, nil)
			continue
		}
		var d guestCommandData
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatalf("start_command data %s: %v", raw, err)
		}
		out = append(out, d.Argv)
	}
	return out
}

func timingStageNames(timing *createtiming.CreateTiming) []string {
	var out []string
	for _, st := range timing.Stages() {
		out = append(out, st.Name)
	}
	return out
}

// With SB_FIRECRACKER_COMMAND_FROM_SNAPSHOT on, a command create takes the
// warm pool or the template's snapshot, and the command goes in
// start_command's data, after set_env and adopt. A cold boot (an image, a
// template without a snapshot) still carries it on the boot line and sends
// start_command with no data.
func TestCommandFromSnapshotTakesTheSnapshotPaths(t *testing.T) {
	for _, tc := range []struct {
		name       string
		stage      func(t *testing.T, f *driverFixture) string
		wantWarm   bool
		wantLoad   bool
		wantBooted bool
	}{
		{
			name: "warm pool hit",
			stage: func(t *testing.T, f *driverFixture) string {
				stageWarmFixture(t, f)
				stageWarmTemplate(t, f, false)
				return "tpl-warm"
			},
			wantWarm: true,
		},
		{
			name: "snapshot load (no warm pool)",
			stage: func(t *testing.T, f *driverFixture) string {
				stageSnapshotTemplate(t, f, true)
				return "tpl-snap"
			},
			wantLoad: true,
		},
		{
			name:       "an image still cold-boots",
			stage:      func(*testing.T, *driverFixture) string { return "" },
			wantBooted: true,
		},
		{
			name: "a template without a snapshot still cold-boots",
			stage: func(t *testing.T, f *driverFixture) string {
				stageSnapshotTemplate(t, f, false)
				return "tpl-rootfs"
			},
			wantBooted: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, vsock, _, logs := envFixture(t)
			f.driver.cfg.CommandFromSnapshot = true
			templateID := tc.stage(t, f)
			skipsBefore := warmSkipCount("command")
			ctx, timing := createtiming.With(context.Background())
			if _, err := f.driver.Create(ctx, models.CreateSandboxRequest{
				Image: "alpine:3.20", CPU: 1, MemoryMB: 128, TemplateID: templateID,
				Env: bankEnv(), ContainerCommand: trickyCommand,
			}, "sb-cmd", "tok", nil); err != nil {
				t.Fatalf("Create: %v", err)
			}
			want := []string{"ping", "post_resume", guestEnvOp, guestAdoptOp, guestCommandOp}
			if got := vsock.opList(); !slices.Equal(got, want) {
				t.Fatalf("vsock ops = %v, want %v", got, want)
			}
			sent := startCommandArgv(t, vsock)
			if len(sent) != 1 {
				t.Fatalf("start_command sent %d times", len(sent))
			}
			hit := slices.ContainsFunc(timing.Stages(), func(s createtiming.Stage) bool { return s.Name == "fc_warm" && s.Desc == "hit" })
			if hit != tc.wantWarm {
				t.Fatalf("warm hit = %v, want %v (stages %v)", hit, tc.wantWarm, timingStageNames(timing))
			}
			if loaded := f.client.snapshotLoad != nil; loaded != tc.wantLoad {
				t.Fatalf("snapshot loaded = %v, want %v", loaded, tc.wantLoad)
			}
			booted := slices.Contains(f.client.actions, firecracker.ActionInstanceStart)
			if booted != tc.wantBooted {
				t.Fatalf("cold-booted = %v, want %v", booted, tc.wantBooted)
			}
			if tc.wantBooted {
				argv, ok := bootLineCommand(t, f.client.bs.BootArgs)
				if !ok || !slices.Equal(argv, trickyCommand) || sent[0] != nil {
					t.Fatalf("a cold boot: boot line %q, start_command data %q; want the command on the line, no data", argv, sent[0])
				}
			} else {
				if f.client.bs != nil {
					t.Fatalf("boot source %+v on a snapshot path", f.client.bs)
				}
				if !slices.Equal(sent[0], trickyCommand) {
					t.Fatalf("start_command carried %q, want %q", sent[0], trickyCommand)
				}
			}
			if !slices.Contains(timingStageNames(timing), "fc_command") {
				t.Fatalf("no fc_command stage: %v", timingStageNames(timing))
			}
			if warmSkipCount("command") != skipsBefore {
				t.Fatal("the warm pool counted a command skip with the setting on")
			}
			assertNoCanary(t, "the driver log", logs.String())
		})
	}
}

// The fast path for a create without a command does no new work with the
// setting on or off: the same vsock ops (no start_command), the same stages.
func TestCommandFromSnapshotLeavesCreatesWithoutACommandAlone(t *testing.T) {
	type outcome struct {
		ops    []string
		stages []string
	}
	run := func(t *testing.T, on bool, warm bool) outcome {
		f, vsock, _, _ := envFixture(t)
		f.driver.cfg.CommandFromSnapshot = on
		templateID := "tpl-snap"
		if warm {
			stageWarmFixture(t, f)
			stageWarmTemplate(t, f, false)
			templateID = "tpl-warm"
		} else {
			stageSnapshotTemplate(t, f, true)
		}
		ctx, timing := createtiming.With(context.Background())
		if _, err := f.driver.Create(ctx, models.CreateSandboxRequest{
			Image: "alpine:3.20", MemoryMB: 128, TemplateID: templateID,
		}, "sb-plain", "tok", nil); err != nil {
			t.Fatalf("Create: %v", err)
		}
		return outcome{ops: vsock.opList(), stages: timingStageNames(timing)}
	}
	for _, warm := range []bool{true, false} {
		name := "snapshot load"
		if warm {
			name = "warm pool hit"
		}
		t.Run(name, func(t *testing.T) {
			off, on := run(t, false, warm), run(t, true, warm)
			if !slices.Equal(off.ops, []string{"ping", "post_resume", guestAdoptOp}) {
				t.Fatalf("ops with the setting off = %v", off.ops)
			}
			if !slices.Equal(on.ops, off.ops) {
				t.Fatalf("ops with the setting on = %v, off = %v: a create without a command must do nothing new", on.ops, off.ops)
			}
			if !slices.Equal(on.stages, off.stages) || slices.Contains(on.stages, "fc_command") {
				t.Fatalf("stages on = %v, off = %v", on.stages, off.stages)
			}
		})
	}
}

// An agent that predates the argv (a template built before this change)
// answers "no command": the create fails as with any other old template,
// and the warm slot or the loaded VM is rolled back.
func TestCommandFromSnapshotOldAgent(t *testing.T) {
	for _, warm := range []bool{true, false} {
		name := "snapshot load"
		if warm {
			name = "warm pool hit"
		}
		t.Run(name, func(t *testing.T) {
			f, vsock, _, _ := envFixture(t)
			f.driver.cfg.CommandFromSnapshot = true
			templateID := "tpl-snap"
			var pool *fakeWarmPool
			var handle *fakeSpawnedHandle
			if warm {
				pool, handle = stageWarmFixture(t, f)
				stageWarmTemplate(t, f, false)
				templateID = "tpl-warm"
			} else {
				stageSnapshotTemplate(t, f, true)
			}
			vsock.reply = func(op string, _ int) string {
				if op == guestCommandOp {
					return `{"error":"start_command: no command was passed to this agent at boot"}`
				}
				return ""
			}
			_, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
				Image: "alpine:3.20", MemoryMB: 128, TemplateID: templateID, ContainerCommand: []string{"sleep", "60"},
			}, "sb-old", "tok", nil)
			if !errors.Is(err, errGuestCommandPredates) || !errors.Is(err, models.ErrRuntimeNotImplemented) {
				t.Fatalf("err = %v, want errGuestCommandPredates (501)", err)
			}
			if warm {
				pool.mu.Lock()
				released := len(pool.releaseCalls)
				pool.mu.Unlock()
				handle.mu.Lock()
				shutdowns := handle.shutdowns
				handle.mu.Unlock()
				if released == 0 || shutdowns == 0 {
					t.Fatalf("warm slot not rolled back: releases=%d shutdowns=%d", released, shutdowns)
				}
			} else if !f.vmm.shutdown || f.pool.release != 1 {
				t.Fatalf("loaded VM not rolled back: shutdown=%v release=%d", f.vmm.shutdown, f.pool.release)
			}
			f.driver.mu.Lock()
			_, registered := f.driver.vmms["sb-old"]
			f.driver.mu.Unlock()
			if registered {
				t.Fatal("a failed create left the VMM registered")
			}
		})
	}
}

// The Nitro backend ignores the setting: no argv goes over vsock, the
// guest path is its own.
func TestCommandFromSnapshotNitroUnchanged(t *testing.T) {
	withHostArch(t, "amd64")
	f, vsock, _, _ := envFixture(t)
	f.driver.cfg.CommandFromSnapshot = true
	f.driver.cfg.Backend = "nitro"
	f.driver.cfg.NitroMode = "direct"
	if _, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
		Image: "alpine:3.20", Runtime: models.RuntimeFirecrackerNitro, CPU: 1, MemoryMB: 512, DiskGB: 1,
		ContainerCommand: []string{"sleep", "60"},
	}, "sb-nitro-cmd", "tok", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if slices.Contains(vsock.opList(), guestCommandOp) || len(startCommandArgv(t, vsock)) != 0 {
		t.Fatalf("Nitro got a command over vsock: ops %v", vsock.opList())
	}
	if d := f.driver; d.bootsForCommand(models.CreateSandboxRequest{ContainerCommand: []string{"x"}}) {
		t.Fatal("a Nitro driver reports a command boot")
	}
}
