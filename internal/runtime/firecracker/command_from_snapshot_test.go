package firecracker

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"syscall"
	"testing"

	vmmpool "github.com/aerol-ai/microvm/internal/pool/vmm"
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
		// wantCID is the CID start_command dials: the warm slot's VM, the
		// template's (a loaded VM keeps the CID its snapshot was taken
		// with), or the cold-booted slot's.
		wantCID uint32
	}{
		{
			name: "warm pool hit",
			stage: func(t *testing.T, f *driverFixture) string {
				pool, _ := stageWarmFixture(t, f)
				// Another CID than the template's 200, so the row tells
				// the slot's VM from the template's.
				pool.slot.VsockCID = 201
				stageWarmTemplate(t, f, false)
				return "tpl-warm"
			},
			wantWarm: true,
			wantCID:  201,
		},
		{
			name: "snapshot load (no warm pool)",
			stage: func(t *testing.T, f *driverFixture) string {
				stageSnapshotTemplate(t, f, true)
				return "tpl-snap"
			},
			wantLoad: true,
			wantCID:  200,
		},
		{
			name:       "an image still cold-boots",
			stage:      func(*testing.T, *driverFixture) string { return "" },
			wantBooted: true,
			wantCID:    3,
		},
		{
			name: "a template without a snapshot still cold-boots",
			stage: func(t *testing.T, f *driverFixture) string {
				stageSnapshotTemplate(t, f, false)
				return "tpl-rootfs"
			},
			wantBooted: true,
			wantCID:    3,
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
			vsock.mu.Lock()
			lastCID := vsock.cids[len(vsock.cids)-1]
			vsock.mu.Unlock()
			if lastCID != tc.wantCID {
				t.Fatalf("start_command dialed cid %d, want %d", lastCID, tc.wantCID)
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
				// The TAP slot moved to the sandbox at the claim; the
				// rollback gives it back once the VM is down.
				if s, _ := f.pool.Get(context.Background(), "sb-old"); s != nil {
					t.Fatalf("the claimed TAP slot %+v was not released", s)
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

// A failed warm claim ends its VM before it gives anything back, as the
// cold unwind does (vm_hold.go): a VM that Shutdown and Kill both fail to
// end is held, with its TAP slot still the sandbox's, its address blocked
// with its lists still on, its warm row kept and its ID refused, so the
// address is not handed to the next sandbox while the VM may still run.
// Once a kill works, the retrier gives everything back: the lists and the
// block, the slot, the run dir and that slot's row. With the setting on or
// off, with a command or without: a claim's adopt can fail too.
//
// The pool's handle is the real warmHandle over a VM handle shaped like
// privilege mode split's: its Kill is the handle's own (the root helper's,
// splitVMM.Kill), never a signal from sandboxd, which the helper's VM
// would refuse.
func TestWarmClaimFailureHoldsAVMThatDoesNotStop(t *testing.T) {
	stopErr, killErr := errors.New("no exit (fake)"), errors.New("root helper: no answer (fake)")
	for _, tc := range []struct {
		name        string
		setting     bool
		command     bool
		failOp      string
		shutdownErr error
		killErr     error
		held        bool
	}{
		{name: "command create, start_command fails, the VM goes down", setting: true, command: true, failOp: guestCommandOp},
		{name: "command create, the shutdown fails and the kill works", setting: true, command: true, failOp: guestCommandOp, shutdownErr: stopErr},
		{name: "command create, the shutdown and the kill fail", setting: true, command: true, failOp: guestCommandOp, shutdownErr: stopErr, killErr: killErr, held: true},
		{name: "setting off, no command, adopt fails, the shutdown and the kill fail", failOp: guestAdoptOp, shutdownErr: stopErr, killErr: killErr, held: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, vsock, _, _ := envFixture(t)
			f.driver.cfg.CommandFromSnapshot = tc.setting
			rules := newParkRules()
			f.driver.SetNetRules(rules)
			pool, _ := stageWarmFixture(t, f)
			stageWarmTemplate(t, f, false)
			inner := &fakeVMM{apiSocket: pool.slot.APISocket, runDir: pool.slot.RunDir, pid: 4242,
				shutdownErr: tc.shutdownErr, killErr: tc.killErr}
			pool.handle = &warmHandle{handle: inner, slotID: pool.slot.ID}
			old := signalWarmVM
			signalWarmVM = func(int, syscall.Signal) error {
				t.Error("a signal sent to a warm VM whose handle kills it")
				return nil
			}
			t.Cleanup(func() { signalWarmVM = old })
			vsock.reply = func(op string, _ int) string {
				if op == tc.failOp {
					return `{"error":"` + op + `: refused (fake)"}`
				}
				return ""
			}
			req := models.CreateSandboxRequest{Image: "alpine:3.20", MemoryMB: 128, TemplateID: "tpl-warm",
				NetworkAllowOut: []string{"10.1.0.0/16"}}
			if tc.command {
				req.ContainerCommand = []string{"sleep", "60"}
			}
			stuck := counter(metricFirecrackerStuckVMs)
			if _, err := f.driver.Create(context.Background(), req, "sb-w", "tok", nil); err == nil {
				t.Fatal("the create succeeded")
			}
			released := func() []string {
				pool.mu.Lock()
				defer pool.mu.Unlock()
				return slices.Clone(pool.releasedSlots)
			}
			const guestIP = "172.16.0.6" // the warm fixture's TAP slot
			if !tc.held {
				if s, _ := f.pool.Get(context.Background(), "sb-w"); s != nil || !slices.Equal(released(), []string{pool.slot.ID}) || f.driver.heldIDError("sb-w") != nil {
					t.Fatalf("not rolled back: TAP slot %+v, released %v, held %v", s, released(), f.driver.heldIDError("sb-w"))
				}
				if got := rules.effective(guestIP); got != "open" {
					t.Fatalf("the address holds %q after the rollback", got)
				}
				return
			}
			if counter(metricFirecrackerStuckVMs)-stuck != 1 || f.driver.heldIDError("sb-w") == nil {
				t.Fatalf("stuck +%d, held %v; want the VM held", counter(metricFirecrackerStuckVMs)-stuck, f.driver.heldIDError("sb-w"))
			}
			if s, _ := f.pool.Get(context.Background(), "sb-w"); s == nil {
				t.Fatal("the TAP slot of a VM that may still run was given back")
			}
			if got := released(); len(got) != 0 {
				t.Fatalf("warm rows released %v while their VM may still run", got)
			}
			// No release of any kind, by sandbox either (WarmPool.Release
			// would take every row of the ID).
			pool.mu.Lock()
			byAny := slices.Clone(pool.releaseCalls)
			pool.mu.Unlock()
			if len(byAny) != 0 {
				t.Fatalf("warm pool releases %v while the VM may still run", byAny)
			}
			if got := rules.effective(guestIP); !strings.HasPrefix(got, "blocked ") || !strings.Contains(got, "10.1.0.0/16") {
				t.Fatalf("the held VM's address holds %q, want it blocked with its allow list still on", got)
			}
			if inner.cleaned {
				t.Fatal("the held VM's run dir was removed")
			}
			// A retried create under the held ID claims another warm VM
			// (the fake pool hands one out; the store would not give a
			// second row to one ID). Its TAP transfer is refused, as the
			// store refuses it, and its rollback releases its own row only:
			// never the held VM's, whose run dir and slot the pool's sweep
			// would then take while the VM may still run.
			heldSlot := pool.slot.ID
			f.driver.SetPool(strictTransferPool{f.pool})
			f.pool.mu.Lock()
			f.pool.slots["vmms-warm-2"] = &TapSlot{TapName: "fctap-warm-2", CIDR: "172.16.0.8/30", HostIP: "172.16.0.9", GuestIP: "172.16.0.10", VsockCID: 5}
			f.pool.mu.Unlock()
			pool.mu.Lock()
			pool.slot = &vmmpool.Slot{ID: "vmms-warm-2", TemplateID: "tpl-warm", Status: vmmpool.StatusAllocated,
				APISocket: pool.slot.APISocket, RunDir: pool.slot.RunDir, VsockCID: 201}
			pool.handle = &fakeSpawnedHandle{apiSocket: pool.slot.APISocket, runDir: pool.slot.RunDir}
			pool.mu.Unlock()
			if _, err := f.driver.Create(context.Background(), req, "sb-w", "tok", nil); !errors.Is(err, errVMStuck) {
				t.Fatalf("a create under the held ID: %v, want errVMStuck", err)
			}
			if got := released(); !slices.Equal(got, []string{"vmms-warm-2"}) {
				t.Fatalf("the retry released rows %v, want only its own vmms-warm-2", got)
			}
			inner.killErr = nil
			retryDue(f.driver)
			if s, _ := f.pool.Get(context.Background(), "sb-w"); s != nil || f.driver.heldIDError("sb-w") != nil {
				t.Fatalf("after the kill: TAP slot %+v, held %v", s, f.driver.heldIDError("sb-w"))
			}
			if got := released(); !slices.Equal(got, []string{"vmms-warm-2", heldSlot}) {
				t.Fatalf("warm rows released %v, want the retry's, then the held VM's %s", got, heldSlot)
			}
			if got := rules.effective(guestIP); got != "open" {
				t.Fatalf("the freed address holds %q, want its block and lists gone", got)
			}
			if !inner.cleaned {
				t.Fatal("the run dir of the killed VM was not removed")
			}
		})
	}
}

// A snapshot clone (a warm claim or a snapshot load) that would run the
// create's command fails the create when post_resume is not delivered, or
// its ack is missing, late or an error: the program
// would start on the template's clock and RNG state, with no new clone
// generation. A clone with no command, and a cold boot with one, go on as
// before (post_resume is best effort there).
func TestCommandFromSnapshotNeedsPostResume(t *testing.T) {
	// How post_resume fails: the host cannot send it (the second dial,
	// after the handshake's ping), the agent answers an error, or no ack
	// comes back (a missing or late one: the read ends).
	faults := []struct {
		name  string
		apply func(v *opVsockDialer)
	}{
		{"not delivered", func(v *opVsockDialer) {
			v.dialErr = func(n int) error {
				if n == 2 {
					return errors.New("vsock: no answer (fake)")
				}
				return nil
			}
		}},
		{"an error ack", func(v *opVsockDialer) {
			v.reply = func(op string, _ int) string {
				if op == "post_resume" {
					return `{"error":"post_resume: refused (fake)"}`
				}
				return ""
			}
		}},
		{"no ack", func(v *opVsockDialer) {
			v.reply = func(op string, _ int) string {
				if op == "post_resume" {
					return "EOF"
				}
				return ""
			}
		}},
	}
	for _, fault := range faults {
		for _, tc := range []struct {
			name    string
			warm    bool
			image   bool
			command bool
			wantErr bool
		}{
			{name: "warm claim with a command", warm: true, command: true, wantErr: true},
			{name: "snapshot load with a command", command: true, wantErr: true},
			{name: "warm claim without a command", warm: true},
			{name: "snapshot load without a command"},
			{name: "cold boot with a command", image: true, command: true},
		} {
			t.Run(fault.name+"/"+tc.name, func(t *testing.T) {
				f, vsock, _, _ := envFixture(t)
				f.driver.cfg.CommandFromSnapshot = true
				req := models.CreateSandboxRequest{Image: "alpine:3.20", MemoryMB: 128}
				switch {
				case tc.image:
				case tc.warm:
					stageWarmFixture(t, f)
					stageWarmTemplate(t, f, false)
					req.TemplateID = "tpl-warm"
				default:
					stageSnapshotTemplate(t, f, true)
					req.TemplateID = "tpl-snap"
				}
				if tc.command {
					req.ContainerCommand = []string{"sleep", "60"}
				}
				fault.apply(vsock)
				_, err := f.driver.Create(context.Background(), req, "sb-pr", "tok", nil)
				if tc.wantErr {
					if err == nil || !strings.Contains(err.Error(), "post_resume") {
						t.Fatalf("Create = %v, want the post_resume failure", err)
					}
					if slices.Contains(vsock.opList(), guestCommandOp) {
						t.Fatal("start_command sent after a failed post_resume")
					}
					f.driver.mu.Lock()
					_, registered := f.driver.vmms["sb-pr"]
					f.driver.mu.Unlock()
					if registered {
						t.Fatal("a failed create left the VMM registered")
					}
					return
				}
				if err != nil {
					t.Fatalf("Create = %v; post_resume is best effort here", err)
				}
			})
		}
	}
}

// A claimed warm VM is ended through its own handle (warmHandle.Kill), the
// root helper's kill in privilege mode split, not a signal from sandboxd,
// which the helper's VM would refuse every time; and its run dir goes
// through its handle too. A pool handle with no Kill gets the signal, as
// before.
func TestWarmDestroyHandleEndsTheVMThroughItsHandle(t *testing.T) {
	var signals int
	old := signalWarmVM
	signalWarmVM = func(int, syscall.Signal) error { signals++; return nil }
	t.Cleanup(func() { signalWarmVM = old })

	inner := &fakeVMM{pid: 4242} // split mode's handle: its Kill asks the root helper
	h := &warmDestroyHandle{spawned: &warmHandle{handle: inner}}
	if err := h.Kill(); err != nil || inner.kills != 1 || signals != 0 {
		t.Fatalf("Kill: err %v, the handle's kills %d, signals %d; want the handle's own kill", err, inner.kills, signals)
	}
	if err := h.removeRunDir(); err != nil || !inner.cleaned {
		t.Fatalf("removeRunDir: err %v, cleaned %v", err, inner.cleaned)
	}
	inner.killErr = errors.New("root helper: no answer (fake)")
	if err := h.Kill(); !errors.Is(err, inner.killErr) {
		t.Fatalf("a failed kill = %v, want the handle's error", err)
	}

	plain := &warmDestroyHandle{spawned: &fakeSpawnedHandle{pid: 4243}}
	if err := plain.Kill(); err != nil || signals != 1 {
		t.Fatalf("a handle with no Kill: err %v, signals %d; want one signal", err, signals)
	}
	if err := plain.removeRunDir(); err != nil {
		t.Fatalf("removeRunDir with no Cleanup: %v", err)
	}
}
