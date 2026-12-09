package firecracker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/createtiming"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// trickyCommand holds every byte a shell or the kernel's command-line
// parser would act on: quotes, spaces, newlines, '=', $(), a heredoc,
// < > &, an empty argument and non-ASCII text. It must reach the guest's
// toolboxd exactly as given.
var trickyCommand = []string{
	"sh", "-c", "echo \"it's $HOME\" > /tmp/out && cat <<'EOF'\nkey=value\nEOF\n$(id)",
	"arg with  spaces", "a=b", "", "ünïcødé ✓", `--flag="quoted"`, "\t\\",
}

// bootLineCommand decodes the command a boot line carries.
func bootLineCommand(t *testing.T, bootArgs string) ([]string, bool) {
	t.Helper()
	for _, field := range strings.Fields(bootArgs) {
		value, ok := strings.CutPrefix(field, guestCommandBootArg+"=")
		if !ok {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(value)
		if err != nil {
			t.Fatalf("boot-line command %q is not base64url: %v", value, err)
		}
		var argv []string
		if err := json.Unmarshal(raw, &argv); err != nil {
			t.Fatalf("boot-line command is not a JSON argv: %v", err)
		}
		return argv, true
	}
	return nil, false
}

var bootWordRE = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func TestEncodeGuestCommand(t *testing.T) {
	atLimit := []string{strings.Repeat("x", models.MaxFirecrackerCommandJSONBytes-4)} // ["…"] adds 4 bytes
	overLimit := []string{strings.Repeat("x", models.MaxFirecrackerCommandJSONBytes-3)}
	for _, tc := range []struct {
		name    string
		argv    []string
		wantErr string
	}{
		{name: "no command", argv: nil},
		{name: "plain", argv: []string{"python3", "-m", "http.server", "8080"}},
		{name: "every awkward byte", argv: trickyCommand},
		{name: "at the limit", argv: atLimit},
		{name: "over the limit", argv: overLimit, wantErr: "at most 768"},
		{name: "no program", argv: []string{"", "x"}, wantErr: "container_command[0] is empty"},
		{name: "a NUL byte", argv: []string{"sh", "a\x00b"}, wantErr: "NUL byte"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := encodeGuestCommand(tc.argv)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				// A bad command is the caller's: the catch-all 400, not 501.
				if errors.Is(err, models.ErrRuntimeNotImplemented) {
					t.Fatalf("err %v maps to 501; a bad command is a 400", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if len(tc.argv) == 0 {
				if got != "" {
					t.Fatalf("no command encoded as %q, want empty", got)
				}
				return
			}
			if !bootWordRE.MatchString(got) {
				t.Fatalf("encoded %q has a character the kernel or the init's shell would act on", got)
			}
			argv, ok := bootLineCommand(t, guestCommandBootArg+"="+got)
			if !ok || !slices.Equal(argv, tc.argv) {
				t.Fatalf("round trip = %q, want %q", argv, tc.argv)
			}
		})
	}
	// < > & stay single bytes: HTML escaping would spend the boot line.
	enc, err := encodeGuestCommand([]string{"sh", "-c", "a < b && c > d"})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(enc)
	if strings.Contains(string(raw), `\u00`) {
		t.Fatalf("JSON %s is HTML-escaped", raw)
	}
}

// A boot line with the longest command, the longest network clause and a
// template's writable root still leaves Firecracker room for what it adds
// (root=, one virtio_mmio.device= per device) under the kernel's 2048
// bytes.
func TestGuestCommandBootLineFitsTheKernel(t *testing.T) {
	const kernelLimit, firecrackerAdds = 2048, 400
	longest := []string{strings.Repeat("x", models.MaxFirecrackerCommandJSONBytes-4)}
	slot := &TapSlot{GuestIP: "255.255.255.254", HostIP: "255.255.255.253", CIDR: "255.255.255.252/30"}
	for _, arch := range []string{"amd64", "arm64"} {
		base := baseBootArgsFor(arch) + " " + guestNoIPv6Arg + " " + kernelIPArg(slot) + " init=" + guestInitPath
		base = templateBoot{sharedRoot: true, rootOverlay: true}.bootArgs(base)
		line, err := withGuestCommand(base, longest)
		if err != nil {
			t.Fatal(err)
		}
		if len(line)+firecrackerAdds > kernelLimit {
			t.Fatalf("%s: boot line is %d bytes; with Firecracker's %d it passes the kernel's %d", arch, len(line), firecrackerAdds, kernelLimit)
		}
	}
}

func TestWithGuestCommand(t *testing.T) {
	const base = "console=ttyS0 init=/usr/local/bin/toolboxd-init"
	for _, argv := range [][]string{nil, {}} {
		got, err := withGuestCommand(base, argv)
		if err != nil || got != base {
			t.Fatalf("no command: %q, %v; want the line unchanged", got, err)
		}
	}
	got, err := withGuestCommand(base, []string{"sleep", "60"})
	if err != nil || !strings.HasPrefix(got, base+" "+guestCommandBootArg+"=") {
		t.Fatalf("with a command: %q, %v", got, err)
	}
	if _, err := withGuestCommand(base, []string{""}); !errors.Is(err, models.ErrContainerCommandNoProgram) {
		t.Fatalf("bad command: %v", err)
	}
}

// TestCreateRunsContainerCommandOnEveryBootPath is the regression for the
// gap this file closes: on origin/main a KVM create with container_command
// booted a VM that ran nothing. Every path now cold-boots with the command
// on the boot line and starts it last, after set_env and adopt, so the
// program gets the sandbox's env. A template snapshot and the warm pool,
// whose toolboxd started without the command, are skipped.
func TestCreateRunsContainerCommandOnEveryBootPath(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stage func(t *testing.T, f *driverFixture) (templateID string, pool *fakeWarmPool)
	}{
		{
			name:  "cold boot from an OCI image",
			stage: func(*testing.T, *driverFixture) (string, *fakeWarmPool) { return "", nil },
		},
		{
			name: "template with no snapshot",
			stage: func(t *testing.T, f *driverFixture) (string, *fakeWarmPool) {
				stageSnapshotTemplate(t, f, false)
				return "tpl-rootfs", nil
			},
		},
		{
			name: "template with a snapshot boots its disks",
			stage: func(t *testing.T, f *driverFixture) (string, *fakeWarmPool) {
				stageSnapshotTemplate(t, f, true)
				return "tpl-snap", nil
			},
		},
		{
			name: "warm pool is skipped",
			stage: func(t *testing.T, f *driverFixture) (string, *fakeWarmPool) {
				pool, _ := stageWarmFixture(t, f)
				stageWarmTemplate(t, f, false)
				return "tpl-warm", pool
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, vsock, _, logs := envFixture(t)
			templateID, pool := tc.stage(t, f)
			skipsBefore := warmSkipCount("command")
			ctx, timing := createtiming.With(context.Background())

			_, err := f.driver.Create(ctx, models.CreateSandboxRequest{
				Image: "alpine:3.20", CPU: 1, MemoryMB: 128, TemplateID: templateID,
				Env: bankEnv(), ContainerCommand: trickyCommand,
			}, "sb-cmd", "tok", nil)
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			want := []string{"ping", "post_resume", guestEnvOp, guestAdoptOp, guestCommandOp}
			if got := vsock.opList(); !slices.Equal(got, want) {
				t.Fatalf("vsock ops = %v, want %v (the command starts last, after its env)", got, want)
			}
			vsock.mu.Lock()
			lastCID := vsock.cids[len(vsock.cids)-1]
			vsock.mu.Unlock()
			if lastCID != 3 {
				t.Fatalf("start_command dialed cid %d, want the cold-booted slot's 3", lastCID)
			}
			// The setting is off here: a cold boot's start_command is sent as
			// on main, with no data (the command rides the boot line).
			if got := startCommandArgv(t, vsock); len(got) != 1 || got[0] != nil {
				t.Fatalf("start_command data = %q, want one op with none", got)
			}
			if f.client.bs == nil {
				t.Fatal("no boot source: the create did not cold-boot")
			}
			argv, ok := bootLineCommand(t, f.client.bs.BootArgs)
			if !ok || !slices.Equal(argv, trickyCommand) {
				t.Fatalf("boot line carries %q, want %q", argv, trickyCommand)
			}
			if f.client.snapshotLoad != nil || !slices.Contains(f.client.actions, firecracker.ActionInstanceStart) {
				t.Fatalf("not a cold boot: load=%+v actions=%v", f.client.snapshotLoad, f.client.actions)
			}
			if !slices.ContainsFunc(timing.Stages(), func(s createtiming.Stage) bool { return s.Name == "fc_command" }) {
				t.Fatalf("no fc_command stage: %+v", timing.Stages())
			}
			if pool != nil {
				pool.mu.Lock()
				acquired := len(pool.acquireCalls)
				pool.mu.Unlock()
				if acquired != 0 || warmSkipCount("command") != skipsBefore+1 {
					t.Fatalf("warm pool asked %d times, command skips +%d; want 0 and +1", acquired, warmSkipCount("command")-skipsBefore)
				}
			}
			assertNoCanary(t, "the driver log", logs.String())
		})
	}
}

// TestCreateWithoutCommandKeepsItsBootPath: a create with no command boots
// exactly as before. The cold boot's boot line is the one the driver has
// always built, with no command on it; the warm pool still serves it; and
// no start_command is sent.
func TestCreateWithoutCommandKeepsItsBootPath(t *testing.T) {
	t.Run("cold boot: the same boot line", func(t *testing.T) {
		f, vsock, rootfs, _ := envFixture(t)
		if _, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
			Image: "alpine:3.20", MemoryMB: 128,
		}, "sb-plain", "tok", nil); err != nil {
			t.Fatalf("Create: %v", err)
		}
		slot, err := f.pool.Get(context.Background(), "sb-plain")
		if err != nil || slot == nil {
			t.Fatalf("slot: %v %v", slot, err)
		}
		if got, want := f.client.bs.BootArgs, coldBootArgs(slot, true); got != want {
			t.Fatalf("boot line = %q, want the unchanged %q", got, want)
		}
		if got := vsock.opList(); slices.Contains(got, guestCommandOp) {
			t.Fatalf("ops %v: a create without a command sent start_command", got)
		}
		// The rootfs gets the same files: the agent, its init and the
		// per-sandbox env and resolver files, nothing more.
		var paths []string
		for _, file := range rootfs.inject {
			paths = append(paths, file.GuestPath)
		}
		if want := []string{guestToolboxPath, guestInitPath, guestEnvPath, guestResolvPath}; !slices.Equal(paths, want) {
			t.Fatalf("injected %v, want %v", paths, want)
		}
	})
	t.Run("warm pool: still a hit", func(t *testing.T) {
		f, vsock, _, _ := envFixture(t)
		pool, _ := stageWarmFixture(t, f)
		stageWarmTemplate(t, f, false)
		skipsBefore := warmSkipCount("command")
		ctx, timing := createtiming.With(context.Background())
		if _, err := f.driver.Create(ctx, models.CreateSandboxRequest{
			Image: "alpine:3.20", MemoryMB: 128, TemplateID: "tpl-warm",
		}, "sb-warm", "tok", nil); err != nil {
			t.Fatalf("Create: %v", err)
		}
		pool.mu.Lock()
		acquired := len(pool.acquireCalls)
		pool.mu.Unlock()
		hit := slices.ContainsFunc(timing.Stages(), func(s createtiming.Stage) bool { return s.Name == "fc_warm" && s.Desc == "hit" })
		if acquired != 1 || !hit || f.client.bs != nil {
			t.Fatalf("acquired=%d hit=%v boot source=%+v; want one warm hit and no cold boot", acquired, hit, f.client.bs)
		}
		if warmSkipCount("command") != skipsBefore || slices.Contains(vsock.opList(), guestCommandOp) {
			t.Fatalf("a create without a command was treated as one with: ops %v", vsock.opList())
		}
	})
}

// A command the boot line cannot carry fails before anything is allocated,
// as a 400 (not the 501 of ErrRuntimeNotImplemented).
func TestCreateRefusesABadCommandBeforeAllocating(t *testing.T) {
	for name, argv := range map[string][]string{
		"too long":   {"sh", "-c", strings.Repeat("echo hi; ", 100)},
		"no program": {""},
		"NUL byte":   {"sh", "\x00"},
	} {
		t.Run(name, func(t *testing.T) {
			f, vsock, _, _ := envFixture(t)
			_, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
				Image: "alpine:3.20", MemoryMB: 128, ContainerCommand: argv,
			}, "sb-bad", "tok", nil)
			if err == nil || errors.Is(err, models.ErrRuntimeNotImplemented) || !strings.Contains(err.Error(), "container_command") {
				t.Fatalf("err = %v, want a 400 naming container_command", err)
			}
			if f.pool.alloc != 0 || len(vsock.opList()) != 0 || f.client.bs != nil {
				t.Fatalf("allocated before refusing: tap allocs=%d ops=%v", f.pool.alloc, vsock.opList())
			}
		})
	}
}

// The guest must start the command or the create fails and its VM goes. A
// template built before this change has an agent that does not know the op,
// or an init that never passed the command; both get a re-create hint. A
// lost ack is re-sent, which the agent applies once.
func TestCreateStartCommandFailures(t *testing.T) {
	for _, tc := range []struct {
		name      string
		reply     func(nth int) string
		want501   bool
		wantErr   string
		wantSends int
	}{
		{name: "agent predates the op", reply: func(int) string { return `{"error":"unknown op \"start_command\""}` }, want501: true, wantErr: "create a new template", wantSends: 1},
		{name: "init predates the command", reply: func(int) string { return `{"error":"start_command: no command was passed to this agent at boot"}` }, want501: true, wantErr: "create a new template", wantSends: 1},
		{name: "other refusal", reply: func(int) string { return `{"error":"start_command: the agent has no identity yet"}` }, wantErr: "no identity yet", wantSends: 1},
		{name: "lost ack is re-sent", reply: func(nth int) string {
			if nth == 1 {
				return "EOF"
			}
			return ""
		}, wantSends: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, vsock, _, _ := envFixture(t)
			vsock.reply = func(op string, nth int) string {
				if op == guestCommandOp {
					return tc.reply(nth)
				}
				return ""
			}
			_, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
				Image: "alpine:3.20", MemoryMB: 128, ContainerCommand: []string{"sleep", "60"},
			}, "sb-start", "tok", nil)
			if n := strings.Count(strings.Join(vsock.opList(), ","), guestCommandOp); n != tc.wantSends {
				t.Fatalf("start_command sent %d times, want %d", n, tc.wantSends)
			}
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("Create: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) || errors.Is(err, models.ErrRuntimeNotImplemented) != tc.want501 {
				t.Fatalf("err = %v, want %q (501=%v)", err, tc.wantErr, tc.want501)
			}
			if !f.vmm.shutdown || f.pool.release != 1 || f.tapHost.removeCalls != 1 {
				t.Fatalf("rollback incomplete: vmm shutdown=%v pool release=%d tap remove=%d", f.vmm.shutdown, f.pool.release, f.tapHost.removeCalls)
			}
			f.driver.mu.Lock()
			_, registered := f.driver.vmms["sb-start"]
			f.driver.mu.Unlock()
			if registered {
				t.Fatal("a failed create left the VMM registered")
			}
		})
	}
}

// The Nitro backend is left as it was: its boot line gets no command and no
// start_command is sent (its guest path is changed separately).
func TestCreateNitroLeavesTheCommandAlone(t *testing.T) {
	withHostArch(t, "amd64")
	f, vsock, _, _ := envFixture(t)
	f.driver.cfg.Backend = "nitro"
	f.driver.cfg.NitroMode = "direct"
	if _, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
		Image: "alpine:3.20", Runtime: models.RuntimeFirecrackerNitro, CPU: 1, MemoryMB: 512, DiskGB: 1,
		ContainerCommand: []string{"sleep", "60"},
	}, "sb-nitro-cmd", "tok", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, ok := bootLineCommand(t, f.client.bs.BootArgs); ok || slices.Contains(vsock.opList(), guestCommandOp) {
		t.Fatalf("Nitro changed: boot line %q, ops %v", f.client.bs.BootArgs, vsock.opList())
	}
}

// startGuestCommand with no command sends nothing.
func TestStartGuestCommandWithoutCommandSendsNothing(t *testing.T) {
	f, vsock, _, _ := envFixture(t)
	for _, booted := range []bool{true, false} {
		if err := f.driver.startGuestCommand(context.Background(), "unused", 3, "sb", nil, booted); err != nil {
			t.Fatal(err)
		}
	}
	if ops := vsock.opList(); len(ops) != 0 {
		t.Fatalf("ops %v, want none", ops)
	}
}

// configureVMM refuses a command it cannot encode rather than boot without
// it. Create checks first; this is the floor for any other caller.
func TestConfigureVMMRefusesABadCommand(t *testing.T) {
	f := newDriverFixture(t)
	err := f.driver.configureVMM(context.Background(), f.client, models.CreateSandboxRequest{
		MemoryMB: 128, ContainerCommand: []string{""},
	}, f.runDir+"/rootfs.ext4", &TapSlot{TapName: "t", VsockCID: 3}, "")
	if !errors.Is(err, models.ErrContainerCommandNoProgram) {
		t.Fatalf("err = %v", err)
	}
	if f.client.bs != nil {
		t.Fatalf("boot source sent: %+v", f.client.bs)
	}
}

// templateKind is a template with a snapshot, as the three kinds a node
// can hold: one whose sandboxes get a writable root (an overlay image), one
// built before that (read-only root, the overlay placeholder in its
// snapshot), and one built before the placeholder (no overlay drive).
type templateKind struct {
	name       string
	stage      func(t *testing.T, f *driverFixture) (image string)
	hasOverlay bool
}

var templateKinds = []templateKind{
	{name: "writable root", hasOverlay: true, stage: func(t *testing.T, f *driverFixture) string {
		tpl, checksum := writableRootSnapshot(t)
		f.driver.SetTemplateResolver(&fakeTemplateResolver{rootfsPath: tpl.rootfs, hasSnapshot: true, hasOverlay: true,
			snapshotMemoryPath: tpl.mem, snapshotStatePath: tpl.state, snapshotChecksum: checksum, snapshotVsockCID: 200,
			snapshotOverlayPath: tpl.overlay})
		return tpl.overlay
	}},
	{name: "read-only root", hasOverlay: true, stage: func(t *testing.T, f *driverFixture) string {
		tpl := newRootOverlayTemplate(t, "")
		f.driver.SetTemplateResolver(&fakeTemplateResolver{rootfsPath: tpl.rootfs, hasSnapshot: true, hasOverlay: true,
			snapshotMemoryPath: tpl.mem, snapshotStatePath: tpl.state, snapshotVsockCID: 200})
		return ""
	}},
	{name: "no overlay drive", stage: func(t *testing.T, f *driverFixture) string {
		tpl := newRootOverlayTemplate(t, "")
		f.driver.SetTemplateResolver(&fakeTemplateResolver{rootfsPath: tpl.rootfs, hasSnapshot: true,
			snapshotMemoryPath: tpl.mem, snapshotStatePath: tpl.state, snapshotVsockCID: 200})
		return ""
	}},
}

// vmDisks is what a create gave its VM: the rootfs in its run dir, the
// overlay disk if any, and whether the rootfs is the template's own file.
type vmDisks struct {
	rootIsTemplates bool
	overlay         string // "", "image copy" or "placeholder"
}

func diskLayout(t *testing.T, f *driverFixture, image string) vmDisks {
	t.Helper()
	res, err := f.driver.templates.Resolve(context.Background(), "x")
	if err != nil {
		t.Fatal(err)
	}
	rootfs, err := os.Stat(filepath.Join(f.vmm.runDir, rootfsFileName))
	if err != nil {
		t.Fatalf("rootfs: %v", err)
	}
	tplRootfs, err := os.Stat(res.RootfsPath)
	if err != nil {
		t.Fatal(err)
	}
	disks := vmDisks{rootIsTemplates: os.SameFile(rootfs, tplRootfs)}
	overlay := filepath.Join(f.vmm.runDir, overlayFileName)
	info, err := os.Stat(overlay)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		t.Fatal(err)
	case image != "":
		assertOwnOverlayCopy(t, overlay, image)
		disks.overlay = "image copy"
	case info.Size() == overlayPlaceholderBytes:
		disks.overlay = "placeholder"
	default:
		t.Fatalf("overlay disk of %d bytes is neither the image's copy nor the placeholder", info.Size())
	}
	return disks
}

// TestTemplateBootKeepsTheTemplatesDisks is the regression for the review
// finding on this change: a create with a command from a template that has
// a snapshot booted a private read-write copy of the template's rootfs and
// no overlay, so the sandbox lost the template's writable root and its
// size (a large install ran out of space). It must get exactly the disks a
// create without a command gets from the snapshot (the template's rootfs,
// shared and read-only, and the same overlay disk) and boot with what the
// template's snapshot VM booted with: the cold boot line and the writable
// root. Only the command and the snapshot load differ.
func TestTemplateBootKeepsTheTemplatesDisks(t *testing.T) {
	for _, kind := range templateKinds {
		t.Run(kind.name, func(t *testing.T) {
			// The create without a command: the snapshot load.
			loaded := newDriverFixture(t)
			loadedImage := kind.stage(t, loaded)
			if _, err := loaded.driver.Create(context.Background(), models.CreateSandboxRequest{
				Image: "alpine:3.20", CPU: 1, MemoryMB: 128, TemplateID: "tpl"}, "sb-load", "tok", nil); err != nil {
				t.Fatalf("Create without a command: %v", err)
			}
			if loaded.client.snapshotLoad == nil {
				t.Fatal("the create without a command did not load the snapshot")
			}
			want := diskLayout(t, loaded, loadedImage)

			// The create with one: a boot of the same disks.
			f, vsock, _, _ := envFixture(t)
			image := kind.stage(t, f)
			command := []string{"sleep", "infinity"}
			if _, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
				Image: "alpine:3.20", CPU: 1, MemoryMB: 128, TemplateID: "tpl", ContainerCommand: command}, "sb-boot", "tok", nil); err != nil {
				t.Fatalf("Create with a command: %v", err)
			}
			if f.client.snapshotLoad != nil || !slices.Contains(f.client.actions, firecracker.ActionInstanceStart) {
				t.Fatalf("not a boot: load=%+v actions=%v", f.client.snapshotLoad, f.client.actions)
			}
			if got := diskLayout(t, f, image); got != want || !got.rootIsTemplates {
				t.Fatalf("disks = %+v, want the snapshot load's %+v (the template's rootfs, shared)", got, want)
			}
			if (want.overlay != "") != kind.hasOverlay {
				t.Fatalf("overlay %q for a template with hasOverlay=%v", want.overlay, kind.hasOverlay)
			}

			// The drives as attached: the rootfs read-only, the overlay
			// read-write, the same files diskLayout checked.
			f.client.mu.Lock()
			root := f.client.drives[rootDriveID]
			overlay, hasOverlayDrive := f.client.drives[overlayDriveID]
			f.client.mu.Unlock()
			if !root.IsRootDevice || !root.IsReadOnly || root.PathOnHost != filepath.Join(f.vmm.runDir, rootfsFileName) {
				t.Fatalf("root drive = %+v, want the template's rootfs, read-only", root)
			}
			if hasOverlayDrive != (want.overlay != "") || (hasOverlayDrive && (overlay.IsReadOnly || overlay.PathOnHost != filepath.Join(f.vmm.runDir, overlayFileName))) {
				t.Fatalf("overlay drive = %+v (attached %v), want %q read-write", overlay, hasOverlayDrive, want.overlay)
			}

			// The boot line: the template snapshot VM's, then the command.
			slot, err := f.pool.Get(context.Background(), "sb-boot")
			if err != nil || slot == nil {
				t.Fatalf("slot: %v %v", slot, err)
			}
			wantLine := coldBootArgs(slot, true)
			if image != "" {
				wantLine += " " + rootOverlayBootArg
			}
			encoded, err := encodeGuestCommand(command)
			if err != nil {
				t.Fatal(err)
			}
			if got := f.client.bs.BootArgs; got != wantLine+" "+guestCommandBootArg+"="+encoded {
				t.Fatalf("boot line = %q, want %q plus the command", got, wantLine)
			}

			// A writable root is checked before the command starts.
			wantOps := []string{"ping", "post_resume", guestAdoptOp, guestCommandOp}
			if image != "" {
				wantOps = []string{"ping", "post_resume", guestAdoptOp, rootOverlayOp, guestCommandOp}
			}
			if got := vsock.opList(); !slices.Equal(got, wantOps) {
				t.Fatalf("vsock ops = %v, want %v", got, wantOps)
			}
		})
	}
}

// overlay_size_gb is refused for a writable-root template on the template
// boot, as on the snapshot load: the disks are the same, sized when the
// template was built.
func TestTemplateBootRefusesOverlaySize(t *testing.T) {
	f, vsock, _, _ := envFixture(t)
	templateKinds[0].stage(t, f)
	_, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
		Image: "alpine:3.20", CPU: 1, MemoryMB: 128, TemplateID: "tpl", OverlaySizeGB: 5,
		ContainerCommand: []string{"sleep", "60"}}, "sb-size", "tok", nil)
	if err == nil || !strings.Contains(err.Error(), "overlay_size_gb cannot be set") {
		t.Fatalf("Create = %v", err)
	}
	if f.pool.alloc != 0 || len(vsock.opList()) != 0 {
		t.Fatalf("allocated before refusing: tap allocs %d, ops %v", f.pool.alloc, vsock.opList())
	}
}

// A template boot checks the template's snapshot against its checksum, as
// the load of the same snapshot does: the sandbox's root starts from the
// overlay image. A changed image fails the create with ErrSnapshotCorrupt
// (which the service acts on) before the VM boots; with the check off, or
// a template that has no checksum, nothing is read.
func TestTemplateBootVerifiesTheSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name        string
		verify      bool
		noChecksum  bool
		changeImage bool
		wantCorrupt bool
		wantVerify  bool
	}{
		{name: "the image matches", verify: true, wantVerify: true},
		{name: "the image changed", verify: true, changeImage: true, wantCorrupt: true, wantVerify: true},
		{name: "the check is off", changeImage: true},
		{name: "no checksum", verify: true, noChecksum: true, changeImage: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, vsock, _, _ := envFixture(t)
			f.driver.cfg.SnapshotVerifyOnLoad = tc.verify
			tpl, checksum := writableRootSnapshot(t)
			if tc.noChecksum {
				checksum = ""
			}
			if tc.changeImage {
				writeAt(t, tpl.overlay, 40<<20, []byte("changed-after-the-build!"))
			}
			f.driver.SetTemplateResolver(&fakeTemplateResolver{rootfsPath: tpl.rootfs, hasSnapshot: true, hasOverlay: true,
				snapshotMemoryPath: tpl.mem, snapshotStatePath: tpl.state, snapshotChecksum: checksum, snapshotVsockCID: 200,
				snapshotOverlayPath: tpl.overlay})
			ctx, rec := createtiming.With(context.Background())
			_, err := f.driver.Create(ctx, models.CreateSandboxRequest{
				Image: "alpine:3.20", CPU: 1, MemoryMB: 128, TemplateID: "tpl",
				ContainerCommand: []string{"sleep", "60"}}, "sb-verify", "tok", nil)
			verified := slices.ContainsFunc(rec.Stages(), func(s createtiming.Stage) bool { return s.Name == "fc_verify" })
			if verified != tc.wantVerify {
				t.Fatalf("fc_verify recorded = %v, want %v", verified, tc.wantVerify)
			}
			if !tc.wantCorrupt {
				if err != nil || !slices.Contains(vsock.opList(), guestCommandOp) {
					t.Fatalf("Create = %v, ops %v; want the command started", err, vsock.opList())
				}
				return
			}
			if !errors.Is(err, models.ErrSnapshotCorrupt) {
				t.Fatalf("Create = %v, want ErrSnapshotCorrupt", err)
			}
			if f.client.bs != nil || len(vsock.opList()) != 0 {
				t.Fatalf("booted a changed snapshot: boot source %+v, ops %v", f.client.bs, vsock.opList())
			}
			if f.pool.release != 1 {
				t.Fatalf("TAP slot released %d times, want 1", f.pool.release)
			}
		})
	}
}

// A template boot whose guest kept a read-only root fails, and its VM goes:
// it would look healthy but fail every write outside /tmp. So does a guest
// that does not answer; a lost reply is asked again first (the op only
// reads), and one late answer is enough.
func TestTemplateBootChecksTheWritableRoot(t *testing.T) {
	for _, tc := range []struct {
		name      string
		reply     func(nth int) string
		wantErr   string
		wantSends int
	}{
		{name: "read-only root", reply: func(int) string { return `{"error":"the root is not a writable overlay"}` }, wantErr: "writable root did not come up", wantSends: 1},
		{name: "no answer", reply: func(int) string { return "EOF" }, wantErr: "whether its root is the writable overlay (3 attempts)", wantSends: 3},
		{name: "a lost reply, then yes", reply: func(nth int) string {
			if nth == 1 {
				return "EOF"
			}
			return ""
		}, wantSends: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, vsock, _, _ := envFixture(t)
			templateKinds[0].stage(t, f)
			vsock.reply = func(op string, nth int) string {
				if op == rootOverlayOp {
					return tc.reply(nth)
				}
				return ""
			}
			_, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
				Image: "alpine:3.20", CPU: 1, MemoryMB: 128, TemplateID: "tpl",
				ContainerCommand: []string{"sleep", "60"}}, "sb-ro", "tok", nil)
			if n := strings.Count(strings.Join(vsock.opList(), ","), rootOverlayOp); n != tc.wantSends {
				t.Fatalf("root_overlay sent %d times, want %d", n, tc.wantSends)
			}
			if tc.wantErr == "" {
				if err != nil || !slices.Contains(vsock.opList(), guestCommandOp) {
					t.Fatalf("Create = %v, ops %v; want the command started", err, vsock.opList())
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Create = %v, want %q", err, tc.wantErr)
			}
			if slices.Contains(vsock.opList(), guestCommandOp) {
				t.Fatalf("ops %v: the command was started on a read-only root", vsock.opList())
			}
			if !f.vmm.shutdown || f.pool.release != 1 {
				t.Fatalf("rollback incomplete: vmm shutdown=%v pool release=%d", f.vmm.shutdown, f.pool.release)
			}
		})
	}
}

// templateBoot's zero value changes nothing; only a writable root adds to
// the line.
func TestTemplateBootArgs(t *testing.T) {
	const line = "console=ttyS0 init=/usr/local/bin/toolboxd-init"
	for _, tc := range []struct {
		boot templateBoot
		want string
	}{
		{templateBoot{}, line},
		{templateBoot{sharedRoot: true}, line},
		{templateBoot{sharedRoot: true, rootOverlay: true}, line + " " + rootOverlayBootArg},
	} {
		if got := tc.boot.bootArgs(line); got != tc.want {
			t.Fatalf("%+v: %q, want %q", tc.boot, got, tc.want)
		}
	}
}
