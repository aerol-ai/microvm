package firecracker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The template's size, as SB_FIRECRACKER_TEMPLATE_VCPU and _MEMORY_MB set
// it: not the record's (1, 128) nor what the stopped VMM reported
// (stopShapeReported), so each size can only come from where it should.
const freshTemplateVCPU, freshTemplateMemoryMB = 2, 512

// freshCommand is the container_command of the command shapes.
var freshCommand = []string{"sleep", "infinity"}

// freshShape is one way a sandbox can be made, as a fresh boot of its stop
// must attach its disks again.
type freshShape struct {
	name  string
	setup func(t *testing.T, f *driverFixture) models.CreateSandboxRequest
	// layout is how the create attached the disks.
	layout DiskLayout
	// oldSize is the size a stop that recorded none boots with (D12): the
	// template's for a sandbox made from its snapshot, else the record's.
	oldSize [2]int
	// overlay: the VM has a second disk, which the stop kept.
	overlay bool
}

var freshShapes = []freshShape{
	{name: "image cold boot", layout: DiskLayout{}, oldSize: [2]int{1, 128}, overlay: true,
		setup: func(*testing.T, *driverFixture) models.CreateSandboxRequest {
			return models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 128, DiskGB: 1, OverlaySizeGB: 1}
		}},
	{name: "template without a snapshot", layout: DiskLayout{}, oldSize: [2]int{1, 128},
		setup: func(t *testing.T, f *driverFixture) models.CreateSandboxRequest {
			f.driver.SetTemplateResolver(&fakeTemplateResolver{rootfsPath: writeTemplateRootfs(t, t.TempDir())})
			return models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 128, TemplateID: "tpl"}
		}},
	{name: "snapshot clone, writable root", layout: DiskLayout{RootReadOnly: true, RootOverlay: true},
		oldSize: [2]int{freshTemplateVCPU, freshTemplateMemoryMB}, overlay: true,
		setup: templateCreate(templateKinds[0], nil)},
	{name: "snapshot clone of a template saved before the overlay drive", layout: DiskLayout{},
		oldSize: [2]int{freshTemplateVCPU, freshTemplateMemoryMB},
		setup:   templateCreate(templateKinds[2], nil)},
	{name: "template boot with a container_command", layout: DiskLayout{RootReadOnly: true, RootOverlay: true},
		oldSize: [2]int{1, 128}, overlay: true,
		setup: templateCreate(templateKinds[0], freshCommand)},
	{name: "CommandFromSnapshot create", layout: DiskLayout{RootReadOnly: true, RootOverlay: true},
		oldSize: [2]int{freshTemplateVCPU, freshTemplateMemoryMB}, overlay: true,
		setup: func(t *testing.T, f *driverFixture) models.CreateSandboxRequest {
			f.driver.cfg.CommandFromSnapshot = true
			return templateCreate(templateKinds[0], freshCommand)(t, f)
		}},
	{name: "snapshot clone, read-only root", layout: DiskLayout{RootReadOnly: true},
		oldSize: [2]int{freshTemplateVCPU, freshTemplateMemoryMB}, overlay: true,
		setup: templateCreate(templateKinds[1], nil)},
}

// freshFixture is envFixture with a probed v1.15.1 binary and the
// template size set.
func freshFixture(t *testing.T) (*driverFixture, *opVsockDialer, *lockedBuffer, *fakeFirecracker) {
	t.Helper()
	f, vsock, _, logs := envFixture(t)
	fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", "")
	f.driver.cfg.FirecrackerBinary = fc.bin
	f.driver.cfg.TemplateVCPU, f.driver.cfg.TemplateMemoryMB = freshTemplateVCPU, freshTemplateMemoryMB
	f.driver.ProbeFirecracker(context.Background())
	return f, vsock, logs, fc
}

// stopUnderV115 creates id from shape and stops it under the v1.15.1
// binary; then the node runs v1.18.0, which cannot load a v9.0.0
// snapshot. It returns the create's request.
func stopUnderV115(t *testing.T, f *driverFixture, fc *fakeFirecracker, shape freshShape, id string) models.CreateSandboxRequest {
	t.Helper()
	ctx := context.Background()
	req := shape.setup(t, f)
	if r, ok := f.driver.templates.(*fakeTemplateResolver); ok {
		r.mu.Lock()
		r.readyAt = time.Now().Add(-time.Hour)
		r.mu.Unlock()
	}
	if _, err := f.driver.Create(ctx, req, id, "tok", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	f.client.mu.Lock()
	reported := stopShapeReported
	f.client.mc = &reported
	f.client.mu.Unlock()
	if err := f.driver.Stop(ctx, id); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	fc.write(t, "v1.18.0", "v12.0.0", "echo v9.0.0")
	if p, err := f.driver.firecrackerProbeNow(ctx); err != nil || p.format != "v12.0.0" {
		t.Fatalf("probe = %+v, %v", p, err)
	}
	return req
}

// forgetBoots clears what the fakes recorded, so a test sees the start's
// own calls.
func forgetBoots(f *driverFixture, vsock *opVsockDialer) {
	f.client.mu.Lock()
	f.client.mc, f.client.bs, f.client.snapshotLoad = nil, nil, nil
	f.client.drives = map[string]firecracker.Drive{}
	f.client.actions, f.client.restOrder = nil, nil
	f.client.mu.Unlock()
	if vsock != nil {
		vsock.mu.Lock()
		vsock.ops, vsock.payloads, vsock.cids = nil, map[string][]json.RawMessage{}, nil
		vsock.mu.Unlock()
	}
	f.vmm.started, f.vmm.shutdown, f.vmm.cleaned = false, false, false
}

// asBeforeReleaseA makes m a manifest a stop before Release A wrote: no
// format, layout or size.
func asBeforeReleaseA(m *sandboxSnapshotManifest) {
	m.SnapshotFormat, m.DiskLayout, m.VcpuCount, m.MemSizeMib = "", nil, 0, 0
}

// specFor is the spec the service hands a start of a sandbox made by req.
func specFor(req models.CreateSandboxRequest, created time.Time, notes *[]string) sbruntime.StartSpec {
	return sbruntime.StartSpec{CPU: req.CPU, MemoryMB: req.MemoryMB, TemplateID: req.TemplateID,
		ContainerCommand: req.ContainerCommand, CreatedAt: created,
		UnflushedFreshBoot: func(reason string) { *notes = append(*notes, reason) }}
}

func loaderOf(env map[string]string, loads *int) sbruntime.AdoptEnvLoader {
	return func(context.Context) (map[string]string, error) {
		*loads++
		return maps.Clone(env), nil
	}
}

// keptFolder is the stopped folder as a byte-for-byte check sees it: each
// file's mode, size, mtime and SHA-256, and whether a rotation leftover
// (.old, .tmp) is next to it.
func keptFolder(t *testing.T, d *Driver, id string) map[string]string {
	t.Helper()
	dir := d.sandboxSnapshotDir(id)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = fmt.Sprintf("%v %d %d %s", fi.Mode(), fi.Size(), fi.ModTime().UnixNano(), keptFileSum(t, p))
	}
	for _, side := range []string{".old", ".tmp"} {
		if _, err := os.Lstat(dir + side); err == nil {
			out[side] = "present"
		}
	}
	return out
}

func assertKeptFolder(t *testing.T, d *Driver, id string, before map[string]string) {
	t.Helper()
	if after := keptFolder(t, d, id); !maps.Equal(before, after) {
		t.Fatalf("the stopped folder changed:\nbefore %v\nafter  %v", before, after)
	}
}

// keptFileSum is byte-for-byte: a sparse file and a copy of it with every zero
// written get one sum, and any changed byte (in a data block, in a hole,
// or one more byte of length) gets another. The tests above trust it to
// see a fresh boot that wrote the stopped folder.
func TestFileSumIsByteForByte(t *testing.T) {
	const size = 8 << 20
	dir := t.TempDir()
	write := func(name string, edit func(*os.File)) string {
		p := filepath.Join(dir, name)
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := f.Truncate(size); err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteAt([]byte("data"), 3<<20+10); err != nil {
			t.Fatal(err)
		}
		if edit != nil {
			edit(f)
		}
		return p
	}
	at := func(off int64, b []byte) func(*os.File) {
		return func(f *os.File) {
			if _, err := f.WriteAt(b, off); err != nil {
				t.Fatal(err)
			}
		}
	}
	sparse := keptFileSum(t, write("sparse", nil))
	// Every zero written over the whole file, then "data" again.
	allWritten := func(f *os.File) { at(0, make([]byte, size))(f); at(3<<20+10, []byte("data"))(f) }
	if dense := keptFileSum(t, write("dense", allWritten)); dense != sparse {
		t.Fatalf("a dense copy's sum %s, want the sparse file's %s", dense, sparse)
	}
	for name, edit := range map[string]func(*os.File){
		"a byte changed in the data block": at(3<<20+11, []byte("A")),
		"a byte written in a hole":         at(6<<20, []byte{1}),
		"the last byte set":                at(size-1, []byte{1}),
		"one byte longer":                  func(f *os.File) { _ = f.Truncate(size + 1) },
	} {
		if got := keptFileSum(t, write(strings.ReplaceAll(name, " ", "-"), edit)); got == sparse {
			t.Errorf("%s: sum unchanged", name)
		}
	}
}

// keptFileSum is a SHA-256 of a file's bytes that reads only what may hold
// data. The kept overlay is a sparse file of a GiB or more; reading it
// whole (os.ReadFile) held that much memory on each call and took this
// package's -race test from about 0.5 GiB to over 5 GiB at its peak. So it
// streams the ranges the filesystem lists as data (dataRanges, which the
// stop's sparse copy uses), one buffer at a time, and hashes the size plus
// each 4 KiB block that is not all zeros, with its offset. Two files of
// one size get the same sum only if every such block matches, which is
// byte-for-byte equality, since everything else reads as zeros. A hole
// and a block of written zeros hash the same, so a sparse copy of a file
// has the file's sum.
func keptFileSum(t *testing.T, p string) string {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	size := fi.Size()
	h := sha256.New()
	fmt.Fprintf(h, "size %d\n", size)
	buf := make([]byte, sparseBufSize)
	next := int64(0) // blocks before next are hashed already
	for _, r := range dataRanges(f, size) {
		// Whole blocks at fixed offsets, so where a range starts does not
		// change which bytes form a block.
		off := max(r.start-r.start%sparseBlockSize, next)
		for off < r.end {
			n, err := f.ReadAt(buf[:min(int64(len(buf)), size-off)], off)
			if err != nil && !errors.Is(err, io.EOF) {
				t.Fatal(err)
			}
			if n == 0 {
				t.Fatalf("%s: no bytes at offset %d of %d", p, off, size)
			}
			for b := 0; b < n; b += sparseBlockSize {
				blk := buf[b:min(b+sparseBlockSize, n)]
				if !bytes.Equal(blk, zeroBlock[:len(blk)]) {
					fmt.Fprintf(h, "%d\n", off+int64(b))
					h.Write(blk)
				}
			}
			off += int64(n)
		}
		next = off
	}
	return hex.EncodeToString(h.Sum(nil))
}

// freshLongCommand is over the boot line's cap as JSON
// (models.MaxFirecrackerCommandJSONBytes): only a sandbox made before the
// command's rules holds one.
var freshLongCommand = []string{"bash", "-c", strings.Repeat("echo too long for the boot line; ", 30)}

// The warnings of a fresh boot that starts a sandbox without its command:
// its guest cannot start one (keptBootWithoutCommand), or the boot line
// cannot carry it (keptBootCommandUnfit). Literals, not the constants, so
// a test fails on a build without the second.
const (
	warnAgentPredates = "predates container_command, so the sandbox starts without it"
	warnCommandUnfit  = "breaks a rule for commands on Firecracker (see reason), so the sandbox starts without it"
)

// A sandbox made before Firecracker ran container_command (v0.7.7 dropped
// it) still holds the command in its record, and its agent does not know
// start_command, or its init never read one. Its fresh boot starts it as it
// always ran, without the command, instead of leaving it stopped. So does
// one whose command the boot line cannot carry: only a sandbox made before
// the command's rules holds one, and it never ran it. Its warning says how
// to make a command that fits, not to use a new template (a create refuses
// the command whatever the template), and the boot's log line says it ran
// no command. Any other failure of the command still fails the start, and
// the sandbox stays stopped with its kept folder untouched.
//
// An agent newer than its init (a template's old init, an agent from
// SB_TOOLBOX_BINARY_PATH) holds no command from the boot line, but takes
// the one start_command carries, as a CommandFromSnapshot create gave it:
// its fresh boot runs the command, with no warning.
func TestFreshBootOfAnAgentThatPredatesTheCommand(t *testing.T) {
	ctx := context.Background()
	const noCommand = `{"error":"start_command: no command was passed to this agent at boot"}`
	for _, tc := range []struct {
		name    string
		command []string
		reply   string
		// takesData: the agent takes the argv in start_command's data and
		// answers reply only to an op without one.
		takesData bool
		wantErr   string
		// noSend: the boot carries no command, so start_command is not sent.
		noSend bool
		// wantWarn is the warning's text; wantAdvice is in it, and
		// notAdvice is not.
		wantWarn, wantAdvice, notAdvice string
	}{
		{name: "agent predates the op", reply: `{"error":"unknown op \"start_command\""}`,
			wantWarn: warnAgentPredates, wantAdvice: "from a new template"},
		{name: "init predates the command, the agent ignores the op's argv", reply: noCommand,
			wantWarn: warnAgentPredates, wantAdvice: "from a new template"},
		{name: "init predates the command, the agent takes the op's argv", reply: noCommand, takesData: true},
		{name: "other refusal", reply: `{"error":"start_command: the agent has no identity yet"}`, wantErr: "no identity yet"},
		{name: "command the boot line cannot carry", command: freshLongCommand, reply: `{"error":"unknown op \"start_command\""}`, noSend: true,
			wantWarn: warnCommandUnfit, wantAdvice: "shorten a long command, or put it in a file in the image", notAdvice: "new template"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, vsock, logs, fc := freshFixture(t)
			const id = "sb-old-cmd"
			// A read-only-root clone of a template saved before the
			// overlay drive, made with no command run, as v0.7.7 made it.
			req := stopUnderV115(t, f, fc, freshShapes[6], id)
			req.ContainerCommand = freshCommand
			if tc.command != nil {
				req.ContainerCommand = tc.command
				if _, err := models.FirecrackerCommandJSON(tc.command); err == nil {
					t.Fatal("the long command fits the boot line; the case tests nothing")
				}
			}
			before := keptFolder(t, f.driver, id)
			forgetBoots(f, vsock)
			vsock.reply = func(op string, nth int) string {
				if op != guestCommandOp {
					return ""
				}
				// Write holds vsock.mu while it asks: the op's data is
				// read as it is.
				if data := vsock.payloads[op][nth-1]; tc.takesData && len(data) > 0 && string(data) != "null" {
					return ""
				}
				return tc.reply
			}
			var notes []string
			loads := 0
			st, err := f.driver.StartWithIdentityEnv(sbruntime.WithStartSpec(ctx, specFor(req, time.Now(), &notes)), id, id, "tok-start", loaderOf(map[string]string{}, &loads))
			if sent := slices.Contains(vsock.opList(), guestCommandOp); sent == tc.noSend {
				t.Fatalf("ops %v: start_command sent = %v, want %v", vsock.opList(), sent, !tc.noSend)
			}
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Start = %+v, %v; want %q", st, err, tc.wantErr)
				}
				assertKeptFolder(t, f.driver, id, before)
				return
			}
			if tc.takesData {
				if err != nil || st.Status != models.SandboxStatusStarted {
					t.Fatalf("Start = %+v, %v; want started with the command", st, err)
				}
				if got := startCommandArgv(t, vsock); len(got) != 1 || !slices.Equal(got[0], req.ContainerCommand) {
					t.Errorf("start_command carried %q, want the command %q once", got, req.ContainerCommand)
				}
				if w := logLineWith(logs.String(), "so the sandbox starts without it"); w != "" {
					t.Errorf("the agent took the command, yet a warning says it did not run:\n%s", w)
				}
				return
			}
			if err != nil || st.Status != models.SandboxStatusStarted {
				t.Fatalf("Start = %+v, %v; want started without the command", st, err)
			}
			// Each check on its own (Errorf), so a wrong line shows every
			// way it is wrong.
			warning := logLineWith(logs.String(), "so the sandbox starts without it")
			if warning == "" {
				t.Fatalf("no warning that the command was not run:\n%s", logs.String())
			}
			if !strings.Contains(warning, tc.wantWarn) {
				t.Errorf("the warning: want %q in\n%s", tc.wantWarn, warning)
			}
			if !strings.Contains(warning, tc.wantAdvice) || (tc.notAdvice != "" && strings.Contains(warning, tc.notAdvice)) {
				t.Errorf("the warning's advice: want %q and not %q in\n%s", tc.wantAdvice, tc.notAdvice, warning)
			}
			// The boot's line says whether it ran a command: the boot's
			// own request, not the record's.
			booted := logLineWith(logs.String(), "booted fresh from its kept disks")
			if want := logKV("container_command", fmt.Sprint(!tc.noSend)); !strings.Contains(booted, want) {
				t.Errorf("the boot's log line lacks %s:\n%s", want, booted)
			}
			if tc.noSend {
				if args := f.client.bs.BootArgs; strings.Contains(args, guestCommandBootArg+"=") {
					t.Errorf("boot line %q carries the command", args)
				}
				if !strings.Contains(warning, "bytes as JSON") {
					t.Errorf("the warning does not say why:\n%s", warning)
				}
			}
		})
	}
}

// A fresh boot sends start_command with the argv though the boot line
// carries it too: an agent newer than its init holds none from the line.
// An agent that holds the boot line's command takes only the same one in
// the op (cmd/toolboxd startHeldCommand), so both must decode to one argv,
// whatever bytes the command holds; else a current guest would refuse the
// start. Both go through JSON, which turns invalid UTF-8 into U+FFFD in
// each.
func TestFreshBootSendsTheBootLinesCommandInTheOp(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		command []string
		// asIs: the guest gets the record's argv byte for byte.
		asIs bool
	}{
		{name: "plain", command: freshCommand, asIs: true},
		{name: "every byte a shell or the kernel acts on", command: trickyCommand, asIs: true},
		{name: "invalid UTF-8", command: []string{"printf", "\xff\xfe", "a\x80b"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, vsock, _, fc := freshFixture(t)
			const id = "sb-op-argv"
			req := stopUnderV115(t, f, fc, freshShapes[0], id)
			req.ContainerCommand = tc.command
			forgetBoots(f, vsock)
			var notes []string
			loads := 0
			if _, err := f.driver.StartWithIdentityEnv(sbruntime.WithStartSpec(ctx, specFor(req, time.Now(), &notes)), id, id, "tok", loaderOf(map[string]string{}, &loads)); err != nil {
				t.Fatalf("Start: %v", err)
			}
			line, ok := bootLineCommand(t, f.client.bs.BootArgs)
			if !ok {
				t.Fatalf("boot line %q carries no command", f.client.bs.BootArgs)
			}
			sent := startCommandArgv(t, vsock)
			if len(sent) != 1 || sent[0] == nil {
				t.Fatalf("start_command carried %q, want the argv once", sent)
			}
			if !slices.Equal(sent[0], line) {
				t.Fatalf("start_command's argv %q is not the boot line's %q: the agent would refuse it", sent[0], line)
			}
			if tc.asIs && !slices.Equal(line, tc.command) {
				t.Fatalf("the guest gets %q, want the record's %q", line, tc.command)
			}
		})
	}
}

// A fresh boot that leaves out a command the boot line cannot carry says
// that the sandbox starts without it only once the sandbox has started: a
// start that fails after the command was left out, at the kept-disk checks
// or any later step, says nothing of it, and neither does a retry that
// fails again. The start that works says it once, and its log line says it
// ran no command.
func TestFreshBootWarnsOfALeftOutCommandOnlyOnceItStarted(t *testing.T) {
	ctx := context.Background()
	const id = "sb-unfit"
	keptRootfs := func(f *driverFixture) string {
		_, _, _, rootfs, _, _ := f.driver.sandboxSnapshotPaths(id)
		return rootfs
	}
	move := func(t *testing.T, from, to string) {
		t.Helper()
		if err := os.Rename(from, to); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name       string
		fail, heal func(t *testing.T, f *driverFixture, vsock *opVsockDialer)
		want       string
	}{
		{name: "kept rootfs gone", want: "kept rootfs missing",
			fail: func(t *testing.T, f *driverFixture, _ *opVsockDialer) { move(t, keptRootfs(f), keptRootfs(f)+".away") },
			heal: func(t *testing.T, f *driverFixture, _ *opVsockDialer) { move(t, keptRootfs(f)+".away", keptRootfs(f)) }},
		{name: "vmm start", want: "vmm start",
			fail: func(_ *testing.T, f *driverFixture, _ *opVsockDialer) { f.vmm.startErr = errors.New("exec") },
			heal: func(_ *testing.T, f *driverFixture, _ *opVsockDialer) { f.vmm.startErr = nil }},
		{name: "env push", want: guestEnvOp,
			fail: func(_ *testing.T, _ *driverFixture, vsock *opVsockDialer) {
				vsock.reply = agentReply(guestEnvOp, `{"error":"set_env refused (fake)"}`)
			},
			heal: func(_ *testing.T, _ *driverFixture, vsock *opVsockDialer) { vsock.reply = nil }},
		{name: "adopt", want: "adopt",
			fail: func(_ *testing.T, _ *driverFixture, vsock *opVsockDialer) {
				vsock.reply = agentReply(guestAdoptOp, `{"error":"adopt refused (fake)"}`)
			},
			heal: func(_ *testing.T, _ *driverFixture, vsock *opVsockDialer) { vsock.reply = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, vsock, logs, fc := freshFixture(t)
			req := stopUnderV115(t, f, fc, freshShapes[0], id)
			req.ContainerCommand = freshLongCommand
			forgetBoots(f, vsock)
			var notes []string
			spec := specFor(req, time.Now(), &notes)
			loads := 0
			// An env to push: an empty one sends no set_env.
			start := func() (*models.SandboxRuntimeState, error) {
				return f.driver.StartWithIdentityEnv(sbruntime.WithStartSpec(ctx, spec), id, id, "tok", loaderOf(map[string]string{"K": "v"}, &loads))
			}
			tc.fail(t, f, vsock)
			for attempt := 1; attempt <= 2; attempt++ {
				if _, err := start(); err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("attempt %d: Start = %v, want the %q step named", attempt, err, tc.want)
				}
				if n := strings.Count(logs.String(), "so the sandbox starts without it"); n != 0 {
					t.Fatalf("attempt %d failed, yet %d warnings say the sandbox started without its command:\n%s", attempt, n, logs.String())
				}
				_ = os.RemoveAll(filepath.Join(f.runDir, id))
			}
			tc.heal(t, f, vsock)
			if st, err := start(); err != nil || st.Status != models.SandboxStatusStarted {
				t.Fatalf("Start = %+v, %v; want started without the command", st, err)
			}
			if n := strings.Count(logs.String(), warnCommandUnfit); n != 1 {
				t.Fatalf("%d warnings that the command was left out, want 1:\n%s", n, logs.String())
			}
			if booted := logLineWith(logs.String(), "booted fresh from its kept disks"); !strings.Contains(booted, logKV("container_command", "false")) {
				t.Fatalf("the boot's log line says it ran a command:\n%s", booted)
			}
			// A retry finds it running: no boot, no warning.
			if _, err := start(); err != nil {
				t.Fatal(err)
			}
			if n := strings.Count(logs.String(), warnCommandUnfit); n != 1 {
				t.Fatalf("after a retry, %d warnings, want 1", n)
			}
		})
	}
}

// A KVM start whose binary cannot load the stop snapshot boots the VM
// fresh from the kept disks, for every way a sandbox is made, whether the
// stop recorded the VM's layout and size (Release A on) or not (D12): the
// disks attached as the create attached them, the writable root asked for
// on the boot line and checked, the container_command on the boot line and
// started, the size the VM ran with, the env from the loader alone, the
// token adopted, a port list the agent holds none of, and the stopped
// folder untouched. Its next stop writes the binary's format.
func TestFreshBootFromKeptDisks(t *testing.T) {
	ctx := context.Background()
	for _, shape := range freshShapes {
		for _, old := range []bool{false, true} {
			name := shape.name + ", new manifest"
			if old {
				name = shape.name + ", manifest from before Release A"
			}
			t.Run(name, func(t *testing.T) {
				f, vsock, logs, fc := freshFixture(t)
				const id = "sb-fresh"
				created := time.Now()
				req := stopUnderV115(t, f, fc, shape, id)
				m, err := f.driver.readSandboxSnapshotManifest(id)
				if err != nil {
					t.Fatal(err)
				}
				wantCID := m.VsockCID
				rewriteManifest(t, f.driver, id, func(m *sandboxSnapshotManifest) {
					// The agent held a list at the stop; a fresh one holds none.
					m.AllowedPorts = &[]int{8080}
					if old {
						asBeforeReleaseA(m)
					}
				})
				before := keptFolder(t, f.driver, id)
				_, _, _, keptRootfs, keptOverlay, _ := f.driver.sandboxSnapshotPaths(id)
				forgetBoots(f, vsock)
				boots := freshBootStarts.Value()

				var notes []string
				loads := 0
				env := map[string]string{"FROM": "loader"}
				st, err := f.driver.StartWithIdentityEnv(sbruntime.WithStartSpec(ctx, specFor(req, created, &notes)), id, id, "tok-start", loaderOf(env, &loads))
				if err != nil {
					t.Fatalf("Start: %v", err)
				}
				if st.Status != models.SandboxStatusStarted || st.ContainerIP != "172.16.0.2" {
					t.Fatalf("state = %+v", st)
				}
				if f.client.snapshotLoad != nil || !slices.Contains(f.client.actions, string(firecracker.ActionInstanceStart)) {
					t.Fatalf("loaded %v, actions %v; want a boot", f.client.snapshotLoad != nil, f.client.actions)
				}
				wantSize := [2]int{stopShapeReported.VcpuCount, stopShapeReported.MemSizeMib}
				if old {
					wantSize = shape.oldSize
				}
				if got := [2]int{f.client.mc.VcpuCount, f.client.mc.MemSizeMib}; got != wantSize {
					t.Fatalf("size = %v, want %v", got, wantSize)
				}
				args := f.client.bs.BootArgs
				if got := strings.Contains(args, rootOverlayBootArg); got != shape.layout.RootOverlay {
					t.Fatalf("boot line %q: writable root asked %v, want %v", args, got, shape.layout.RootOverlay)
				}
				if got := strings.Contains(args, guestCommandBootArg+"="); got != (len(req.ContainerCommand) > 0) {
					t.Fatalf("boot line %q: command %v, want %v", args, got, len(req.ContainerCommand) > 0)
				}
				root := f.client.drives[rootDriveID]
				if root.IsReadOnly != shape.layout.RootReadOnly {
					t.Fatalf("root drive read-only %v, want %v", root.IsReadOnly, shape.layout.RootReadOnly)
				}
				// The VM boots copies of the kept disks, never the files.
				if root.PathOnHost == keptRootfs || keptFileSum(t, root.PathOnHost) != keptFileSum(t, keptRootfs) {
					t.Fatalf("root drive %s is not a copy of the kept rootfs", root.PathOnHost)
				}
				overlay, hasOverlay := f.client.drives[overlayDriveID]
				if hasOverlay != shape.overlay {
					t.Fatalf("overlay drive %v, want %v", hasOverlay, shape.overlay)
				}
				if hasOverlay && (overlay.PathOnHost == keptOverlay || keptFileSum(t, overlay.PathOnHost) != keptFileSum(t, keptOverlay)) {
					t.Fatalf("overlay drive %s is not a copy of the kept overlay", overlay.PathOnHost)
				}
				ops := vsock.opList()
				if got := slices.Contains(ops, rootOverlayOp); got != shape.layout.RootOverlay {
					t.Fatalf("ops %v: writable root checked %v, want %v", ops, got, shape.layout.RootOverlay)
				}
				if got := slices.Contains(ops, guestCommandOp); got != (len(req.ContainerCommand) > 0) {
					t.Fatalf("ops %v: command started %v, want %v", ops, got, len(req.ContainerCommand) > 0)
				}
				// The op carries the argv too: an agent newer than its init
				// holds none from the boot line.
				if len(req.ContainerCommand) > 0 {
					if got := startCommandArgv(t, vsock); len(got) != 1 || !slices.Equal(got[0], req.ContainerCommand) {
						t.Fatalf("start_command carried %q, want %q once", got, req.ContainerCommand)
					}
				}
				if pushes := vsock.envPushes(t); loads != 1 || len(pushes) != 1 || !maps.Equal(pushes[0], env) {
					t.Fatalf("env: %d loads, pushes %v; want the loader's env once", loads, pushes)
				}
				if adopts := vsock.adoptPushes(t); len(adopts) != 1 || adopts[0].Token != "tok-start" || adopts[0].SandboxID != id {
					t.Fatalf("adopt = %+v", adopts)
				}
				// The VM boots on its slot's CID, whatever the stopped VM ran on.
				for _, cid := range vsock.cids {
					if cid != 3 {
						t.Fatalf("dialled CID %d, want the slot's 3 (the stopped VM ran on %d)", cid, wantCID)
					}
				}
				if ports, known := f.driver.allowed.Held("172.16.0.2"); !known || len(ports) != 0 {
					t.Fatalf("allowed ports = %v (known %v); want a fresh agent's none, not the manifest's", ports, known)
				}
				assertFacts(t, f.driver.vmFactsOf(id), vmFacts{NestedVirt: f.driver.hostNestedVirt(), SnapshotFormat: "v12.0.0", DiskLayout: &shape.layout})
				assertKeptFolder(t, f.driver, id, before)
				if freshBootStarts.Value() != boots+1 {
					t.Fatal("the fresh boot was not counted")
				}
				if !strings.Contains(logs.String(), "firecracker start: booted fresh from its kept disks") ||
					!strings.Contains(logs.String(), "snapshot format v9.0.0, binary v12.0.0") {
					t.Fatalf("no fresh-boot log line with its reason:\n%s", logs.String())
				}

				// A retried start finds the VM running and boots nothing.
				again, err := f.driver.StartWithIdentityEnv(sbruntime.WithStartSpec(ctx, specFor(req, created, &notes)), id, id, "tok-start", loaderOf(env, &loads))
				if err != nil || again.ContainerIP != st.ContainerIP || loads != 1 || freshBootStarts.Value() != boots+1 {
					t.Fatalf("retry = %+v, %v (loads %d)", again, err, loads)
				}
				// The next stop writes this binary's format and the layout.
				if err := f.driver.Stop(ctx, id); err != nil {
					t.Fatal(err)
				}
				next, err := f.driver.readSandboxSnapshotManifest(id)
				if err != nil || next.SnapshotFormat != "v12.0.0" || next.DiskLayout == nil || *next.DiskLayout != shape.layout {
					t.Fatalf("next stop = %+v, %v", next, err)
				}
			})
		}
	}
}

// Each field the fresh boot needs is read from the manifest on its own, as
// Release A's stops write them all but a stop may lack one: a VM made
// before the layout was recorded and stopped after has a size and no
// layout, and a stop that could not read the VM's size has a layout and no
// size. What is there is used; only what is missing comes from D12, and
// the template's row is read only then.
func TestFreshBootReadsEachManifestFieldOnItsOwn(t *testing.T) {
	ctx := context.Background()
	shape := freshShapes[2] // a snapshot clone with a writable root
	// A layout no template gives, so a boot with it came from the manifest.
	manifestLayout := DiskLayout{RootReadOnly: true}
	manifestSize := [2]int{stopShapeReported.VcpuCount, stopShapeReported.MemSizeMib}
	templateSize := [2]int{freshTemplateVCPU, freshTemplateMemoryMB}
	for _, tc := range []struct {
		name        string
		edit        func(m *sandboxSnapshotManifest)
		size        [2]int
		layout      DiskLayout
		readsTheRow bool
	}{
		{"every field recorded", func(m *sandboxSnapshotManifest) { m.DiskLayout = &manifestLayout },
			manifestSize, manifestLayout, false},
		{"no format: described, then size and layout from the manifest", func(m *sandboxSnapshotManifest) {
			m.SnapshotFormat, m.DiskLayout = "", &manifestLayout
		}, manifestSize, manifestLayout, false},
		{"a format and a size, no layout (made before Release A, stopped after)", func(m *sandboxSnapshotManifest) { m.DiskLayout = nil },
			manifestSize, shape.layout, true},
		{"a format and a layout, no size", func(m *sandboxSnapshotManifest) {
			m.DiskLayout, m.VcpuCount, m.MemSizeMib = &manifestLayout, 0, 0
		}, templateSize, manifestLayout, true},
		{"half a size counts as none", func(m *sandboxSnapshotManifest) {
			m.DiskLayout, m.MemSizeMib = &manifestLayout, 0
		}, templateSize, manifestLayout, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, vsock, _, fc := freshFixture(t)
			const id = "sb-field"
			req := stopUnderV115(t, f, fc, shape, id)
			rewriteManifest(t, f.driver, id, tc.edit)
			forgetBoots(f, vsock)
			r := f.driver.templates.(*fakeTemplateResolver)
			r.mu.Lock()
			calls := r.calls
			r.mu.Unlock()
			var notes []string
			loads := 0
			if _, err := f.driver.StartWithIdentityEnv(sbruntime.WithStartSpec(ctx, specFor(req, time.Now(), &notes)), id, id, "tok", loaderOf(nil, &loads)); err != nil {
				t.Fatalf("Start: %v", err)
			}
			if got := [2]int{f.client.mc.VcpuCount, f.client.mc.MemSizeMib}; got != tc.size {
				t.Fatalf("size = %v, want %v", got, tc.size)
			}
			if got := (DiskLayout{RootReadOnly: f.client.drives[rootDriveID].IsReadOnly, RootOverlay: strings.Contains(f.client.bs.BootArgs, rootOverlayBootArg)}); got != tc.layout {
				t.Fatalf("layout = %+v, want %+v", got, tc.layout)
			}
			r.mu.Lock()
			read := r.calls > calls
			r.mu.Unlock()
			if read != tc.readsTheRow {
				t.Fatalf("read the template's row %v, want %v", read, tc.readsTheRow)
			}
		})
	}
}

// A fresh boot that cannot be done right is refused before anything runs,
// with the stopped folder as it was and a clear error: a start with no
// loader (it would not know the env) or no spec (no command); an old stop
// whose template row is gone, rebuilt, saved again or unhealthy, whose
// CIDs cannot tell a clone from a template boot, or that no size can be
// found for (D12). A damaged state file under an old manifest stays a
// corrupt snapshot: the fresh boot never reads past that check.
func TestFreshBootRefusals(t *testing.T) {
	ctx := context.Background()
	image, clone := freshShapes[0], freshShapes[2]
	type startArgs struct {
		spec   *sbruntime.StartSpec
		loader bool
	}
	for _, tc := range []struct {
		name  string
		shape freshShape
		old   bool
		// setup changes the node or the spec before the start.
		setup func(t *testing.T, f *driverFixture, a *startArgs)
		is    []error
		text  string
	}{
		{name: "a start with no env loader", shape: image,
			setup: func(_ *testing.T, _ *driverFixture, a *startArgs) { a.loader = false },
			is:    []error{errSnapshotFormatMismatch, errFreshBootNeedsEnv, models.ErrRuntimeNotImplemented}, text: "snapshot format v9.0.0, binary v12.0.0"},
		{name: "a start with no spec", shape: image,
			setup: func(_ *testing.T, _ *driverFixture, a *startArgs) { a.spec = nil },
			is:    []error{errSnapshotFormatMismatch, errFreshBootNeedsSpec}, text: "nothing was changed"},
		{name: "template row gone", shape: clone, old: true,
			setup: func(_ *testing.T, f *driverFixture, _ *startArgs) {
				f.driver.templates.(*fakeTemplateResolver).resolveErr = errors.New("sandbox not found")
			},
			text: `its template "tpl", which would tell them, cannot be read (sandbox not found); nothing was changed`},
		{name: "template rebuilt after the sandbox was made", shape: clone, old: true,
			setup: func(_ *testing.T, f *driverFixture, _ *startArgs) {
				f.driver.templates.(*fakeTemplateResolver).readyAt = time.Now().Add(time.Hour)
			},
			is: []error{errFreshBootLayoutUnknown}, text: "was rebuilt after the sandbox was made"},
		{name: "template never ready", shape: clone, old: true,
			setup: func(_ *testing.T, f *driverFixture, _ *startArgs) {
				f.driver.templates.(*fakeTemplateResolver).readyAt = time.Time{}
			},
			is: []error{errFreshBootLayoutUnknown}, text: "records no time it became ready"},
		{name: "template unhealthy", shape: clone, old: true,
			setup: func(_ *testing.T, f *driverFixture, _ *startArgs) {
				f.driver.templates.(*fakeTemplateResolver).unhealthy = true
			},
			is: []error{errFreshBootLayoutUnknown}, text: "is unhealthy"},
		// Its snapshot saved again since the sandbox was made, under other
		// settings (a nested-virtualization change, a format change): the
		// row's layout is no longer the clone's, either way round. A save
		// again leaves the ready time alone.
		{name: "template saved again with a read-only root after a writable-root clone was made", shape: clone, old: true,
			setup: func(_ *testing.T, f *driverFixture, _ *startArgs) {
				r := f.driver.templates.(*fakeTemplateResolver)
				r.snapshotOverlayPath, r.snapshotSavedAt = "", time.Now().Add(time.Minute)
			},
			is: []error{errFreshBootLayoutUnknown}, text: `its template "tpl"'s snapshot was saved again after the sandbox was made`},
		{name: "template saved again with a writable root after a read-only-root clone was made", shape: freshShapes[6], old: true,
			setup: func(t *testing.T, f *driverFixture, _ *startArgs) {
				r := f.driver.templates.(*fakeTemplateResolver)
				r.snapshotOverlayPath, r.snapshotSavedAt = filepath.Join(t.TempDir(), "saved-again.overlay"), time.Now().Add(time.Minute)
			},
			is: []error{errFreshBootLayoutUnknown}, text: "snapshot was saved again after the sandbox was made"},
		// A create with a command made a template boot or a clone: the CIDs
		// tell which only when exactly one of them matches.
		{name: "a template boot whose slot has its pulled template's CID", shape: freshShapes[4], old: true,
			setup: func(_ *testing.T, f *driverFixture, _ *startArgs) {
				f.driver.templates.(*fakeTemplateResolver).snapshotVsockCID = f.pool.slots["sb-refuse"].VsockCID
			},
			is: []error{errFreshBootLayoutUnknown}, text: "its VM ran with CID 3, which is both its template's snapshot's and its slot's"},
		{name: "a clone with a command whose slot has its pulled template's CID", shape: freshShapes[5], old: true,
			setup: func(_ *testing.T, f *driverFixture, _ *startArgs) {
				f.pool.slots["sb-refuse"].VsockCID = f.driver.templates.(*fakeTemplateResolver).snapshotVsockCID
			},
			is: []error{errFreshBootLayoutUnknown}, text: "its VM ran with CID 200, which is both"},
		{name: "a template boot that moved here from another node", shape: freshShapes[4], old: true,
			setup: func(t *testing.T, f *driverFixture, _ *startArgs) {
				rewriteManifest(t, f.driver, "sb-refuse", func(m *sandboxSnapshotManifest) { m.VsockCID = 77 })
			},
			is: []error{errFreshBootLayoutUnknown}, text: "its VM ran with CID 77, which is neither its template's snapshot's (200) nor its slot's (3)"},
		{name: "no template resolver on the node", shape: clone, old: true,
			setup: func(_ *testing.T, f *driverFixture, _ *startArgs) { f.driver.templates = nil },
			is:    []error{errFreshBootLayoutUnknown}, text: "cannot be read on this node"},
		{name: "no creation time", shape: clone, old: true,
			setup: func(_ *testing.T, _ *driverFixture, a *startArgs) { a.spec.CreatedAt = time.Time{} },
			is:    []error{errFreshBootLayoutUnknown}, text: "its record has no creation time"},
		{name: "no template size", shape: clone, old: true,
			setup: func(_ *testing.T, f *driverFixture, _ *startArgs) { f.driver.cfg.TemplateMemoryMB = 0 },
			is:    []error{errFreshBootLayoutUnknown}, text: "the template gives no memory size"},
		{name: "no record size", shape: image, old: true,
			setup: func(_ *testing.T, _ *driverFixture, a *startArgs) { a.spec.MemoryMB = 0 },
			is:    []error{errFreshBootLayoutUnknown}, text: "the record gives no memory size"},
		{name: "a damaged state file under an old manifest", shape: image, old: true,
			setup: func(t *testing.T, f *driverFixture, _ *startArgs) {
				_, _, statePath, _, _, _ := f.driver.sandboxSnapshotPaths("sb-refuse")
				if err := os.WriteFile(statePath, []byte("not the state the stop wrote"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			is: []error{models.ErrSnapshotCorrupt}, text: "is not the one the stop wrote"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, vsock, _, fc := freshFixture(t)
			const id = "sb-refuse"
			req := stopUnderV115(t, f, fc, tc.shape, id)
			if tc.old {
				rewriteManifest(t, f.driver, id, asBeforeReleaseA)
			}
			var notes []string
			spec := specFor(req, time.Now(), &notes)
			a := startArgs{spec: &spec, loader: true}
			tc.setup(t, f, &a)
			before := keptFolder(t, f.driver, id)
			forgetBoots(f, vsock)
			spawns := 0
			spawn := f.driver.spawn
			f.driver.spawn = func(cfg Config, id string) (VMMHandle, error) { spawns++; return spawn(cfg, id) }
			startCtx := ctx
			if a.spec != nil {
				startCtx = sbruntime.WithStartSpec(ctx, *a.spec)
			}
			loads := 0
			var err error
			if a.loader {
				_, err = f.driver.StartWithIdentityEnv(startCtx, id, id, "tok", loaderOf(nil, &loads))
			} else {
				_, err = f.driver.StartWithIdentity(startCtx, id, id, "tok")
			}
			if err == nil || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("Start = %v, want it to say %q", err, tc.text)
			}
			for _, want := range tc.is {
				if !errors.Is(err, want) {
					t.Fatalf("Start = %v, want %v", err, want)
				}
			}
			if errors.Is(err, capacity.ErrCapacityExceeded) {
				t.Fatalf("Start = %v: a refusal a retry cannot change is not retryable", err)
			}
			if spawns != 0 || loads != 0 || f.client.snapshotLoad != nil {
				t.Fatalf("a refused start spawned %d VMs, loaded the env %d times, loaded a snapshot %v", spawns, loads, f.client.snapshotLoad != nil)
			}
			assertKeptFolder(t, f.driver, id, before)
		})
	}
}

// A template row is read for an old stop while its snapshot's last save is
// no later than the sandbox's creation: the sandbox was made from that
// snapshot or a later one with the same settings, so the fresh boot
// attaches the disks as the row says. A save after it refuses
// (TestFreshBootRefusals).
func TestFreshBootReadsATemplateSavedNoLaterThanTheSandbox(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		saved func(created time.Time) time.Time
	}{
		{"no save time (a template saved before it was recorded, by its build)", func(time.Time) time.Time { return time.Time{} }},
		{"saved again before the sandbox was made", func(c time.Time) time.Time { return c.Add(-time.Minute) }},
		{"saved at the same moment", func(c time.Time) time.Time { return c }},
	} {
		for _, shape := range []freshShape{freshShapes[2], freshShapes[6]} {
			t.Run(tc.name+", "+shape.name, func(t *testing.T) {
				f, vsock, _, fc := freshFixture(t)
				const id = "sb-saved"
				req := stopUnderV115(t, f, fc, shape, id)
				created := time.Now()
				rewriteManifest(t, f.driver, id, asBeforeReleaseA)
				r := f.driver.templates.(*fakeTemplateResolver)
				r.mu.Lock()
				r.snapshotSavedAt = tc.saved(created)
				r.mu.Unlock()
				forgetBoots(f, vsock)
				var notes []string
				loads := 0
				if _, err := f.driver.StartWithIdentityEnv(sbruntime.WithStartSpec(ctx, specFor(req, created, &notes)), id, id, "tok", loaderOf(nil, &loads)); err != nil {
					t.Fatalf("Start: %v", err)
				}
				got := DiskLayout{RootReadOnly: f.client.drives[rootDriveID].IsReadOnly, RootOverlay: strings.Contains(f.client.bs.BootArgs, rootOverlayBootArg)}
				if got != shape.layout {
					t.Fatalf("layout = %+v, want the row's %+v", got, shape.layout)
				}
			})
		}
	}
}

// A create with a command made a template boot (on its slot's CID) or a
// clone (on the snapshot's): an old stop of one is told from the other by
// its CID only when exactly one of the two matches. Without a command it
// is a clone whatever the CIDs, and without a snapshot never one.
func TestMadeFromSnapshot(t *testing.T) {
	snap := &TemplateResolution{HasSnapshot: true, SnapshotVsockCID: 200}
	command := sbruntime.StartSpec{ContainerCommand: freshCommand}
	for _, tc := range []struct {
		name           string
		tmpl           *TemplateResolution
		spec           sbruntime.StartSpec
		vmCID, slotCID uint32
		want           bool
		refused        string
	}{
		{name: "an image's sandbox", spec: command, vmCID: 3, slotCID: 3},
		{name: "a template with no snapshot", tmpl: &TemplateResolution{SnapshotVsockCID: 3}, spec: command, vmCID: 3, slotCID: 3},
		{name: "no command: a clone", tmpl: snap, vmCID: 200, slotCID: 200, want: true},
		{name: "the snapshot's CID, not the slot's: a clone", tmpl: snap, spec: command, vmCID: 200, slotCID: 3, want: true},
		{name: "the slot's CID, not the snapshot's: a template boot", tmpl: snap, spec: command, vmCID: 3, slotCID: 3},
		{name: "both", tmpl: snap, spec: command, vmCID: 200, slotCID: 200, refused: "both its template's snapshot's and its slot's"},
		{name: "neither", tmpl: snap, spec: command, vmCID: 77, slotCID: 3, refused: "neither its template's snapshot's (200) nor its slot's (3)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := madeFromSnapshot(&sandboxSnapshotManifest{VsockCID: tc.vmCID}, tc.spec, tc.tmpl, tc.slotCID)
			if tc.refused != "" {
				if got || !errors.Is(err, errFreshBootLayoutUnknown) || !strings.Contains(err.Error(), tc.refused) {
					t.Fatalf("= %v, %v; want refused with %q", got, err, tc.refused)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("= %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}

// A KVM start whose snapshot loads reads no template row and needs no
// spec, even when its stop recorded no layout or size: only a fresh boot
// reads them.
func TestLoadableStopReadsNoTemplateRowAndNeedsNoSpec(t *testing.T) {
	ctx := context.Background()
	f, vsock, _, _ := freshFixture(t)
	const id = "sb-load"
	req := freshShapes[2].setup(t, f)
	r := f.driver.templates.(*fakeTemplateResolver)
	if _, err := f.driver.Create(ctx, req, id, "tok", nil); err != nil {
		t.Fatal(err)
	}
	if err := f.driver.Stop(ctx, id); err != nil {
		t.Fatal(err)
	}
	rewriteManifest(t, f.driver, id, func(m *sandboxSnapshotManifest) { m.DiskLayout, m.VcpuCount, m.MemSizeMib = nil, 0, 0 })
	forgetBoots(f, vsock)
	r.mu.Lock()
	calls := r.calls
	r.mu.Unlock()
	loads := 0
	if _, err := f.driver.StartWithIdentityEnv(ctx, id, id, "tok", loaderOf(nil, &loads)); err != nil {
		t.Fatalf("Start with no spec: %v", err)
	}
	r.mu.Lock()
	after := r.calls
	r.mu.Unlock()
	if after != calls || loads != 0 || f.client.snapshotLoad == nil {
		t.Fatalf("loadable start: row reads %d, env loads %d, snapshot loaded %v; want 0, 0, true", after-calls, loads, f.client.snapshotLoad != nil)
	}
}

// A fresh boot that fails at any step ends its VM and removes its TAP and
// run dir, keeps the sandbox's slot, registers nothing, and leaves the
// stopped folder byte for byte as it was (a start never writes it): the
// next start boots from the same disks.
func TestFreshBootFailureAtEachStepLeavesTheFolderUnchanged(t *testing.T) {
	ctx := context.Background()
	shape := freshShapes[4] // a template boot with a command: every step runs
	refuse := func(op string) func(t *testing.T, f *driverFixture, vsock *opVsockDialer, env *error) {
		return func(_ *testing.T, _ *driverFixture, vsock *opVsockDialer, _ *error) {
			vsock.reply = agentReply(op, `{"error":"`+op+` refused (fake)"}`)
		}
	}
	block := func(name string) func(t *testing.T, f *driverFixture, vsock *opVsockDialer, env *error) {
		return func(t *testing.T, f *driverFixture, _ *opVsockDialer, _ *error) {
			// A folder where the copy goes: the copy cannot be written.
			p := filepath.Join(f.runDir, "sb-fail", name)
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(p, "x"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, tc := range []struct {
		name    string
		setup   func(t *testing.T, f *driverFixture, vsock *opVsockDialer, env *error)
		want    string
		started bool // the VM process ran
		tapUp   bool
		noRetry bool // the fault is the folder itself
	}{
		{name: "kept rootfs gone", want: "kept rootfs missing", noRetry: true,
			setup: func(t *testing.T, f *driverFixture, _ *opVsockDialer, _ *error) {
				_, _, _, rootfs, _, _ := f.driver.sandboxSnapshotPaths("sb-fail")
				if err := os.Remove(rootfs); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "kept overlay gone", want: "kept overlay missing", noRetry: true,
			setup: func(t *testing.T, f *driverFixture, _ *opVsockDialer, _ *error) {
				_, _, _, _, overlay, _ := f.driver.sandboxSnapshotPaths("sb-fail")
				if err := os.Remove(overlay); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "slot lookup", want: "tap lookup",
			setup: func(_ *testing.T, f *driverFixture, _ *opVsockDialer, _ *error) {
				f.pool.getErr = errors.New("db locked")
			}},
		{name: "spawn", want: "spawn handle",
			setup: func(_ *testing.T, f *driverFixture, _ *opVsockDialer, _ *error) {
				spawn := f.driver.spawn
				f.driver.spawn = func(cfg Config, id string) (VMMHandle, error) {
					f.driver.spawn = spawn
					return nil, errors.New("no jailer")
				}
			}},
		{name: "stage rootfs", want: "stage kept rootfs", setup: block(rootfsFileName)},
		{name: "stage overlay", want: "stage kept overlay", setup: block(overlayFileName)},
		{name: "tap", want: "tap host ensure",
			setup: func(_ *testing.T, f *driverFixture, _ *opVsockDialer, _ *error) {
				f.tapHost.ensureErr = errors.New("ip: busy")
			}},
		{name: "vmm start", want: "vmm start", started: true, tapUp: true,
			setup: func(_ *testing.T, f *driverFixture, _ *opVsockDialer, _ *error) { f.vmm.startErr = errors.New("exec") }},
		{name: "api socket", want: "wait api socket", started: true, tapUp: true,
			setup: func(_ *testing.T, f *driverFixture, _ *opVsockDialer, _ *error) {
				f.vmm.waitErr = errors.New("timeout")
			}},
		{name: "machine config", want: "PutMachineConfig", started: true, tapUp: true,
			setup: func(_ *testing.T, f *driverFixture, _ *opVsockDialer, _ *error) {
				f.client.machineErr = errors.New("400")
			}},
		{name: "boot source", want: "PutBootSource", started: true, tapUp: true,
			setup: func(_ *testing.T, f *driverFixture, _ *opVsockDialer, _ *error) { f.client.bootErr = errors.New("400") }},
		{name: "drive", want: "PutDrive", started: true, tapUp: true,
			setup: func(_ *testing.T, f *driverFixture, _ *opVsockDialer, _ *error) {
				f.client.driveErr = errors.New("400")
			}},
		{name: "instance start", want: "InstanceStart", started: true, tapUp: true,
			setup: func(_ *testing.T, f *driverFixture, _ *opVsockDialer, _ *error) {
				f.client.actionErr = errors.New("400")
			}},
		{name: "handshake", want: "vsock handshake", started: true, tapUp: true, setup: refuse("ping")},
		{name: "load env", want: "load env", started: true, tapUp: true,
			setup: func(_ *testing.T, _ *driverFixture, _ *opVsockDialer, env *error) {
				*env = errors.New("store unavailable")
			}},
		{name: "env push", want: guestEnvOp, started: true, tapUp: true, setup: refuse(guestEnvOp)},
		{name: "adopt", want: "adopt", started: true, tapUp: true, setup: refuse(guestAdoptOp)},
		{name: "writable root check", want: "root", started: true, tapUp: true, setup: refuse(rootOverlayOp)},
		{name: "container_command", want: "start container command", started: true, tapUp: true, setup: refuse(guestCommandOp)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, vsock, _, fc := freshFixture(t)
			const id = "sb-fail"
			req := stopUnderV115(t, f, fc, shape, id)
			// A stop that did not flush: only a start that works notes it.
			rewriteManifest(t, f.driver, id, func(m *sandboxSnapshotManifest) { m.GuestFlush = guestFlushFailed })
			forgetBoots(f, vsock)
			var envErr error
			tc.setup(t, f, vsock, &envErr)
			before := keptFolder(t, f.driver, id)
			ensures, removes := f.tapHost.ensureCalls, f.tapHost.removeCalls
			var notes []string
			spec := specFor(req, time.Now(), &notes)
			loader := func(context.Context) (map[string]string, error) { return map[string]string{"K": "v"}, envErr }
			_, err := f.driver.StartWithIdentityEnv(sbruntime.WithStartSpec(ctx, spec), id, id, "tok", loader)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "its stopped folder is unchanged") {
				t.Fatalf("Start = %v, want the %q step named", err, tc.want)
			}
			if _, ok := f.driver.vmms[id]; ok {
				t.Fatal("a failed start registered the VM")
			}
			if len(notes) != 0 {
				t.Fatalf("a failed start noted an unflushed fresh boot: %v", notes)
			}
			if f.vmm.started != tc.started || (tc.started && !f.vmm.shutdown) {
				t.Fatalf("VM started %v (want %v), ended %v", f.vmm.started, tc.started, f.vmm.shutdown)
			}
			if tapUp := f.tapHost.ensureCalls > ensures && tc.name != "tap"; tapUp != tc.tapUp || f.tapHost.removeCalls-removes != map[bool]int{true: 1}[tapUp] {
				t.Fatalf("TAP up %v (want %v), removes %d", tapUp, tc.tapUp, f.tapHost.removeCalls-removes)
			}
			if f.pool.release != 0 || f.pool.slots[id] == nil {
				t.Fatal("a failed start gave the stopped sandbox's slot back")
			}
			if err := f.driver.heldIDError(id); err != nil {
				t.Fatalf("a VM that ended is held: %v", err)
			}
			assertKeptFolder(t, f.driver, id, before)
			if tc.noRetry {
				return
			}
			// The fault gone, the next start boots from the same disks.
			_ = os.RemoveAll(filepath.Join(f.runDir, id))
			envErr = nil
			vsock.reply = nil
			f.vmm.startErr, f.vmm.waitErr = nil, nil
			f.client.mu.Lock()
			f.client.machineErr, f.client.bootErr, f.client.driveErr, f.client.actionErr = nil, nil, nil, nil
			f.client.mu.Unlock()
			if _, err := f.driver.StartWithIdentityEnv(sbruntime.WithStartSpec(ctx, spec), id, id, "tok", loader); err != nil {
				t.Fatalf("the retry: %v", err)
			}
			if len(notes) != 1 {
				t.Fatalf("the retry noted %v, want its unflushed stop once", notes)
			}
		})
	}
}

// A fresh boot's VM that will not end is held as a failed create's is
// (vm_hold.go): its address blocked, its TAP and run dir kept, a start
// under its ID refused with a retryable error, the folder untouched. The
// slot stays the stopped sandbox's: once a kill works, only the block and
// the TAP go, and the next start boots it. A Destroy then frees the slot as
// usual. The same on a Nitro start, which shares the function; there the
// held VM keeps the start's share of the node until it is down.
func TestFreshBootHoldsAVMThatWillNotStop(t *testing.T) {
	ctx := context.Background()
	for _, backend := range []string{"kvm", "nitro"} {
		t.Run(backend, func(t *testing.T) {
			f, vsock, _, fc := freshFixture(t)
			rules := newParkRules()
			f.driver.SetNetRules(rules)
			const id = "sb-stuck"
			var spec sbruntime.StartSpec
			if backend == "kvm" {
				var notes []string
				spec = specFor(stopUnderV115(t, f, fc, freshShapes[0], id), time.Now(), &notes)
			} else {
				// A node budget, so the start takes a share for the hold
				// to keep.
				f.driver.budget = budgetFor(2, 0, 0)
				nitroStopped(t, f, id)
			}
			start := func() error {
				_, err := f.driver.StartWithIdentityEnv(sbruntime.WithStartSpec(ctx, spec), id, id, "tok",
					func(context.Context) (map[string]string, error) { return nil, nil })
				return err
			}
			forgetBoots(f, vsock)
			before := keptFolder(t, f.driver, id)
			removes := f.tapHost.removeCalls
			vsock.reply = agentReply(guestAdoptOp, `{"error":"adopt refused (fake)"}`)
			f.vmm.shutdownErr, f.vmm.killErr = errors.New("SIGTERM: no exit (fake)"), errors.New("root helper: no answer (fake)")
			stuck := metricFirecrackerStuckVMs.Value()
			// shares is who holds a Nitro share: the sandbox, or its held VM.
			shares := func() [2]bool {
				if backend != "nitro" {
					return [2]bool{}
				}
				_, own := f.driver.budget.holding(id)
				_, held := f.driver.budget.holding(nitroStuckOwner(id))
				return [2]bool{own, held}
			}

			if err := start(); err == nil || !strings.Contains(err.Error(), "adopt") {
				t.Fatalf("Start = %v, want the adopt failure", err)
			}
			guestIP := f.pool.slots[id].GuestIP
			if got := rules.effective(guestIP); got != "blocked" {
				t.Fatalf("the held VM's address holds %q, want it blocked", got)
			}
			if f.vmm.cleaned || f.tapHost.removeCalls != removes || f.pool.release != 0 {
				t.Fatalf("held VM: run dir removed %v, TAP removes %d, slot releases %d; want all kept", f.vmm.cleaned, f.tapHost.removeCalls-removes, f.pool.release)
			}
			if metricFirecrackerStuckVMs.Value() != stuck+1 {
				t.Fatal("the held VM is not counted")
			}
			if got := shares(); got != [2]bool{false, backend == "nitro"} {
				t.Fatalf("Nitro share (sandbox, held VM) = %v; want the held VM's", got)
			}
			if err := start(); !errors.Is(err, errVMStuck) || !errors.Is(err, capacity.ErrCapacityExceeded) {
				t.Fatalf("a start while held = %v, want errVMStuck (retryable)", err)
			}
			if st, err := f.driver.Inspect(ctx, id); !errors.Is(err, errVMStuck) || sbruntime.InstanceGone(st, err) {
				t.Fatalf("Inspect while held = %+v, %v", st, err)
			}
			assertKeptFolder(t, f.driver, id, before)

			// A kill that still fails keeps everything.
			f.driver.retryHeld(ctx, time.Now().Add(time.Hour))
			if f.driver.heldIDError(id) == nil {
				t.Fatal("the hold ended while the VM may still run")
			}
			// The kill works: the block and the TAP go, the slot stays.
			f.vmm.killErr = nil
			f.driver.retryHeld(ctx, time.Now().Add(2*time.Hour))
			if err := f.driver.heldIDError(id); err != nil {
				t.Fatalf("still held after the VM is down: %v", err)
			}
			if got := rules.effective(guestIP); got != "open" {
				t.Fatalf("the address holds %q once the VM is down, want nothing", got)
			}
			if !f.vmm.cleaned || f.tapHost.removeCalls != removes+1 || f.pool.release != 0 || f.pool.slots[id] == nil {
				t.Fatalf("after the kill: run dir removed %v, TAP removes %d, slot releases %d; want the slot kept", f.vmm.cleaned, f.tapHost.removeCalls-removes, f.pool.release)
			}
			if metricFirecrackerStuckVMs.Value() != stuck {
				t.Fatal("the hold is still counted")
			}
			if got := shares(); got != [2]bool{} {
				t.Fatalf("Nitro share (sandbox, held VM) = %v once the VM is down; want none", got)
			}
			// The next start boots it.
			vsock.reply = nil
			f.vmm.shutdownErr = nil
			if err := start(); err != nil {
				t.Fatalf("the start after the hold: %v", err)
			}
			if got := shares(); got != [2]bool{backend == "nitro", false} {
				t.Fatalf("Nitro share (sandbox, held VM) = %v after the start; want the sandbox's", got)
			}
			if err := f.driver.Destroy(ctx, &models.Sandbox{ID: id}); err != nil {
				t.Fatal(err)
			}
			if f.pool.release != 1 {
				t.Fatalf("Destroy released %d slots, want the sandbox's", f.pool.release)
			}
			if got := shares(); got != [2]bool{} {
				t.Fatalf("Nitro share (sandbox, held VM) = %v after Destroy; want none", got)
			}
		})
	}
}

// A Destroy of a stopped sandbox whose failed start holds a VM ends that
// VM and frees the slot, as for any held VM; while the VM will not end it
// is refused, and the slot stays.
func TestDestroyOfAStoppedSandboxWithAHeldStart(t *testing.T) {
	ctx := context.Background()
	f, vsock, _, fc := freshFixture(t)
	f.driver.SetNetRules(newParkRules())
	const id = "sb-gone"
	var notes []string
	spec := specFor(stopUnderV115(t, f, fc, freshShapes[0], id), time.Now(), &notes)
	forgetBoots(f, vsock)
	vsock.reply = agentReply(guestAdoptOp, `{"error":"adopt refused (fake)"}`)
	f.vmm.shutdownErr, f.vmm.killErr = errors.New("no exit"), errors.New("no answer")
	if _, err := f.driver.StartWithIdentityEnv(sbruntime.WithStartSpec(ctx, spec), id, id, "tok",
		func(context.Context) (map[string]string, error) { return nil, nil }); err == nil {
		t.Fatal("the start should fail")
	}
	if err := f.driver.Destroy(ctx, &models.Sandbox{ID: id}); !errors.Is(err, errVMStuck) || f.pool.release != 0 {
		t.Fatalf("Destroy while the VM may run = %v (releases %d)", err, f.pool.release)
	}
	f.vmm.killErr = nil
	if err := f.driver.Destroy(ctx, &models.Sandbox{ID: id}); err != nil || f.pool.release != 1 {
		t.Fatalf("Destroy once the VM ends = %v (releases %d)", err, f.pool.release)
	}
}

// A start that got no answer from the probe tries the load (A1); the
// binary cannot load it, so that start fails with nothing changed. Once
// the probe answers, the next start, well inside the probe's 30-second
// spacing, sees the formats differ and boots fresh.
func TestStartWithoutAProbeAnswerThenBootsFresh(t *testing.T) {
	ctx := context.Background()
	f, vsock, _, fc := freshFixture(t)
	const id = "sb-noanswer"
	var notes []string
	spec := specFor(stopUnderV115(t, f, fc, freshShapes[0], id), time.Now(), &notes)
	// The binary changed under the latch, and a probe of it is running.
	fc.write(t, "v1.18.0", "v12.0.0", "echo v9.0.0")
	f.driver.probeReady.Store(false)
	f.driver.probe.Store(nil)
	f.driver.probeMu.Lock()
	forgetBoots(f, vsock)
	before := keptFolder(t, f.driver, id)
	f.client.mu.Lock()
	f.client.snapshotLoadErr = errors.New("Invalid data format version (fake)")
	f.client.mu.Unlock()
	boots := freshBootStarts.Value()
	start := func() error {
		_, err := f.driver.StartWithIdentityEnv(sbruntime.WithStartSpec(ctx, spec), id, id, "tok",
			func(context.Context) (map[string]string, error) { return nil, nil })
		return err
	}
	if err := start(); err == nil || f.client.snapshotLoad == nil {
		t.Fatalf("Start with no probe answer = %v (load tried %v); want the load tried and failed", err, f.client.snapshotLoad != nil)
	}
	assertKeptFolder(t, f.driver, id, before)
	f.driver.probeMu.Unlock()
	if p, err := f.driver.firecrackerProbeNow(ctx); err != nil || p.format != "v12.0.0" {
		t.Fatalf("probe = %+v, %v", p, err)
	}
	forgetBoots(f, vsock)
	if err := start(); err != nil {
		t.Fatalf("the next start: %v", err)
	}
	if f.client.snapshotLoad != nil || freshBootStarts.Value() != boots+1 {
		t.Fatalf("the next start loaded %v, fresh boots %d; want a fresh boot", f.client.snapshotLoad != nil, freshBootStarts.Value()-boots)
	}
	assertKeptFolder(t, f.driver, id, before)
}

// D13: a fresh boot of a stop that did not flush the guest's disk boots
// anyway, and tells the service once, with the reason, and counts it; a
// flushed one says nothing. A stop flushed its guest's disk when it froze
// it or, for a guest that cannot freeze, synced it (#1764): the same rule
// as the upgrade pre-step's (TestStopUnflushed), so a stop the pre-step
// leaves alone boots fresh with no warning, no count and no audit record.
func TestUnflushedFreshBootIsNotedOnce(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		flush guestFlush
		sync  guestSync
		want  int
	}{
		{flush: guestFlushDone},
		{flush: guestFlushFailed, want: 1},
		{flush: guestFlushUnsupported, want: 1},
		{flush: guestFlushRootOverlay, want: 1},
		{flush: "", want: 1},
		{flush: guestFlushRootOverlay, sync: guestSyncDone},
		{flush: guestFlushUnsupported, sync: guestSyncDone},
		{flush: guestFlushFailed, sync: guestSyncDone},
		{flush: guestFlushRootOverlay, sync: guestSyncFailed, want: 1},
		{flush: guestFlushUnsupported, sync: guestSyncSkipped, want: 1},
	} {
		t.Run("guest_flush="+string(tc.flush)+",guest_sync="+string(tc.sync), func(t *testing.T) {
			f, vsock, logs, fc := freshFixture(t)
			const id = "sb-flush"
			var notes []string
			spec := specFor(stopUnderV115(t, f, fc, freshShapes[0], id), time.Now(), &notes)
			rewriteManifest(t, f.driver, id, func(m *sandboxSnapshotManifest) { m.GuestFlush, m.GuestSync = tc.flush, tc.sync })
			// The upgrade pre-step reads the same stop the same way.
			if unflushed, _, err := f.driver.StopUnflushed(id); err != nil || unflushed != (tc.want == 1) {
				t.Fatalf("StopUnflushed = %v, %v; want %v", unflushed, err, tc.want == 1)
			}
			forgetBoots(f, vsock)
			unflushed := unflushedFreshBoots.Value()
			if _, err := f.driver.StartWithIdentityEnv(sbruntime.WithStartSpec(ctx, spec), id, id, "tok",
				func(context.Context) (map[string]string, error) { return nil, nil }); err != nil {
				t.Fatalf("Start: %v", err)
			}
			if len(notes) != tc.want || unflushedFreshBoots.Value()-unflushed != int64(tc.want) {
				t.Fatalf("notes %v, counted %d; want %d", notes, unflushedFreshBoots.Value()-unflushed, tc.want)
			}
			warned := strings.Contains(logs.String(), "writes made just before that stop may be lost")
			if warned != (tc.want == 1) {
				t.Fatalf("warning logged = %v, want %v; logs:\n%s", warned, tc.want == 1, logs.String())
			}
			if tc.want == 1 && notes[0] != "snapshot format v9.0.0, binary v12.0.0" {
				t.Fatalf("note %q", notes[0])
			}
		})
	}
	// A spec with no hook boots all the same.
	f, vsock, _, fc := freshFixture(t)
	var notes []string
	spec := specFor(stopUnderV115(t, f, fc, freshShapes[0], "sb-nohook"), time.Now(), &notes)
	spec.UnflushedFreshBoot = nil
	rewriteManifest(t, f.driver, "sb-nohook", func(m *sandboxSnapshotManifest) { m.GuestFlush = guestFlushFailed })
	forgetBoots(f, vsock)
	if _, err := f.driver.StartWithIdentityEnv(sbruntime.WithStartSpec(ctx, spec), "sb-nohook", "sb-nohook", "tok",
		func(context.Context) (map[string]string, error) { return nil, nil }); err != nil {
		t.Fatalf("Start: %v", err)
	}
}

// An old stop whose snapshot the binary refuses to read at all (its
// describe exits with an error on a file whose digest matches) cannot
// load either: it boots fresh, and the reason carries the refusal.
func TestFreshBootWhenTheBinaryCannotReadTheSnapshot(t *testing.T) {
	ctx := context.Background()
	f, vsock, logs, fc := freshFixture(t)
	const id = "sb-unreadable"
	var notes []string
	spec := specFor(stopUnderV115(t, f, fc, freshShapes[0], id), time.Now(), &notes)
	rewriteManifest(t, f.driver, id, asBeforeReleaseA)
	fc.write(t, "v1.18.0", "v12.0.0", `echo 'Error: PrintSnapshotDataFormat(SnapshotVersion(InvalidFormatVersion(9)))' >&2; exit 1`)
	forgetBoots(f, vsock)
	before := keptFolder(t, f.driver, id)
	if _, err := f.driver.StartWithIdentityEnv(sbruntime.WithStartSpec(ctx, spec), id, id, "tok",
		func(context.Context) (map[string]string, error) { return nil, nil }); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if f.client.snapshotLoad != nil || f.client.mc == nil || f.client.mc.MemSizeMib != spec.MemoryMB {
		t.Fatalf("load %v, machine config %+v; want a fresh boot at the record's size", f.client.snapshotLoad != nil, f.client.mc)
	}
	if !strings.Contains(logs.String(), `reason="snapshot format unknown (the binary could not read the state file (exit 1: Error: PrintSnapshotDataFormat(SnapshotVersion(InvalidFormatVersion(9))))), binary v12.0.0"`) {
		t.Fatalf("the fresh boot's log does not carry the refusal:\n%s", logs.String())
	}
	assertKeptFolder(t, f.driver, id, before)
}

// A failed start's held VM that is down gives back its hold block and TAP
// only once the block is lifted: a block that cannot be lifted keeps the
// hold (the address stays shut, the next retry tries again); a TAP that
// cannot be removed is only logged, as the next start makes it again. On a
// node with no egress rules there is no block to lift.
func TestClearHeldStartKeepsTheHoldUntilTheBlockIsLifted(t *testing.T) {
	ctx := context.Background()
	for _, withRules := range []bool{true, false} {
		t.Run(fmt.Sprintf("egress rules %v", withRules), func(t *testing.T) {
			f, vsock, logs, fc := freshFixture(t)
			rules := newParkRules()
			if withRules {
				f.driver.SetNetRules(rules)
			}
			const id = "sb-lift"
			var notes []string
			spec := specFor(stopUnderV115(t, f, fc, freshShapes[0], id), time.Now(), &notes)
			forgetBoots(f, vsock)
			vsock.reply = agentReply(guestAdoptOp, `{"error":"adopt refused (fake)"}`)
			f.vmm.shutdownErr, f.vmm.killErr = errors.New("no exit"), errors.New("no answer")
			start := func() error {
				_, err := f.driver.StartWithIdentityEnv(sbruntime.WithStartSpec(ctx, spec), id, id, "tok",
					func(context.Context) (map[string]string, error) { return nil, nil })
				return err
			}
			if err := start(); err == nil {
				t.Fatal("the start should fail")
			}
			guestIP := f.pool.slots[id].GuestIP
			f.vmm.killErr = nil
			if withRules {
				rules.mu.Lock()
				rules.forgetErr = errors.New("iptables: resource busy (fake)")
				rules.mu.Unlock()
				f.driver.retryHeld(ctx, time.Now().Add(time.Hour))
				if f.driver.heldIDError(id) == nil || rules.effective(guestIP) != "blocked" {
					t.Fatalf("a block that was not lifted ended the hold (address %q)", rules.effective(guestIP))
				}
				rules.mu.Lock()
				rules.forgetErr = nil
				rules.mu.Unlock()
			}
			f.tapHost.removeErr = errors.New("ip: busy (fake)")
			f.driver.retryHeld(ctx, time.Now().Add(2*time.Hour))
			if err := f.driver.heldIDError(id); err != nil {
				t.Fatalf("still held once the block is lifted: %v", err)
			}
			if withRules && rules.effective(guestIP) != "open" {
				t.Fatalf("the address holds %q", rules.effective(guestIP))
			}
			if !strings.Contains(logs.String(), "TAP device not removed; the next start makes it again") || f.pool.release != 0 {
				t.Fatalf("TAP failure not logged, or the slot given back (%d):\n%s", f.pool.release, logs.String())
			}
			vsock.reply = nil
			f.vmm.shutdownErr = nil
			if err := start(); err != nil {
				t.Fatalf("the start after the hold: %v", err)
			}
		})
	}
}

// A failed fresh boot's unwind that cannot remove the TAP or the run dir
// logs it and goes on; the start's own error is what the caller gets.
func TestFreshBootUnwindLogsWhatItCannotRemove(t *testing.T) {
	ctx := context.Background()
	f, vsock, logs, fc := freshFixture(t)
	const id = "sb-unwind"
	var notes []string
	spec := specFor(stopUnderV115(t, f, fc, freshShapes[0], id), time.Now(), &notes)
	forgetBoots(f, vsock)
	f.vmm.waitErr = errors.New("timeout (fake)")
	f.tapHost.removeErr = errors.New("ip: busy (fake)")
	f.vmm.cleanupErr = errors.New("run dir busy (fake)")
	_, err := f.driver.StartWithIdentityEnv(sbruntime.WithStartSpec(ctx, spec), id, id, "tok",
		func(context.Context) (map[string]string, error) { return nil, nil })
	if err == nil || !strings.Contains(err.Error(), "wait api socket") {
		t.Fatalf("Start = %v, want the socket wait's error", err)
	}
	for _, line := range []string{"firecracker start: tap remove after error failed", "firecracker start: vmm cleanup after error failed"} {
		if !strings.Contains(logs.String(), line) {
			t.Fatalf("no %q log:\n%s", line, logs.String())
		}
	}
	if f.driver.heldIDError(id) != nil || f.pool.release != 0 {
		t.Fatal("a VM that stopped is held, or the slot was given back")
	}
}

// noTemplateRow is the daemon's adapter on a node without the template's
// row, as on a move's target: Resolve fails with the store's not-found
// (whose text names a sandbox), and ResolveRecord, the read a fresh boot
// and the fresh-boot back-fill use, answers no row and no error.
type noTemplateRow struct{}

func (noTemplateRow) Resolve(context.Context, string) (*TemplateResolution, error) {
	return nil, store.ErrNotFound
}

func (noTemplateRow) ResolveRecord(context.Context, string) (*TemplateResolution, error) {
	return nil, nil
}

// A node without the template's row refuses an old stop's fresh boot as a
// template that is gone (the record read finds no row), not as a row that
// could not be read.
func TestFreshBootRefusesWhenTheResolverFindsNoRow(t *testing.T) {
	ctx := context.Background()
	f, vsock, _, fc := freshFixture(t)
	const id = "sb-norow"
	var notes []string
	spec := specFor(stopUnderV115(t, f, fc, freshShapes[2], id), time.Now(), &notes)
	rewriteManifest(t, f.driver, id, asBeforeReleaseA)
	f.driver.templates = noTemplateRow{}
	forgetBoots(f, vsock)
	before := keptFolder(t, f.driver, id)
	_, err := f.driver.StartWithIdentityEnv(sbruntime.WithStartSpec(ctx, spec), id, id, "tok",
		func(context.Context) (map[string]string, error) { return nil, nil })
	if !errors.Is(err, errFreshBootLayoutUnknown) || !strings.Contains(err.Error(), `its template "tpl" is gone`) {
		t.Fatalf("Start = %v, want the template gone", err)
	}
	assertKeptFolder(t, f.driver, id, before)
}
