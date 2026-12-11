package firecracker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// recordingFormatNotifier records the templates a create asked to save again.
type recordingFormatNotifier struct {
	mu  sync.Mutex
	ids []string
}

func (n *recordingFormatNotifier) ResaveTemplateForFormat(id string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.ids = append(n.ids, id)
}

func (n *recordingFormatNotifier) got() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.ids)
}

// formatTemplate is a create fixture whose binary (fc) writes binary and
// whose template's snapshot records format, with a warm pool holding a VM of
// it. probe false leaves the latch empty, as before a probe has worked.
func formatTemplate(t *testing.T, kind templateKind, binary, format string, probe bool) (*driverFixture, string, *fakeWarmPool, *recordingFormatNotifier) {
	t.Helper()
	f, _, _, _ := envFixture(t)
	image := kind.stage(t, f)
	res := f.driver.templates.(*fakeTemplateResolver)
	res.snapshotFormat = firecracker.SnapshotFormat(format)
	res.vcpu, res.memoryMB = 2, 384
	fc := newFakeFirecracker(t, "v1.15.1", binary, "")
	f.driver.cfg.FirecrackerBinary = fc.bin
	if probe {
		f.driver.ProbeFirecracker(context.Background())
	}
	// No background probe: the latch is what this test sets.
	f.driver.probeTriedAt.Store(time.Now().UnixNano())
	pool, _ := stageWarmFixture(t, f)
	notifier := &recordingFormatNotifier{}
	f.driver.SetTemplateFormatNotifier(notifier)
	return f, image, pool, notifier
}

// A create from a template whose snapshot this node's binary cannot load
// boots the template's disks (the snapshot load's layout: the template's
// rootfs, shared, and the same overlay disk; never a rootfs copy), with the
// size the template's snapshot VM had, not the request's. It skips the warm
// pool, counts the boot, and asks for one re-save. Every other create
// loads the snapshot as before: a format the binary loads, an unknown one,
// or an empty latch.
func TestCreateBootsATemplateItsBinaryCannotLoad(t *testing.T) {
	req := models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 128, TemplateID: "tpl"}
	for _, kind := range templateKinds {
		t.Run(kind.name, func(t *testing.T) {
			// The disks a load gives: from a matching snapshot, with no
			// warm pool, so the create loads it itself.
			loaded, loadedImage, _, _ := formatTemplate(t, kind, "v9.0.0", "v9.0.0", true)
			loaded.driver.SetWarmPool(nil)
			if _, err := loaded.driver.Create(context.Background(), req, "sb-load", "tok", nil); err != nil {
				t.Fatalf("Create from a matching snapshot: %v", err)
			}
			if loaded.client.snapshotLoad == nil {
				t.Fatal("the create from a matching snapshot did not load it")
			}
			want := vmDisksOf(t, loaded, loadedImage)

			f, image, pool, notifier := formatTemplate(t, kind, "v9.0.0", "v1.0.0", true)
			boots, skips := templateFormatBoots.Value(), warmSkipCount("snapshot_format")
			if _, err := f.driver.Create(context.Background(), req, "sb-fmt", "tok", nil); err != nil {
				t.Fatalf("Create from a snapshot the binary cannot load: %v", err)
			}
			if f.client.snapshotLoad != nil || !slices.Contains(f.client.actions, firecracker.ActionInstanceStart) {
				t.Fatalf("not a boot: load=%+v actions=%v", f.client.snapshotLoad, f.client.actions)
			}
			if got := vmDisksOf(t, f, image); got != want || !got.rootIsTemplates {
				t.Fatalf("disks = %+v, want the snapshot load's %+v (the template's rootfs, shared, not a copy)", got, want)
			}
			if mc := f.client.mc; mc == nil || mc.VcpuCount != 2 || mc.MemSizeMib != 384 {
				t.Fatalf("machine config = %+v, want the template's 2 vCPU and 384 MiB, not the request's", mc)
			}
			slot, err := f.pool.Get(context.Background(), "sb-fmt")
			if err != nil || slot == nil {
				t.Fatalf("slot: %v %v", slot, err)
			}
			wantLine := coldBootArgs(slot, true)
			if image != "" {
				wantLine += " " + rootOverlayBootArg
			}
			if got := f.client.bs.BootArgs; got != wantLine {
				t.Fatalf("boot line = %q, want the template snapshot VM's %q", got, wantLine)
			}
			pool.mu.Lock()
			acquired := len(pool.acquireCalls)
			pool.mu.Unlock()
			if acquired != 0 || warmSkipCount("snapshot_format") != skips+1 {
				t.Fatalf("warm pool asked %d times, snapshot_format skips +%d; want 0 and +1",
					acquired, warmSkipCount("snapshot_format")-skips)
			}
			if templateFormatBoots.Value() != boots+1 || !slices.Equal(notifier.got(), []string{"tpl"}) {
				t.Fatalf("format boots +%d, re-saves asked %v; want +1 and [tpl]", templateFormatBoots.Value()-boots, notifier.got())
			}
		})
	}

	for _, tc := range []struct {
		name, binary, format string
		probe                bool
	}{
		{"same format", "v9.0.0", "v9.0.0", true},
		{"an older minor the binary loads", "v9.1.0", "v9.0.0", true},
		{"format not recorded", "v9.0.0", "", true},
		{"no probe has worked", "v9.0.0", "v1.0.0", false},
	} {
		t.Run("loads: "+tc.name, func(t *testing.T) {
			f, _, pool, notifier := formatTemplate(t, templateKinds[1], tc.binary, tc.format, tc.probe)
			boots := templateFormatBoots.Value()
			if _, err := f.driver.Create(context.Background(), req, "sb-load", "tok", nil); err != nil {
				t.Fatalf("Create: %v", err)
			}
			pool.mu.Lock()
			acquired := len(pool.acquireCalls)
			pool.mu.Unlock()
			if acquired != 1 || templateFormatBoots.Value() != boots || len(notifier.got()) != 0 {
				t.Fatalf("warm pool asked %d times (want 1), format boots +%d, re-saves %v; want the warm claim as before",
					acquired, templateFormatBoots.Value()-boots, notifier.got())
			}
		})
	}
}

// A create that boots for the format with no notifier wired still boots.
func TestTemplateFormatBootWithoutNotifier(t *testing.T) {
	f, _, _, _ := formatTemplate(t, templateKinds[1], "v9.0.0", "v1.0.0", true)
	f.driver.SetTemplateFormatNotifier(nil)
	f.driver.SetWarmPool(nil)
	if _, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
		Image: "alpine:3.20", CPU: 1, MemoryMB: 128, TemplateID: "tpl"}, "sb-fmt", "tok", nil); err != nil {
		t.Fatal(err)
	}
	if f.client.snapshotLoad != nil {
		t.Fatal("the create loaded a snapshot its binary cannot load")
	}
}

func TestTemplateCannotLoad(t *testing.T) {
	fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", "")
	probed := probedDriver(t, fc)
	unprobed := New(Config{FirecrackerBinary: fc.bin, RunDir: t.TempDir()}, nil)
	for _, tc := range []struct {
		name string
		d    *Driver
		snap *TemplateResolution
		want bool
	}{
		{"no template", probed, nil, false},
		{"no snapshot", probed, &TemplateResolution{SnapshotFormat: "v1.0.0"}, false},
		{"not recorded", probed, &TemplateResolution{HasSnapshot: true}, false},
		{"same", probed, &TemplateResolution{HasSnapshot: true, SnapshotFormat: "v9.0.0"}, false},
		{"older major", probed, &TemplateResolution{HasSnapshot: true, SnapshotFormat: "v8.0.0"}, true},
		{"newer minor", probed, &TemplateResolution{HasSnapshot: true, SnapshotFormat: "v9.1.0"}, true},
		{"unreadable", probed, &TemplateResolution{HasSnapshot: true, SnapshotFormat: firecracker.SnapshotFormatUnreadable}, true},
		{"empty latch", unprobed, &TemplateResolution{HasSnapshot: true, SnapshotFormat: "v8.0.0"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.d.templateCannotLoad(tc.snap); got != tc.want {
				t.Fatalf("templateCannotLoad = %v, want %v", got, tc.want)
			}
		})
	}
	if got := probed.BinarySnapshotFormat(); got != "v9.0.0" {
		t.Fatalf("BinarySnapshotFormat = %q, want the latch's v9.0.0", got)
	}
	if got := unprobed.BinarySnapshotFormat(); got != "" {
		t.Fatalf("BinarySnapshotFormat before a probe = %q, want unknown", got)
	}
}

// A template snapshot's format is the format of the binary its VM ran: the
// latch is read before the VMM starts and checked against the binary's file
// once the API socket is up, as Create does. A binary replaced as the VMM
// starts, or replaced and probed again while it starts, records unknown.
// Recorded before the start, the first would record the old file's format;
// with the latch read after the socket, the second would record the new
// file's for a VM that runs the old one.
func TestSnapshotTemplateRecordsTheFormatAfterWaitSocket(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		swap func(t *testing.T, fc *fakeFirecracker, d *Driver, v *fakeVMM)
		want firecracker.SnapshotFormat
	}{
		{"binary unchanged", func(*testing.T, *fakeFirecracker, *Driver, *fakeVMM) {}, "v9.0.0"},
		{"replaced as the process starts", func(t *testing.T, fc *fakeFirecracker, _ *Driver, v *fakeVMM) {
			v.onStart = func() { fc.write(t, "v1.18.0", "v12.0.0", "") }
		}, firecracker.SnapshotFormatUnknown},
		{"replaced and probed again while it starts", func(t *testing.T, fc *fakeFirecracker, d *Driver, v *fakeVMM) {
			v.onWait = func() {
				fc.write(t, "v1.18.0", "v12.0.0", "")
				if _, err := d.firecrackerProbeNow(ctx); err != nil {
					t.Error(err)
				}
			}
		}, firecracker.SnapshotFormatUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDriverFixture(t)
			fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", "")
			f.driver.cfg.FirecrackerBinary = fc.bin
			f.driver.ProbeFirecracker(ctx)
			f.driver.probeTriedAt.Store(time.Now().UnixNano())
			tc.swap(t, fc, f.driver, f.vmm)
			dir := t.TempDir()
			rootfs := filepath.Join(dir, "rootfs.ext4")
			if err := os.WriteFile(rootfs, []byte("ROOTFS"), 0o644); err != nil {
				t.Fatal(err)
			}
			res, err := f.driver.SnapshotTemplate(ctx, TemplateSnapshotRequest{TemplateID: "tpl-fmt", RootfsPath: rootfs,
				OutMemoryPath: filepath.Join(dir, "snapshot.memory"), OutStatePath: filepath.Join(dir, "snapshot.state"),
				GuestCID: 200, MemoryMB: 512, VCPU: 1})
			if err != nil {
				t.Fatalf("SnapshotTemplate: %v", err)
			}
			if res.SnapshotFormat != tc.want {
				t.Fatalf("template snapshot format = %q, want %q", res.SnapshotFormat, tc.want)
			}
		})
	}
}

// DescribeTemplateSnapshot describes only the bytes the template's checksum
// names (two parts, or three for a writable root), maps a refusal to
// "unreadable", and answers nothing otherwise.
func TestDescribeTemplateSnapshot(t *testing.T) {
	const stateBytes = "v9.0.0\n"
	stateDigest := sha256Hex([]byte(stateBytes))
	two := "sha256:" + sha256Hex([]byte("mem")) + "|sha256:" + stateDigest
	for _, tc := range []struct {
		name, describe, checksum string
		mode                     os.FileMode
		want                     string
		wantErr                  error
		retry, runs              bool
	}{
		{name: "prints a format", describe: `read -r line < "$2"; echo "$line"`, checksum: two, want: "v9.0.0", runs: true},
		{name: "writable root checksum", describe: `read -r line < "$2"; echo "$line"`,
			checksum: firecracker.JoinRootOverlayChecksum(two, "abc"), want: "v9.0.0", runs: true},
		{name: "refuses the file", describe: `echo 'Error: PrintSnapshotDataFormat(SnapshotVersion(Crc64))' >&2; exit 1`,
			checksum: two, want: string(firecracker.SnapshotFormatUnreadable), runs: true},
		{name: "not the template's bytes", describe: `echo v9.0.0`,
			checksum: "sha256:" + sha256Hex([]byte("mem")) + "|sha256:" + sha256Hex([]byte("other")), wantErr: models.ErrSnapshotCorrupt},
		{name: "no checksum", describe: `echo v9.0.0`, wantErr: errNoStateDigest},
		{name: "cannot run", mode: 0o644, checksum: two, retry: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", tc.describe)
			if tc.mode != 0 {
				if err := os.Chmod(fc.bin, tc.mode); err != nil {
					t.Fatal(err)
				}
			}
			d := New(Config{FirecrackerBinary: fc.bin, RunDir: t.TempDir()}, nil)
			state := filepath.Join(t.TempDir(), "snapshot.state")
			if err := os.WriteFile(state, []byte(stateBytes), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := d.DescribeTemplateSnapshot(context.Background(), state, tc.checksum)
			switch {
			case tc.wantErr != nil:
				if !errors.Is(err, tc.wantErr) || got != "" {
					t.Fatalf("describe = %q, %v; want %v", got, err, tc.wantErr)
				}
			case tc.retry:
				if !errors.Is(err, errSnapshotFormatUnchecked) || got != "" {
					t.Fatalf("describe = %q, %v; want no answer", got, err)
				}
			default:
				if err != nil || got != tc.want {
					t.Fatalf("describe = %q, %v; want %q", got, err, tc.want)
				}
			}
			ran := slices.ContainsFunc(fc.runs(t), func(r string) bool { return strings.HasPrefix(r, "--describe") })
			if ran != tc.runs && tc.mode == 0 {
				t.Fatalf("the binary described the file: %v, want %v (runs %v)", ran, tc.runs, fc.runs(t))
			}
		})
	}
}
