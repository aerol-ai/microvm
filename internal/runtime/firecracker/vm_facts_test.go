package firecracker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// formatSlot is a warm slot's handle that says which format its VM writes,
// as warmHandle does.
type formatSlot struct {
	*fakeSpawnedHandle
	format firecracker.SnapshotFormat
}

func (s formatSlot) snapshotFormat() firecracker.SnapshotFormat { return s.format }

// stopShapeReported is the shape every case's VMM reports at the stop: not
// the request's, so the manifest's can only come from GET /machine-config.
var stopShapeReported = firecracker.MachineConfig{VcpuCount: 3, MemSizeMib: 384}

// Every create shape records the format its binary writes and how its
// disks were attached, in the driver and in the VM's record, and its stop
// saves them in the manifest with the shape the VMM reports.
func TestStopRecordsTheVMsFacts(t *testing.T) {
	ctx := context.Background()
	req := models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 128, DiskGB: 1}
	for _, tc := range []struct {
		name   string
		setup  func(t *testing.T, f *driverFixture) models.CreateSandboxRequest
		format firecracker.SnapshotFormat
		layout DiskLayout
		load   bool // a LoadSnapshot on the create path
		noStop bool // a warm VM: its slot folder is the pool's
	}{
		{name: "image cold boot", format: "v9.0.0", layout: DiskLayout{},
			setup: func(*testing.T, *driverFixture) models.CreateSandboxRequest { return req }},
		{name: "template without a snapshot", format: "v9.0.0", layout: DiskLayout{},
			setup: func(t *testing.T, f *driverFixture) models.CreateSandboxRequest {
				f.driver.SetTemplateResolver(&fakeTemplateResolver{rootfsPath: writeTemplateRootfs(t, t.TempDir())})
				r := req
				r.TemplateID = "tpl"
				return r
			}},
		{name: "snapshot clone, writable root", format: "v9.0.0", load: true, layout: DiskLayout{RootReadOnly: true, RootOverlay: true},
			setup: templateCreate(templateKinds[0], nil)},
		{name: "snapshot clone, read-only root", format: "v9.0.0", load: true, layout: DiskLayout{RootReadOnly: true},
			setup: templateCreate(templateKinds[1], nil)},
		{name: "snapshot clone, no overlay drive", format: "v9.0.0", load: true, layout: DiskLayout{},
			setup: templateCreate(templateKinds[2], nil)},
		{name: "template boot, writable root", format: "v9.0.0", layout: DiskLayout{RootReadOnly: true, RootOverlay: true},
			setup: templateCreate(templateKinds[0], []string{"sleep", "infinity"})},
		{name: "template boot, no overlay drive", format: "v9.0.0", layout: DiskLayout{RootReadOnly: true},
			setup: templateCreate(templateKinds[2], []string{"sleep", "infinity"})},
		{name: "warm claim", format: "v9.1.0", layout: DiskLayout{RootReadOnly: true}, noStop: true,
			setup: func(t *testing.T, f *driverFixture) models.CreateSandboxRequest {
				pool, handle := stageWarmFixture(t, f)
				handle.pid = 4343
				// The slot's VM was spawned under another binary: the
				// claim records the slot's format, not the latch's.
				pool.handle = formatSlot{fakeSpawnedHandle: handle, format: "v9.1.0"}
				stageWarmTemplate(t, f, true)
				r := req
				r.TemplateID, r.OverlaySizeGB = "tpl-warm", 1
				return r
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubVMMHost(t) // so register writes the VM's record
			f, _, _, _ := envFixture(t)
			f.vmm.pid = 4242
			fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", "")
			f.driver.cfg.FirecrackerBinary = fc.bin
			f.driver.ProbeFirecracker(ctx)
			r := tc.setup(t, f)
			if _, err := f.driver.Create(ctx, r, "sb-facts", "tok", nil); err != nil {
				t.Fatalf("Create: %v", err)
			}
			if loaded := f.client.snapshotLoad != nil; loaded != tc.load {
				t.Fatalf("loaded a snapshot = %v, want %v", loaded, tc.load)
			}
			want := vmFacts{NestedVirt: f.driver.vmFactsOf("sb-facts").NestedVirt, SnapshotFormat: tc.format, DiskLayout: &tc.layout}
			assertFacts(t, f.driver.vmFactsOf("sb-facts"), want)
			rec, ok := readRecord(t, f.driver, "sb-facts")
			if !ok {
				t.Fatal("no VM record")
			}
			assertFacts(t, rec.facts(), want)
			if tc.noStop {
				return
			}

			f.client.mu.Lock()
			reported := stopShapeReported
			f.client.mc = &reported
			f.client.mu.Unlock()
			if err := f.driver.Stop(ctx, "sb-facts"); err != nil {
				t.Fatalf("Stop: %v", err)
			}
			m, err := f.driver.readSandboxSnapshotManifest("sb-facts")
			if err != nil {
				t.Fatal(err)
			}
			if m.VcpuCount != 3 || m.MemSizeMib != 384 {
				t.Fatalf("manifest shape = %d vCPUs, %d MiB; want what the VMM reported", m.VcpuCount, m.MemSizeMib)
			}
			assertFacts(t, vmFacts{NestedVirt: m.NestedVirt, SnapshotFormat: m.SnapshotFormat, DiskLayout: m.DiskLayout}, want)
			if runs := fc.runs(t); len(runs) != 2 {
				t.Fatalf("create and stop ran the binary: %v", runs)
			}
		})
	}
}

// templateCreate stages a template kind and asks for a sandbox of it, with
// command (a template boot) or without (a snapshot clone).
func templateCreate(kind templateKind, command []string) func(*testing.T, *driverFixture) models.CreateSandboxRequest {
	return func(t *testing.T, f *driverFixture) models.CreateSandboxRequest {
		kind.stage(t, f)
		return models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 128, TemplateID: "tpl", ContainerCommand: command}
	}
}

func assertFacts(t *testing.T, got, want vmFacts) {
	t.Helper()
	if got.NestedVirt != want.NestedVirt || got.SnapshotFormat != want.SnapshotFormat ||
		(got.DiskLayout == nil) != (want.DiskLayout == nil) || (got.DiskLayout != nil && *got.DiskLayout != *want.DiskLayout) {
		t.Fatalf("facts = %+v (layout %+v), want %+v (layout %+v)", got, got.DiskLayout, want, want.DiskLayout)
	}
}

// A stop that cannot read the VM's shape still stops, and records none. A
// VM made while no probe had worked records no format; its manifest says
// nothing about one.
func TestStopWithoutShapeOrFormat(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		mc   *firecracker.MachineConfig
		err  error
	}{
		{"the read fails", nil, errors.New("api socket gone")},
		{"no shape", nil, nil},
		{"an empty shape", &firecracker.MachineConfig{}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDriverFixture(t)
			if _, err := f.driver.Create(ctx, models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 128, DiskGB: 1},
				"sb-none", "tok", nil); err != nil {
				t.Fatal(err)
			}
			f.client.mu.Lock()
			f.client.mc, f.client.getMachineErr = tc.mc, tc.err
			f.client.mu.Unlock()
			if err := f.driver.Stop(ctx, "sb-none"); err != nil {
				t.Fatalf("Stop: %v", err)
			}
			_, _, _, _, _, path := f.driver.sandboxSnapshotPaths("sb-none")
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{`"vcpu_count"`, `"mem_size_mib"`, `"snapshot_format"`} {
				if bytes.Contains(raw, []byte(key)) {
					t.Fatalf("manifest has %s: %s", key, raw)
				}
			}
			if !bytes.Contains(raw, []byte(`"root_read_only": false`)) {
				t.Fatalf("manifest lost the disk layout: %s", raw)
			}
		})
	}
}

// stoppedSandbox is a sandbox created and stopped under fc's v1.15.1
// (format v9.0.0), and a count of the spawns that follow.
func stoppedSandbox(t *testing.T, fc *fakeFirecracker) (*driverFixture, *int) {
	t.Helper()
	ctx := context.Background()
	f := newDriverFixture(t)
	f.driver.cfg.FirecrackerBinary = fc.bin
	f.driver.ProbeFirecracker(ctx)
	if _, err := f.driver.Create(ctx, models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 128, DiskGB: 1},
		"sb-fmt", "tok", nil); err != nil {
		t.Fatal(err)
	}
	if err := f.driver.Stop(ctx, "sb-fmt"); err != nil {
		t.Fatal(err)
	}
	spawns := 0
	spawn := f.driver.spawn
	f.driver.spawn = func(cfg Config, id string) (VMMHandle, error) {
		spawns++
		return spawn(cfg, id)
	}
	f.client.mu.Lock()
	f.client.snapshotLoad = nil
	f.client.mu.Unlock()
	return f, &spawns
}

// folderBytes is every file of the sandbox's stopped folder.
func folderBytes(t *testing.T, d *Driver, id string) map[string]string {
	t.Helper()
	dir := d.sandboxSnapshotDir(id)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		files[e.Name()] = string(raw)
	}
	return files
}

// Start compares the stop's format with the binary's before it spawns
// anything. A manifest from before the record is described once. A
// snapshot the binary cannot load is refused with nothing changed; a
// describe with no answer is a retryable error, also with nothing changed.
func TestStartChecksTheSnapshotFormat(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		// binary is the binary at start: version, format, describe body.
		binary   [3]string
		manifest firecracker.SnapshotFormat // "" keeps the stop's (v9.0.0)
		legacy   bool                       // the manifest has no format
		failing  bool                       // the binary answers nothing
		wantErr  error
		reason   string // in the refusal
		recorded firecracker.SnapshotFormat
	}{
		{name: "same format", binary: [3]string{"v1.15.1", "v9.0.0"}, recorded: "v9.0.0"},
		{name: "binary of a newer minor format", binary: [3]string{"v1.15.2", "v9.1.0"}, recorded: "v9.1.0"},
		{name: "snapshot of a newer minor format", binary: [3]string{"v1.15.1", "v9.0.0"}, manifest: "v9.1.0",
			wantErr: errSnapshotFormatMismatch, reason: "snapshot format v9.1.0, binary v9.0.0"},
		{name: "binary of another major format", binary: [3]string{"v1.18.0", "v12.0.0"},
			wantErr: errSnapshotFormatMismatch, reason: "snapshot format v9.0.0, binary v12.0.0"},
		{name: "no record, described loadable", binary: [3]string{"v1.15.1", "v9.0.0", "echo v9.0.0"}, legacy: true, recorded: "v9.0.0"},
		{name: "no record, described another format", binary: [3]string{"v1.18.0", "v12.0.0", "echo v13.0.0"}, legacy: true,
			wantErr: errSnapshotFormatMismatch, reason: "snapshot format v13.0.0, binary v12.0.0"},
		{name: "no record, the binary cannot read it", binary: [3]string{"v1.18.0", "v12.0.0", "echo 'Invalid data format version' >&2; exit 1"}, legacy: true,
			wantErr: errSnapshotFormatMismatch, reason: "the binary could not read the state file (exit 1: Invalid data format version)"},
		{name: "no record, the describe prints nothing", binary: [3]string{"v1.15.1", "v9.0.0", "exit 0"}, legacy: true,
			wantErr: errSnapshotFormatUnchecked},
		{name: "the binary answers nothing", binary: [3]string{"v1.15.1", "v9.0.0"}, failing: true, recorded: firecracker.SnapshotFormatUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", "")
			f, spawns := stoppedSandbox(t, fc)
			if tc.manifest != "" || tc.legacy {
				rewriteManifest(t, f.driver, "sb-fmt", func(m *sandboxSnapshotManifest) { m.SnapshotFormat = tc.manifest })
			}
			if tc.binary != [3]string{"v1.15.1", "v9.0.0"} {
				fc.write(t, tc.binary[0], tc.binary[1], tc.binary[2])
			}
			if tc.failing {
				fc.setFailing(t, true)
				// Changed, so the latch does not answer for it.
				fc.write(t, "v1.15.1", "v9.0.0", "x")
			}
			before, runs := folderBytes(t, f.driver, "sb-fmt"), len(fc.runs(t))
			_, err := f.driver.StartWithIdentity(ctx, "sb-fmt", "sb-fmt", "tok")
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) || !strings.Contains(err.Error(), tc.reason) || !strings.Contains(err.Error(), "nothing was changed") {
					t.Fatalf("Start = %v, want %v naming %q", err, tc.wantErr, tc.reason)
				}
				if retry := errors.Is(err, capacity.ErrCapacityExceeded); retry != (tc.wantErr == errSnapshotFormatUnchecked) {
					t.Fatalf("Start = %v: retryable %v", err, retry)
				}
				if *spawns != 0 || f.client.snapshotLoad != nil {
					t.Fatalf("a refused start spawned %d VMs, loaded %v", *spawns, f.client.snapshotLoad != nil)
				}
				if after := folderBytes(t, f.driver, "sb-fmt"); !equalFiles(before, after) {
					t.Fatal("a refused start changed the stopped folder")
				}
				return
			}
			if err != nil {
				t.Fatalf("Start: %v", err)
			}
			if tc.failing {
				// Start's own probe, then the spawn's background one.
				waitBackgroundProbe(t, f.driver, fc, runs+2)
			}
			if f.client.snapshotLoad == nil {
				t.Fatal("the start did not restore the snapshot")
			}
			if got := f.driver.vmFactsOf("sb-fmt"); got.SnapshotFormat != tc.recorded || got.DiskLayout == nil || *got.DiskLayout != (DiskLayout{}) {
				t.Fatalf("restored VM facts = %+v (layout %+v), want format %q and the manifest's layout", got, got.DiskLayout, tc.recorded)
			}
			// Its next stop records the format, so the describe is asked once.
			if err := f.driver.Stop(ctx, "sb-fmt"); err != nil {
				t.Fatal(err)
			}
			if m, err := f.driver.readSandboxSnapshotManifest("sb-fmt"); err != nil || m.SnapshotFormat != tc.recorded {
				t.Fatalf("the next stop recorded %+v, %v; want %q", m, err, tc.recorded)
			}
		})
	}
}

func equalFiles(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// The three loads ask for dirty-page tracking with the field Firecracker
// v1.13 named for it, and never the deprecated one.
func TestLoadsSendTrackDirtyPages(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		load func(t *testing.T) *driverFixture
	}{
		{"snapshot clone", func(t *testing.T) *driverFixture {
			f := newDriverFixture(t)
			if _, err := f.driver.Create(ctx, templateCreate(templateKinds[1], nil)(t, f), "sb-load", "tok", nil); err != nil {
				t.Fatal(err)
			}
			return f
		}},
		{"warm spawn", func(t *testing.T) *driverFixture {
			f := newDriverFixture(t)
			dir := t.TempDir()
			for _, name := range []string{"snapshot.memory", "snapshot.state"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := f.driver.WarmSpawn(ctx, WarmSpawnRequest{SlotID: "vmms-1", TemplateID: "tpl", RootfsPath: writeTemplateRootfs(t, dir),
				SnapshotMemoryPath: filepath.Join(dir, "snapshot.memory"), SnapshotStatePath: filepath.Join(dir, "snapshot.state"), VsockCID: 200}); err != nil {
				t.Fatal(err)
			}
			return f
		}},
		{"start", func(t *testing.T) *driverFixture {
			f, _ := stoppedSandbox(t, newFakeFirecracker(t, "v1.15.1", "v9.0.0", ""))
			if _, err := f.driver.StartWithIdentity(ctx, "sb-fmt", "sb-fmt", "tok"); err != nil {
				t.Fatal(err)
			}
			return f
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.load(t)
			if f.client.snapshotLoad == nil {
				t.Fatal("no load")
			}
			raw, err := json.Marshal(f.client.snapshotLoad)
			if err != nil {
				t.Fatal(err)
			}
			var body map[string]json.RawMessage
			if err := json.Unmarshal(raw, &body); err != nil {
				t.Fatal(err)
			}
			if string(body["track_dirty_pages"]) != "true" {
				t.Fatalf("load body %s: want track_dirty_pages true", raw)
			}
			if _, ok := body["enable_diff_snapshots"]; ok {
				t.Fatalf("load body %s sends the deprecated enable_diff_snapshots", raw)
			}
		})
	}
}

// A warm slot records, when it is spawned, the format its VM writes.
func TestWarmSpawnRecordsTheSlotsFormat(t *testing.T) {
	f := newDriverFixture(t)
	fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", "")
	f.driver.cfg.FirecrackerBinary = fc.bin
	f.driver.ProbeFirecracker(context.Background())
	dir := t.TempDir()
	for _, name := range []string{"snapshot.memory", "snapshot.state"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	h, err := f.driver.WarmSpawn(context.Background(), WarmSpawnRequest{SlotID: "vmms-1", TemplateID: "tpl", RootfsPath: writeTemplateRootfs(t, dir),
		SnapshotMemoryPath: filepath.Join(dir, "snapshot.memory"), SnapshotStatePath: filepath.Join(dir, "snapshot.state"), VsockCID: 200})
	if err != nil {
		t.Fatal(err)
	}
	if got := slotSnapshotFormat(h); got != "v9.0.0" {
		t.Fatalf("slot format = %q, want v9.0.0", got)
	}
	if got := slotSnapshotFormat(&fakeSpawnedHandle{}); got != firecracker.SnapshotFormatUnknown {
		t.Fatalf("a handle that does not say = %q, want unknown", got)
	}
}

// A restarted sandboxd takes each VM's facts from its record, so the VM's
// next stop saves them; a record from a release before them reads unknown.
func TestAdoptedVMKeepsItsFacts(t *testing.T) {
	host := stubVMMHost(t)
	d, _, _ := adoptDriver(t)
	layout := &DiskLayout{RootReadOnly: true, RootOverlay: true}
	for id, pid := range map[string]int{"sb-new": 101, "sb-old": 102} {
		host.procs[pid] = newFakeProcess(syscall.SIGKILL)
		rec := vmmRecord{SandboxID: id, PID: pid, StartTicks: uint64(pid) * 10, BootID: "boot-1",
			APISocket: "/sock/" + id, RunDir: filepath.Join(d.cfg.RunDir, id), VsockCID: uint32(pid), OwnsRunDir: true}
		if id == "sb-new" {
			rec.SnapshotFormat, rec.DiskLayout = "v9.0.0", layout
		}
		writeRecord(t, d, rec)
	}
	host.cgroup = []int{101, 102}
	if n := d.AdoptRunningVMs(context.Background(), func(context.Context, string) (bool, error) { return true, nil }); n != 2 {
		t.Fatalf("adopted %d VMs, want 2", n)
	}
	assertFacts(t, d.vmFactsOf("sb-new"), vmFacts{SnapshotFormat: "v9.0.0", DiskLayout: layout})
	assertFacts(t, d.vmFactsOf("sb-old"), vmFacts{})

	// register writes them, at the top of the record.
	d.register("sb-reg", newFakeClient(), &fakeVMM{pid: 103, runDir: filepath.Join(d.cfg.RunDir, "sb-reg")}, 9, true,
		vmFacts{NestedVirt: firecracker.NestedVirtOff, SnapshotFormat: "v9.0.0", DiskLayout: layout})
	raw, err := os.ReadFile(filepath.Join(d.vmmRecordDir(), "sb-reg.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"snapshot_format":"v9.0.0"`, `"root_read_only":true`, `"root_overlay":true`, `"nested_virt":"off"`} {
		if !bytes.Contains(raw, []byte(field)) {
			t.Fatalf("record %s lacks %s", raw, field)
		}
	}
}
