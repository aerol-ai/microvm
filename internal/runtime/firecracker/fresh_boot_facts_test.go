package firecracker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// saveTemplateAgain is a save of the template's snapshot after the sandbox
// was made, as Release A's start (nested virtualization) and Release B's
// binary (its format) make: a later save time, a new CID, the other
// nested-virtualization record, and the root drive as that day's settings
// put it (here: the other one). After it the row no longer tells how an
// older sandbox's disks were attached.
func saveTemplateAgain(t *testing.T, r *fakeTemplateResolver, cid uint32) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.snapshotSavedAt = time.Now().Add(time.Minute)
	r.snapshotVsockCID = cid
	r.snapshotNestedVirt, r.snapshotNestedVirtSet = firecracker.NestedVirtOn, true
	if r.snapshotOverlayPath == "" {
		r.snapshotOverlayPath = filepath.Join(t.TempDir(), "saved-again.overlay")
	} else {
		r.snapshotOverlayPath = ""
	}
}

// nextSandboxd is the next sandboxd's driver on f's node: a new Driver
// on the same folders, TAP pool and seams, holding nothing in memory.
func nextSandboxd(t *testing.T, f *driverFixture, templates TemplateResolver) *Driver {
	t.Helper()
	old := f.driver
	d := New(old.cfg, old.logger)
	d.SetPool(f.pool)
	d.SetRootfsBuilder(old.rootfs)
	d.SetTapHost(f.tapHost)
	d.SetVsockDialer(old.vsockDial)
	d.SetSpawner(old.spawn)
	d.SetClientFactory(old.newClient)
	d.SetTemplateResolver(templates)
	d.toolboxTCPProbe = old.toolboxTCPProbe
	d.ProbeFirecracker(context.Background())
	return d
}

// stopBeforeReleaseA creates id from shape and stops it under the v1.15.1
// binary, whose describe answers, and makes its manifest one a stop before
// Release A wrote. The binary stays.
func stopBeforeReleaseA(t *testing.T, f *driverFixture, fc *fakeFirecracker, shape freshShape, id string) models.CreateSandboxRequest {
	t.Helper()
	fc.write(t, "v1.15.1", "v9.0.0", "echo v9.0.0")
	f.driver.ProbeFirecracker(context.Background())
	req := shape.setup(t, f)
	if r, ok := f.driver.templates.(*fakeTemplateResolver); ok {
		r.mu.Lock()
		r.readyAt = time.Now().Add(-time.Hour)
		r.mu.Unlock()
	}
	if _, err := f.driver.Create(context.Background(), req, id, "tok", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	stopReporting(t, f, id)
	rewriteManifest(t, f.driver, id, asBeforeReleaseA)
	return req
}

// stopReporting stops id with the VMM reporting stopShapeReported.
func stopReporting(t *testing.T, f *driverFixture, id string) {
	t.Helper()
	f.client.mu.Lock()
	reported := stopShapeReported
	f.client.mc = &reported
	f.client.mu.Unlock()
	if err := f.driver.Stop(context.Background(), id); err != nil {
		t.Fatalf("Stop: %v", err)
	}
}

// toReleaseB swaps the node's binary to v1.18.0, which cannot load a v9.0.0
// snapshot, and probes it.
func toReleaseB(t *testing.T, d *Driver, fc *fakeFirecracker) {
	t.Helper()
	fc.write(t, "v1.18.0", "v12.0.0", "echo v9.0.0")
	if p, err := d.firecrackerProbeNow(context.Background()); err != nil || p.format != "v12.0.0" {
		t.Fatalf("probe = %+v, %v", p, err)
	}
}

// bootedLayout and bootedSize are what the last boot attached and sized.
func bootedLayout(f *driverFixture) DiskLayout {
	return DiskLayout{RootReadOnly: f.client.drives[rootDriveID].IsReadOnly, RootOverlay: strings.Contains(f.client.bs.BootArgs, rootOverlayBootArg)}
}

func bootedSize(f *driverFixture) [2]int {
	return [2]int{f.client.mc.VcpuCount, f.client.mc.MemSizeMib}
}

// logKV is key=value as slog's text handler writes it: quoted when it
// holds a space.
func logKV(key, value string) string {
	if strings.ContainsAny(value, " =\"") {
		value = strconv.Quote(value)
	}
	return key + "=" + value
}

func resolverCalls(r *fakeTemplateResolver) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

// A template sandbox stopped before Release A records no layout or size.
// Its facts are written down at Release A's start, before any save; then
// the template is saved again twice (Release A's nested virtualization,
// Release B's format), sandboxd restarts, and Release B's binary cannot
// load the stop: it boots fresh with the layout and size the sandbox had,
// from what was written down, without reading the moved-on row. A second
// pass writes nothing.
func TestFreshBootFromWrittenDownFacts(t *testing.T) {
	ctx := context.Background()
	for _, shape := range freshShapes[1:] { // every shape made from a template
		t.Run(shape.name, func(t *testing.T) {
			f, vsock, logs, fc := freshFixture(t)
			const id = "sb-facts"
			created := time.Now()
			req := stopBeforeReleaseA(t, f, fc, shape, id)
			var notes []string
			spec := specFor(req, created, &notes)

			got, err := f.driver.RecordFreshBootFacts(ctx, id, spec)
			if err != nil || got != sbruntime.FreshBootFactsRecorded {
				t.Fatalf("RecordFreshBootFacts = %q, %v; want recorded", got, err)
			}
			m, err := f.driver.readSandboxSnapshotManifest(id)
			if err != nil {
				t.Fatal(err)
			}
			fb := m.FreshBoot
			if !fb.usable() || (DiskLayout{RootReadOnly: fb.RootReadOnly, RootOverlay: fb.RootOverlay}) != shape.layout ||
				[2]int{fb.VcpuCount, fb.MemSizeMib} != shape.oldSize || fb.TemplateID != "tpl" || fb.LayoutFrom != "template" {
				t.Fatalf("written down %+v; want layout %+v, size %v from the template's row", fb, shape.layout, shape.oldSize)
			}
			if wantFrom := map[bool]string{true: "template", false: "record"}[fb.MadeFromSnapshot]; fb.SizeFrom != wantFrom {
				t.Fatalf("size from %q for made_from_snapshot %v", fb.SizeFrom, fb.MadeFromSnapshot)
			}
			// The stop's own fields stay as the stop left them.
			if m.DiskLayout != nil || m.VcpuCount != 0 || m.MemSizeMib != 0 || m.SnapshotFormat != "" {
				t.Fatalf("the stop's own fields changed: %+v", m)
			}

			// Running it again finds them and changes nothing.
			before := keptFolder(t, f.driver, id)
			if got, err := f.driver.RecordFreshBootFacts(ctx, id, spec); err != nil || got != sbruntime.FreshBootFactsPresent {
				t.Fatalf("second pass = %q, %v; want present", got, err)
			}
			assertKeptFolder(t, f.driver, id, before)

			r := f.driver.templates.(*fakeTemplateResolver)
			saveTemplateAgain(t, r, 201) // Release A's nested_virt save
			saveTemplateAgain(t, r, 202) // Release B's snapshot_format save
			toReleaseB(t, f.driver, fc)
			f.driver = nextSandboxd(t, f, r)
			calls := resolverCalls(r)
			forgetBoots(f, vsock)
			loads := 0
			if _, err := f.driver.StartWithIdentityEnv(sbruntime.WithStartSpec(ctx, spec), id, id, "tok", loaderOf(nil, &loads)); err != nil {
				t.Fatalf("Start under Release B: %v", err)
			}
			if f.client.snapshotLoad != nil {
				t.Fatal("the stop was loaded, not booted fresh")
			}
			if got := bootedLayout(f); got != shape.layout {
				t.Fatalf("booted layout %+v, want %+v", got, shape.layout)
			}
			if got := bootedSize(f); got != shape.oldSize {
				t.Fatalf("booted size %v, want %v", got, shape.oldSize)
			}
			if resolverCalls(r) != calls {
				t.Fatal("the fresh boot read the template's row; the written-down facts should have been enough")
			}
			if !strings.Contains(logs.String(), "written down from the template") {
				t.Fatalf("the fresh boot's log does not say where the layout came from:\n%s", logs.String())
			}
			assertFacts(t, f.driver.vmFactsOf(id), vmFacts{NestedVirt: f.driver.hostNestedVirt(), SnapshotFormat: "v12.0.0", DiskLayout: &shape.layout})
		})
	}
}

// Where the stop records one fact and not the other, only the missing one
// is written down, and the fresh boot takes each from where it is.
func TestFreshBootFactsFillOnlyWhatTheStopLacks(t *testing.T) {
	ctx := context.Background()
	shape := freshShapes[2] // a snapshot clone with a writable root
	manifestLayout := DiskLayout{RootReadOnly: true}
	manifestSize := [2]int{stopShapeReported.VcpuCount, stopShapeReported.MemSizeMib}
	for _, tc := range []struct {
		name               string
		edit               func(m *sandboxSnapshotManifest)
		size               [2]int
		layout             DiskLayout
		sizeFrom, layoutFr string
	}{
		{"a size and no layout", func(m *sandboxSnapshotManifest) {
			m.VcpuCount, m.MemSizeMib = stopShapeReported.VcpuCount, stopShapeReported.MemSizeMib
		}, manifestSize, shape.layout, "manifest", "written down from the template"},
		{"a layout and no size", func(m *sandboxSnapshotManifest) { m.DiskLayout = &manifestLayout },
			shape.oldSize, manifestLayout, "written down from the template", "manifest"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, vsock, logs, fc := freshFixture(t)
			const id = "sb-half"
			created := time.Now()
			req := stopBeforeReleaseA(t, f, fc, shape, id)
			rewriteManifest(t, f.driver, id, tc.edit)
			var notes []string
			spec := specFor(req, created, &notes)
			if got, err := f.driver.RecordFreshBootFacts(ctx, id, spec); err != nil || got != sbruntime.FreshBootFactsRecorded {
				t.Fatalf("RecordFreshBootFacts = %q, %v", got, err)
			}
			r := f.driver.templates.(*fakeTemplateResolver)
			saveTemplateAgain(t, r, 201)
			toReleaseB(t, f.driver, fc)
			forgetBoots(f, vsock)
			loads := 0
			if _, err := f.driver.StartWithIdentityEnv(sbruntime.WithStartSpec(ctx, spec), id, id, "tok", loaderOf(nil, &loads)); err != nil {
				t.Fatalf("Start: %v", err)
			}
			if got := bootedSize(f); got != tc.size {
				t.Fatalf("size %v, want %v", got, tc.size)
			}
			if got := bootedLayout(f); got != tc.layout {
				t.Fatalf("layout %+v, want %+v", got, tc.layout)
			}
			for _, want := range []string{logKV("size_from", tc.sizeFrom), logKV("layout_from", tc.layoutFr)} {
				if !strings.Contains(logs.String(), want) {
					t.Fatalf("log lacks %s:\n%s", want, logs.String())
				}
			}
		})
	}
}

// When the template's row can no longer tell (rebuilt or saved again since
// the sandbox was made, unhealthy, gone, CIDs that cannot tell), nothing is
// written and the stop stays byte for byte as it was: its fresh boot
// refuses as before. A row that cannot be read is a failure a later pass
// may get past.
func TestFreshBootFactsNotWrittenWhenTheRowCannotTell(t *testing.T) {
	ctx := context.Background()
	clone := freshShapes[2]
	for _, tc := range []struct {
		name    string
		shape   freshShape
		setup   func(t *testing.T, f *driverFixture, id string)
		outcome sbruntime.FreshBootFactsOutcome
		text    string
	}{
		{name: "template rebuilt after the sandbox was made", shape: clone,
			setup: func(_ *testing.T, f *driverFixture, _ string) {
				f.driver.templates.(*fakeTemplateResolver).readyAt = time.Now().Add(time.Hour)
			}, outcome: sbruntime.FreshBootFactsUnknown, text: "was rebuilt after the sandbox was made"},
		{name: "template saved again already", shape: clone,
			setup: func(t *testing.T, f *driverFixture, _ string) {
				saveTemplateAgain(t, f.driver.templates.(*fakeTemplateResolver), 201)
			}, outcome: sbruntime.FreshBootFactsUnknown, text: "snapshot was saved again after the sandbox was made"},
		{name: "template unhealthy", shape: clone,
			setup: func(_ *testing.T, f *driverFixture, _ string) {
				f.driver.templates.(*fakeTemplateResolver).unhealthy = true
			}, outcome: sbruntime.FreshBootFactsUnknown, text: "is unhealthy"},
		{name: "template gone", shape: clone,
			setup: func(_ *testing.T, f *driverFixture, _ string) {
				f.driver.SetTemplateResolver(noTemplateRow{})
			}, outcome: sbruntime.FreshBootFactsUnknown, text: "is gone"},
		{name: "CIDs that cannot tell a clone from a template boot", shape: freshShapes[4],
			setup: func(_ *testing.T, f *driverFixture, id string) {
				f.driver.templates.(*fakeTemplateResolver).snapshotVsockCID = f.pool.slots[id].VsockCID
			}, outcome: sbruntime.FreshBootFactsUnknown, text: "which is both its template's snapshot's and its slot's"},
		{name: "the row cannot be read", shape: clone,
			setup: func(_ *testing.T, f *driverFixture, _ string) {
				f.driver.templates.(*fakeTemplateResolver).resolveErr = errors.New("database is locked")
			}, outcome: sbruntime.FreshBootFactsFailed, text: "database is locked"},
		{name: "no TAP slot", shape: clone,
			setup:   func(_ *testing.T, f *driverFixture, id string) { delete(f.pool.slots, id) },
			outcome: sbruntime.FreshBootFactsFailed, text: "tap slot missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, vsock, _, fc := freshFixture(t)
			const id = "sb-cannot"
			req := stopBeforeReleaseA(t, f, fc, tc.shape, id)
			tc.setup(t, f, id)
			before := keptFolder(t, f.driver, id)
			var notes []string
			spec := specFor(req, time.Now(), &notes)
			got, err := f.driver.RecordFreshBootFacts(ctx, id, spec)
			if got != tc.outcome || err == nil || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("RecordFreshBootFacts = %q, %v; want %q saying %q", got, err, tc.outcome, tc.text)
			}
			if (tc.outcome == sbruntime.FreshBootFactsUnknown) != errors.Is(err, errFreshBootLayoutUnknown) {
				t.Fatalf("error %v: unknown must be the fresh boot's own refusal, and only then", err)
			}
			assertKeptFolder(t, f.driver, id, before)
			if tc.outcome != sbruntime.FreshBootFactsUnknown {
				return
			}
			// Release B: the fresh boot refuses as it would have without the pass.
			toReleaseB(t, f.driver, fc)
			forgetBoots(f, vsock)
			loads := 0
			if _, err := f.driver.StartWithIdentityEnv(sbruntime.WithStartSpec(ctx, spec), id, id, "tok", loaderOf(nil, &loads)); !errors.Is(err, errFreshBootLayoutUnknown) {
				t.Fatalf("Start = %v, want the refusal", err)
			}
		})
	}
}

// Nothing to write: an image's sandbox, a Nitro node, no stop, a stop that
// records both facts, a Nitro stop. A manifest that cannot be read, or an
// ID that is not one, fails with nothing written.
func TestFreshBootFactsNothingToWrite(t *testing.T) {
	ctx := context.Background()
	spec := sbruntime.StartSpec{CPU: 1, MemoryMB: 128, TemplateID: "tpl", CreatedAt: time.Now()}
	for _, tc := range []struct {
		name    string
		id      string
		setup   func(t *testing.T, f *driverFixture, fc *fakeFirecracker, spec *sbruntime.StartSpec)
		outcome sbruntime.FreshBootFactsOutcome
		failed  bool
	}{
		{name: "an image's sandbox", id: "sb-image",
			setup: func(t *testing.T, f *driverFixture, fc *fakeFirecracker, spec *sbruntime.StartSpec) {
				stopBeforeReleaseA(t, f, fc, freshShapes[0], "sb-image")
				spec.TemplateID = ""
			}, outcome: sbruntime.FreshBootFactsNotNeeded},
		{name: "a Nitro node", id: "sb-nitro",
			setup: func(_ *testing.T, f *driverFixture, _ *fakeFirecracker, _ *sbruntime.StartSpec) {
				f.driver.cfg.Backend = config.FirecrackerBackendNitro
			}, outcome: sbruntime.FreshBootFactsNotNeeded},
		{name: "no stop", id: "sb-none",
			setup:   func(*testing.T, *driverFixture, *fakeFirecracker, *sbruntime.StartSpec) {},
			outcome: sbruntime.FreshBootFactsNotNeeded},
		{name: "a stop from Release A on", id: "sb-new",
			setup: func(t *testing.T, f *driverFixture, fc *fakeFirecracker, _ *sbruntime.StartSpec) {
				stopBeforeReleaseA(t, f, fc, freshShapes[2], "sb-new")
				rewriteManifest(t, f.driver, "sb-new", func(m *sandboxSnapshotManifest) {
					m.DiskLayout = &DiskLayout{RootReadOnly: true, RootOverlay: true}
					m.VcpuCount, m.MemSizeMib = 2, 512
				})
			}, outcome: sbruntime.FreshBootFactsPresent},
		{name: "a Nitro stop", id: "sb-cold",
			setup: func(t *testing.T, f *driverFixture, fc *fakeFirecracker, _ *sbruntime.StartSpec) {
				stopBeforeReleaseA(t, f, fc, freshShapes[2], "sb-cold")
				rewriteManifest(t, f.driver, "sb-cold", func(m *sandboxSnapshotManifest) { m.Cold = true })
			}, outcome: sbruntime.FreshBootFactsNotNeeded},
		{name: "a manifest that is not one", id: "sb-bad",
			setup: func(t *testing.T, f *driverFixture, _ *fakeFirecracker, _ *sbruntime.StartSpec) {
				dir, _, _, _, _, path := f.driver.sandboxSnapshotPaths("sb-bad")
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
					t.Fatal(err)
				}
			}, outcome: sbruntime.FreshBootFactsFailed, failed: true},
		{name: "not a sandbox ID", id: "../sb",
			setup:   func(*testing.T, *driverFixture, *fakeFirecracker, *sbruntime.StartSpec) {},
			outcome: sbruntime.FreshBootFactsFailed, failed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _, _, fc := freshFixture(t)
			spec := spec
			tc.setup(t, f, fc, &spec)
			r, _ := f.driver.templates.(*fakeTemplateResolver)
			var calls int
			if r != nil {
				calls = resolverCalls(r)
			}
			var before map[string]string
			if _, err := os.Stat(f.driver.sandboxSnapshotDir(tc.id)); err == nil && !strings.Contains(tc.id, "/") {
				before = keptFolder(t, f.driver, tc.id)
			}
			got, err := f.driver.RecordFreshBootFacts(ctx, tc.id, spec)
			if got != tc.outcome || (err != nil) != tc.failed {
				t.Fatalf("RecordFreshBootFacts = %q, %v; want %q (error %v)", got, err, tc.outcome, tc.failed)
			}
			if r != nil && resolverCalls(r) != calls {
				t.Fatal("the template's row was read with nothing to write")
			}
			if before != nil {
				assertKeptFolder(t, f.driver, tc.id, before)
			}
		})
	}
}

// replacingResolver is the template's row read while a stop of the sandbox
// replaces its manifest: the stop the facts were worked out for is gone.
type replacingResolver struct {
	*fakeTemplateResolver
	replace func()
}

func (r replacingResolver) Resolve(ctx context.Context, id string) (*TemplateResolution, error) {
	r.replace()
	return r.fakeTemplateResolver.Resolve(ctx, id)
}

// The facts go on the stop they were worked out for, or nowhere: a stop
// that replaced the manifest meanwhile keeps its own, and the pass fails.
func TestFreshBootFactsSkipAStopReplacedMeanwhile(t *testing.T) {
	ctx := context.Background()
	f, _, _, fc := freshFixture(t)
	const id = "sb-replaced"
	req := stopBeforeReleaseA(t, f, fc, freshShapes[2], id)
	_, _, _, _, _, path := f.driver.sandboxSnapshotPaths(id)
	var newer []byte
	f.driver.SetTemplateResolver(replacingResolver{f.driver.templates.(*fakeTemplateResolver), func() {
		rewriteManifest(t, f.driver, id, func(m *sandboxSnapshotManifest) { m.CreatedAt = m.CreatedAt.Add(time.Hour) })
		newer, _ = os.ReadFile(path)
	}})
	var notes []string
	got, err := f.driver.RecordFreshBootFacts(ctx, id, specFor(req, time.Now(), &notes))
	if got != sbruntime.FreshBootFactsFailed || !errors.Is(err, errStopChanged) {
		t.Fatalf("RecordFreshBootFacts = %q, %v; want failed, the stop changed", got, err)
	}
	if now, _ := os.ReadFile(path); !bytes.Equal(now, newer) {
		t.Fatalf("the newer stop's manifest changed:\n%s\nwant\n%s", now, newer)
	}
}

// A running VM taken over from a release before Release A has no layout in
// its record: it is written down in its facts and its record, so the next
// sandboxd takes it back, and the VM's next stop records it after the
// template has been saved again; Release B boots that stop fresh with it.
// A VM whose layout is known is left alone, without reading the row.
func TestFreshBootFactsForARunningVM(t *testing.T) {
	ctx := context.Background()
	for _, shape := range []freshShape{freshShapes[2], freshShapes[4], freshShapes[6]} {
		t.Run(shape.name, func(t *testing.T) {
			f, vsock, _, fc := freshFixture(t)
			const id = "sb-running"
			created := time.Now()
			req := shape.setup(t, f)
			r := f.driver.templates.(*fakeTemplateResolver)
			r.readyAt = time.Now().Add(-time.Hour)
			if _, err := f.driver.Create(ctx, req, id, "tok", nil); err != nil {
				t.Fatal(err)
			}
			var notes []string
			spec := specFor(req, created, &notes)
			calls := resolverCalls(r)
			if got, err := f.driver.RecordFreshBootFacts(ctx, id, spec); err != nil || got != sbruntime.FreshBootFactsPresent {
				t.Fatalf("a VM made on Release A = %q, %v; want present", got, err)
			}
			if resolverCalls(r) != calls {
				t.Fatal("the row was read for a VM that knows its layout")
			}

			// As AdoptRunningVMs takes over a VM from before Release A: its
			// record and facts have no layout.
			f.driver.mu.Lock()
			facts := f.driver.facts[id]
			facts.DiskLayout = nil
			f.driver.facts[id] = facts
			cid := f.driver.guestCID[id]
			f.driver.mu.Unlock()
			dir := f.driver.vmmRecordDir()
			if err := writeRecordFile(dir, vmmRecord{SandboxID: id, PID: 4242, VsockCID: cid, NestedVirt: facts.NestedVirt}); err != nil {
				t.Fatal(err)
			}

			if got, err := f.driver.RecordFreshBootFacts(ctx, id, spec); err != nil || got != sbruntime.FreshBootFactsRecorded {
				t.Fatalf("RecordFreshBootFacts = %q, %v; want recorded", got, err)
			}
			if l := f.driver.vmFactsOf(id).DiskLayout; l == nil || *l != shape.layout {
				t.Fatalf("the VM's layout = %+v, want %+v", l, shape.layout)
			}
			// The next sandboxd takes the layout back with the VM.
			var kept *DiskLayout
			for _, rec := range f.driver.readVMMRecords() {
				if rec.SandboxID == id {
					kept = rec.facts().DiskLayout
				}
			}
			if kept == nil || *kept != shape.layout || f.driver.readVMMRecords()[0].PID != 4242 {
				t.Fatalf("the record keeps layout %+v, want %+v", kept, shape.layout)
			}
			if got, err := f.driver.RecordFreshBootFacts(ctx, id, spec); err != nil || got != sbruntime.FreshBootFactsPresent {
				t.Fatalf("second pass = %q, %v; want present", got, err)
			}

			saveTemplateAgain(t, r, 201)
			stopReporting(t, f, id)
			m, err := f.driver.readSandboxSnapshotManifest(id)
			if err != nil || m.DiskLayout == nil || *m.DiskLayout != shape.layout {
				t.Fatalf("the stop after the save records %+v, %v; want %+v", m, err, shape.layout)
			}
			saveTemplateAgain(t, r, 202)
			toReleaseB(t, f.driver, fc)
			forgetBoots(f, vsock)
			loads := 0
			if _, err := f.driver.StartWithIdentityEnv(sbruntime.WithStartSpec(ctx, spec), id, id, "tok", loaderOf(nil, &loads)); err != nil {
				t.Fatalf("Start under Release B: %v", err)
			}
			if got := bootedLayout(f); got != shape.layout {
				t.Fatalf("booted layout %+v, want %+v", got, shape.layout)
			}
		})
	}
}

// A running VM whose row cannot tell keeps no layout; one with no record
// (a host that cannot hand VMs over) keeps it in memory; one whose record
// cannot be read fails with the layout still in memory.
func TestFreshBootFactsForARunningVMEdges(t *testing.T) {
	ctx := context.Background()
	shape := freshShapes[2]
	for _, tc := range []struct {
		name    string
		setup   func(t *testing.T, f *driverFixture, id string)
		outcome sbruntime.FreshBootFactsOutcome
		layout  bool
	}{
		{name: "the row cannot tell",
			setup: func(t *testing.T, f *driverFixture, _ string) {
				saveTemplateAgain(t, f.driver.templates.(*fakeTemplateResolver), 201)
			}, outcome: sbruntime.FreshBootFactsUnknown},
		{name: "no record", setup: func(*testing.T, *driverFixture, string) {},
			outcome: sbruntime.FreshBootFactsRecorded, layout: true},
		{name: "no record dir",
			setup:   func(_ *testing.T, f *driverFixture, _ string) { f.driver.cfg.RunDir = "" },
			outcome: sbruntime.FreshBootFactsRecorded, layout: true},
		{name: "a record that is not one",
			setup: func(t *testing.T, f *driverFixture, id string) {
				dir := f.driver.vmmRecordDir()
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, id+".json"), []byte("{"), 0o600); err != nil {
					t.Fatal(err)
				}
			}, outcome: sbruntime.FreshBootFactsFailed, layout: true},
		{name: "another sandbox's record",
			setup: func(t *testing.T, f *driverFixture, id string) {
				raw, _ := json.Marshal(vmmRecord{SandboxID: "sb-other", PID: 1})
				dir := f.driver.vmmRecordDir()
				if err := os.MkdirAll(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, id+".json"), raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}, outcome: sbruntime.FreshBootFactsFailed, layout: true},
		{name: "a record that cannot be read",
			setup: func(t *testing.T, f *driverFixture, id string) {
				if err := os.MkdirAll(filepath.Join(f.driver.vmmRecordDir(), id+".json"), 0o700); err != nil {
					t.Fatal(err)
				}
			}, outcome: sbruntime.FreshBootFactsFailed, layout: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _, _, _ := freshFixture(t)
			const id = "sb-run-edge"
			created := time.Now()
			req := shape.setup(t, f)
			f.driver.templates.(*fakeTemplateResolver).readyAt = time.Now().Add(-time.Hour)
			if _, err := f.driver.Create(ctx, req, id, "tok", nil); err != nil {
				t.Fatal(err)
			}
			f.driver.mu.Lock()
			facts := f.driver.facts[id]
			facts.DiskLayout = nil
			f.driver.facts[id] = facts
			f.driver.mu.Unlock()
			tc.setup(t, f, id)
			var notes []string
			got, err := f.driver.RecordFreshBootFacts(ctx, id, specFor(req, created, &notes))
			if got != tc.outcome || (err != nil) != (tc.outcome != sbruntime.FreshBootFactsRecorded) {
				t.Fatalf("RecordFreshBootFacts = %q, %v; want %q", got, err, tc.outcome)
			}
			if l := f.driver.vmFactsOf(id).DiskLayout; (l != nil) != tc.layout || (l != nil && *l != shape.layout) {
				t.Fatalf("the VM's layout = %+v, want set %v", l, tc.layout)
			}
		})
	}
}

// A restore under Release A takes the written-down layout as the VM's, so
// its next stop records the layout itself, and Release B boots that stop
// fresh from it after the template has been saved again.
func TestFreshBootFactsCarriedByARestore(t *testing.T) {
	ctx := context.Background()
	shape := freshShapes[2]
	f, vsock, logs, fc := freshFixture(t)
	const id = "sb-restore"
	created := time.Now()
	req := stopBeforeReleaseA(t, f, fc, shape, id)
	var notes []string
	spec := specFor(req, created, &notes)
	if got, err := f.driver.RecordFreshBootFacts(ctx, id, spec); err != nil || got != sbruntime.FreshBootFactsRecorded {
		t.Fatalf("RecordFreshBootFacts = %q, %v", got, err)
	}
	r := f.driver.templates.(*fakeTemplateResolver)
	saveTemplateAgain(t, r, 201)
	forgetBoots(f, vsock)
	loads := 0
	if _, err := f.driver.StartWithIdentityEnv(sbruntime.WithStartSpec(ctx, spec), id, id, "tok", loaderOf(nil, &loads)); err != nil {
		t.Fatalf("Start under Release A: %v", err)
	}
	if f.client.snapshotLoad == nil {
		t.Fatal("Release A booted the stop fresh; it should restore it")
	}
	if l := f.driver.vmFactsOf(id).DiskLayout; l == nil || *l != shape.layout {
		t.Fatalf("the restored VM's layout = %+v, want %+v", l, shape.layout)
	}
	stopReporting(t, f, id)
	m, err := f.driver.readSandboxSnapshotManifest(id)
	if err != nil || m.DiskLayout == nil || *m.DiskLayout != shape.layout || m.FreshBoot != nil {
		t.Fatalf("the next stop = %+v, %v; want layout %+v recorded by the stop", m, err, shape.layout)
	}
	saveTemplateAgain(t, r, 202)
	toReleaseB(t, f.driver, fc)
	forgetBoots(f, vsock)
	if _, err := f.driver.StartWithIdentityEnv(sbruntime.WithStartSpec(ctx, spec), id, id, "tok", loaderOf(nil, &loads)); err != nil {
		t.Fatalf("Start under Release B: %v", err)
	}
	if got := bootedLayout(f); got != shape.layout {
		t.Fatalf("booted layout %+v, want %+v", got, shape.layout)
	}
	if got := bootedSize(f); got != [2]int{stopShapeReported.VcpuCount, stopShapeReported.MemSizeMib} {
		t.Fatalf("booted size %v, want the stop's own", got)
	}
	if !strings.Contains(logs.String(), "layout_from=manifest") {
		t.Fatalf("the layout did not come from the stop:\n%s", logs.String())
	}
}

// A stop moved to another node carries its written-down facts in its
// manifest, through the export's own rewrite of a stop with no format. The
// target holds no row of the template, yet boots the stop fresh as the
// sandbox was made once its binary cannot load it.
func TestFreshBootFactsMoveWithTheStop(t *testing.T) {
	ctx := context.Background()
	for _, shape := range []freshShape{freshShapes[2], freshShapes[5]} {
		t.Run(shape.name, func(t *testing.T) {
			a, _, _, fcA := freshFixture(t)
			const id = "sb-moved"
			created := time.Now()
			req := stopBeforeReleaseA(t, a, fcA, shape, id)
			var notes []string
			spec := specFor(req, created, &notes)
			if got, err := a.driver.RecordFreshBootFacts(ctx, id, spec); err != nil || got != sbruntime.FreshBootFactsRecorded {
				t.Fatalf("RecordFreshBootFacts on A = %q, %v", got, err)
			}
			var bundle bytes.Buffer
			if err := a.driver.ExportSandboxSnapshot(ctx, id, &bundle); err != nil {
				t.Fatalf("export: %v", err)
			}
			// The export described the stop's format and kept it: the facts are still there.
			if keys := manifestKeys(t, a.driver, id); keys["snapshot_format"] == nil || keys["fresh_boot"] == nil {
				t.Fatalf("A's manifest after the export: %v", keys)
			}

			b, vsock, logs, fcB := freshFixture(t)
			b.driver.SetTemplateResolver(noTemplateRow{})
			b.pool.slots[id] = &TapSlot{TapName: "fctap-b", CIDR: "172.16.0.20/30", HostIP: "172.16.0.21", GuestIP: "172.16.0.22", VsockCID: 9}
			if err := b.driver.ImportSandboxSnapshot(ctx, id, bytes.NewReader(bundle.Bytes())); err != nil {
				t.Fatalf("import on B: %v", err)
			}
			m, err := b.driver.readSandboxSnapshotManifest(id)
			if err != nil || !m.FreshBoot.usable() {
				t.Fatalf("B's manifest = %+v, %v; want the facts", m, err)
			}
			toReleaseB(t, b.driver, fcB)
			forgetBoots(b, vsock)
			loads := 0
			if _, err := b.driver.StartWithIdentityEnv(sbruntime.WithStartSpec(ctx, spec), id, id, "tok", loaderOf(nil, &loads)); err != nil {
				t.Fatalf("Start on B under Release B: %v\n%s", err, logs.String())
			}
			if got := bootedLayout(b); got != shape.layout {
				t.Fatalf("booted layout %+v, want %+v", got, shape.layout)
			}
			if got := bootedSize(b); got != shape.oldSize {
				t.Fatalf("booted size %v, want %v", got, shape.oldSize)
			}
		})
	}
}

// A manifest's written-down facts are used only whole: a size of zero, or
// no source, falls back to the row, as before.
func TestFreshBootFactsUsable(t *testing.T) {
	whole := freshBootFacts{VcpuCount: 2, MemSizeMib: 512, LayoutFrom: "template", SizeFrom: "template"}
	for _, tc := range []struct {
		name string
		f    *freshBootFacts
		want bool
	}{
		{"none", nil, false},
		{"whole", &whole, true},
		{"no vCPUs", &freshBootFacts{MemSizeMib: 512, LayoutFrom: "template", SizeFrom: "template"}, false},
		{"no memory", &freshBootFacts{VcpuCount: 2, LayoutFrom: "template", SizeFrom: "template"}, false},
		{"no layout source", &freshBootFacts{VcpuCount: 2, MemSizeMib: 512, SizeFrom: "template"}, false},
		{"no size source", &freshBootFacts{VcpuCount: 2, MemSizeMib: 512, LayoutFrom: "template"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.f.usable(); got != tc.want {
				t.Fatalf("usable = %v, want %v", got, tc.want)
			}
			m := &sandboxSnapshotManifest{FreshBoot: tc.f}
			if (m.diskLayout() != nil) != tc.want {
				t.Fatalf("diskLayout = %+v", m.diskLayout())
			}
		})
	}
	stopped := &sandboxSnapshotManifest{DiskLayout: &DiskLayout{RootOverlay: true}, FreshBoot: &whole}
	if l := stopped.diskLayout(); l == nil || !l.RootOverlay {
		t.Fatalf("the stop's own layout must win: %+v", l)
	}
}

// rowOnlyResolver is the daemon's adapter in short: ResolveRecord reads
// the row, Resolve would also fetch the template's files (counted).
type rowOnlyResolver struct {
	*fakeTemplateResolver
	fetches *int
}

func (r rowOnlyResolver) Resolve(ctx context.Context, id string) (*TemplateResolution, error) {
	*r.fetches++
	return r.fakeTemplateResolver.Resolve(ctx, id)
}

func (r rowOnlyResolver) ResolveRecord(ctx context.Context, id string) (*TemplateResolution, error) {
	return r.fakeTemplateResolver.Resolve(ctx, id)
}

// The back-fill and a fresh boot read the template's row only: neither
// fetches the template's files (a pull from a registry at a start of
// sandboxd, or a start that fails on a pull it does not need).
func TestFreshBootFactsReadTheRowWithoutFetching(t *testing.T) {
	ctx := context.Background()
	for _, backfill := range []bool{true, false} {
		t.Run(map[bool]string{true: "the back-fill", false: "a fresh boot"}[backfill], func(t *testing.T) {
			f, vsock, _, fc := freshFixture(t)
			const id = "sb-row"
			shape := freshShapes[2]
			req := stopBeforeReleaseA(t, f, fc, shape, id)
			fetches := 0
			f.driver.SetTemplateResolver(rowOnlyResolver{f.driver.templates.(*fakeTemplateResolver), &fetches})
			var notes []string
			spec := specFor(req, time.Now(), &notes)
			if backfill {
				if got, err := f.driver.RecordFreshBootFacts(ctx, id, spec); err != nil || got != sbruntime.FreshBootFactsRecorded {
					t.Fatalf("RecordFreshBootFacts = %q, %v", got, err)
				}
			} else {
				toReleaseB(t, f.driver, fc)
				forgetBoots(f, vsock)
				loads := 0
				if _, err := f.driver.StartWithIdentityEnv(sbruntime.WithStartSpec(ctx, spec), id, id, "tok", loaderOf(nil, &loads)); err != nil {
					t.Fatalf("Start: %v", err)
				}
				if got := bootedLayout(f); got != shape.layout {
					t.Fatalf("booted layout %+v, want %+v", got, shape.layout)
				}
			}
			if fetches != 0 {
				t.Fatalf("the template's files were fetched %d times", fetches)
			}
		})
	}
}
