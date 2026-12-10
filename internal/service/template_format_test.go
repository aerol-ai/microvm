package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// fakeTemplateFormats is the driver's format seam: binary is the latched
// format; a describe answers answers[<template dir>] or errs[<template dir>],
// keyed by the state file's folder name, and is recorded.
type fakeTemplateFormats struct {
	mu        sync.Mutex
	binary    string
	answers   map[string]string
	errs      map[string]error
	described []string // "<dir>|<checksum>"
}

func (f *fakeTemplateFormats) BinarySnapshotFormat() string { return f.binary }

func (f *fakeTemplateFormats) DescribeTemplateSnapshot(_ context.Context, statePath, checksum string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	dir := filepath.Base(filepath.Dir(statePath))
	f.described = append(f.described, dir+"|"+checksum)
	if err := f.errs[dir]; err != nil {
		return "", err
	}
	return f.answers[dir], nil
}

func (f *fakeTemplateFormats) describedDirs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.described)
}

// seedTemplateFormat is seedReadyTemplate with the snapshot's format
// recorded ("" leaves it unknown).
func seedTemplateFormat(t *testing.T, st *store.Store, templatesDir, id, format string) *models.Template {
	t.Helper()
	tpl := seedReadyTemplate(t, st, templatesDir, id)
	if format != "" {
		if ok, err := st.RecordTemplateSnapshotFormat(context.Background(), id, tpl.SnapshotChecksum, format); !ok || err != nil {
			t.Fatalf("record format: %v, %v", ok, err)
		}
	}
	got, err := st.GetTemplate(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// At start, a ready template saved before formats were recorded is
// described once, against its checksum, and the answer kept; a template
// whose format this node's binary cannot load (as recorded, as described,
// or unreadable) is saved again, one at a time. The next start describes
// only what got no answer, and saves nothing again.
func TestResaveTemplateSnapshotsForFormatAtStart(t *testing.T) {
	setTemplateGOARCH(t, "arm64") // nested virtualization is not judged here
	ctx := context.Background()
	svc, st, templatesDir := newHealthHarness(t)
	formats := &fakeTemplateFormats{binary: "v9.0.0",
		answers: map[string]string{"tpl-old": "v8.0.0", "tpl-new": "v9.0.0", "tpl-unreadable": string(firecracker.SnapshotFormatUnreadable)},
		errs:    map[string]error{"tpl-no-answer": errors.New("timed out")},
	}
	svc.SetTemplateSnapshotFormats(formats)
	before := map[string]*models.Template{}
	for id, format := range map[string]string{
		"tpl-old": "", "tpl-new": "", "tpl-unreadable": "", "tpl-no-answer": "",
		"tpl-recorded-old": "v8.0.0", "tpl-recorded-new": "v9.0.0",
	} {
		before[id] = seedTemplateFormat(t, st, templatesDir, id, format)
	}
	snapper := &serialSnapshotter{inner: &fakeTemplateSnapshotter{done: make(chan struct{}, 8), format: "v9.0.0"}}
	svc.SetTemplateSnapshotter(snapper)
	svc.SetTemplateCIDAllocator(&fakeCIDAllocator{cid: 42})

	svc.ResaveTemplateSnapshotsForNestedVirtAtStart(ctx)
	if !svc.WaitForTemplateRebuilds(10 * time.Second) {
		t.Fatal("saves did not finish")
	}
	described := formats.describedDirs()
	slices.Sort(described)
	checksum := before["tpl-old"].SnapshotChecksum
	if want := []string{"tpl-new|" + checksum, "tpl-no-answer|" + checksum, "tpl-old|" + checksum, "tpl-unreadable|" + checksum}; !slices.Equal(described, want) {
		t.Fatalf("described %v, want each unrecorded template once, against its checksum: %v", described, want)
	}
	resaved := []string{"tpl-old", "tpl-unreadable", "tpl-recorded-old"}
	if snapper.inner.calls != len(resaved) || snapper.most.Load() > 1 {
		t.Fatalf("saves: %d (want %d), at most %d at once (want 1)", snapper.inner.calls, len(resaved), snapper.most.Load())
	}
	for id, want := range map[string]string{
		"tpl-old": "v9.0.0", "tpl-unreadable": "v9.0.0", "tpl-recorded-old": "v9.0.0",
		"tpl-new": "v9.0.0", "tpl-recorded-new": "v9.0.0", "tpl-no-answer": "",
	} {
		got, err := st.GetTemplate(ctx, id)
		if err != nil || got.SnapshotFormat != want || got.Status != models.TemplateStatusReady {
			t.Fatalf("%s = %+v, %v; want ready, format %q", id, got, err, want)
		}
		moved := got.SnapshotMemoryPath != before[id].SnapshotMemoryPath
		if moved != slices.Contains(resaved, id) {
			t.Fatalf("%s saved again: %v, want %v", id, moved, slices.Contains(resaved, id))
		}
	}

	// The next start: only the template with no answer is asked again.
	svc.ResaveTemplateSnapshotsForNestedVirtAtStart(ctx)
	if !svc.WaitForTemplateRebuilds(10 * time.Second) {
		t.Fatal("saves did not finish")
	}
	if got := formats.describedDirs()[len(described):]; !slices.Equal(got, []string{"tpl-no-answer|" + checksum}) {
		t.Fatalf("the next start described %v, want only tpl-no-answer", got)
	}
	if snapper.inner.calls != len(resaved) {
		t.Fatalf("the next start saved %d more", snapper.inner.calls-len(resaved))
	}
}

// Without the driver's seam (no Firecracker), nothing is described and no
// format is judged.
func TestTemplateFormatsWithoutTheSeam(t *testing.T) {
	setTemplateGOARCH(t, "arm64")
	svc, st, templatesDir := newHealthHarness(t)
	seedTemplateFormat(t, st, templatesDir, "tpl", "v1.0.0")
	snapper := &fakeTemplateSnapshotter{}
	svc.SetTemplateSnapshotter(snapper)
	svc.SetTemplateCIDAllocator(&fakeCIDAllocator{cid: 42})
	if svc.binarySnapshotFormat() != firecracker.SnapshotFormatUnknown {
		t.Fatal("a format with no seam")
	}
	svc.ResaveTemplateSnapshotsForNestedVirtAtStart(context.Background())
	if !svc.WaitForTemplateRebuilds(5*time.Second) || snapper.calls != 0 {
		t.Fatalf("saved %d templates with no binary to judge them", snapper.calls)
	}
}

// Any number of creates that meet a template the binary cannot load start
// one re-save. A save that fails holds off the next one for
// templateResaveRetryAfter; a template already saved again is left alone.
func TestResaveTemplateForFormatRunsOnce(t *testing.T) {
	setTemplateGOARCH(t, "arm64")
	ctx := context.Background()
	svc, st, templatesDir := newHealthHarness(t)
	svc.SetTemplateSnapshotFormats(&fakeTemplateFormats{binary: "v9.0.0"})
	tpl := seedTemplateFormat(t, st, templatesDir, "tpl", "v8.0.0")
	release := make(chan struct{})
	snapper := &fakeTemplateSnapshotter{block: release, format: "v9.0.0", checksum: "sha256:new|sha256:new"}
	svc.SetTemplateSnapshotter(snapper)
	svc.SetTemplateCIDAllocator(&fakeCIDAllocator{cid: 42})

	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			svc.ResaveTemplateForFormat(tpl.ID)
		}()
	}
	wg.Wait()
	close(release)
	if !svc.WaitForTemplateRebuilds(10 * time.Second) {
		t.Fatal("the re-save did not finish")
	}
	if snapper.calls != 1 {
		t.Fatalf("32 creates started %d saves, want 1", snapper.calls)
	}
	if got, _ := st.GetTemplate(ctx, tpl.ID); got.SnapshotFormat != "v9.0.0" || got.SnapshotChecksum != "sha256:new|sha256:new" {
		t.Fatalf("after the re-save: %+v", got)
	}

	// Saved again already: another report reads the row and stops.
	svc.ResaveTemplateForFormat(tpl.ID)
	if !svc.WaitForTemplateRebuilds(5*time.Second) || snapper.calls != 1 {
		t.Fatalf("a template saved again was saved once more (%d saves)", snapper.calls)
	}
	svc.ResaveTemplateForFormat("tpl-missing")
	if !svc.WaitForTemplateRebuilds(5*time.Second) || snapper.calls != 1 {
		t.Fatal("a missing template was saved")
	}
	// A deleted template is not a failed save: its flag goes at once.
	if !svc.claimTemplateResave("tpl-missing") {
		t.Fatal("a missing template holds its re-save flag")
	}
	svc.releaseTemplateResave("tpl-missing", nil)

	// A failed save holds the next one off, then lets it run.
	retry := templateResaveRetryAfter
	templateResaveRetryAfter = 200 * time.Millisecond
	t.Cleanup(func() { templateResaveRetryAfter = retry })
	if ok, err := st.RecordTemplateSnapshotFormat(ctx, tpl.ID, "sha256:new|sha256:new", "v8.0.0"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	snapper.mu.Lock()
	snapper.err = errors.New("no TAP")
	snapper.block = nil
	snapper.mu.Unlock()
	svc.ResaveTemplateForFormat(tpl.ID)
	if !svc.WaitForTemplateRebuilds(5 * time.Second) {
		t.Fatal("the save did not end")
	}
	svc.ResaveTemplateForFormat(tpl.ID)
	if !svc.WaitForTemplateRebuilds(5*time.Second) || snapper.calls != 2 {
		t.Fatalf("saves after a failure = %d, want 2: the next is held off", snapper.calls)
	}
	if !waitFor(5*time.Second, func() bool { return svc.claimTemplateResave(tpl.ID) }) {
		t.Fatal("the hold after a failed save never ended")
	}
	svc.releaseTemplateResave(tpl.ID, nil)
	svc.ResaveTemplateForFormat(tpl.ID)
	if !svc.WaitForTemplateRebuilds(5*time.Second) || snapper.calls != 3 {
		t.Fatalf("saves after the hold = %d, want 3", snapper.calls)
	}

	// No snapshotter: nothing to run.
	idle := &Service{}
	idle.ResaveTemplateForFormat(tpl.ID)
}

// A re-save, for the format or for nested virtualization, marks the
// template for a push and wakes the push worker when the node pushes: the
// node holds the template's row, so it is the template's owner, also when
// it got the template's files back from the registry (a restored owner).
// A node that does not push keeps the push state.
func TestTemplateResavePushRules(t *testing.T) {
	for _, tc := range []struct {
		name       string
		restored   bool
		pusher     bool
		nestedVirt bool // re-saved for nested virtualization, not the format
		wantState  string
		wantKicked bool
	}{
		{name: "built here", pusher: true, wantState: models.TemplatePushStatePending, wantKicked: true},
		{name: "built here, nested virt", pusher: true, nestedVirt: true, wantState: models.TemplatePushStatePending, wantKicked: true},
		{name: "restored owner", restored: true, pusher: true, wantState: models.TemplatePushStatePending, wantKicked: true},
		{name: "node does not push", wantState: models.TemplatePushStateActive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			if tc.nestedVirt {
				setTemplateGOARCH(t, "amd64")
			} else {
				setTemplateGOARCH(t, "arm64")
			}
			svc, st, templatesDir := newHealthHarness(t)
			svc.SetTemplateSnapshotFormats(&fakeTemplateFormats{binary: "v9.0.0"})
			format := "v8.0.0"
			if tc.nestedVirt {
				format = "v9.0.0"
			}
			// Seeded 'active': built and pushed before.
			tpl := seedTemplateFormat(t, st, templatesDir, "tpl", format)
			if tpl.PushState != models.TemplatePushStateActive {
				t.Fatalf("seeded push state %q, want active", tpl.PushState)
			}
			if tc.restored {
				// A restored owner's row: active, naming the registry copy
				// its files came back from (EnsureTemplateLocal pulls only
				// for a row that names one).
				if _, err := st.MarkTemplatePushPending(ctx, "tpl"); err != nil {
					t.Fatal(err)
				}
				claimed, claimedAt, ok, err := st.ClaimTemplatePush(ctx, "tpl")
				if err != nil || !ok {
					t.Fatalf("claim = %v, %v", ok, err)
				}
				if done, err := st.CompleteTemplatePush(ctx, "tpl", claimedAt, claimed.SnapshotChecksum,
					testHostAOCRRef("aocr.test/cluster/c1/templates/tpl:latest"), "sha256:d0"); !done || err != nil {
					t.Fatalf("complete = %v, %v", done, err)
				}
				if got, _ := st.GetTemplate(ctx, "tpl"); got.PushState != models.TemplatePushStateActive || got.RegistryRef == "" {
					t.Fatalf("restored row = %+v, want active with a registry ref", got)
				}
			}
			var rec *TemplateArtifactPushReconciler
			if tc.pusher {
				svc.templateArtifactPusher = &TemplateArtifactPusher{}
				rec = NewTemplateArtifactPushReconciler(svc.templateArtifactPusher, st, slog.New(slog.NewTextHandler(io.Discard, nil)), 1)
				svc.templateArtifactPushReconciler = rec
			}
			svc.SetTemplateSnapshotter(&fakeTemplateSnapshotter{format: "v9.0.0", nestedVirt: "off", checksum: "sha256:new|sha256:new"})
			svc.SetTemplateCIDAllocator(&fakeCIDAllocator{cid: 42})
			listed, _ := st.GetTemplate(ctx, "tpl")
			if err := svc.resaveTemplateSnapshot(ctx, listed); err != nil {
				t.Fatalf("re-save: %v", err)
			}
			got, _ := st.GetTemplate(ctx, "tpl")
			if got.PushState != tc.wantState || got.SnapshotChecksum != "sha256:new|sha256:new" {
				t.Fatalf("after the re-save: push %q checksum %q; want %q and the new snapshot", got.PushState, got.SnapshotChecksum, tc.wantState)
			}
			if kicked := rec != nil && len(rec.gate.wake) == 1; kicked != tc.wantKicked {
				t.Fatalf("push worker woken: %v, want %v", kicked, tc.wantKicked)
			}
		})
	}
}

// hookedPushDocker runs onPush as the registry push starts.
type hookedPushDocker struct {
	*fakeTemplatePushDocker
	onPush func()
}

func (h *hookedPushDocker) PushImage(ctx context.Context, req docker.PushImageRequest) (string, error) {
	if h.onPush != nil {
		h.onPush()
		h.onPush = nil
	}
	return h.fakeTemplatePushDocker.PushImage(ctx, req)
}

// A push that was running when a re-save landed ends 'pending', so the push
// worker's next sweep pushes the new copy; that one ends 'active'.
func TestTemplatePushInFlightDuringAResavePushesAgain(t *testing.T) {
	setTemplateGOARCH(t, "arm64")
	ctx := context.Background()
	svc, st, _ := newHealthHarness(t)
	svc.SetTemplateSnapshotFormats(&fakeTemplateFormats{binary: "v9.0.0"})
	dk := &hookedPushDocker{fakeTemplatePushDocker: &fakeTemplatePushDocker{digest: "sha256:d"}}
	rec, templatesDir := newTestTemplateReconciler(t, svc.TemplatePushStore(st), dk)
	svc.templateArtifactPusher = rec.pusher
	svc.templateArtifactPushReconciler = rec
	tpl := seedTemplateFormat(t, st, templatesDir, "tpl", "v8.0.0")
	if _, err := st.MarkTemplatePushPending(ctx, "tpl"); err != nil {
		t.Fatal(err)
	}
	svc.SetTemplateSnapshotter(&fakeTemplateSnapshotter{format: "v9.0.0", checksum: "sha256:new|sha256:new"})
	svc.SetTemplateCIDAllocator(&fakeCIDAllocator{cid: 42})
	dk.onPush = func() {
		if err := svc.resaveTemplateSnapshot(ctx, tpl); err != nil {
			t.Errorf("re-save during the push: %v", err)
		}
	}
	if stats, err := rec.RunOnce(ctx); err != nil || stats.Succeeded != 1 {
		t.Fatalf("first push = %+v, %v", stats, err)
	}
	got, _ := st.GetTemplate(ctx, "tpl")
	if got.PushState != models.TemplatePushStatePending || got.SnapshotChecksum != "sha256:new|sha256:new" {
		t.Fatalf("after a push that raced the re-save: %q %q; want pending and the new snapshot", got.PushState, got.SnapshotChecksum)
	}
	if stats, err := rec.RunOnce(ctx); err != nil || stats.Succeeded != 1 {
		t.Fatalf("second push = %+v, %v", stats, err)
	}
	if got, _ := st.GetTemplate(ctx, "tpl"); got.PushState != models.TemplatePushStateActive {
		t.Fatalf("after the second push: %q, want active", got.PushState)
	}
	dk.mu.Lock()
	pushes := len(dk.pushCalls)
	dk.mu.Unlock()
	if pushes != 2 {
		t.Fatalf("registry pushes = %d, want 2", pushes)
	}
}

// The artifact's manifest carries the snapshot's format, never
// "unreadable": that is only what this node's binary said.
func TestArtifactSnapshotFormat(t *testing.T) {
	for in, want := range map[string]string{"v9.0.0": "v9.0.0", "": "", string(firecracker.SnapshotFormatUnreadable): ""} {
		if got := artifactSnapshotFormat(in); got != want {
			t.Fatalf("artifactSnapshotFormat(%q) = %q, want %q", in, got, want)
		}
	}
}

// A real pull of a row with no format learns the snapshot's format, tied
// to the row's checksum: from the manifest when it names that snapshot,
// else from a describe of the pulled state file, only after its checksum
// is checked. A row with no checksum learns nothing: its files were
// checked only against the manifest that came with them. A row that has
// its format already is not described. Only a known format is written,
// and a failed write does not fail the pull.
func TestEnsureTemplateLocalLearnsTheFormat(t *testing.T) {
	mem, state := []byte("m"), []byte("s")
	checksum := "sha256:" + sha256hex(mem) + "|sha256:" + sha256hex(state)
	for _, tc := range []struct {
		name           string
		rowChecksum    string
		rowFormat      string
		manifestSum    string
		manifestFormat string
		describe       string
		describeErr    error
		closeStore     bool
		wantErr        bool
		wantDescribed  bool
		wantFormat     string
	}{
		{name: "format in the manifest", rowChecksum: checksum, manifestSum: checksum, manifestFormat: "v9.0.0", wantFormat: "v9.0.0"},
		{name: "manifest names another snapshot", rowChecksum: checksum, manifestSum: "sha256:aa|sha256:bb", manifestFormat: "v9.0.0",
			describe: "v8.0.0", wantDescribed: true, wantFormat: "v8.0.0"},
		{name: "described after the check", rowChecksum: checksum, describe: "v8.0.0", wantDescribed: true, wantFormat: "v8.0.0"},
		{name: "no answer", rowChecksum: checksum, wantDescribed: true},
		{name: "describe fails", rowChecksum: checksum, describeErr: errors.New("timed out"), wantDescribed: true},
		{name: "files fail the check", rowChecksum: "sha256:aa|sha256:bb", describe: "v8.0.0", wantErr: true},
		{name: "no row checksum", manifestSum: checksum, manifestFormat: "v9.0.0", describe: "v8.0.0"},
		{name: "row has its format", rowChecksum: checksum, rowFormat: "v9.0.0", describe: "v8.0.0", wantFormat: "v9.0.0"},
		{name: "write fails", rowChecksum: checksum, manifestSum: checksum, manifestFormat: "v9.0.0", closeStore: true, wantFormat: "v9.0.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			svc, st, _ := newHealthHarness(t)
			now := time.Now().UTC()
			row := &models.Template{ID: "tpl", Image: "docker://alpine:3.19", Status: models.TemplateStatusReady,
				HasSnapshot: true, SnapshotChecksum: tc.rowChecksum, SnapshotFormat: tc.rowFormat, CreatedAt: now, UpdatedAt: now,
				RegistryRef: testHostAOCRRef("aocr.test/cluster/c1/templates/tpl:latest")}
			if err := st.CreateTemplate(ctx, row); err != nil {
				t.Fatal(err)
			}
			formats := &fakeTemplateFormats{binary: "v9.0.0", answers: map[string]string{"tpl.partial": tc.describe},
				errs: map[string]error{"tpl.partial": tc.describeErr}}
			svc.SetTemplateSnapshotFormats(formats)
			dk := &fakeTemplatePullDocker{exportBody: buildArtifactSaveBytes(t, TemplateArtifactManifest{
				SchemaVersion: TemplateArtifactSchemaVersion, TemplateID: "tpl",
				SnapshotChecksum: tc.manifestSum, SnapshotFormat: tc.manifestFormat,
			}, []byte("r"), mem, state)}
			tplDir := t.TempDir()
			svc.AttachTemplateArtifactPuller(newTestPuller(t, dk, tplDir))
			tpl, err := st.GetTemplate(ctx, "tpl")
			if err != nil {
				t.Fatal(err)
			}
			if tc.closeStore {
				if err := st.Close(); err != nil {
					t.Fatal(err)
				}
			}
			err = svc.EnsureTemplateLocal(ctx, tpl)
			if (err != nil) != tc.wantErr {
				t.Fatalf("EnsureTemplateLocal = %v, want error %v", err, tc.wantErr)
			}
			described := formats.describedDirs()
			if (len(described) == 1) != tc.wantDescribed || len(described) > 1 {
				t.Fatalf("described %v, want %v", described, tc.wantDescribed)
			}
			if tc.wantDescribed && described[0] != "tpl.partial|"+tc.rowChecksum {
				t.Fatalf("described %q, want the checked staging copy with the row's checksum", described[0])
			}
			_, statErr := os.Stat(filepath.Join(tplDir, "tpl", snapshotStateFilename))
			if tc.wantErr {
				if statErr == nil {
					t.Fatal("a failed pull left its files in place")
				}
				return
			}
			if statErr != nil {
				t.Fatalf("pulled files not in place: %v", statErr)
			}
			if tpl.SnapshotFormat != tc.wantFormat {
				t.Fatalf("the create's row: format %q, want %q", tpl.SnapshotFormat, tc.wantFormat)
			}
			if tc.closeStore {
				return
			}
			if got, _ := st.GetTemplate(ctx, "tpl"); got.SnapshotFormat != tc.wantFormat {
				t.Fatalf("stored row: format %q, want %q", got.SnapshotFormat, tc.wantFormat)
			}
		})
	}
}

// Creates and the start sweep share one re-save worker: however many
// templates need a new save at once, one template VM saves at a time, and
// each of them is saved once.
func TestTemplateResavesRunOneAtATime(t *testing.T) {
	setTemplateGOARCH(t, "arm64")
	ctx := context.Background()
	svc, st, templatesDir := newHealthHarness(t)
	svc.SetTemplateSnapshotFormats(&fakeTemplateFormats{binary: "v9.0.0"})
	const n = 8
	for i := range n {
		seedTemplateFormat(t, st, templatesDir, fmt.Sprintf("tpl-%d", i), "v8.0.0")
	}
	gate := make(chan struct{})
	snapper := &serialSnapshotter{inner: &fakeTemplateSnapshotter{block: gate, format: "v9.0.0", checksum: "sha256:new|sha256:new"}}
	svc.SetTemplateSnapshotter(snapper)
	svc.SetTemplateCIDAllocator(&fakeCIDAllocator{cid: 42})

	// Creates report half of them, twice; the start sweep finds the rest.
	for range 2 {
		for i := range n / 2 {
			svc.ResaveTemplateForFormat(fmt.Sprintf("tpl-%d", i))
		}
	}
	svc.ResaveTemplateSnapshotsForNestedVirtAtStart(ctx)
	for saved := 0; saved < n; saved++ {
		if !waitFor(10*time.Second, func() bool { return snapper.inFlight.Load() >= 1 }) {
			t.Fatalf("%d of %d templates saved; the next save never started", saved, n)
		}
		// Room for any other save to start alongside this one.
		waitFor(100*time.Millisecond, func() bool { return snapper.inFlight.Load() > 1 })
		gate <- struct{}{}
	}
	if !svc.WaitForTemplateRebuilds(10 * time.Second) {
		t.Fatal("the re-saves did not finish")
	}
	if most := snapper.most.Load(); most != 1 {
		t.Fatalf("%d template VMs saved at once, want 1", most)
	}
	if snapper.inner.calls != n {
		t.Fatalf("%d saves for %d templates", snapper.inner.calls, n)
	}
	for i := range n {
		if got, _ := st.GetTemplate(ctx, fmt.Sprintf("tpl-%d", i)); got.SnapshotFormat != "v9.0.0" {
			t.Fatalf("tpl-%d format %q after the re-saves, want v9.0.0", i, got.SnapshotFormat)
		}
	}
}

// The format seam's edges: the save timeout's default, the seam wired after
// the puller, and store errors, which leave the format unknown (never
// judged) and are not "the template moved on".
func TestTemplateFormatEdges(t *testing.T) {
	ctx := context.Background()
	t.Run("save timeout", func(t *testing.T) {
		for _, tc := range []struct{ set, want time.Duration }{
			{0, defaultTemplateBuildTimeout},
			{time.Minute, time.Minute},
		} {
			svc := &Service{}
			svc.cfg.FirecrackerTemplateBuildTimeout = tc.set
			if got := svc.templateSaveTimeout(); got != tc.want {
				t.Fatalf("build timeout %v: save timeout %v, want %v", tc.set, got, tc.want)
			}
		}
	})
	t.Run("seam wired after the puller", func(t *testing.T) {
		svc := &Service{}
		svc.AttachTemplateArtifactPuller(newTestPuller(t, &fakeTemplatePullDocker{}, t.TempDir()))
		formats := &fakeTemplateFormats{}
		svc.SetTemplateSnapshotFormats(formats)
		if svc.templateArtifactPuller.formats != formats {
			t.Fatal("the puller did not get the format seam")
		}
	})
	t.Run("store errors", func(t *testing.T) {
		svc, st, templatesDir := newHealthHarness(t)
		svc.SetTemplateSnapshotFormats(&fakeTemplateFormats{binary: "v9.0.0", answers: map[string]string{"tpl": "v8.0.0"}})
		svc.SetTemplateSnapshotter(&fakeTemplateSnapshotter{format: "v9.0.0"})
		svc.SetTemplateCIDAllocator(&fakeCIDAllocator{cid: 42})
		tpl := seedTemplateFormat(t, st, templatesDir, "tpl", "")
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		svc.describeTemplateFormat(ctx, tpl)
		if tpl.SnapshotFormat != "" {
			t.Fatalf("format %q set, but the store did not keep it", tpl.SnapshotFormat)
		}
		if err := svc.resaveTemplateSnapshot(ctx, tpl); err == nil || errors.Is(err, errTemplateMovedOn) {
			t.Fatalf("re-save with the store closed = %v, want its error", err)
		}
	})
}
