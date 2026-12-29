package service

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

const recreateWarning = "template must be created again"

// recreateWarnings counts the recreate warnings in logs that name template id.
func recreateWarnings(logs, id string) int {
	n := 0
	for _, line := range strings.Split(logs, "\n") {
		if strings.Contains(line, recreateWarning) && strings.Contains(line, "template_id="+id+" ") {
			n++
		}
	}
	return n
}

// recreateDisk writes a template folder with a disk and, unless record is
// "", the disk record next to it, and returns the disk's path.
func recreateDisk(t *testing.T, record string) string {
	t.Helper()
	dir := t.TempDir()
	rootfs := filepath.Join(dir, "rootfs.ext4")
	if err := os.WriteFile(rootfs, []byte("ROOTFS"), 0o600); err != nil {
		t.Fatal(err)
	}
	if record != "" {
		if err := os.WriteFile(filepath.Join(dir, templateDiskRecordFilename), []byte(record), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return rootfs
}

// TestTemplateNeedsRecreate pins how a template counts as one whose
// sandboxes may have no DNS (#1792): no disk record of /etc/resolv.conf,
// and no writable-root snapshot whose init copied the resolvers in.
func TestTemplateNeedsRecreate(t *testing.T) {
	const readOnly = "sha256:dead|sha256:beef"
	writable := firecracker.JoinRootOverlayChecksum(readOnly, "cafe")
	const withResolv = `{"resolv_conf":true}`
	cases := []struct {
		name     string
		status   models.TemplateStatus
		checksum string
		record   string
		noRootfs bool
		readyAt  bool // it was ready once: snapshotting is then a rebuild (#2537)
		want     bool
	}{
		{name: "read-only root, disk built before the record", status: models.TemplateStatusReady, checksum: readOnly, want: true},
		{name: "read-only root, disk has resolv.conf", status: models.TemplateStatusReady, checksum: readOnly, record: withResolv},
		{name: "read-only root, record says no resolv.conf", status: models.TemplateStatusReady, checksum: readOnly, record: `{"resolv_conf":false}`, want: true},
		{name: "read-only root, record does not decode", status: models.TemplateStatusReady, checksum: readOnly, record: "{not json", want: true},
		{name: "writable root, disk built before the record", status: models.TemplateStatusReady, checksum: writable},
		{name: "no snapshot, disk built before the record", status: models.TemplateStatusReadyNoSnapshot, want: true},
		{name: "no snapshot, disk has resolv.conf", status: models.TemplateStatusReadyNoSnapshot, record: withResolv},
		{name: "unhealthy, writable root, disk built before the record", status: models.TemplateStatusUnhealthy, checksum: writable},
		{name: "unhealthy, read-only root, disk built before the record", status: models.TemplateStatusUnhealthy, checksum: readOnly, want: true},
		{name: "ready with no disk", status: models.TemplateStatusReady, checksum: readOnly, noRootfs: true},
		{name: "pending", status: models.TemplateStatusPending},
		{name: "building the disk", status: models.TemplateStatusBuildingRootfs},
		{name: "a first build snapshotting", status: models.TemplateStatusSnapshotting, checksum: readOnly},
		{name: "a rebuild snapshotting, read-only root, disk built before the record", status: models.TemplateStatusSnapshotting, checksum: readOnly, readyAt: true, want: true},
		{name: "a rebuild snapshotting, disk has resolv.conf", status: models.TemplateStatusSnapshotting, checksum: readOnly, record: withResolv, readyAt: true},
		{name: "failed", status: models.TemplateStatusFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tpl := &models.Template{ID: "tpl", Status: tc.status, SnapshotChecksum: tc.checksum, RootfsPath: recreateDisk(t, tc.record)}
			if tc.noRootfs {
				tpl.RootfsPath = ""
			}
			if tc.readyAt {
				at := time.Now().Add(-time.Hour)
				tpl.ReadyAt = &at
			}
			if got := templateNeedsRecreate(tpl); got != tc.want {
				t.Fatalf("templateNeedsRecreate = %v, want %v", got, tc.want)
			}
		})
	}
	// A re-save or a rebuild keeps the disk, and with it the record: the
	// sweep of old snapshot files must never take the record for one.
	if isTemplateSnapshotFile(templateDiskRecordFilename) {
		t.Fatalf("%s is taken for a snapshot file and would be removed", templateDiskRecordFilename)
	}
}

// TestListTemplatesCountingRecreate: each list counts the templates that
// need creating again into the gauge and returns the node's templates, and
// each one is warned about once per process, however often templates are
// listed.
func TestListTemplatesCountingRecreate(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newTemplateHarness(t)
	var logs bytes.Buffer
	svc.logger = slog.New(slog.NewTextHandler(&logs, nil))
	now := time.Now().UTC()
	for _, tpl := range []*models.Template{
		{ID: "tpl-a", Status: models.TemplateStatusReadyNoSnapshot, RootfsPath: recreateDisk(t, "")},
		{ID: "tpl-new", Status: models.TemplateStatusReadyNoSnapshot, RootfsPath: recreateDisk(t, `{"resolv_conf":true}`)},
		{ID: "tpl-b", Status: models.TemplateStatusReadyNoSnapshot, RootfsPath: recreateDisk(t, "")},
		{ID: "tpl-building", Status: models.TemplateStatusBuildingRootfs},
	} {
		tpl.Image, tpl.CreatedAt, tpl.UpdatedAt = "docker://alpine:3.19", now, now
		if err := st.CreateTemplate(ctx, tpl); err != nil {
			t.Fatal(err)
		}
	}

	step := func(name string, wantListed int, wantGauge int64, wantWarnings int) {
		t.Helper()
		listed, err := svc.ListTemplatesCountingRecreate(ctx)
		if err != nil || len(listed) != wantListed {
			t.Fatalf("%s: listed %d templates (%v), want %d", name, len(listed), err, wantListed)
		}
		if got := templatesNeedingRecreateGauge.Value(); got != wantGauge {
			t.Fatalf("%s: gauge = %d, want %d", name, got, wantGauge)
		}
		if got := strings.Count(logs.String(), recreateWarning); got != wantWarnings {
			t.Fatalf("%s: %d warnings, want %d:\n%s", name, got, wantWarnings, logs.String())
		}
	}
	step("start", 4, 2, 2)
	for _, id := range []string{"tpl-a", "tpl-b"} {
		if recreateWarnings(logs.String(), id) != 1 {
			t.Fatalf("no warning names %s:\n%s", id, logs.String())
		}
	}
	// The warning says what to do, and that sandboxd will not do it.
	for _, want := range []string{"bad address", "under a new name", "never rebuilds"} {
		if !strings.Contains(logs.String(), want) {
			t.Fatalf("the warning does not say %q:\n%s", want, logs.String())
		}
	}
	step("listed again", 4, 2, 2)
	for i, id := range []string{"tpl-b", "tpl-a", "tpl-new", "tpl-building"} {
		if err := st.DeleteTemplate(ctx, id); err != nil {
			t.Fatal(err)
		}
		step(id+" deleted", 3-i, max(int64(1-i), 0), 2)
	}

	// A list that fails is returned as it is, and leaves the gauge alone.
	templatesNeedingRecreateGauge.Set(7)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if listed, err := svc.ListTemplatesCountingRecreate(ctx); err == nil || listed != nil {
		t.Fatalf("a closed store listed %v, %v", listed, err)
	}
	if got := templatesNeedingRecreateGauge.Value(); got != 7 {
		t.Fatalf("a failed list set the gauge to %d", got)
	}
}

// TestFlagTemplatesNeedingRecreateAtStart: the start scan reads every
// template on the node; a store that cannot list is logged and skipped.
func TestFlagTemplatesNeedingRecreateAtStart(t *testing.T) {
	ctx := context.Background()
	svc, st, templatesDir := newTemplateHarness(t)
	var logs bytes.Buffer
	svc.logger = slog.New(slog.NewTextHandler(&logs, nil))
	now := time.Now().UTC()
	for _, id := range []string{"tpl-old", "tpl-new"} {
		dir := filepath.Join(templatesDir, id)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		rootfs := filepath.Join(dir, "rootfs.ext4")
		if err := os.WriteFile(rootfs, []byte("ROOTFS"), 0o600); err != nil {
			t.Fatal(err)
		}
		if id == "tpl-new" {
			if err := writeTemplateDiskRecord(dir, templateDiskRecord{ResolvConf: true}); err != nil {
				t.Fatal(err)
			}
		}
		if err := st.CreateTemplate(ctx, &models.Template{ID: id, Image: "docker://alpine:3.19",
			Status: models.TemplateStatusReadyNoSnapshot, RootfsPath: rootfs, CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	svc.FlagTemplatesNeedingRecreateAtStart(ctx)
	if got := templatesNeedingRecreateGauge.Value(); got != 1 {
		t.Fatalf("gauge = %d, want 1", got)
	}
	if !strings.Contains(logs.String(), "template_id=tpl-old") || strings.Contains(logs.String(), "template_id=tpl-new") {
		t.Fatalf("warnings:\n%s", logs.String())
	}

	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	svc.FlagTemplatesNeedingRecreateAtStart(ctx)
	if !strings.Contains(logs.String(), "flag templates needing recreate: list failed") {
		t.Fatalf("a failed list is not logged:\n%s", logs.String())
	}
	if got := templatesNeedingRecreateGauge.Value(); got != 1 {
		t.Fatalf("a failed list changed the gauge to %d", got)
	}
}

// TestFlagTemplatesNeedingRecreateWaitsForResaves: the start count leaves out
// a template whose snapshot a re-save is queued for or saving, and the count
// that runs when the re-saves end takes it in. A re-save that gives it a
// writable-root snapshot settles it, so it is never warned about; one that
// keeps a read-only root is counted and warned about then.
func TestFlagTemplatesNeedingRecreateWaitsForResaves(t *testing.T) {
	for _, tc := range []struct {
		name        string
		rootOverlay bool
		wantAfter   int64
	}{
		{name: "the re-save gives it a writable root", rootOverlay: true, wantAfter: 1},
		{name: "the re-save keeps a read-only root", wantAfter: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setTemplateGOARCH(t, "arm64") // nested virtualization is not judged here
			ctx := context.Background()
			svc, st, templatesDir := newHealthHarness(t)
			// A slow runner never makes the re-saves overdue here.
			svc.cfg.FirecrackerTemplateBuildTimeout = time.Hour
			logs := &syncWriter{}
			svc.logger = slog.New(slog.NewTextHandler(logs, nil))
			svc.SetTemplateSnapshotFormats(&fakeTemplateFormats{binary: "v9.0.0"})
			// All have a read-only-root snapshot and no disk record; only
			// tpl-resaved and tpl-queued are in a format this binary saves
			// again, one at a time.
			seedTemplateFormat(t, st, templatesDir, "tpl-resaved", "v8.0.0")
			seedTemplateFormat(t, st, templatesDir, "tpl-queued", "v8.0.0")
			seedTemplateFormat(t, st, templatesDir, "tpl-other", "v9.0.0")
			release := make(chan struct{})
			// Registered after the harness's wait for rebuilds, so it runs
			// first: a failed check never leaves the save held.
			let := sync.OnceFunc(func() { close(release) })
			t.Cleanup(let)
			svc.SetTemplateSnapshotter(&fakeTemplateSnapshotter{block: release, format: "v9.0.0", rootOverlay: tc.rootOverlay})
			svc.SetTemplateCIDAllocator(&fakeCIDAllocator{cid: 42})

			// As the daemon starts: queue the re-saves, then count. The
			// first re-save is held at its save, so one template is being
			// saved and the other waits in the queue.
			svc.ResaveTemplateSnapshotsForNestedVirtAtStart(ctx)
			svc.FlagTemplatesNeedingRecreateAtStart(ctx)
			if got := templatesNeedingRecreateGauge.Value(); got != 1 {
				t.Fatalf("while the re-saves run: gauge = %d, want 1 (tpl-other only)", got)
			}
			if recreateWarnings(logs.String(), "tpl-resaved")+recreateWarnings(logs.String(), "tpl-queued") != 0 || recreateWarnings(logs.String(), "tpl-other") != 1 {
				t.Fatalf("while the re-saves run, warnings:\n%s", logs.String())
			}

			let()
			if !svc.WaitForTemplateRebuilds(10 * time.Second) {
				t.Fatal("the re-save did not end")
			}
			for _, id := range []string{"tpl-resaved", "tpl-queued"} {
				if got, err := st.GetTemplate(ctx, id); err != nil || firecracker.HasRootOverlay(got.SnapshotChecksum) != tc.rootOverlay {
					t.Fatalf("%s after the re-save: %+v, %v", id, got, err)
				}
				if warned := recreateWarnings(logs.String(), id) == 1; warned != !tc.rootOverlay {
					t.Fatalf("after the re-saves, %s warned = %v, want %v:\n%s", id, warned, !tc.rootOverlay, logs.String())
				}
			}
			if got := templatesNeedingRecreateGauge.Value(); got != tc.wantAfter {
				t.Fatalf("after the re-saves: gauge = %d, want %d", got, tc.wantAfter)
			}
			if n := recreateWarnings(logs.String(), "tpl-other"); n != 1 {
				t.Fatalf("tpl-other warned %d times, want once", n)
			}
		})
	}
}

// recreateResaveHarness seeds tpl-a, in a snapshot format this binary saves
// again, and tpl-other, which needs recreating and is not saved again; both
// have a read-only-root snapshot and no disk record. A save of tpl-a waits
// for release (also called at cleanup) and gives it a writable root when
// rootOverlay is set. One save may take an hour, so nothing here is overdue
// unless a test says so.
func recreateResaveHarness(t *testing.T, rootOverlay bool) (*Service, *syncWriter, *fakeTemplateSnapshotter, func()) {
	t.Helper()
	setTemplateGOARCH(t, "arm64") // nested virtualization is not judged here
	svc, st, templatesDir := newHealthHarness(t)
	svc.cfg.FirecrackerTemplateBuildTimeout = time.Hour
	logs := &syncWriter{}
	svc.logger = slog.New(slog.NewTextHandler(logs, nil))
	svc.SetTemplateSnapshotFormats(&fakeTemplateFormats{binary: "v9.0.0"})
	seedTemplateFormat(t, st, templatesDir, "tpl-a", "v8.0.0")
	seedTemplateFormat(t, st, templatesDir, "tpl-other", "v9.0.0")
	block := make(chan struct{})
	release := sync.OnceFunc(func() { close(block) })
	t.Cleanup(release) // after the harness's wait for rebuilds, so it runs first
	snap := &fakeTemplateSnapshotter{block: block, format: "v9.0.0", rootOverlay: rootOverlay}
	svc.SetTemplateSnapshotter(snap)
	svc.SetTemplateCIDAllocator(&fakeCIDAllocator{cid: 42})
	return svc, logs, snap, release
}

// firstCountOnly runs f in the first count only. Later counts go straight
// on: unlike sync.OnceFunc, they do not wait for f to end, which would put
// the counts one after another by itself.
func firstCountOnly(f func()) func() {
	var ran atomic.Bool
	return func() {
		if ran.CompareAndSwap(false, true) {
			f()
		}
	}
}

// waitRecreateTest polls cond for up to 10 s.
func waitRecreateTest(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !cond(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("waited 10 s for %s", what)
		}
	}
}

func recreateCount(t *testing.T, svc *Service) int64 {
	t.Helper()
	if _, err := svc.ListTemplatesCountingRecreate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return templatesNeedingRecreateGauge.Value()
}

// TestTemplateRecreateCountReadsPendingBeforeTheList (the review's stale
// list): a re-save that ends after a count read the pending re-saves and
// before it listed the templates is still left out of that count. Read the
// other way round, the count sees the old read-only snapshot with no re-save
// pending, and warns about a template its re-save settled.
func TestTemplateRecreateCountReadsPendingBeforeTheList(t *testing.T) {
	svc, logs, _, release := recreateResaveHarness(t, true)
	svc.ResaveTemplateSnapshotsForNestedVirtAtStart(context.Background())
	svc.testAfterRecreateCountPending = firstCountOnly(func() {
		release()
		waitRecreateTest(t, "the re-save to end", func() bool { return len(svc.templateResavesPending().pending) == 0 })
	})
	if got := recreateCount(t, svc); got != 1 {
		t.Fatalf("a count across the end of the re-save: gauge = %d, want 1 (tpl-other only)", got)
	}
	if !svc.WaitForTemplateRebuilds(10 * time.Second) {
		t.Fatal("the re-saves did not end")
	}
	if got := templatesNeedingRecreateGauge.Value(); got != 1 {
		t.Fatalf("after the re-saves: gauge = %d, want 1", got)
	}
	if n := recreateWarnings(logs.String(), "tpl-a"); n != 0 {
		t.Fatalf("tpl-a, settled by its re-save, was warned about:\n%s", logs.String())
	}
}

// TestTemplateRecreateCountsRunOneAtATime (the review's slow list): the
// count that runs when the re-saves end waits for a list's count that
// started before them, so it sets the gauge last, from the new snapshot. A
// list that set the gauge after it would drop tpl-a, which still needs
// recreating, until the next list.
func TestTemplateRecreateCountsRunOneAtATime(t *testing.T) {
	svc, logs, _, release := recreateResaveHarness(t, false)
	svc.ResaveTemplateSnapshotsForNestedVirtAtStart(context.Background())
	// The worker's count waits until the test has read the gauge the list's
	// count set: else it could set its own first, once the list's count let
	// go of the count lock and before the list's caller read the gauge.
	gaugeRead := make(chan struct{})
	letWorker := sync.OnceFunc(func() { close(gaugeRead) })
	t.Cleanup(letWorker)
	var counts atomic.Int32
	svc.testAfterRecreateCountPending = func() {
		switch counts.Add(1) {
		case 1:
			release()
			waitRecreateTest(t, "the re-save to end", func() bool { return len(svc.templateResavesPending().pending) == 0 })
			// Time for the worker's count to run, if it did not wait for this one.
			if svc.WaitForTemplateRebuilds(300 * time.Millisecond) {
				t.Error("the worker's count ran while a list's count was running")
			}
		case 2:
			<-gaugeRead
		}
	}
	got := recreateCount(t, svc)
	letWorker()
	if got != 1 {
		t.Fatalf("the list's count: gauge = %d, want 1 (tpl-a was being saved)", got)
	}
	if !svc.WaitForTemplateRebuilds(10 * time.Second) {
		t.Fatal("the re-saves did not end")
	}
	if got := templatesNeedingRecreateGauge.Value(); got != 2 {
		t.Fatalf("after the re-saves: gauge = %d, want 2 (tpl-a keeps a read-only root)", got)
	}
	if n := recreateWarnings(logs.String(), "tpl-a"); n != 1 {
		t.Fatalf("tpl-a warned %d times, want once:\n%s", n, logs.String())
	}
}

// TestTemplateRecreateCountTakesInAnOverdueResave (the review's stuck
// re-save): once the save running now has had longer than one save may
// take, a template whose re-save is pending is counted, and its warning
// names the stuck re-save. The count when the re-saves end drops it from
// the gauge if the new snapshot settles it.
func TestTemplateRecreateCountTakesInAnOverdueResave(t *testing.T) {
	for _, tc := range []struct {
		name        string
		rootOverlay bool
		wantAfter   int64
	}{
		{name: "the re-save gives it a writable root", rootOverlay: true, wantAfter: 1},
		{name: "the re-save keeps a read-only root", wantAfter: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, logs, snap, release := recreateResaveHarness(t, tc.rootOverlay)
			ctx := context.Background()
			svc.ResaveTemplateSnapshotsForNestedVirtAtStart(ctx)
			svc.FlagTemplatesNeedingRecreateAtStart(ctx)
			if got := templatesNeedingRecreateGauge.Value(); got != 1 || recreateWarnings(logs.String(), "tpl-a") != 0 {
				t.Fatalf("at start: gauge = %d, want 1 and no warning for tpl-a:\n%s", got, logs.String())
			}
			// The worker took tpl-a two hours ago; one save may take one.
			waitRecreateTest(t, "the save to start", func() bool {
				snap.mu.Lock()
				defer snap.mu.Unlock()
				return snap.calls == 1
			})
			svc.templateResaveMu.Lock()
			svc.templateResaveSavingSince = time.Now().Add(-2 * time.Hour)
			svc.templateResaveMu.Unlock()
			if got := recreateCount(t, svc); got != 2 {
				t.Fatalf("with the re-save overdue: gauge = %d, want 2", got)
			}
			if recreateWarnings(logs.String(), "tpl-a") != 1 || !strings.Contains(logs.String(), "stuck_resave=tpl-a stuck_resave_running_for=2h0m0s") ||
				!strings.Contains(logs.String(), "pending behind a re-save that has run longer") {
				t.Fatalf("tpl-a's warning does not name the stuck re-save:\n%s", logs.String())
			}

			release()
			if !svc.WaitForTemplateRebuilds(10 * time.Second) {
				t.Fatal("the re-save did not end")
			}
			if got := templatesNeedingRecreateGauge.Value(); got != tc.wantAfter {
				t.Fatalf("after the re-save: gauge = %d, want %d", got, tc.wantAfter)
			}
			if n := recreateWarnings(logs.String(), "tpl-a"); n != 1 {
				t.Fatalf("tpl-a warned %d times, want once", n)
			}
		})
	}
}

// TestTemplateResaveStuckClock: a queue is stuck only when the save running
// now has had its time limit. Time in the queue does not count, so a long
// queue that keeps moving is never stuck (the review's healthy queue: it
// counted from queue time and warned about templates still waiting their
// turn).
func TestTemplateResaveStuckClock(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name  string
		since time.Time
		want  bool
	}{
		{"between saves", time.Time{}, false},
		{"a save inside its limit", now.Add(-59 * time.Minute), false},
		{"a save at its limit", now.Add(-time.Hour), true},
		{"a save past its limit", now.Add(-2 * time.Hour), true},
	} {
		if got := (templateResaveWait{savingSince: tc.since}).stuck(now, time.Hour); got != tc.want {
			t.Errorf("%s: stuck = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestTemplateResaveClockRestartsWithEachSave: each save gets its own clock
// (and number), from when the worker takes it, and the clock stops when the
// save ends. A template queued again while its save runs is waiting, not
// stuck: the second save's clock starts when it starts.
func TestTemplateResaveClockRestartsWithEachSave(t *testing.T) {
	svc, _, snap, release := recreateResaveHarness(t, false)
	calls := func() int {
		snap.mu.Lock()
		defer snap.mu.Unlock()
		return snap.calls
	}
	// The first save fails, so the second one saves again (a template a
	// save already fixed is left alone).
	snap.err = errors.New("save failed")
	svc.ResaveTemplateSnapshotsForNestedVirtAtStart(context.Background())
	waitRecreateTest(t, "the first save", func() bool { return calls() == 1 })
	first := svc.templateResavesPending()
	second := make(chan struct{})
	letSecond := sync.OnceFunc(func() { close(second) })
	t.Cleanup(letSecond)
	snap.mu.Lock()
	snap.err, snap.block = nil, second
	snap.mu.Unlock()

	svc.queueTemplateResave("tpl-a")
	beforeSecond := time.Now()
	release()
	waitRecreateTest(t, "the second save", func() bool { return calls() == 2 })
	wait := svc.templateResavesPending()
	svc.templateResaveMu.Lock()
	seq := svc.templateResaveSaveSeq
	svc.templateResaveMu.Unlock()
	if _, ok := wait.pending["tpl-a"]; !ok || wait.saving != "tpl-a" || wait.savingSince.Before(beforeSecond) || seq != 2 {
		t.Fatalf("during the second save: %+v (save %d), want tpl-a saving since %v or later, save 2", wait, seq, beforeSecond)
	}
	if first.savingSince.IsZero() || !first.savingSince.Before(wait.savingSince) {
		t.Fatalf("the clock did not restart: first save from %v, second from %v", first.savingSince, wait.savingSince)
	}
	if got := recreateCount(t, svc); got != 1 {
		t.Fatalf("during the second save: gauge = %d, want 1 (tpl-a is not overdue)", got)
	}
	letSecond()
	if !svc.WaitForTemplateRebuilds(10 * time.Second) {
		t.Fatal("the re-saves did not end")
	}
	if wait := svc.templateResavesPending(); len(wait.pending) != 0 || !wait.savingSince.IsZero() {
		t.Fatalf("after the re-saves: %+v", wait)
	}
}

// TestStuckTemplateResaveIsFlaggedWithoutAList (the review's stuck save,
// seen by no one until a list): a save still running at its time limit is
// reported then, with no list: a warning that names it, even when it needs
// no recreate, the stuck gauge, and a count that takes in the templates
// waiting behind it. The gauge clears when that save ends.
func TestStuckTemplateResaveIsFlaggedWithoutAList(t *testing.T) {
	t.Cleanup(func() { templateResavesStuckGauge.Set(0) })
	svc, logs, _, release := recreateResaveHarness(t, false)
	svc.cfg.FirecrackerTemplateBuildTimeout = 50 * time.Millisecond
	// tpl-settled needs a re-save but no recreate: its disk has resolv.conf.
	settled := seedTemplateFormat(t, svc.store, svc.cfg.FirecrackerTemplatesDir, "tpl-settled", "v8.0.0")
	if err := writeTemplateDiskRecord(filepath.Dir(settled.RootfsPath), templateDiskRecord{ResolvConf: true}); err != nil {
		t.Fatal(err)
	}
	// Both gauges are process-wide: start them from values no count sets.
	templateResavesStuckGauge.Set(0)
	templatesNeedingRecreateGauge.Set(-1)
	svc.ResaveTemplateForFormat("tpl-settled") // saved first, and it hangs
	svc.ResaveTemplateForFormat("tpl-a")       // waits behind it

	waitRecreateTest(t, "the stuck gauge", func() bool { return templateResavesStuckGauge.Value() == 1 })
	// The stuck save's count: tpl-other, and tpl-a waiting behind it.
	waitRecreateTest(t, "the count of the stuck queue", func() bool { return templatesNeedingRecreateGauge.Value() == 2 })
	out := logs.String()
	if !strings.Contains(out, "has run past its time limit") || !strings.Contains(out, "template_id=tpl-settled limit=50ms queued_behind_it=1") {
		t.Fatalf("no warning names the stuck save:\n%s", out)
	}
	if recreateWarnings(out, "tpl-a") != 1 || !strings.Contains(out, "stuck_resave=tpl-settled") {
		t.Fatalf("tpl-a's warning does not name the save it waits for:\n%s", out)
	}
	release()
	if !svc.WaitForTemplateRebuilds(10 * time.Second) {
		t.Fatal("the re-saves did not end")
	}
	if got := templateResavesStuckGauge.Value(); got != 0 {
		t.Fatalf("after the stuck save ended: stuck gauge = %d, want 0", got)
	}
	if !strings.Contains(logs.String(), "ran past its time limit has ended") {
		t.Fatalf("the end of the stuck save is not logged:\n%s", logs.String())
	}
}

// TestStuckTemplateResaveThatFailsClearsTheGauge (#2018): a stuck save
// usually ends with an error, past its deadline, not with a save that
// worked. Its end clears the stuck gauge all the same; left at 1, an alert
// on aerolvm_firecracker_template_resaves_stuck would never clear.
func TestStuckTemplateResaveThatFailsClearsTheGauge(t *testing.T) {
	t.Cleanup(func() { templateResavesStuckGauge.Set(0) })
	svc, _, snap, release := recreateResaveHarness(t, false)
	svc.cfg.FirecrackerTemplateBuildTimeout = 50 * time.Millisecond
	templateResavesStuckGauge.Set(0)
	svc.ResaveTemplateForFormat("tpl-a")
	waitRecreateTest(t, "the stuck gauge", func() bool { return templateResavesStuckGauge.Value() == 1 })
	snap.mu.Lock()
	snap.lateErr = errors.New("snapshot failed past its deadline")
	snap.mu.Unlock()
	release()
	if !svc.WaitForTemplateRebuilds(10 * time.Second) {
		t.Fatal("the re-save did not end")
	}
	if got := templateResavesStuckGauge.Value(); got != 0 {
		t.Fatalf("after the stuck save failed: stuck gauge = %d, want 0 (pending %+v)", got, svc.templateResavesPending())
	}
}

// TestStuckTemplateResaveTimerAfterTheSave: a timer that fires once its
// save has ended, or for an earlier save, flags nothing, so the gauge is
// never left set by a timer that lost the race with the save's end.
func TestStuckTemplateResaveTimerAfterTheSave(t *testing.T) {
	t.Cleanup(func() { templateResavesStuckGauge.Set(0) })
	svc, logs, _, _ := recreateResaveHarness(t, false)
	svc.templateResaveMu.Lock()
	svc.templateResaveSaving, svc.templateResaveSaveSeq = "tpl-a", 5
	svc.templateResaveMu.Unlock()

	svc.flagStuckTemplateResave("tpl-a", 5, time.Minute) // the save ended: no clock
	svc.templateResaveMu.Lock()
	svc.templateResaveSavingSince = time.Now()
	svc.templateResaveMu.Unlock()
	svc.flagStuckTemplateResave("tpl-a", 4, time.Minute) // an earlier save's timer
	if got := templateResavesStuckGauge.Value(); got != 0 || strings.Contains(logs.String(), "past its time limit") {
		t.Fatalf("a late timer flagged a save: gauge %d\n%s", got, logs.String())
	}

	svc.flagStuckTemplateResave("tpl-a", 5, time.Minute) // the save runs on
	if got := templateResavesStuckGauge.Value(); got != 1 {
		t.Fatalf("stuck gauge = %d, want 1", got)
	}
	svc.endTemplateResave("tpl-a")
	if got := templateResavesStuckGauge.Value(); got != 0 {
		t.Fatalf("after the save's end: stuck gauge = %d, want 0", got)
	}
	svc.flagStuckTemplateResave("tpl-a", 5, time.Minute) // fired as it ended
	if got := templateResavesStuckGauge.Value(); got != 0 {
		t.Fatalf("a timer after the end set the gauge again: %d", got)
	}
}

// TestTemplateListsShareOneCount (the review's GETs in a line): calls at
// once share a count, so 16 of them cost two counts, not 16 one after
// another. Every call gets a count that started after it was made: the
// calls made while a count runs wait for the next one, which sees what
// changed meanwhile.
func TestTemplateListsShareOneCount(t *testing.T) {
	svc, _, _, _ := recreateResaveHarness(t, false)
	ctx := context.Background()
	var counts, joins atomic.Int32
	svc.testOnRecreateListJoin = func() { joins.Add(1) }
	letFirst := make(chan struct{})
	svc.testAfterRecreateCountPending = func() {
		n := counts.Add(1)
		// Each count adds a template before its list, so a list shows
		// which counts had started when it was read.
		if err := svc.store.CreateTemplate(ctx, &models.Template{ID: fmt.Sprintf("seq-%d", n), Image: "docker://seq:1",
			Status: models.TemplateStatusReady}); err != nil {
			t.Error(err)
		}
		if n == 1 {
			<-letFirst
		}
	}
	ids := func(templates []*models.Template) map[string]bool {
		out := map[string]bool{}
		for _, tpl := range templates {
			out[tpl.ID] = true
		}
		return out
	}

	firstDone := make(chan map[string]bool, 1)
	go func() {
		templates, err := svc.ListTemplatesCountingRecreate(ctx)
		if err != nil {
			t.Error(err)
		}
		firstDone <- ids(templates)
	}()
	waitRecreateTest(t, "the first count", func() bool { return counts.Load() == 1 })

	results := make(chan map[string]bool, 16)
	for range 16 {
		go func() {
			templates, err := svc.ListTemplatesCountingRecreate(ctx)
			if err != nil {
				t.Error(err)
			}
			results <- ids(templates)
		}()
	}
	waitRecreateTest(t, "every call to join", func() bool { return joins.Load() == 17 })
	close(letFirst)

	if got := <-firstDone; !got["seq-1"] || got["seq-2"] {
		t.Fatalf("the first call's list = %v, want the first count's", got)
	}
	for range 16 {
		if got := <-results; !got["seq-2"] {
			t.Fatalf("a call made during the first count got a list without seq-2 (%v): a count from before it", got)
		}
	}
	if n := counts.Load(); n != 2 {
		t.Fatalf("17 calls ran %d counts, want 2", n)
	}
}

// TestTemplateListCallerThatLeaves: a call whose client leaves stops
// waiting at once, and the count it started still runs, for the calls that
// joined it and for the gauge. The count does not run on that client's
// context.
func TestTemplateListCallerThatLeaves(t *testing.T) {
	svc, _, _, _ := recreateResaveHarness(t, false)
	var counts, joins atomic.Int32
	svc.testOnRecreateListJoin = func() { joins.Add(1) }
	letFirst := make(chan struct{})
	svc.testAfterRecreateCountPending = func() {
		if counts.Add(1) == 1 {
			<-letFirst
		}
	}
	go func() { _, _ = svc.ListTemplatesCountingRecreate(context.Background()) }()
	waitRecreateTest(t, "the first count", func() bool { return counts.Load() == 1 })

	leaverCtx, leave := context.WithCancel(context.Background())
	leaverDone := make(chan error, 1)
	go func() {
		_, err := svc.ListTemplatesCountingRecreate(leaverCtx) // starts the second count
		leaverDone <- err
	}()
	waitRecreateTest(t, "the leaver to join", func() bool { return joins.Load() == 2 })
	type result struct {
		n   int
		err error
	}
	stayerDone := make(chan result, 1)
	go func() {
		templates, err := svc.ListTemplatesCountingRecreate(context.Background())
		stayerDone <- result{len(templates), err}
	}()
	waitRecreateTest(t, "the stayer to join", func() bool { return joins.Load() == 3 })

	leave()
	if err := <-leaverDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("the caller that left got %v, want context.Canceled", err)
	}
	close(letFirst)
	if got := <-stayerDone; got.err != nil || got.n != 2 {
		t.Fatalf("the caller that stayed got %d templates, %v: the count ran on the leaver's context", got.n, got.err)
	}
	if n := counts.Load(); n != 2 {
		t.Fatalf("%d counts ran, want 2", n)
	}
}

// TestTemplateDiskRecordTravelsWithThePush: a pushed template carries its
// disk's record, and a pull puts it next to the pulled disk, so a node that
// pulls back a template built with /etc/resolv.conf does not warn about it.
// Only a record that decodes travels, written again from what it decodes
// to.
func TestTemplateDiskRecordTravelsWithThePush(t *testing.T) {
	mem, state := []byte("mem-bytes"), []byte("state-bytes")
	checksum := "sha256:" + sha256hex(mem) + "|sha256:" + sha256hex(state)
	for _, tc := range []struct {
		name       string
		record     []string // the record next to the pushed disk; none for no record
		wantRecord string   // the pulled record; "" for none
		wantFlag   bool
	}{
		{name: "the disk has resolv.conf", record: []string{`{"resolv_conf":true}`}, wantRecord: `{"resolv_conf":true}`},
		{name: "a newer record's other fields", record: []string{`{"resolv_conf":true,"later":1}`}, wantRecord: `{"resolv_conf":true}`},
		{name: "the disk has no resolv.conf", record: []string{`{"resolv_conf":false}`}, wantRecord: `{"resolv_conf":false}`, wantFlag: true},
		{name: "a disk built before the record", wantFlag: true},
		{name: "a record that does not decode", record: []string{"{not json"}, wantFlag: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const id = "tpl"
			manifest := TemplateArtifactManifest{SchemaVersion: TemplateArtifactSchemaVersion, TemplateID: id, SnapshotChecksum: checksum}
			dk := &fakeTemplatePullDocker{exportBody: buildArtifactSaveBytes(t, manifest, []byte("rootfs"), mem, state, tc.record...)}
			templatesDir := t.TempDir()
			tpl := &models.Template{ID: id, RegistryRef: "aocr.test/c/templates/tpl:latest", SnapshotChecksum: checksum}
			if err := newTestPuller(t, dk, templatesDir).PullOnce(context.Background(), tpl); err != nil {
				t.Fatalf("PullOnce: %v", err)
			}
			got, err := os.ReadFile(filepath.Join(templatesDir, id, templateDiskRecordFilename))
			if tc.wantRecord == "" {
				if !os.IsNotExist(err) {
					t.Fatalf("pulled a record %q (%v), want none", got, err)
				}
			} else if err != nil || string(got) != tc.wantRecord {
				t.Fatalf("pulled record %q (%v), want %q", got, err, tc.wantRecord)
			}
			pulled := &models.Template{ID: id, Status: models.TemplateStatusReady, SnapshotChecksum: checksum,
				RootfsPath: filepath.Join(templatesDir, id, templateRootfsFilename)}
			if templateNeedsRecreate(pulled) != tc.wantFlag {
				t.Fatalf("the pulled template needs recreating = %v, want %v", !tc.wantFlag, tc.wantFlag)
			}
		})
	}

	// A record in the artifact that is too big or does not decode is left
	// out, and the pull goes on: the template only looks old.
	for name, body := range map[string][]byte{
		"too big":         []byte(`{"resolv_conf":true}` + strings.Repeat(" ", maxTemplateDiskRecordBytes)),
		"does not decode": []byte(`{"resolv_conf":`),
	} {
		t.Run("pulled record "+name, func(t *testing.T) {
			out := t.TempDir()
			if _, err := extractTemplateArtifactsFromLayer(bytes.NewReader(recordLayer(t, mem, state, body)), out); err != nil {
				t.Fatalf("extract: %v", err)
			}
			if _, err := os.Stat(filepath.Join(out, templateDiskRecordFilename)); !os.IsNotExist(err) {
				t.Fatalf("a bad record was written: %v", err)
			}
		})
	}

	// A record the pull cannot read or write fails the pull, as any other
	// file of the artifact does; PullOnce then throws the staging folder away.
	t.Run("pulled record cut short", func(t *testing.T) {
		layer := recordLayer(t, mem, state, []byte(`{"resolv_conf":true}`))
		// The record is the last entry: keep its header and 5 bytes of it,
		// not the rest of its block nor the two end blocks.
		layer = layer[:len(layer)-1024-512+5]
		if _, err := extractTemplateArtifactsFromLayer(bytes.NewReader(layer), t.TempDir()); err == nil || !strings.Contains(err.Error(), "read "+templateDiskRecordFilename) {
			t.Fatalf("extract = %v, want a read error for the record", err)
		}
	})
	t.Run("pulled record cannot be written", func(t *testing.T) {
		out := t.TempDir()
		if err := os.Mkdir(filepath.Join(out, templateDiskRecordFilename), 0o755); err != nil {
			t.Fatal(err)
		}
		layer := recordLayer(t, mem, state, []byte(`{"resolv_conf":true}`))
		if _, err := extractTemplateArtifactsFromLayer(bytes.NewReader(layer), out); err == nil || !strings.Contains(err.Error(), "write "+templateDiskRecordFilename) {
			t.Fatalf("extract = %v, want a write error for the record", err)
		}
	})

	// A push whose reader goes away at the record fails, as for any other
	// file: the reader takes every byte before the record, then stops.
	t.Run("the push stops at the record", func(t *testing.T) {
		dir := t.TempDir()
		paths := map[string]string{}
		for name, body := range map[string][]byte{templateRootfsFilename: []byte("rootfs"), snapshotMemoryFilename: mem, snapshotStateFilename: state} {
			paths[name] = filepath.Join(dir, name)
			if err := os.WriteFile(paths[name], body, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		push := func(read func(*io.PipeReader)) error {
			pr, pw := io.Pipe()
			errCh := make(chan error, 1)
			go func() {
				errCh <- writeTemplateArtifactTar(pw, TemplateArtifactManifest{SchemaVersion: TemplateArtifactSchemaVersion},
					paths[templateRootfsFilename], paths[snapshotMemoryFilename], paths[snapshotStateFilename], "")
			}()
			read(pr)
			return <-errCh
		}
		var whole []byte
		if err := push(func(pr *io.PipeReader) { whole, _ = io.ReadAll(pr) }); err != nil {
			t.Fatal(err)
		}
		if err := writeTemplateDiskRecord(dir, templateDiskRecord{ResolvConf: true}); err != nil {
			t.Fatal(err)
		}
		stop := errors.New("the registry went away")
		err := push(func(pr *io.PipeReader) {
			// Without the record, the tar is those bytes and two end blocks.
			if _, err := io.ReadFull(pr, make([]byte, len(whole)-1024)); err != nil {
				t.Errorf("read before the record: %v", err)
			}
			_ = pr.CloseWithError(stop)
		})
		if !errors.Is(err, stop) || !strings.Contains(err.Error(), "tar "+templateDiskRecordFilename) {
			t.Fatalf("push = %v, want the record's write to fail", err)
		}
	})
}

// recordLayer is an artifact layer tar with a record entry last, holding body.
func recordLayer(t *testing.T, mem, state, body []byte) []byte {
	t.Helper()
	manifestJSON, _ := json.Marshal(TemplateArtifactManifest{SchemaVersion: TemplateArtifactSchemaVersion})
	var layer bytes.Buffer
	tw := tar.NewWriter(&layer)
	for _, f := range []struct {
		name string
		body []byte
	}{
		{templateManifestFilename, manifestJSON}, {templateRootfsFilename, []byte("r")},
		{snapshotMemoryFilename, mem}, {snapshotStateFilename, state}, {templateDiskRecordFilename, body},
	} {
		if err := writeTarRegular(tw, f.name, int64(len(f.body)), nil, f.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return layer.Bytes()
}

// TestCreateTemplate_RecordsTheDisksResolvConf: a template build writes what
// the builder put on the disk next to it, before the row says the disk is
// usable, so a template built from now on is never warned about. A record
// that cannot be written leaves the template looking old: a false warning,
// never a missed one.
func TestCreateTemplate_RecordsTheDisksResolvConf(t *testing.T) {
	cases := []struct {
		name       string
		resolvConf bool
		blockWrite bool
		wantFlag   bool
	}{
		{name: "the disk has resolv.conf", resolvConf: true},
		{name: "the disk has no resolv.conf", wantFlag: true},
		{name: "the record cannot be written", resolvConf: true, blockWrite: true, wantFlag: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			svc, st, templatesDir := newTemplateHarness(t)
			// The build goroutine logs while the test reads.
			logs := &syncWriter{}
			svc.logger = slog.New(slog.NewTextHandler(logs, nil))
			svc.SetTemplateBuilder(&fakeTemplateBuilder{resolvConf: tc.resolvConf})
			record := filepath.Join(templatesDir, "tpl", templateDiskRecordFilename)
			if tc.blockWrite {
				// A folder where the record goes: the write fails.
				if err := os.MkdirAll(record, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := svc.CreateTemplate(ctx, models.CreateTemplateRequest{ID: "tpl", Image: "docker://alpine:3.19"}); err != nil {
				t.Fatal(err)
			}
			got := waitForStatus(t, st, "tpl", models.TemplateStatusReadyNoSnapshot, 5*time.Second)
			if got == nil || got.Status != models.TemplateStatusReadyNoSnapshot {
				t.Fatalf("status %v", got)
			}
			if want := filepath.Join(filepath.Dir(got.RootfsPath), templateDiskRecordFilename); want != record {
				t.Fatalf("the record is looked for at %s, written to %s", want, record)
			}
			if _, err := os.Stat(record); err != nil {
				t.Fatalf("no record next to the disk: %v", err)
			}
			if templateNeedsRecreate(got) != tc.wantFlag {
				t.Fatalf("templateNeedsRecreate = %v, want %v", !tc.wantFlag, tc.wantFlag)
			}
			if tc.blockWrite && !strings.Contains(logs.String(), "template build: disk record write failed") {
				t.Fatalf("a failed record write is not logged:\n%s", logs.String())
			}
		})
	}
}
