package service

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
		{name: "snapshotting", status: models.TemplateStatusSnapshotting, checksum: readOnly},
		{name: "failed", status: models.TemplateStatusFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tpl := &models.Template{ID: "tpl", Status: tc.status, SnapshotChecksum: tc.checksum, RootfsPath: recreateDisk(t, tc.record)}
			if tc.noRootfs {
				tpl.RootfsPath = ""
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

// TestFlagTemplatesNeedingRecreate: the gauge counts the templates that need
// creating again in each list, and each one is warned about once per
// process, however often templates are listed.
func TestFlagTemplatesNeedingRecreate(t *testing.T) {
	var logs bytes.Buffer
	svc := &Service{logger: slog.New(slog.NewTextHandler(&logs, nil))}
	old := func(id string) *models.Template {
		return &models.Template{ID: id, Image: "docker://alpine:3.19", Status: models.TemplateStatusReadyNoSnapshot, RootfsPath: recreateDisk(t, "")}
	}
	a, b := old("tpl-a"), old("tpl-b")
	fixed := &models.Template{ID: "tpl-new", Status: models.TemplateStatusReadyNoSnapshot, RootfsPath: recreateDisk(t, `{"resolv_conf":true}`)}
	building := &models.Template{ID: "tpl-building", Status: models.TemplateStatusBuildingRootfs}

	step := func(name string, templates []*models.Template, wantGauge int64, wantWarnings int) {
		t.Helper()
		svc.FlagTemplatesNeedingRecreate(templates)
		if got := templatesNeedingRecreateGauge.Value(); got != wantGauge {
			t.Fatalf("%s: gauge = %d, want %d", name, got, wantGauge)
		}
		if got := strings.Count(logs.String(), recreateWarning); got != wantWarnings {
			t.Fatalf("%s: %d warnings, want %d:\n%s", name, got, wantWarnings, logs.String())
		}
	}
	step("start", []*models.Template{a, nil, fixed, b, building}, 2, 2)
	for _, id := range []string{"tpl-a", "tpl-b"} {
		if !strings.Contains(logs.String(), "template_id="+id) {
			t.Fatalf("no warning names %s:\n%s", id, logs.String())
		}
	}
	// The warning says what to do, and that sandboxd will not do it.
	for _, want := range []string{"bad address", "under a new name", "never rebuilds"} {
		if !strings.Contains(logs.String(), want) {
			t.Fatalf("the warning does not say %q:\n%s", want, logs.String())
		}
	}
	step("listed again", []*models.Template{a, fixed, b}, 2, 2)
	step("tpl-b deleted", []*models.Template{a, fixed}, 1, 2)
	step("tpl-a deleted too", []*models.Template{fixed}, 0, 2)
	step("no templates", nil, 0, 2)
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
