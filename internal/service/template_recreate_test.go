package service

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

const recreateWarning = "template must be created again"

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
