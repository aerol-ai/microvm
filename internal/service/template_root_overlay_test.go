package service

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/sparsefile"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A template whose snapshot gives its sandboxes a writable root has a
// third snapshot file, the overlay image every sandbox's overlay disk is
// copied from (internal/runtime/firecracker root_overlay.go). Its name
// follows the memory file's and its digest is the checksum's third part.
// These tests follow that file through the template's life: build,
// rebuild, re-save, the start-up sweep, and the registry push and pull.

func TestTemplateSnapshotOverlayPath(t *testing.T) {
	const mem = "/t/py/snapshot.k1.memory"
	for _, tc := range []struct {
		name string
		tpl  *models.Template
		want string
	}{
		{"nil", nil, ""},
		{"read-only root (two parts)", &models.Template{SnapshotMemoryPath: mem, SnapshotChecksum: "sha256:a|sha256:b"}, ""},
		{"writable root", &models.Template{SnapshotMemoryPath: mem, SnapshotChecksum: "sha256:a|sha256:b|sha256-blocks:c"}, "/t/py/snapshot.k1.overlay"},
	} {
		if got := TemplateSnapshotOverlayPath(tc.tpl); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestCreateTemplate_WritableRoot: the build asks for the image next to
// the memory file, keeps the three-part checksum on the row, and the
// manifest says the template's sandboxes have a writable root.
func TestCreateTemplate_WritableRoot(t *testing.T) {
	ctx := context.Background()
	svc, st, templatesDir := newTemplateHarness(t)
	svc.cfg.FirecrackerSnapshotEnabled = true
	svc.SetTemplateBuilder(&fakeTemplateBuilder{})
	snap := &fakeTemplateSnapshotter{rootOverlay: true, format: "v9.0.0"}
	svc.SetTemplateSnapshotter(snap)
	svc.SetTemplateCIDAllocator(&fakeCIDAllocator{cid: 42})

	if _, err := svc.CreateTemplate(ctx, models.CreateTemplateRequest{ID: "tpl-rw", Image: "docker://alpine:3.19"}); err != nil {
		t.Fatal(err)
	}
	got := waitForStatus(t, st, "tpl-rw", models.TemplateStatusReady, 5*time.Second)
	if got == nil || got.Status != models.TemplateStatusReady {
		t.Fatalf("status %v", got)
	}
	dir := filepath.Join(templatesDir, "tpl-rw")
	if want := filepath.Join(dir, "snapshot.overlay"); snap.lastReq.OutOverlayPath != want {
		t.Fatalf("OutOverlayPath = %q, want %q", snap.lastReq.OutOverlayPath, want)
	}
	if overlay := TemplateSnapshotOverlayPath(got); overlay != snap.lastReq.OutOverlayPath {
		t.Fatalf("the row names the image %q, the build wrote %q", overlay, snap.lastReq.OutOverlayPath)
	}
	manifest := readManifest(t, filepath.Join(dir, templateManifestFilename))
	if !manifest.WritableRoot {
		t.Fatalf("manifest %+v does not say writable root", manifest)
	}
	// The build records the format the snapshot was saved in.
	if got.SnapshotFormat != "v9.0.0" || manifest.SnapshotFormat != "v9.0.0" {
		t.Fatalf("snapshot format: row %q, manifest %q; want v9.0.0", got.SnapshotFormat, manifest.SnapshotFormat)
	}
}

func readManifest(t *testing.T, path string) templateManifest {
	t.Helper()
	var m templateManifest
	deadline := time.Now().Add(5 * time.Second)
	for {
		raw, err := os.ReadFile(path)
		if err == nil && json.Unmarshal(raw, &m) == nil {
			return m
		}
		if time.Now().After(deadline) {
			t.Fatalf("manifest %s: %v", path, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// seedWritableRootTemplate is seedReadyTemplate with an overlay image and
// the three-part checksum.
func seedWritableRootTemplate(t *testing.T, svc *Service, st *store.Store, templatesDir, id string) *models.Template {
	t.Helper()
	tpl := seedReadyTemplate(t, st, templatesDir, id)
	digest, err := writeOverlayImage(firecracker.SnapshotOverlayPath(tpl.SnapshotMemoryPath))
	if err != nil {
		t.Fatal(err)
	}
	checksum := firecracker.JoinRootOverlayChecksum(tpl.SnapshotChecksum, digest)
	if err := svc.store.UpdateTemplateSnapshotReady(context.Background(), id, tpl.SnapshotMemoryPath, tpl.SnapshotStatePath,
		tpl.SnapshotSizeBytes, checksum, tpl.SnapshotVsockCID, true, "off", ""); err != nil {
		t.Fatal(err)
	}
	got, err := svc.store.GetTemplate(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// TestRebuildTemplateSnapshot_RotatesTheOverlayImage: a rebuild saves the
// new snapshot, image included, under new names, and removes the old
// image with the old memory and state (running clones have their own
// copies of it).
func TestRebuildTemplateSnapshot_RotatesTheOverlayImage(t *testing.T) {
	ctx := context.Background()
	svc, st, templatesDir := newHealthHarness(t)
	old := seedWritableRootTemplate(t, svc, st, templatesDir, "tpl-rw")
	oldOverlay := TemplateSnapshotOverlayPath(old)
	snap := &fakeTemplateSnapshotter{rootOverlay: true, format: "v9.0.0"}
	svc.SetTemplateSnapshotter(snap)
	svc.SetTemplateCIDAllocator(&fakeCIDAllocator{cid: 42})
	if _, err := svc.store.MarkTemplateUnhealthy(ctx, "tpl-rw", "test"); err != nil {
		t.Fatal(err)
	}
	if err := svc.RebuildTemplateSnapshot(ctx, "tpl-rw"); err != nil {
		t.Fatal(err)
	}
	got, err := svc.store.GetTemplate(ctx, "tpl-rw")
	if err != nil {
		t.Fatal(err)
	}
	newOverlay := TemplateSnapshotOverlayPath(got)
	if newOverlay == "" || newOverlay == oldOverlay || newOverlay != snap.lastReq.OutOverlayPath {
		t.Fatalf("new image %q (old %q, written %q)", newOverlay, oldOverlay, snap.lastReq.OutOverlayPath)
	}
	if _, err := os.Stat(newOverlay); err != nil {
		t.Fatalf("new image: %v", err)
	}
	if _, err := os.Stat(oldOverlay); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old image left: %v", err)
	}
	if got.SnapshotFormat != "v9.0.0" {
		t.Fatalf("the rebuild recorded format %q, want v9.0.0", got.SnapshotFormat)
	}
	if m := readManifest(t, filepath.Join(templatesDir, "tpl-rw", templateManifestFilename)); m.SnapshotFormat != "v9.0.0" {
		t.Fatalf("the rebuild's manifest says format %q, want v9.0.0", m.SnapshotFormat)
	}
}

// TestResaveTemplateSnapshot_WritableRoot: a re-save (start-up, nested
// virtualization) also writes the image and keeps it paired with its
// snapshot; a re-save that loses its row drops the image with the rest.
func TestResaveTemplateSnapshot_WritableRoot(t *testing.T) {
	setTemplateGOARCH(t, "amd64")
	ctx := context.Background()
	svc, st, templatesDir := newHealthHarness(t)
	tpl := seedTemplateSavedWith(t, st, templatesDir, "tpl-resave", "on") // node hides: needs a re-save
	snap := &fakeTemplateSnapshotter{rootOverlay: true, nestedVirt: "off"}
	svc.SetTemplateSnapshotter(snap)
	svc.SetTemplateCIDAllocator(&fakeCIDAllocator{cid: 42})
	if err := svc.resaveTemplateSnapshot(ctx, tpl); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetTemplate(ctx, "tpl-resave")
	if err != nil {
		t.Fatal(err)
	}
	if overlay := TemplateSnapshotOverlayPath(got); overlay == "" || overlay != snap.lastReq.OutOverlayPath {
		t.Fatalf("row image %q, written %q", overlay, snap.lastReq.OutOverlayPath)
	}
	if manifest := readManifest(t, filepath.Join(templatesDir, "tpl-resave", templateManifestFilename)); !manifest.WritableRoot {
		t.Fatal("manifest does not say writable root")
	}

	// The row moves on mid-save: the new files, image too, are dropped.
	tpl2 := seedTemplateSavedWith(t, st, templatesDir, "tpl-moved", "on")
	moving := &serialSnapshotter{inner: &fakeTemplateSnapshotter{rootOverlay: true, nestedVirt: "off"}}
	moving.hook = func(TemplateSnapshotRequest) {
		if _, err := st.MarkTemplateUnhealthy(ctx, "tpl-moved", "rebuild"); err != nil {
			t.Error(err)
		}
	}
	svc.SetTemplateSnapshotter(moving)
	if err := svc.resaveTemplateSnapshot(ctx, tpl2); !errors.Is(err, errTemplateMovedOn) {
		t.Fatalf("resave of a row that moved on = %v", err)
	}
	if out := moving.inner.lastReq.OutOverlayPath; out == "" {
		t.Fatal("no image asked for")
	} else if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dropped save left its image: %v", err)
	}
}

// TestRemoveUnusedTemplateSnapshotFiles_KeepsTheRowsOverlayImage: the
// start-up sweep treats overlay images as snapshot files: the row's is
// kept, any other is removed.
func TestRemoveUnusedTemplateSnapshotFiles_KeepsTheRowsOverlayImage(t *testing.T) {
	svc, st, templatesDir := newHealthHarness(t)
	tpl := seedWritableRootTemplate(t, svc, st, templatesDir, "tpl-sweep")
	keep := TemplateSnapshotOverlayPath(tpl)
	stale := filepath.Join(templatesDir, "tpl-sweep", "snapshot.old1.overlay")
	if err := os.WriteFile(stale, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	svc.removeUnusedTemplateSnapshotFiles(tpl)
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("the row's image was removed: %v", err)
	}
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a stale image was kept: %v", err)
	}
	for name, want := range map[string]bool{"snapshot.overlay": true, "snapshot.k1.overlay": true, "overlay.ext4": false} {
		if got := isTemplateSnapshotFile(name); got != want {
			t.Errorf("isTemplateSnapshotFile(%q) = %v, want %v", name, got, want)
		}
	}
}

// pushWritableRootTemplate pushes a writable-root template through the
// pusher and returns the artifact tar it imported, and the template.
func pushWritableRootTemplate(t *testing.T) ([]byte, *models.Template) {
	t.Helper()
	patPath := writePATFile(t, "secret-token\n")
	dk := &fakeTemplatePushDocker{}
	templatesDir := t.TempDir()
	dir := filepath.Join(templatesDir, "tpl-rw")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{templateRootfsFilename: "rootfs", snapshotMemoryFilename: "mem", snapshotStateFilename: "state"}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mem := filepath.Join(dir, snapshotMemoryFilename)
	digest, err := writeOverlayImage(firecracker.SnapshotOverlayPath(mem))
	if err != nil {
		t.Fatal(err)
	}
	base := "sha256:" + sha256hex([]byte("mem")) + "|sha256:" + sha256hex([]byte("state"))
	tpl := &models.Template{ID: "tpl-rw", Image: "docker://alpine:3.19", Status: models.TemplateStatusReady,
		RootfsPath: filepath.Join(dir, templateRootfsFilename), SnapshotMemoryPath: mem,
		SnapshotStatePath: filepath.Join(dir, snapshotStateFilename), HasSnapshot: true, HasOverlay: true,
		SnapshotChecksum: firecracker.JoinRootOverlayChecksum(base, digest)}
	pusher := newTestTemplatePusher(t, patPath, templatesDir, dk)
	if _, err := pusher.PushOnce(context.Background(), tpl); err != nil {
		t.Fatalf("PushOnce: %v", err)
	}
	if len(dk.importCalls) != 1 {
		t.Fatalf("imports %d", len(dk.importCalls))
	}
	return dk.importCalls[0].TarRaw, tpl
}

// tarEntries is the artifact tar's entries: name to size.
func tarEntries(t *testing.T, raw []byte) (map[string]int64, TemplateArtifactManifest) {
	t.Helper()
	out := map[string]int64{}
	var manifest TemplateArtifactManifest
	tr := tar.NewReader(bytes.NewReader(raw))
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return out, manifest
		}
		if err != nil {
			t.Fatal(err)
		}
		out[hdr.Name] = hdr.Size
		if hdr.Name == templateManifestFilename {
			if err := json.NewDecoder(tr).Decode(&manifest); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestTemplatePush_CarriesTheOverlayImageSparse: the image travels with
// its snapshot, as its blocks that hold data: a 64 MiB image of a few
// blocks is a few KiB in the layer, not 64 MiB of zeros.
func TestTemplatePush_CarriesTheOverlayImageSparse(t *testing.T) {
	raw, _ := pushWritableRootTemplate(t)
	entries, manifest := tarEntries(t, raw)
	size, ok := entries[templateOverlayEntry]
	if !ok {
		t.Fatalf("entries %v lack %s", entries, templateOverlayEntry)
	}
	if size > 64<<10 {
		t.Fatalf("the overlay image takes %d bytes in the layer", size)
	}
	if !manifest.SnapshotOverlay {
		t.Fatal("the manifest does not say the tar carries the overlay image")
	}
}

func TestTemplatePush_WritableRootWithoutItsImageFails(t *testing.T) {
	patPath := writePATFile(t, "secret-token\n")
	dir := t.TempDir()
	for _, name := range []string{templateRootfsFilename, snapshotMemoryFilename, snapshotStateFilename} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tpl := &models.Template{ID: "tpl-rw", Status: models.TemplateStatusReady, RootfsPath: filepath.Join(dir, templateRootfsFilename),
		SnapshotMemoryPath: filepath.Join(dir, snapshotMemoryFilename), SnapshotStatePath: filepath.Join(dir, snapshotStateFilename),
		SnapshotChecksum: "sha256:a|sha256:b|sha256-blocks:c"}
	dk := &fakeTemplatePushDocker{}
	pusher := newTestTemplatePusher(t, patPath, t.TempDir(), dk)
	if _, err := pusher.PushOnce(context.Background(), tpl); err == nil || !strings.Contains(err.Error(), "overlay image") {
		t.Fatalf("PushOnce = %v", err)
	}
	if len(dk.importCalls) != 0 {
		t.Fatal("imported a snapshot without its overlay image")
	}
}

// wrapDockerSave puts an artifact tar where docker save puts a layer.
func wrapDockerSave(t *testing.T, artifact []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	if err := tw.WriteHeader(&tar.Header{Name: "abc/layer.tar", Mode: 0o644, Size: int64(len(artifact)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(artifact); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// TestTemplatePull_WritableRootRoundTrip: what the pusher sends, the puller
// unpacks: the overlay image lands next to the memory file, byte for byte,
// still sparse, and checks against the checksum's third part. After that
// the template's files count as local.
func TestTemplatePull_WritableRootRoundTrip(t *testing.T) {
	raw, pushed := pushWritableRootTemplate(t)
	tplDir := t.TempDir()
	puller := newTestPuller(t, &fakeTemplatePullDocker{exportBody: wrapDockerSave(t, raw)}, tplDir)
	row := &models.Template{ID: "tpl-rw", RegistryRef: "aocr.test/cluster/c/templates/tpl-rw:latest", SnapshotChecksum: pushed.SnapshotChecksum}
	if templateLocalFilesPresent(filepath.Join(tplDir, "tpl-rw"), row) {
		t.Fatal("files count as local before the pull")
	}
	if err := puller.PullOnce(context.Background(), row); err != nil {
		t.Fatalf("PullOnce: %v", err)
	}
	got := filepath.Join(tplDir, "tpl-rw", "snapshot.overlay")
	want := firecracker.SnapshotOverlayPath(pushed.SnapshotMemoryPath)
	gotBytes, err := os.ReadFile(got)
	if err != nil {
		t.Fatal(err)
	}
	wantBytes, _ := os.ReadFile(want)
	if !bytes.Equal(gotBytes, wantBytes) {
		t.Fatal("pulled overlay image differs from the pushed one")
	}
	if d1, _ := sparsefile.BlockDigest(got); d1 == "" {
		t.Fatal("no digest")
	}
	if !templateLocalFilesPresent(filepath.Join(tplDir, "tpl-rw"), row) {
		t.Fatal("the pulled files do not count as local")
	}
	// Without its image, a writable-root template's files are not local.
	if err := os.Remove(got); err != nil {
		t.Fatal(err)
	}
	if templateLocalFilesPresent(filepath.Join(tplDir, "tpl-rw"), row) {
		t.Fatal("files count as local without the overlay image")
	}
}

// TestTemplatePull_WritableRootRefusals: an image that does not match the
// checksum, or a tar that promises an image it lacks, is refused and
// leaves nothing behind.
func TestTemplatePull_WritableRootRefusals(t *testing.T) {
	raw, pushed := pushWritableRootTemplate(t)
	t.Run("digest mismatch", func(t *testing.T) {
		base, _, _ := firecracker.SplitRootOverlayChecksum(pushed.SnapshotChecksum)
		row := &models.Template{ID: "tpl-rw", RegistryRef: "r", SnapshotChecksum: firecracker.JoinRootOverlayChecksum(base, "0000")}
		tplDir := t.TempDir()
		puller := newTestPuller(t, &fakeTemplatePullDocker{exportBody: wrapDockerSave(t, raw)}, tplDir)
		if err := puller.PullOnce(context.Background(), row); err == nil || !strings.Contains(err.Error(), "overlay image digest mismatch") {
			t.Fatalf("PullOnce = %v", err)
		}
		if _, err := os.Stat(filepath.Join(tplDir, "tpl-rw")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("a refused pull left the template's folder")
		}
	})
	t.Run("image missing from the tar", func(t *testing.T) {
		stripped := stripTarEntry(t, raw, templateOverlayEntry)
		tplDir := t.TempDir()
		puller := newTestPuller(t, &fakeTemplatePullDocker{exportBody: wrapDockerSave(t, stripped)}, tplDir)
		row := &models.Template{ID: "tpl-rw", RegistryRef: "r", SnapshotChecksum: pushed.SnapshotChecksum}
		if err := puller.PullOnce(context.Background(), row); err == nil || !strings.Contains(err.Error(), templateOverlayEntry) {
			t.Fatalf("PullOnce = %v", err)
		}
	})
	t.Run("a two-part row and a tar with an image: the image is not needed", func(t *testing.T) {
		base, _, _ := firecracker.SplitRootOverlayChecksum(pushed.SnapshotChecksum)
		tplDir := t.TempDir()
		puller := newTestPuller(t, &fakeTemplatePullDocker{exportBody: wrapDockerSave(t, raw)}, tplDir)
		if err := puller.PullOnce(context.Background(), &models.Template{ID: "tpl-rw", RegistryRef: "r", SnapshotChecksum: base}); err != nil {
			t.Fatalf("PullOnce = %v", err)
		}
	})
	t.Run("a broken encoding", func(t *testing.T) {
		broken := replaceTarEntry(t, raw, templateOverlayEntry, []byte("not sparse"))
		puller := newTestPuller(t, &fakeTemplatePullDocker{exportBody: wrapDockerSave(t, broken)}, t.TempDir())
		row := &models.Template{ID: "tpl-rw", RegistryRef: "r", SnapshotChecksum: pushed.SnapshotChecksum}
		if err := puller.PullOnce(context.Background(), row); err == nil || !strings.Contains(err.Error(), "overlay image") {
			t.Fatalf("PullOnce = %v", err)
		}
	})
}

func stripTarEntry(t *testing.T, raw []byte, name string) []byte {
	t.Helper()
	return rewriteTar(t, raw, name, nil)
}

func replaceTarEntry(t *testing.T, raw []byte, name string, body []byte) []byte {
	t.Helper()
	return rewriteTar(t, raw, name, body)
}

// rewriteTar copies raw, dropping the entry name (body nil) or replacing
// its content.
func rewriteTar(t *testing.T, raw []byte, name string, body []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	tr := tar.NewReader(bytes.NewReader(raw))
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		if hdr.Name == name {
			if body == nil {
				continue
			}
			data = body
		}
		hdr.Size = int64(len(data))
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// TestTemplateArtifactTar_OverlayImageFailures: an image that cannot be
// read, or a tar that cannot be written, fails the push's tar instead of
// sending a snapshot without its image.
func TestTemplateArtifactTar_OverlayImageFailures(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{}
	for _, name := range []string{templateRootfsFilename, snapshotMemoryFilename, snapshotStateFilename} {
		files[name] = filepath.Join(dir, name)
		if err := os.WriteFile(files[name], []byte(name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pr, pw := io.Pipe()
	errCh := make(chan error, 1)
	go func() {
		errCh <- writeTemplateArtifactTar(pw, TemplateArtifactManifest{SchemaVersion: TemplateArtifactSchemaVersion, TemplateID: "tpl"},
			files[templateRootfsFilename], files[snapshotMemoryFilename], files[snapshotStateFilename], filepath.Join(dir, "missing.overlay"))
	}()
	_, _ = io.ReadAll(pr)
	if err := <-errCh; err == nil || !strings.Contains(err.Error(), templateOverlayEntry) {
		t.Fatalf("tar with a missing overlay image = %v", err)
	}

	image := filepath.Join(dir, "snapshot.overlay")
	if _, err := writeOverlayImage(image); err != nil {
		t.Fatal(err)
	}
	if err := writeTarSparse(tar.NewWriter(failingWriter{err: errors.New("tar write failed")}), templateOverlayEntry, image); err == nil {
		t.Fatal("writeTarSparse into a writer that fails succeeded")
	}
}

// TestTemplatePull_WritableRootFromAProducerWithoutTheImage: a tar from a
// producer that did not send the image (its manifest does not promise it)
// for a template whose checksum needs one is refused when the image is
// checked, and leaves nothing behind.
func TestTemplatePull_WritableRootFromAProducerWithoutTheImage(t *testing.T) {
	raw, pushed := pushWritableRootTemplate(t)
	stripped := stripTarEntry(t, raw, templateOverlayEntry)
	var manifest TemplateArtifactManifest
	tr := tar.NewReader(bytes.NewReader(stripped))
	for {
		hdr, err := tr.Next()
		if err != nil {
			t.Fatal(err)
		}
		if hdr.Name == templateManifestFilename {
			if err := json.NewDecoder(tr).Decode(&manifest); err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	manifest.SnapshotOverlay = false
	body, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	older := replaceTarEntry(t, stripped, templateManifestFilename, body)
	tplDir := t.TempDir()
	puller := newTestPuller(t, &fakeTemplatePullDocker{exportBody: wrapDockerSave(t, older)}, tplDir)
	row := &models.Template{ID: "tpl-rw", RegistryRef: "r", SnapshotChecksum: pushed.SnapshotChecksum}
	if err := puller.PullOnce(context.Background(), row); err == nil || !strings.Contains(err.Error(), "overlay image") {
		t.Fatalf("PullOnce = %v", err)
	}
	if _, err := os.Stat(filepath.Join(tplDir, "tpl-rw")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a refused pull left the template's folder")
	}
}
