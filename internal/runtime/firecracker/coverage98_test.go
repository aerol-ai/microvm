package firecracker

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/fileflag"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

func TestCoverage98HostSeams(t *testing.T) {
	prev := vmmCgroupParent.Load()
	t.Cleanup(func() { vmmCgroupParent.Store(prev) })
	vmmCgroupParent.Store(nil)
	if currentVMMCgroupParent() != "" {
		t.Fatal("parent")
	}
	parent := "aerolvm"
	vmmCgroupParent.Store(&parent)
	if currentVMMCgroupParent() != parent {
		t.Fatal(currentVMMCgroupParent())
	}

	if err := moveToVMMCgroup(1, "g"); err == nil {
		t.Fatal("moveToVMMCgroup")
	}
	if _, err := vmmCgroupPIDs(); err != nil {
		t.Fatal(err)
	}
	if _, err := procStartTicks(1); err == nil {
		t.Fatal("procStartTicks")
	}
	if _, err := currentBootID(); err == nil {
		t.Fatal("boot id")
	}
	if _, err := openLiveProcess(1, 0); err == nil {
		t.Fatal("openLiveProcess")
	}
	if err := killCgroupStray(1); err == nil {
		t.Fatal("killCgroupStray")
	}
	if _, err := procCmdline(1); err == nil {
		t.Fatal("procCmdline")
	}
	if _, _, err := vmmProcessGroup(1); err == nil {
		t.Fatal("vmmProcessGroup")
	}
	if err := setVMMGroupFrozen("sb", true); err == nil {
		t.Fatal("setVMMGroupFrozen")
	}
	if vmmGroupFrozen("sb") {
		t.Fatal("frozen")
	}
	removeVMMGroup("sb")
	removeEmptyVMMGroups()
	fadviseWillNeed(nil, 0, 0)

	log := slog.New(slog.DiscardHandler)
	cg := newSnapshotIOCgroup(log, "", 0)
	cg.disable(errors.New("off"))
	if _, on := cg.fd(); on || cg.path() != "" {
		t.Fatal("cgroup off")
	}
	if err := (endedProcess{}).Signal(syscall.SIGTERM); !errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("signal %v", err)
	}
	select {
	case <-(endedProcess{}).Done():
	default:
		t.Fatal("ended process not done")
	}

	d := New(Config{}, log)
	if err := d.StuckInstance("missing"); err != nil {
		t.Fatal(err)
	}
	d.cfg.Backend = config.FirecrackerBackendNitro
	if err := d.Freeze(context.Background(), "sb"); err == nil {
		t.Fatal("freeze nitro")
	}
	d.cfg.Backend = ""
	d.split = newFakeSplit(t)
	if err := d.Freeze(context.Background(), "sb"); err == nil {
		t.Fatal("freeze split")
	}
	if err := d.Thaw(context.Background(), "sb"); err != nil {
		t.Fatal(err)
	}
	d.split = nil
	if err := d.Freeze(context.Background(), "sb"); err == nil {
		t.Fatal("freeze")
	}
	if err := d.Thaw(context.Background(), "sb"); err == nil {
		t.Fatal("thaw")
	}

	done := make(chan struct{})
	d.logger = slog.New(doneHandler{ch: done})
	d.frozenAdopted["sb"] = frozenAdoption{
		client: &fakeClient{instance: &firecracker.InstanceInfo{State: "Running"}},
		runDir: t.TempDir(),
	}
	d.finishFrozenAdoption("sb")
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("frozen adoption did not finish")
	}
	d.finishFrozenAdoption("sb")

	if err := writeRecordFile("", vmmRecord{}); err != nil {
		t.Fatal(err)
	}
	ro := t.TempDir()
	if err := os.Chmod(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ro, 0o700) })
	if err := writeRecordFile(ro, vmmRecord{SandboxID: "sb"}); err == nil {
		t.Fatal("record in a read-only dir")
	}
	_ = os.Chmod(ro, 0o700)
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeRecordFile(file, vmmRecord{SandboxID: "sb"}); err == nil {
		t.Fatal("record in a file")
	}
}

type doneHandler struct{ ch chan struct{} }

func (d doneHandler) Enabled(context.Context, slog.Level) bool { return true }
func (d doneHandler) Handle(context.Context, slog.Record) error {
	select {
	case <-d.ch:
	default:
		close(d.ch)
	}
	return nil
}
func (d doneHandler) WithAttrs([]slog.Attr) slog.Handler { return d }
func (d doneHandler) WithGroup(string) slog.Handler      { return d }

func TestCoverage98SandboxMove(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	d := New(Config{}, log)
	ctx := context.Background()
	if err := d.ExportSandboxSnapshot(ctx, "", io.Discard); err == nil {
		t.Fatal("export bad id")
	}
	if err := d.ExportSandboxSnapshot(ctx, "sb-1", io.Discard); err == nil {
		t.Fatal("export without a snapshot")
	}
	if err := d.ImportSandboxSnapshot(ctx, "", bytes.NewReader(nil)); err == nil {
		t.Fatal("import bad id")
	}
	if err := d.ImportSandboxSnapshot(ctx, "sb-1", bytes.NewReader(nil)); err == nil {
		t.Fatal("import without a pool")
	}
	d.pool = cov97TapPool{}
	if err := d.ImportSandboxSnapshot(ctx, "sb-1", bytes.NewReader(nil)); err == nil {
		t.Fatal("import without a snapshot dir")
	}
	snapRoot := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(snapRoot, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	d.cfg.TemplatesDir = snapRoot
	if err := d.ImportSandboxSnapshot(ctx, "sb-1", bytes.NewReader(nil)); err == nil {
		t.Fatal("import mkdir")
	}
	base := t.TempDir()
	if err := os.Chmod(base, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(base, 0o700) })
	d.cfg.TemplatesDir = base
	if err := d.ImportSandboxSnapshot(ctx, "sb-1", bytes.NewReader(nil)); err == nil {
		t.Fatal("import temp")
	}
	_ = os.Chmod(base, 0o700)

	d.vmms["sb-1"] = &fakeVMM{}
	if err := d.DropImportedSnapshot(ctx, "sb-1"); err == nil {
		t.Fatal("drop a running sandbox")
	}
	delete(d.vmms, "sb-1")
	d.cfg.TemplatesDir = ""
	d.cfg.RunDir = ""
	if err := d.DropImportedSnapshot(ctx, "sb-1"); err == nil {
		t.Fatal("drop without a base")
	}
	dropBase := t.TempDir()
	d.cfg.RunDir = dropBase
	stuck := filepath.Join(dropBase, sandboxSnapshotsDirName, "sb-1", "keep")
	if err := os.MkdirAll(filepath.Dir(stuck), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stuck, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fileflag.Set(stuck, true); err != nil {
		t.Skip(err.Error())
	}
	t.Cleanup(func() { _ = fileflag.Set(stuck, false) })
	if err := d.DropImportedSnapshot(ctx, "sb-1"); err == nil {
		t.Fatal("drop an immutable snapshot")
	}
	_ = fileflag.Set(stuck, false)
	d.pool = nil
	if err := d.DropImportedSnapshot(ctx, "sb-2"); err != nil {
		t.Fatal(err)
	}

	var tw bytes.Buffer
	w := tar.NewWriter(&tw)
	if err := tarFile(w, filepath.Join(t.TempDir(), "missing"), "m"); err == nil {
		t.Fatal("tar missing")
	}
	dir := t.TempDir()
	if err := tarFile(w, dir, "dir"); err == nil {
		t.Fatal("tar a directory")
	}
	sparse := filepath.Join(t.TempDir(), "sparse")
	sf, err := os.Create(sparse)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sf.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	if _, err := sf.Seek(1<<20, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	if _, err := sf.Write([]byte("yo")); err != nil {
		t.Fatal(err)
	}
	sf.Close()
	if err := tarFile(w, sparse, "sparse"); err != nil {
		t.Fatal(err)
	}
	failW := tar.NewWriter(failWriter{})
	reg := filepath.Join(t.TempDir(), "reg")
	// Larger than tar.Writer's block buffer, so the write reaches the sink.
	if err := os.WriteFile(reg, bytes.Repeat([]byte("a"), 32<<10), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := tarFile(failW, reg, "reg"); err == nil {
		t.Fatal("tar to a broken writer")
	}

	if err := checkMoveEntry(&tar.Header{Name: "a", Typeflag: tar.TypeDir}, nil, map[string]bool{}); err == nil {
		t.Fatal("directory entry")
	}
	got := map[string]bool{sandboxSnapshotManifestName: true}
	if err := checkMoveEntry(&tar.Header{Name: sandboxSnapshotManifestName, Typeflag: tar.TypeReg}, nil, got); err == nil {
		t.Fatal("duplicate entry")
	}
	if _, err := readMoveManifest(filepath.Join(t.TempDir(), "no"), "sb-1"); err == nil {
		t.Fatal("missing manifest")
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readMoveManifest(bad, "sb-1"); err == nil {
		t.Fatal("broken manifest")
	}
	ver := filepath.Join(t.TempDir(), "ver.json")
	if err := os.WriteFile(ver, []byte(`{"version":2,"sandbox_id":"sb-1","vsock_cid":3}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readMoveManifest(ver, "sb-1"); err == nil {
		t.Fatal("manifest version")
	}
	cid := filepath.Join(t.TempDir(), "cid.json")
	if err := os.WriteFile(cid, []byte(`{"version":1,"sandbox_id":"sb-1","vsock_cid":1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readMoveManifest(cid, "sb-1"); err == nil {
		t.Fatal("manifest cid")
	}

	path := filepath.Join(t.TempDir(), "out")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	hdr := &tar.Header{Name: "f", Size: 4, Typeflag: tar.TypeReg}
	if err := writeMoveEntry(path, hdr, bytes.NewReader([]byte("abcd"))); err == nil {
		t.Fatal("write onto an existing file")
	}
	if err := writeMoveEntry(filepath.Join(t.TempDir(), "short"), hdr, bytes.NewReader([]byte("ab"))); err == nil {
		t.Fatal("short entry")
	}
	if _, err := readSparseTable(bytes.NewReader([]byte{1, 2}), 10, 4); err == nil {
		t.Fatal("short sparse table")
	}

	if err := d.ExportSandboxSnapshot(context.Background(), "../x", io.Discard); err == nil {
		t.Fatal("export escaped")
	}
}

func TestCoverage98FilesAndSockets(t *testing.T) {
	d := &Driver{}
	file := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.buildExportHelperImage(context.Background(), file, filepath.Join(t.TempDir(), "img")); err == nil {
		t.Fatal("helper image in a file")
	}
	d.cfg.ToolboxBinaryPath = filepath.Join(t.TempDir(), "missing-toolbox")
	if err := d.buildExportHelperImage(context.Background(), t.TempDir(), filepath.Join(t.TempDir(), "img")); err == nil {
		t.Fatal("helper image without a toolbox")
	}

	if sameFileAs(filepath.Join(t.TempDir(), "gone"), file) {
		t.Fatal("same file")
	}

	// sun_path is 104 bytes; a TempDir under /var/folders does not fit.
	base, err := os.MkdirTemp("/tmp", "fc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	sock := filepath.Join(base, "a.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := os.Chmod(sock, 0o660); err != nil {
		t.Fatal(err)
	}
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range groups {
		if g != os.Getegid() {
			// A socket whose group is one we belong to, but not our
			// egid, is still the helper's to use.
			if err := os.Chown(sock, os.Getuid(), g); err == nil {
				if !agentSocket(sock) {
					t.Fatal("agent socket")
				}
			}
			break
		}
	}
	if agentSocket(file) {
		t.Fatal("regular file is not a socket")
	}

	src := filepath.Join(t.TempDir(), "disk")
	if err := os.WriteFile(src, []byte("disk"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The destination's parent is not there: the copy stops before it writes.
	if err := copyFromChroot(src, filepath.Join(t.TempDir(), "missing", "disk")); err == nil {
		t.Fatal("copy to a missing directory")
	}
}

func TestCoverage98ExportCanceled(t *testing.T) {
	ctx := context.Background()
	node := moveNode(t)
	id := "sb-cov"
	if _, err := node.driver.Create(ctx, models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 128, DiskGB: 1}, id, "tok", nil); err != nil {
		t.Fatal(err)
	}
	if err := node.driver.Stop(ctx, id); err != nil {
		t.Fatal(err)
	}
	// The snapshot is already on disk. A cancel from before the tar walk
	// must stop the export without reading the memory file.
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := node.driver.ExportSandboxSnapshot(canceled, id, io.Discard); err == nil {
		t.Fatal("export of a canceled context")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("full") }
