package firecracker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	vmmpool "github.com/aerol-ai/microvm/internal/pool/vmm"
	"github.com/aerol-ai/microvm/internal/sparsefile"
	"github.com/aerol-ai/microvm/pkg/createtiming"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A sandbox made from a template has a writable root: its template's
// snapshot VM mounts an overlayfs over the read-only root with its upper
// layer on the overlay disk, and every clone starts from a copy of that
// disk as it was at the snapshot (root_overlay.go). These tests cover the
// template build (both kinds of guest), the copy on every create path, the
// verification, ownership, and the old templates that keep a read-only
// root.

// fakeMkfs is a mkfs.ext4 that marks its last argument (the disk) at
// offset 1024, where ext4's superblock goes, and records its arguments.
func fakeMkfs(t *testing.T) (bin, argsFile string) {
	t.Helper()
	dir := t.TempDir()
	bin, argsFile = filepath.Join(dir, "mkfs.ext4"), filepath.Join(dir, "args")
	script := "#!/bin/sh\necho \"$@\" > " + argsFile + "\nfor a; do last=$a; done\n" +
		"printf 'EXT4-SUPER' | dd of=\"$last\" bs=1 seek=1024 conv=notrunc 2>/dev/null\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, argsFile
}

// writeAt writes b at off in the file at path.
func writeAt(t *testing.T, path string, off int64, b []byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteAt(b, off); err != nil {
		t.Fatal(err)
	}
}

func readAt(t *testing.T, path string, off int64, n int) []byte {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b := make([]byte, n)
	if _, err := f.ReadAt(b, off); err != nil {
		t.Fatal(err)
	}
	return b
}

// rootOverlayTemplate is a template folder with a rootfs, ready for
// SnapshotTemplate.
type rootOverlayTemplate struct {
	dir, rootfs, mem, state, overlay string
}

func newRootOverlayTemplate(t *testing.T, dir string) rootOverlayTemplate {
	t.Helper()
	if dir == "" {
		dir = t.TempDir()
	}
	tpl := rootOverlayTemplate{dir: dir, rootfs: filepath.Join(dir, rootfsFileName),
		mem: filepath.Join(dir, "snapshot.memory"), state: filepath.Join(dir, "snapshot.state")}
	tpl.overlay = firecracker.SnapshotOverlayPath(tpl.mem)
	if err := os.WriteFile(tpl.rootfs, []byte("TEMPLATE-ROOTFS"), 0o644); err != nil {
		t.Fatal(err)
	}
	return tpl
}

func (tpl rootOverlayTemplate) request(id string) TemplateSnapshotRequest {
	return TemplateSnapshotRequest{TemplateID: id, RootfsPath: tpl.rootfs, OutMemoryPath: tpl.mem,
		OutStatePath: tpl.state, OutOverlayPath: tpl.overlay, GuestCID: 200, MemoryMB: 512, VCPU: 1}
}

// guestWrites stands in for the template guest: before the snapshot (its
// pre_snapshot op) it writes to its overlay disk, as its overlayfs does.
// It answers root_overlay with rootOverlayReply.
func guestWrites(t *testing.T, f *driverFixture, rootOverlayReply func() (bool, string)) {
	t.Helper()
	f.vsock.replyFor = func(op string) (bool, string) {
		switch op {
		case rootOverlayOp:
			return rootOverlayReply()
		case "pre_snapshot":
			f.client.mu.Lock()
			path := f.client.drives[overlayDriveID].PathOnHost
			f.client.mu.Unlock()
			writeAt(t, path, 8192, []byte("guest-wrote-this"))
		}
		return true, ""
	}
}

// TestSnapshotTemplate_WritableRootSavesTheOverlayDisk is the regression
// test for the read-only template root: the snapshot VM gets a formatted
// overlay disk and the boot argument, the guest confirms its root moved,
// and the disk is saved as the snapshot left it, the guest's writes
// included, with its digest in the checksum. The template's rootfs is
// still attached read-only and is unchanged.
func TestSnapshotTemplate_WritableRootSavesTheOverlayDisk(t *testing.T) {
	f := newDriverFixture(t)
	mkfs, args := fakeMkfs(t)
	f.driver.cfg.TemplateOverlayGB = 1
	f.driver.cfg.Mkfs4Bin = mkfs
	guestWrites(t, f, func() (bool, string) { return true, "" })
	tpl := newRootOverlayTemplate(t, "")

	res, err := f.driver.SnapshotTemplate(context.Background(), tpl.request("tpl-rw"))
	if err != nil {
		t.Fatalf("SnapshotTemplate: %v", err)
	}
	if !res.RootOverlay {
		t.Fatal("RootOverlay = false for a guest that moved its root")
	}
	if !strings.Contains(f.client.bs.BootArgs, " "+rootOverlayBootArg) {
		t.Fatalf("boot args %q lack %q", f.client.bs.BootArgs, rootOverlayBootArg)
	}
	if root := f.client.drives[rootDriveID]; !root.IsReadOnly {
		t.Fatalf("root drive %+v is not read-only", root)
	}
	if b, _ := os.ReadFile(args); !strings.Contains(string(b), "-O ^resize_inode -E lazy_itable_init=1,lazy_journal_init=1 -F") {
		t.Fatalf("mkfs args %q", b)
	}
	vmDisk := f.client.drives[overlayDriveID].PathOnHost
	if info, err := os.Stat(vmDisk); err != nil || info.Size() != 1<<30 {
		t.Fatalf("the VM's overlay disk: %v, %v; want a 1 GiB file", info, err)
	}

	// The saved image is the disk as the snapshot left it.
	info, err := os.Stat(tpl.overlay)
	if err != nil {
		t.Fatalf("overlay image not saved: %v", err)
	}
	if info.Size() != 1<<30 || info.Mode().Perm() != 0o600 {
		t.Fatalf("overlay image size %d mode %v; want 1 GiB, 0600", info.Size(), info.Mode().Perm())
	}
	if got := readAt(t, tpl.overlay, 1024, 10); string(got) != "EXT4-SUPER" {
		t.Fatalf("overlay image lost mkfs's superblock: %q", got)
	}
	if got := readAt(t, tpl.overlay, 8192, 16); string(got) != "guest-wrote-this" {
		t.Fatalf("overlay image lost the guest's writes before the snapshot: %q", got)
	}
	base, digest, ok := firecracker.SplitRootOverlayChecksum(res.Checksum)
	if !ok {
		t.Fatalf("checksum %q has no overlay part", res.Checksum)
	}
	if want, _ := sparsefile.BlockDigest(tpl.overlay); digest != want {
		t.Fatalf("checksum's overlay digest %s, image's %s", digest, want)
	}
	if err := verifySnapshotChecksum(tpl.mem, tpl.state, base); err != nil {
		t.Fatalf("the checksum's first two parts do not match memory and state: %v", err)
	}
	if b, _ := os.ReadFile(tpl.rootfs); string(b) != "TEMPLATE-ROOTFS" {
		t.Fatalf("the template's rootfs changed: %q", b)
	}
	// A clone loads it: the checksum verifies with the image.
	f.driver.cfg.SnapshotVerifyOnLoad = true
	if err := f.driver.verifySnapshotForLoad("tpl-rw", tpl.mem, tpl.state, tpl.overlay, res.Checksum); err != nil {
		t.Fatalf("verify the new snapshot: %v", err)
	}
}

// TestSnapshotTemplate_GuestKeptReadOnlyRoot: a template whose disk holds
// an agent from before the writable root (it answers "unknown op"), or
// whose move failed, is saved exactly as before: two-part checksum, no
// overlay image, its clones get the placeholder.
func TestSnapshotTemplate_GuestKeptReadOnlyRoot(t *testing.T) {
	for _, reply := range []string{`unknown op \"root_overlay\"`, "the root is not a writable overlay"} {
		t.Run(reply, func(t *testing.T) {
			f := newDriverFixture(t)
			mkfs, _ := fakeMkfs(t)
			f.driver.cfg.TemplateOverlayGB = 1
			f.driver.cfg.Mkfs4Bin = mkfs
			guestWrites(t, f, func() (bool, string) { return false, reply })
			tpl := newRootOverlayTemplate(t, "")

			res, err := f.driver.SnapshotTemplate(context.Background(), tpl.request("tpl-old"))
			if err != nil {
				t.Fatalf("SnapshotTemplate: %v", err)
			}
			if res.RootOverlay || firecracker.HasRootOverlay(res.Checksum) {
				t.Fatalf("result %+v says writable root for a guest that kept a read-only one", res)
			}
			if _, err := os.Stat(tpl.overlay); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("overlay image saved for a read-only guest: %v", err)
			}
		})
	}
}

// TestSnapshotTemplate_SilentGuestFailsTheSnapshot: no answer to the
// root_overlay question is not a "no". Guessing either way could pair a
// guest with a mounted overlay and an empty disk, so the snapshot fails
// and leaves nothing behind.
func TestSnapshotTemplate_SilentGuestFailsTheSnapshot(t *testing.T) {
	f := newDriverFixture(t)
	mkfs, _ := fakeMkfs(t)
	f.driver.cfg.TemplateOverlayGB = 1
	f.driver.cfg.Mkfs4Bin = mkfs
	f.vsock.errOnDialIdx = 2 // the handshake dials first, then the question
	tpl := newRootOverlayTemplate(t, "")

	_, err := f.driver.SnapshotTemplate(context.Background(), tpl.request("tpl-silent"))
	if err == nil || !strings.Contains(err.Error(), "whether its root is the overlay") {
		t.Fatalf("SnapshotTemplate = %v, want the unanswered question", err)
	}
	for _, p := range []string{tpl.mem, tpl.state, tpl.overlay} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s left behind: %v", filepath.Base(p), err)
		}
	}
	if f.client.snapshotCreate != nil {
		t.Fatal("a snapshot was taken without knowing the guest's root")
	}
}

// TestSnapshotTemplate_WritableRootOff: SB_FIRECRACKER_TEMPLATE_OVERLAY_GB=0,
// or a caller that asks for no image, builds the template as before.
func TestSnapshotTemplate_WritableRootOff(t *testing.T) {
	for name, setup := range map[string]func(*Driver, *TemplateSnapshotRequest){
		"size 0":   func(d *Driver, _ *TemplateSnapshotRequest) { d.cfg.TemplateOverlayGB = 0 },
		"no image": func(d *Driver, r *TemplateSnapshotRequest) { d.cfg.TemplateOverlayGB = 1; r.OutOverlayPath = "" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newDriverFixture(t)
			tpl := newRootOverlayTemplate(t, "")
			req := tpl.request("tpl-off")
			setup(f.driver, &req)
			res, err := f.driver.SnapshotTemplate(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			if res.RootOverlay || strings.Contains(f.client.bs.BootArgs, rootOverlayBootArg) {
				t.Fatalf("writable root asked for: result %+v, boot args %q", res, f.client.bs.BootArgs)
			}
			if info, err := os.Stat(f.client.drives[overlayDriveID].PathOnHost); err != nil || info.Size() != overlayPlaceholderBytes {
				t.Fatalf("overlay drive is not the 1 MiB placeholder: %v %v", info, err)
			}
		})
	}
}

func TestSnapshotTemplate_WritableRootMkfsFailures(t *testing.T) {
	t.Run("no mkfs configured", func(t *testing.T) {
		f := newDriverFixture(t)
		f.driver.cfg.TemplateOverlayGB = 1
		tpl := newRootOverlayTemplate(t, "")
		if _, err := f.driver.SnapshotTemplate(context.Background(), tpl.request("tpl-nomkfs")); err == nil ||
			!strings.Contains(err.Error(), "SB_FIRECRACKER_MKFS_BIN") {
			t.Fatalf("SnapshotTemplate = %v", err)
		}
	})
	t.Run("mkfs fails", func(t *testing.T) {
		f := newDriverFixture(t)
		bin := filepath.Join(t.TempDir(), "mkfs.ext4")
		if err := os.WriteFile(bin, []byte("#!/bin/sh\necho no >&2\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		f.driver.cfg.TemplateOverlayGB = 1
		f.driver.cfg.Mkfs4Bin = bin
		tpl := newRootOverlayTemplate(t, "")
		if _, err := f.driver.SnapshotTemplate(context.Background(), tpl.request("tpl-badmkfs")); err == nil ||
			!strings.Contains(err.Error(), "overlay disk") {
			t.Fatalf("SnapshotTemplate = %v", err)
		}
		disk := filepath.Join(f.driver.cfg.RunDir, snapshotVMMIDPrefix+"tpl-badmkfs", overlayFileName)
		if _, err := os.Stat(disk); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("an unformatted overlay disk was left: %v", err)
		}
	})
	t.Run("the image cannot be saved", func(t *testing.T) {
		f := newDriverFixture(t)
		mkfs, _ := fakeMkfs(t)
		f.driver.cfg.TemplateOverlayGB = 1
		f.driver.cfg.Mkfs4Bin = mkfs
		tpl := newRootOverlayTemplate(t, "")
		req := tpl.request("tpl-nosave")
		req.OutOverlayPath = filepath.Join(tpl.dir, "missing-folder", "snapshot.overlay")
		if _, err := f.driver.SnapshotTemplate(context.Background(), req); err == nil || !strings.Contains(err.Error(), "save the overlay disk") {
			t.Fatalf("SnapshotTemplate = %v", err)
		}
		for _, p := range []string{tpl.mem, tpl.state} {
			if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s left behind with no overlay image: %v", filepath.Base(p), err)
			}
		}
	})
}

// TestSplitTemplateSnapshot_WritableRoot: in privilege mode split the
// helper makes the overlay disk's filesystem in the snapshot VM's stage
// folder, moves it in as the jailer's, and hands it out after the snapshot
// for sandboxd to copy into the template's folder as its own.
func TestSplitTemplateSnapshot_WritableRoot(t *testing.T) {
	f := newFakeSplit(t)
	d, client, _, _ := splitDriver(t, f)
	d.cfg.TemplateOverlayGB = 1
	tpl := newRootOverlayTemplate(t, templateFolder(t, d, "t1"))
	root, _ := f.jail(snapshotVMMIDPrefix + "t1")
	client.snapshotBase = root

	res, err := d.SnapshotTemplate(context.Background(), tpl.request("t1"))
	if err != nil {
		t.Fatal(err)
	}
	if !res.RootOverlay {
		t.Fatal("RootOverlay = false")
	}
	seen := f.seen()
	for _, call := range []string{"mkfs tpl-snap-t1 overlay.ext4", "prepare tpl-snap-t1 overlay.ext4", "hand-out tpl-snap-t1 overlay.ext4"} {
		if !slices.Contains(seen, call) {
			t.Fatalf("helper calls %v lack %q", seen, call)
		}
	}
	// The hand-out comes before the helper ends the VM and its jail.
	if slices.Index(seen, "hand-out tpl-snap-t1 overlay.ext4") > slices.Index(seen, "stop tpl-snap-t1") {
		t.Fatalf("overlay handed out after the jail went: %v", seen)
	}
	if b, err := os.ReadFile(tpl.overlay); err != nil || string(b) != "ext4" {
		t.Fatalf("overlay image %q, %v; want the helper's filesystem", b, err)
	}
	if info, _ := os.Stat(tpl.overlay); info.Mode().Perm() != 0o600 {
		t.Fatalf("overlay image mode %v, want 0600", info.Mode().Perm())
	}
}

// writableRootSnapshot makes a writable-root template snapshot on disk: a
// rootfs, memory and state, and an overlay image that holds data, with the
// matching three-part checksum.
func writableRootSnapshot(t *testing.T) (tpl rootOverlayTemplate, checksum string) {
	t.Helper()
	tpl = newRootOverlayTemplate(t, "")
	for p, b := range map[string]string{tpl.mem: "MEM", tpl.state: "STATE"} {
		if err := os.WriteFile(p, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := allocateSparse(tpl.overlay, 64<<20); err != nil {
		t.Fatal(err)
	}
	writeAt(t, tpl.overlay, 1024, []byte("EXT4-SUPER"))
	writeAt(t, tpl.overlay, 40<<20, []byte("template-boot-wrote-this"))
	if err := os.Chmod(tpl.overlay, 0o600); err != nil {
		t.Fatal(err)
	}
	mem, _, _ := hashFile(tpl.mem)
	state, _, _ := hashFile(tpl.state)
	digest, err := overlayImageDigest(tpl.overlay)
	if err != nil {
		t.Fatal(err)
	}
	return tpl, rootOverlayChecksum(mem, state, digest)
}

// assertOwnOverlayCopy: path is a copy of the template's image (its data,
// its size), its own file, so the VM can never write the template's.
func assertOwnOverlayCopy(t *testing.T, path, image string) {
	t.Helper()
	got, err := os.Stat(path)
	if err != nil {
		t.Fatalf("overlay disk: %v", err)
	}
	src, err := os.Stat(image)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(got, src) {
		t.Fatalf("%s is the template's overlay image itself, not a copy", path)
	}
	if got.Size() != src.Size() {
		t.Fatalf("overlay disk is %d bytes, the image %d", got.Size(), src.Size())
	}
	if b := readAt(t, path, 40<<20, 24); string(b) != "template-boot-wrote-this" {
		t.Fatalf("overlay disk lacks the template's data: %q (an empty disk under a mounted filesystem)", b)
	}
}

// TestCreate_ColdLoadCopiesTheOverlayImage: a cold load of a writable-root
// template gives the sandbox a copy of the template's overlay image (not
// the placeholder, which the guest's mounted filesystem would read as
// garbage), staged before LoadSnapshot opens it, patched in before Resume,
// and timed as fc_overlay. The image's digest is verified first.
func TestCreate_ColdLoadCopiesTheOverlayImage(t *testing.T) {
	f := newDriverFixture(t)
	f.driver.cfg.SnapshotVerifyOnLoad = true
	tpl, checksum := writableRootSnapshot(t)
	f.driver.SetTemplateResolver(&fakeTemplateResolver{rootfsPath: tpl.rootfs, hasSnapshot: true, hasOverlay: true,
		snapshotMemoryPath: tpl.mem, snapshotStatePath: tpl.state, snapshotChecksum: checksum, snapshotVsockCID: 200,
		snapshotOverlayPath: tpl.overlay})
	var atLoad string
	f.client.loadSnapshotHook = func() error {
		disk := filepath.Join(f.vmm.runDir, overlayFileName)
		if _, err := os.Stat(disk); err != nil {
			return fmt.Errorf("overlay disk not staged before LoadSnapshot: %w", err)
		}
		atLoad = disk
		return nil
	}
	ctx, rec := createtiming.With(context.Background())
	if _, err := f.driver.Create(ctx, models.CreateSandboxRequest{
		Image: "alpine:3.20", CPU: 1, MemoryMB: 128, TemplateID: "tpl-rw"}, "sb-rw-cold", "tok", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	assertOwnOverlayCopy(t, atLoad, tpl.overlay)
	if patch := f.client.drivePatches[overlayDriveID]; patch.PathOnHost != atLoad {
		t.Fatalf("PatchDrive overlay = %+v, want %s", patch, atLoad)
	}
	if !slices.ContainsFunc(rec.Stages(), func(s createtiming.Stage) bool { return s.Name == "fc_overlay" }) {
		t.Fatalf("stages %+v lack fc_overlay", rec.Stages())
	}
	// The template's own image is untouched.
	if b := readAt(t, tpl.overlay, 1024, 10); string(b) != "EXT4-SUPER" {
		t.Fatalf("template image changed: %q", b)
	}
}

// TestCreate_ColdLoadOldTemplateKeepsThePlaceholder: a template snapshotted
// before (two-part checksum, no image) is loaded exactly as before.
func TestCreate_ColdLoadOldTemplateKeepsThePlaceholder(t *testing.T) {
	f := newDriverFixture(t)
	tpl := newRootOverlayTemplate(t, "")
	f.driver.SetTemplateResolver(&fakeTemplateResolver{rootfsPath: tpl.rootfs, hasSnapshot: true, hasOverlay: true,
		snapshotMemoryPath: tpl.mem, snapshotStatePath: tpl.state, snapshotVsockCID: 200})
	if _, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
		Image: "alpine:3.20", CPU: 1, MemoryMB: 128, TemplateID: "tpl-old"}, "sb-old-cold", "tok", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	info, err := os.Stat(filepath.Join(f.vmm.runDir, overlayFileName))
	if err != nil || info.Size() != overlayPlaceholderBytes {
		t.Fatalf("overlay disk %v, %v; want the 1 MiB placeholder", info, err)
	}
}

// TestCreate_WritableRootRefusesOverlaySize: the overlay disk is the root's
// write layer, sized when the template was built; a request that sets its
// own size is refused before anything is allocated, on the cold and the
// warm path alike.
func TestCreate_WritableRootRefusesOverlaySize(t *testing.T) {
	for _, warm := range []bool{false, true} {
		t.Run(fmt.Sprintf("warm=%v", warm), func(t *testing.T) {
			f := newDriverFixture(t)
			tpl, checksum := writableRootSnapshot(t)
			var pool *fakeWarmPool
			if warm {
				pool, _ = stageWarmFixture(t, f)
			}
			f.driver.SetTemplateResolver(&fakeTemplateResolver{rootfsPath: tpl.rootfs, hasSnapshot: true, hasOverlay: true,
				snapshotMemoryPath: tpl.mem, snapshotStatePath: tpl.state, snapshotChecksum: checksum, snapshotVsockCID: 200,
				snapshotOverlayPath: tpl.overlay})
			_, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
				Image: "alpine:3.20", CPU: 1, MemoryMB: 128, TemplateID: "tpl-rw", OverlaySizeGB: 5}, "sb-rw-size", "tok", nil)
			if err == nil || !strings.Contains(err.Error(), "overlay_size_gb cannot be set") {
				t.Fatalf("Create = %v", err)
			}
			if f.pool.alloc != 0 || (pool != nil && len(pool.acquireCalls) != 0) {
				t.Fatalf("allocated before refusing: tap allocs %d", f.pool.alloc)
			}
		})
	}
}

func TestOverlayRequestError(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int
		snap *TemplateResolution
		want string
	}{
		{"no request", 0, &TemplateResolution{HasSnapshot: true, SnapshotOverlayPath: "/x"}, ""},
		{"no snapshot", 5, &TemplateResolution{}, ""},
		{"nil", 5, nil, ""},
		{"placeholder template", 5, &TemplateResolution{HasSnapshot: true, HasOverlay: true}, ""},
		{"pre-overlay template", 5, &TemplateResolution{TemplateID: "a", HasSnapshot: true}, "no overlay drive"},
		{"writable root", 5, &TemplateResolution{TemplateID: "a", HasSnapshot: true, HasOverlay: true, SnapshotOverlayPath: "/x"}, "cannot be set"},
	} {
		err := overlayRequestError(tc.size, tc.snap)
		if (tc.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
}

// TestWarmSpawn_WritableRootCopiesTheImage: a warm slot of a writable-root
// template gets its own copy of the overlay image before LoadSnapshot (off
// the create path), and its handle says so.
func TestWarmSpawn_WritableRootCopiesTheImage(t *testing.T) {
	f := newDriverFixture(t)
	tpl, checksum := writableRootSnapshot(t)
	f.driver.cfg.SnapshotVerifyOnLoad = true
	var atLoad string
	f.client.loadSnapshotHook = func() error {
		atLoad = filepath.Join(f.vmm.runDir, overlayFileName)
		_, err := os.Stat(atLoad)
		return err
	}
	h, err := f.driver.WarmSpawn(context.Background(), WarmSpawnRequest{SlotID: "vmms-rw", TemplateID: "tpl-rw",
		RootfsPath: tpl.rootfs, SnapshotMemoryPath: tpl.mem, SnapshotStatePath: tpl.state, SnapshotChecksum: checksum,
		VsockCID: 200, HasOverlay: true, SnapshotOverlayPath: tpl.overlay})
	if err != nil {
		t.Fatalf("WarmSpawn: %v", err)
	}
	assertOwnOverlayCopy(t, atLoad, tpl.overlay)
	if !slotHasRootOverlay(h) {
		t.Fatal("the warm handle does not say its slot has the writable root")
	}
	// A slot of an older template keeps the placeholder, and says so.
	f2 := newDriverFixture(t)
	h2, err := f2.driver.WarmSpawn(context.Background(), WarmSpawnRequest{SlotID: "vmms-old", TemplateID: "tpl-old",
		RootfsPath: tpl.rootfs, SnapshotMemoryPath: tpl.mem, SnapshotStatePath: tpl.state, VsockCID: 200, HasOverlay: true})
	if err != nil {
		t.Fatal(err)
	}
	if slotHasRootOverlay(h2) {
		t.Fatal("an old template's slot says writable root")
	}
	if info, _ := os.Stat(filepath.Join(f2.vmm.runDir, overlayFileName)); info == nil || info.Size() != overlayPlaceholderBytes {
		t.Fatalf("old slot's overlay %v, want the placeholder", info)
	}
	// A missing image fails the spawn, and the slot is cleaned up.
	f3 := newDriverFixture(t)
	if _, err := f3.driver.WarmSpawn(context.Background(), WarmSpawnRequest{SlotID: "vmms-gone", TemplateID: "tpl-rw",
		RootfsPath: tpl.rootfs, SnapshotMemoryPath: tpl.mem, SnapshotStatePath: tpl.state, VsockCID: 200, HasOverlay: true,
		SnapshotOverlayPath: filepath.Join(t.TempDir(), "gone.overlay")}); err == nil {
		t.Fatal("WarmSpawn with no overlay image succeeded")
	}
	if !f3.vmm.cleaned || f3.pool.release == 0 {
		t.Fatalf("failed spawn left its VM (cleaned %v) or TAP (releases %d)", f3.vmm.cleaned, f3.pool.release)
	}
}

// rootOverlayHandle is a warm slot's handle loaded from a writable-root
// snapshot.
type rootOverlayHandle struct{ *fakeSpawnedHandle }

func (rootOverlayHandle) hasRootOverlay() bool { return true }

// TestWarmClaim_WritableRootKeepsTheSlotsDisk: the claim of a writable-root
// slot uses the overlay disk the refill copied in, as it is: the paused
// VM's memory describes it, so it is never truncated or replaced.
func TestWarmClaim_WritableRootKeepsTheSlotsDisk(t *testing.T) {
	f := newDriverFixture(t)
	pool, handle := stageWarmFixture(t, f)
	pool.handle = rootOverlayHandle{handle}
	tpl, checksum := writableRootSnapshot(t)
	f.driver.SetTemplateResolver(&fakeTemplateResolver{rootfsPath: tpl.rootfs, hasSnapshot: true, hasOverlay: true,
		snapshotMemoryPath: tpl.mem, snapshotStatePath: tpl.state, snapshotChecksum: checksum, snapshotVsockCID: 200,
		snapshotOverlayPath: tpl.overlay})
	slotDisk := filepath.Join(handle.runDir, overlayFileName)
	if err := copyOverlayImage(tpl.overlay, slotDisk); err != nil {
		t.Fatal(err)
	}
	if _, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
		Image: "alpine:3.20", CPU: 1, MemoryMB: 128, TemplateID: "tpl-warm"}, "sb-rw-warm", "tok", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if len(pool.acquireCalls) != 1 || len(pool.releaseCalls) != 0 {
		t.Fatalf("pool acquire %d release %d; want a claimed hit", len(pool.acquireCalls), len(pool.releaseCalls))
	}
	assertOwnOverlayCopy(t, slotDisk, tpl.overlay)
	if patch := f.client.drivePatches[overlayDriveID]; patch.PathOnHost != slotDisk {
		t.Fatalf("PatchDrive overlay = %+v, want the slot's disk %s", patch, slotDisk)
	}
}

// TestWarmClaim_SlotFromAnotherSnapshotIsNotClaimed: a slot loaded from an
// earlier snapshot of the template (rebuilt since) whose overlay disk is
// the other kind is let go, and the create loads the snapshot itself.
func TestWarmClaim_SlotFromAnotherSnapshotIsNotClaimed(t *testing.T) {
	for _, tc := range []struct {
		name         string
		slotWritable bool
		tplWritable  bool
	}{
		{"read-only slot, writable template", false, true},
		{"writable slot, read-only template", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDriverFixture(t)
			pool, handle := stageWarmFixture(t, f)
			if tc.slotWritable {
				pool.handle = rootOverlayHandle{handle}
			}
			tpl, checksum := writableRootSnapshot(t)
			res := &fakeTemplateResolver{rootfsPath: tpl.rootfs, hasSnapshot: true, hasOverlay: true,
				snapshotMemoryPath: tpl.mem, snapshotStatePath: tpl.state, snapshotVsockCID: 200}
			if tc.tplWritable {
				res.snapshotChecksum, res.snapshotOverlayPath = checksum, tpl.overlay
			}
			f.driver.SetTemplateResolver(res)
			if _, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
				Image: "alpine:3.20", CPU: 1, MemoryMB: 128, TemplateID: "tpl-warm"}, "sb-mixed", "tok", nil); err != nil {
				t.Fatalf("Create: %v", err)
			}
			if !slices.Equal(pool.releaseCalls, []string{"sb-mixed"}) || handle.shutdowns != 1 {
				t.Fatalf("slot not let go: releases %v, shutdowns %d", pool.releaseCalls, handle.shutdowns)
			}
			if f.client.snapshotLoad == nil {
				t.Fatal("the create did not load the snapshot itself")
			}
			disk := filepath.Join(f.vmm.runDir, overlayFileName)
			if tc.tplWritable {
				assertOwnOverlayCopy(t, disk, tpl.overlay)
			} else if info, _ := os.Stat(disk); info == nil || info.Size() != overlayPlaceholderBytes {
				t.Fatalf("overlay %v, want the placeholder", info)
			}
		})
	}
}

// TestVerify_WritableRootChecksOverlayImage: the image's digest is part of
// what a load verifies, and a changed image is corruption (the template is
// rebuilt); a three-part checksum with no image to check is too.
func TestVerify_WritableRootChecksOverlayImage(t *testing.T) {
	tpl, checksum := writableRootSnapshot(t)
	d := New(Config{SnapshotVerifyOnLoad: true, SnapshotVerifyMode: snapshotVerifyModeAlways}, nil)
	if err := d.verifySnapshotForLoad("tpl", tpl.mem, tpl.state, tpl.overlay, checksum); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if err := d.verifySnapshotForLoad("tpl", tpl.mem, tpl.state, "", checksum); !errors.Is(err, models.ErrSnapshotCorrupt) {
		t.Fatalf("verify without the image = %v, want corrupt", err)
	}
	writeAt(t, tpl.overlay, 40<<20, []byte("tampered"))
	if err := d.verifySnapshotForLoad("tpl", tpl.mem, tpl.state, tpl.overlay, checksum); !errors.Is(err, models.ErrSnapshotCorrupt) {
		t.Fatalf("verify a changed image = %v, want corrupt", err)
	}
	if err := verifyOverlayImage(filepath.Join(t.TempDir(), "missing"), "x"); err == nil || errors.Is(err, models.ErrSnapshotCorrupt) {
		t.Fatalf("a missing image = %v, want an I/O error, not corruption", err)
	}
}

// TestVerifyCache_KeysOnTheOverlayImage: "once" mode re-verifies when the
// overlay image changes, as it does for the memory and state.
func TestVerifyCache_KeysOnTheOverlayImage(t *testing.T) {
	tpl, checksum := writableRootSnapshot(t)
	d := New(Config{SnapshotVerifyOnLoad: true, SnapshotVerifyMode: snapshotVerifyModeOnce}, nil)
	calls := 0
	d.snapshotVerifier = func(mem, state, expected string) error {
		calls++
		if firecracker.HasRootOverlay(expected) {
			return errors.New("the memory|state verifier got the overlay part")
		}
		return nil
	}
	for i := 0; i < 2; i++ {
		if err := d.verifySnapshotForLoad("tpl", tpl.mem, tpl.state, tpl.overlay, checksum); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Fatalf("verified %d times, want once", calls)
	}
	// Replace the image (a new inode): verified again, and found changed.
	other := tpl.overlay + ".new"
	if err := os.WriteFile(other, []byte("different"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(other, tpl.overlay); err != nil {
		t.Fatal(err)
	}
	if err := d.verifySnapshotForLoad("tpl", tpl.mem, tpl.state, tpl.overlay, checksum); !errors.Is(err, models.ErrSnapshotCorrupt) {
		t.Fatalf("a replaced image = %v, want corrupt", err)
	}
	if _, err := snapshotVerifyKeyFor(tpl.mem, tpl.state, filepath.Join(t.TempDir(), "missing"), checksum); err == nil ||
		!strings.Contains(err.Error(), "stat overlay image") {
		t.Fatalf("key for a missing image: %v", err)
	}
}

// TestCopyOverlayImage covers the reflink, the sparse fallback, and a link
// to the template's image left in the jail by a crashed create.
func TestCopyOverlayImage(t *testing.T) {
	tpl, _ := writableRootSnapshot(t)
	dir := t.TempDir()

	t.Run("reflink", func(t *testing.T) {
		orig := cloneFileFn
		t.Cleanup(func() { cloneFileFn = orig })
		cloned := ""
		cloneFileFn = func(src, dst string) error {
			cloned = src
			return copyFile(src, dst)
		}
		dst := filepath.Join(dir, "reflink")
		if err := copyOverlayImage(tpl.overlay, dst); err != nil {
			t.Fatal(err)
		}
		if cloned != tpl.overlay {
			t.Fatal("no reflink tried")
		}
		assertOwnOverlayCopy(t, dst, tpl.overlay)
	})
	t.Run("sparse copy when the filesystem has no reflink", func(t *testing.T) {
		orig := cloneFileFn
		t.Cleanup(func() { cloneFileFn = orig })
		cloneFileFn = func(_, dst string) error {
			// A failed clone may leave a file behind.
			_ = os.WriteFile(dst, []byte("half"), 0o600)
			return errors.ErrUnsupported
		}
		dst := filepath.Join(dir, "sparse")
		if err := copyOverlayImage(tpl.overlay, dst); err != nil {
			t.Fatal(err)
		}
		assertOwnOverlayCopy(t, dst, tpl.overlay)
		if info, _ := os.Stat(dst); info.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v, want 0600", info.Mode().Perm())
		}
	})
	t.Run("a link to the image in the jail is replaced, not written through", func(t *testing.T) {
		dst := filepath.Join(dir, "linked")
		if err := os.Link(tpl.overlay, dst); err != nil {
			t.Fatal(err)
		}
		if err := copyOverlayImage(tpl.overlay, dst); err != nil {
			t.Fatal(err)
		}
		assertOwnOverlayCopy(t, dst, tpl.overlay)
		writeAt(t, dst, 1024, []byte("VM-WROTE!!"))
		if b := readAt(t, tpl.overlay, 1024, 10); string(b) != "EXT4-SUPER" {
			t.Fatalf("a write to the VM's disk reached the template's image: %q", b)
		}
	})
	t.Run("errors", func(t *testing.T) {
		if err := copyOverlayImage(filepath.Join(dir, "missing"), filepath.Join(dir, "x")); err == nil {
			t.Fatal("copied a missing image")
		}
		if err := copyOverlayImage(dir, filepath.Join(dir, "y")); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("copied a directory: %v", err)
		}
		if err := copyOverlayImage(tpl.overlay, filepath.Join(dir, "no-such-folder", "z")); err == nil {
			t.Fatal("copied into a missing folder")
		}
	})
}

// TestSaveTemplateOverlay: single mode keeps a durable copy of the
// snapshot VM's disk, sandboxd's own, mode 0600, by reflink where it can.
func TestSaveTemplateOverlay(t *testing.T) {
	tpl, _ := writableRootSnapshot(t)
	for _, jailer := range []bool{false, true} {
		d := New(Config{UseJailer: jailer}, nil)
		for name, clone := range map[string]func(*os.File, string) error{
			// The reflink stand-in reads the file the save opened.
			"reflink": func(in *os.File, dst string) error {
				info, err := in.Stat()
				if err != nil {
					return err
				}
				return copyOpened(in, info, in.Name(), dst, nil)
			},
			"no reflink": func(*os.File, string) error { return errors.ErrUnsupported },
		} {
			t.Run(fmt.Sprintf("%s, jailer %v", name, jailer), func(t *testing.T) {
				orig := cloneFromFn
				t.Cleanup(func() { cloneFromFn = orig })
				cloneFromFn = clone
				out := filepath.Join(t.TempDir(), "snapshot.overlay")
				if err := os.WriteFile(out, []byte("stale"), 0o644); err != nil {
					t.Fatal(err)
				}
				if err := d.saveTemplateOverlay(context.Background(), "", tpl.overlay, out); err != nil {
					t.Fatal(err)
				}
				assertOwnOverlayCopy(t, out, tpl.overlay)
				if info, _ := os.Stat(out); info.Mode().Perm() != 0o600 {
					t.Fatalf("mode %v, want 0600", info.Mode().Perm())
				}
			})
		}
		if err := d.saveTemplateOverlay(context.Background(), "", filepath.Join(t.TempDir(), "missing"), filepath.Join(t.TempDir(), "o")); err == nil {
			t.Fatal("saved a missing disk")
		}
	}
}

// TestGuestHasRootOverlay: only an ack is yes; any answer is a definite
// no; no answer is an error.
func TestGuestHasRootOverlay(t *testing.T) {
	f := newDriverFixture(t)
	if has, err := f.driver.guestHasRootOverlay(context.Background(), "/v", 200); !has || err != nil {
		t.Fatalf("ack: %v, %v", has, err)
	}
	f.vsock.guestRespOk, f.vsock.guestError = false, `unknown op \"root_overlay\"`
	if has, err := f.driver.guestHasRootOverlay(context.Background(), "/v", 200); has || err != nil {
		t.Fatalf("unknown op: %v, %v", has, err)
	}
	f.vsock.err = errors.New("no route")
	if _, err := f.driver.guestHasRootOverlay(context.Background(), "/v", 200); err == nil {
		t.Fatal("no answer read as an answer")
	}
}

// TestStopAndExport_WritableRoot: freeze_fs is refused on an overlay root
// (and nothing is frozen, so nothing is thawed). Stop records why and goes
// on, as Start restores the memory and the overlay disk. An image snapshot
// of such a sandbox, stopped or running, is refused with a plain reason,
// since the root disk it exports holds none of the sandbox's changes.
func TestStopAndExport_WritableRoot(t *testing.T) {
	refusal := "freeze_fs: " + rootOverlayRefusal + "; its changes are on the overlay disk"
	if !isRootOverlayRefusal(&guestRejectedError{msg: refusal}) || isRootOverlayRefusal(errors.New(refusal)) ||
		isRootOverlayRefusal(&guestRejectedError{msg: "busy"}) {
		t.Fatal("isRootOverlayRefusal misreads the agent")
	}
	f := newDriverFixture(t)
	f.vsock.replyFor = func(op string) (bool, string) {
		if op == "freeze_fs" {
			return false, refusal
		}
		return true, ""
	}
	noThaw := func() bool { t.Fatal("thawed a filesystem that was never frozen"); return false }
	if got, synced, owed := f.driver.freezeForStop(context.Background(), "sb-rw", "/v", 200, guestSyncTimeout, noThaw); got != guestFlushRootOverlay || synced || owed {
		t.Fatalf("freezeForStop = %q, synced %v, thaw owed %v; want %q from an agent that did not say it synced", got, synced, owed, guestFlushRootOverlay)
	}
	for _, w := range f.vsock.snapshotWrites() {
		if bytes.Contains(w, []byte("thaw_fs")) {
			t.Fatal("thawed a filesystem that was never frozen")
		}
	}
	if err := f.driver.freezeGuest(context.Background(), "sb-rw", "/v", 200); !errors.Is(err, errSnapshotRootOverlay) {
		t.Fatalf("freezeGuest = %v, want errSnapshotRootOverlay", err)
	}
	if !errors.Is(errSnapshotRootOverlay, models.ErrRuntimeNotImplemented) {
		t.Fatal("the refusal should map to not implemented")
	}
}

// TestExportStoppedWritableRootRefused: a sandbox stopped with its
// overlay root on record cannot be exported from its saved root disk.
func TestExportStoppedWritableRootRefused(t *testing.T) {
	f := newDriverFixture(t)
	f.driver.cfg.TemplatesDir = t.TempDir()
	f.driver.SetImageStore(&recordingImageStore{})
	dir, _, _, _, _, manifestPath := f.driver.sandboxSnapshotPaths("sb-rw-stopped")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	raw := fmt.Sprintf(`{"version":1,"sandbox_id":"sb-rw-stopped","vsock_cid":200,"guest_flush":%q}`, guestFlushRootOverlay)
	if err := os.WriteFile(manifestPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.driver.CreateSnapshot(context.Background(), "sb-rw-stopped", "aerolvm-snapshots/x:latest"); !errors.Is(err, errSnapshotRootOverlay) {
		t.Fatalf("CreateSnapshot = %v, want errSnapshotRootOverlay", err)
	}
}

var _ vmmpool.SpawnedHandle = rootOverlayHandle{}

// TestCreate_ColdLoadWaitsForTheCopyOnFailure: the overlay copy runs while
// the VM process and TAP come up. A create that fails meanwhile (here at
// the TAP) still waits for the copy before its cleanup removes the VM's
// folder, so nothing is left writing there, and reports its own error.
func TestCreate_ColdLoadWaitsForTheCopyOnFailure(t *testing.T) {
	f := newDriverFixture(t)
	tpl, checksum := writableRootSnapshot(t)
	f.driver.SetTemplateResolver(&fakeTemplateResolver{rootfsPath: tpl.rootfs, hasSnapshot: true, hasOverlay: true,
		snapshotMemoryPath: tpl.mem, snapshotStatePath: tpl.state, snapshotChecksum: checksum, snapshotVsockCID: 200,
		snapshotOverlayPath: tpl.overlay})
	f.tapHost.ensureErr = errors.New("tap down")
	orig := cloneFileFn
	t.Cleanup(func() { cloneFileFn = orig })
	started, release := make(chan struct{}), make(chan struct{})
	var copyDone bool
	cloneFileFn = func(string, string) error {
		close(started)
		<-release
		copyDone = true
		return errors.ErrUnsupported
	}
	go func() {
		<-started
		close(release)
	}()
	_, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
		Image: "alpine:3.20", CPU: 1, MemoryMB: 128, TemplateID: "tpl-rw"}, "sb-rw-fail", "tok", nil)
	if err == nil || !strings.Contains(err.Error(), "tap down") {
		t.Fatalf("Create = %v, want the TAP error", err)
	}
	if !copyDone {
		t.Fatal("Create returned while the overlay copy was still running")
	}
	if !f.vmm.cleaned || f.pool.release != 1 {
		t.Fatalf("cleanup: vmm cleaned %v, pool releases %d", f.vmm.cleaned, f.pool.release)
	}
}

// A copy that fails fails the create at Step 5b.
func TestCreate_ColdLoadCopyFailureFailsTheCreate(t *testing.T) {
	f := newDriverFixture(t)
	tpl, checksum := writableRootSnapshot(t)
	f.driver.SetTemplateResolver(&fakeTemplateResolver{rootfsPath: tpl.rootfs, hasSnapshot: true, hasOverlay: true,
		snapshotMemoryPath: tpl.mem, snapshotStatePath: tpl.state, snapshotChecksum: checksum, snapshotVsockCID: 200,
		snapshotOverlayPath: filepath.Join(t.TempDir(), "gone.overlay")})
	_, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
		Image: "alpine:3.20", CPU: 1, MemoryMB: 128, TemplateID: "tpl-rw"}, "sb-rw-nocopy", "tok", nil)
	if err == nil || !strings.Contains(err.Error(), "overlay image") {
		t.Fatalf("Create = %v, want the overlay image error", err)
	}
	if f.client.snapshotLoad != nil {
		t.Fatal("loaded a snapshot whose overlay disk could not be made")
	}
	if !f.vmm.cleaned || f.pool.release != 1 {
		t.Fatalf("cleanup: vmm cleaned %v, pool releases %d", f.vmm.cleaned, f.pool.release)
	}
}

// TestWritableRoot_OwnershipInTheJail: under the jailer (#1481's rule),
// the template's rootfs stays root's with the jailer's group, mode 0640,
// and is never the jailer user's; the template's overlay image is never
// staged into a jail at all (only copied); and each VM's overlay disk is
// its own copy, given to the jailer's user before LoadSnapshot opens it.
// Same on a cold load and on a warm refill and claim.
func TestWritableRoot_OwnershipInTheJail(t *testing.T) {
	for _, warm := range []bool{false, true} {
		t.Run(fmt.Sprintf("warm=%v", warm), func(t *testing.T) {
			owners := recordOwnerHistory(t)
			f, chroot := newJailedWarmFixture(t)
			f.driver.cfg.JailerUID, f.driver.cfg.JailerGID = warmOwnerJailerUID, warmOwnerJailerGID
			tpl, checksum := writableRootSnapshot(t)
			disk, staged := filepath.Join(chroot, overlayFileName), filepath.Join(chroot, rootfsFileName)
			f.client.loadSnapshotHook = func() error {
				calls := owners.of(t, disk, 0)
				if len(calls) == 0 || calls[len(calls)-1].uid != warmOwnerJailerUID {
					return fmt.Errorf("overlay disk not the jailer's at LoadSnapshot: %+v", calls)
				}
				return nil
			}
			resolver := &fakeTemplateResolver{rootfsPath: tpl.rootfs, hasSnapshot: true, hasOverlay: true,
				snapshotMemoryPath: tpl.mem, snapshotStatePath: tpl.state, snapshotChecksum: checksum, snapshotVsockCID: 200,
				snapshotOverlayPath: tpl.overlay}
			f.driver.SetTemplateResolver(resolver)
			beforeClaim := 0
			var pool *fakeWarmPool
			if warm {
				handle, err := NewPoolSpawner(f.driver).Spawn(context.Background(), "vmms-rw", vmmpool.SnapshotInputs{
					TemplateID: "tpl-rw", RootfsPath: tpl.rootfs, SnapshotMemoryPath: tpl.mem, SnapshotStatePath: tpl.state,
					SnapshotChecksum: checksum, VsockCID: 200, HasOverlay: true, SnapshotOverlayPath: tpl.overlay})
				if err != nil {
					t.Fatalf("warm spawn: %v", err)
				}
				pool = &fakeWarmPool{slot: &vmmpool.Slot{ID: "vmms-rw", TemplateID: "tpl-rw",
					Status: vmmpool.StatusAllocated, APISocket: handle.APISocket(), RunDir: handle.RunDir(), VsockCID: 200}, handle: handle}
				f.driver.SetWarmPool(pool)
				f.pool.mu.Lock()
				f.pool.slots["vmms-rw"] = &TapSlot{TapName: "fctap-warm", CIDR: "172.16.0.4/30", HostIP: "172.16.0.5", GuestIP: "172.16.0.6", VsockCID: 4}
				f.pool.mu.Unlock()
				beforeClaim = owners.len()
			}
			if _, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
				Image: "alpine:3.20", CPU: 1, MemoryMB: 128, TemplateID: "tpl-rw"}, "sb-rw-owner", "tok", nil); err != nil {
				t.Fatalf("Create: %v", err)
			}
			if warm && (len(pool.acquireCalls) != 1 || len(pool.releaseCalls) != 0 || f.vmm.shutdown) {
				t.Fatalf("the warm slot was not claimed: acquires %d releases %d", len(pool.acquireCalls), len(pool.releaseCalls))
			}
			assertOwnOverlayCopy(t, disk, tpl.overlay)
			if got := f.client.drivePatches[overlayDriveID].PathOnHost; got != overlayFileName {
				t.Fatalf("overlay drive patched to %q, want the chroot name %q", got, overlayFileName)
			}
			if warm {
				// The claim uses the slot's disk as it is: no chown, no copy.
				if calls := owners.of(t, disk, beforeClaim); len(calls) != 0 {
					t.Fatalf("the claim chowned the slot's overlay disk: %+v", calls)
				}
			}
			// The shared files: the rootfs root's with the jailer's group,
			// read-only to it; the overlay image never staged or chowned.
			neverJailers(t, owners, staged, "load", 0)
			neverJailers(t, owners, tpl.rootfs, "load", 0)
			if calls := owners.of(t, staged, 0); len(calls) == 0 || calls[len(calls)-1].uid != 0 || calls[len(calls)-1].gid != warmOwnerJailerGID {
				t.Fatalf("staged rootfs owners %+v, want root:%d", calls, warmOwnerJailerGID)
			}
			if info, _ := os.Stat(staged); info.Mode().Perm() != 0o640 {
				t.Fatalf("staged rootfs mode %v, want 0640", info.Mode().Perm())
			}
			if calls := owners.of(t, tpl.overlay, 0); len(calls) != 0 {
				t.Fatalf("the template's overlay image was chowned: %+v", calls)
			}
			if jailerMayWrite(t, owners, tpl.overlay) || jailerMayWrite(t, owners, tpl.rootfs) {
				t.Fatal("the jailer's user may write a template file")
			}
		})
	}
}

// TestRootOverlayHelperFailures: what is in the way of a copy is reported,
// never written through.
func TestRootOverlayHelperFailures(t *testing.T) {
	tpl, _ := writableRootSnapshot(t)
	blocker := func(t *testing.T) string {
		// A folder with a file in it: os.Remove cannot clear it.
		dir := filepath.Join(t.TempDir(), "in-the-way")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "f"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	if err := copyOverlayImage(tpl.overlay, blocker(t)); err == nil || !strings.Contains(err.Error(), "clear") {
		t.Fatalf("copy over a folder: %v", err)
	}
	d := New(Config{}, nil)
	if err := d.saveTemplateOverlay(context.Background(), "", tpl.overlay, blocker(t)); err == nil || !strings.Contains(err.Error(), "clear") {
		t.Fatalf("save over a folder: %v", err)
	}
	d.cfg.Mkfs4Bin = "/bin/true"
	d.cfg.TemplateOverlayGB = 1
	if err := d.makeTemplateOverlay(context.Background(), filepath.Join(t.TempDir(), "no-folder", "overlay.ext4")); err == nil {
		t.Fatal("made an overlay disk in a missing folder")
	}
	// A failed reflink that left a folder behind is reported too.
	orig := cloneFileFn
	t.Cleanup(func() { cloneFileFn = orig })
	cloneFileFn = func(_, dst string) error {
		_ = os.MkdirAll(filepath.Join(dst, "x"), 0o755)
		return errors.ErrUnsupported
	}
	if err := copyOverlayImage(tpl.overlay, filepath.Join(t.TempDir(), "dst")); err == nil || !strings.Contains(err.Error(), "failed reflink") {
		t.Fatalf("copy after a messy reflink: %v", err)
	}
}

// TestWarmClaim_WritableRootWithEgress: a warm claim of a writable-root
// template under a CIDR egress policy (the chart's private-range default)
// gets both: the rules on the slot's guest IP before the VM's first
// resume (#1541), and the slot's own copy of the overlay image, patched in
// as it is, never replaced. The overlay PATCH, the rules and the resume
// come in that order.
func TestWarmClaim_WritableRootWithEgress(t *testing.T) {
	f := newDriverFixture(t)
	pool, handle := stageWarmFixture(t, f)
	pool.handle = rootOverlayHandle{handle}
	tpl, checksum := writableRootSnapshot(t)
	f.driver.SetTemplateResolver(&fakeTemplateResolver{rootfsPath: tpl.rootfs, hasSnapshot: true, hasOverlay: true,
		snapshotMemoryPath: tpl.mem, snapshotStatePath: tpl.state, snapshotChecksum: checksum, snapshotVsockCID: 200,
		snapshotOverlayPath: tpl.overlay})
	rules := &orderedRules{fakeNetRules: &fakeNetRules{}, f: f}
	f.driver.SetNetRules(rules)
	slotDisk := filepath.Join(handle.runDir, overlayFileName)
	if err := copyOverlayImage(tpl.overlay, slotDisk); err != nil {
		t.Fatal(err)
	}
	var patchedBeforeRules bool
	f.client.patchDriveHook = func(id string, _ firecracker.DrivePatch) error {
		if id == overlayDriveID {
			patchedBeforeRules = len(rules.events) == 0
		}
		return nil
	}
	ctx, timing := createtiming.With(context.Background())
	if _, err := f.driver.Create(ctx, privateDefault, "sb-rw-egress", "tok", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	var hit bool
	for _, st := range timing.Stages() {
		hit = hit || (st.Name == "fc_warm" && st.Desc == "hit")
	}
	if !hit || len(pool.releaseCalls) != 0 {
		t.Fatalf("not a warm hit: stages %+v, releases %v", timing.Stages(), pool.releaseCalls)
	}
	if len(rules.events) != 1 || rules.events[0] != "policy resumes=0 releases=0" {
		t.Fatalf("rule order %v, want the policy before the first resume", rules.events)
	}
	if !patchedBeforeRules {
		t.Fatal("the overlay drive was not patched before the rules went on")
	}
	if patch := f.client.drivePatches[overlayDriveID]; patch.PathOnHost != slotDisk {
		t.Fatalf("PatchDrive overlay = %+v, want the slot's own disk %s", patch, slotDisk)
	}
	assertOwnOverlayCopy(t, slotDisk, tpl.overlay)
}

// A slot of the other overlay kind that cannot be released or shut down is
// still let go (its row and VM are the pool's GC's then), and the create
// loads the snapshot itself.
func TestWarmClaim_OtherKindSlotThatWillNotGo(t *testing.T) {
	f := newDriverFixture(t)
	pool, handle := stageWarmFixture(t, f)
	pool.handle = rootOverlayHandle{handle}
	pool.releaseErr = errors.New("release failed")
	handle.shutdownErr = errors.New("shutdown failed")
	tpl := newRootOverlayTemplate(t, "")
	f.driver.SetTemplateResolver(&fakeTemplateResolver{rootfsPath: tpl.rootfs, hasSnapshot: true, hasOverlay: true,
		snapshotMemoryPath: tpl.mem, snapshotStatePath: tpl.state, snapshotVsockCID: 200})
	if _, err := f.driver.Create(context.Background(), models.CreateSandboxRequest{
		Image: "alpine:3.20", CPU: 1, MemoryMB: 128, TemplateID: "tpl-warm"}, "sb-stuck-slot", "tok", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if !slices.Equal(pool.releaseCalls, []string{"sb-stuck-slot"}) || handle.shutdowns != 1 || f.client.snapshotLoad == nil {
		t.Fatalf("releases %v, shutdowns %d, cold load %v", pool.releaseCalls, handle.shutdowns, f.client.snapshotLoad != nil)
	}
}
