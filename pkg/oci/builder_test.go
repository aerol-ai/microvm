package oci

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeFake drops a shell script at <dir>/<name> implementing the script
// body. The script is marked executable. Returns the path.
//
// We use shell scripts (not Go subprocess helpers) because the tests need
// to assert *behavior* — that the right args land at the right tool, and
// that each stage produces the file/directory the next stage consumes.
// A Go helper would obscure the shape behind a shared TestMain.
func writeFake(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatalf("write fake %s: %v", name, err)
	}
	return p
}

// happyConfig wires fakes that produce the artifacts each subsequent
// stage expects, so the whole pipeline can run end-to-end in a TempDir.
func happyConfig(t *testing.T) (Config, string) {
	t.Helper()
	dir := t.TempDir()
	bins := filepath.Join(dir, "bins")
	work := filepath.Join(dir, "work")
	if err := os.MkdirAll(bins, 0o755); err != nil {
		t.Fatalf("mkdir bins: %v", err)
	}

	// Fake skopeo: arg parser pulls out the last arg ("oci:<dir>:<tag>"),
	// strips the prefix and tag, mkdir -p that path. Real skopeo
	// materializes an OCI layout (blobs/, index.json, oci-layout) but
	// the next stage's fake doesn't care about contents, only that the
	// directory exists.
	skopeo := writeFake(t, bins, "skopeo", `
last="$1"
while [ $# -gt 1 ]; do shift; last="$1"; done
case "$last" in
  oci:*) path="${last#oci:}"; path="${path%:*}"; mkdir -p "$path/blobs" "$path"; echo '{}' > "$path/index.json" ;;
esac
`)

	// Fake umoci: argv contains "<dir> ... <bundleDir>" at the end. We
	// pluck out the bundle (last arg) and the image (--image <val>), then
	// create bundle/rootfs/ with a sentinel file so mkfs has something to
	// copy in.
	umoci := writeFake(t, bins, "umoci", `
img=""
last="$1"
while [ $# -gt 0 ]; do
  case "$1" in
    --image) img="$2"; shift 2 ;;
    *) last="$1"; shift ;;
  esac
done
mkdir -p "$last/rootfs/bin" "$last/rootfs/etc"
echo "fake-binary" > "$last/rootfs/bin/sh"
echo "img=$img" > "$last/rootfs/etc/oci-meta"
`)

	// Fake mkfs.ext4: writes a sparse file of size derived from the
	// "<size>M" arg if present, else a fixed small file. Touches the
	// path with content so Build's stat() reports a sensible size.
	mkfs := writeFake(t, bins, "mkfs.ext4", `
out=""
size=""
while [ $# -gt 0 ]; do
  case "$1" in
    -d) shift 2 ;;
    -F) shift ;;
    *)
      if [ -z "$out" ]; then out="$1"; else size="$1"; fi
      shift
      ;;
  esac
done
if [ -n "$size" ]; then
  # Strip trailing "M" — fake just writes a short file; the size knob
  # being passed at all is what the test asserts.
  printf 'fake-ext4-image\n' > "$out"
else
  printf 'fake-ext4-image-no-size\n' > "$out"
fi
`)

	return Config{
		SkopeoBin: skopeo,
		UmociBin:  umoci,
		Mkfs4Bin:  mkfs,
		WorkDir:   work,
	}, work
}

func TestNew_Validation(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  Config
	}{
		{"no skopeo", Config{UmociBin: "u", Mkfs4Bin: "m", WorkDir: "/w"}},
		{"no umoci", Config{SkopeoBin: "s", Mkfs4Bin: "m", WorkDir: "/w"}},
		{"no mkfs", Config{SkopeoBin: "s", UmociBin: "u", WorkDir: "/w"}},
		{"no workdir", Config{SkopeoBin: "s", UmociBin: "u", Mkfs4Bin: "m"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(tc.cfg); err == nil {
				t.Fatal("expected error for missing field")
			}
		})
	}
	t.Run("ok", func(t *testing.T) {
		if _, err := New(Config{SkopeoBin: "s", UmociBin: "u", Mkfs4Bin: "m", WorkDir: "/w"}); err != nil {
			t.Fatal(err)
		}
	})
}

// TestBuild_HappyPath drives the whole three-stage pipeline through
// fakes. Asserts: each stage runs, the next stage sees the previous
// stage's outputs, the result struct reports the right paths/size.
func TestBuild_HappyPath(t *testing.T) {
	cfg, _ := happyConfig(t)
	b, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	out := filepath.Join(t.TempDir(), "rootfs.ext4")
	res, err := b.Build(context.Background(), BuildRequest{
		ImageRef: "docker://python:3.11",
		OutPath:  out,
		Tag:      "latest",
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if res.RootfsPath != out {
		t.Errorf("RootfsPath = %q, want %q", res.RootfsPath, out)
	}
	if res.StagingDir == "" {
		t.Errorf("StagingDir empty")
	}
	if res.SizeBytes <= 0 {
		t.Errorf("SizeBytes = %d", res.SizeBytes)
	}
	// Confirm the staging tree shows each stage ran.
	if _, err := os.Stat(filepath.Join(res.StagingDir, "image", "index.json")); err != nil {
		t.Errorf("skopeo stage did not produce index.json: %v", err)
	}
	if _, err := os.Stat(filepath.Join(res.StagingDir, "bundle", "rootfs", "bin", "sh")); err != nil {
		t.Errorf("umoci stage did not produce rootfs: %v", err)
	}
	if err := res.CleanupDir(); err != nil {
		t.Errorf("CleanupDir: %v", err)
	}
	if _, err := os.Stat(res.StagingDir); !os.IsNotExist(err) {
		t.Errorf("StagingDir still present after Cleanup: %v", err)
	}
}

// TestBuild_PassesMinSizeMiB confirms the size knob reaches mkfs.ext4
// when set. The fake distinguishes "no size" vs. "size given" by
// writing different content; we read it back.
func TestBuild_PassesMinSizeMiB(t *testing.T) {
	cfg, _ := happyConfig(t)
	b, _ := New(cfg)
	out := filepath.Join(t.TempDir(), "rootfs.ext4")
	res, err := b.Build(context.Background(), BuildRequest{
		ImageRef:   "docker://ubuntu:22.04",
		OutPath:    out,
		MinSizeMiB: 512,
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	defer res.CleanupDir()
	contents, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	if !strings.Contains(string(contents), "fake-ext4-image\n") {
		t.Errorf("output marker missing; got %q", contents)
	}
	if strings.Contains(string(contents), "no-size") {
		t.Error("mkfs was called WITHOUT the size argument — knob not propagating")
	}
}

// TestBuild_AlwaysPassesSize is the regression guard for the single-node-fc
// template-build failure (UC-47..50, UC-80):
//
//	mkfs.ext4 -d <bundle>/rootfs -F <out>: The file <out> does not exist
//	and no size was specified.
//
// A zero MinSizeMiB (the default for a template create that didn't pick a
// disk size) must NOT reach mke2fs without a size — mke2fs 1.46.5 refuses
// to size a new file from -d alone. Build must compute a floor from the
// unpacked rootfs and always pass an explicit "<n>M".
func TestBuild_AlwaysPassesSize(t *testing.T) {
	cfg, _ := happyConfig(t)
	b, _ := New(cfg)
	out := filepath.Join(t.TempDir(), "rootfs.ext4")
	res, err := b.Build(context.Background(), BuildRequest{
		ImageRef: "docker://alpine:3.20",
		OutPath:  out,
		// MinSizeMiB intentionally left 0 — the failure case.
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	defer res.CleanupDir()
	contents, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	if strings.Contains(string(contents), "no-size") {
		t.Error("mkfs called WITHOUT a size for MinSizeMiB=0 — would EPERM/abort on mke2fs 1.46.5")
	}
}

// TestExt4SizeMiB checks the size math directly: it must honor MinSizeMiB
// as a floor, add headroom over a tiny rootfs, and round up to whole MiB.
func TestExt4SizeMiB(t *testing.T) {
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "f"), make([]byte, 1<<20), 0o644); err != nil {
		t.Fatal(err)
	}
	// Tiny rootfs, no floor: payload (1MiB*1.5=2MiB) + headroom.
	got, err := ext4SizeMiB(src, 0)
	if err != nil {
		t.Fatalf("ext4SizeMiB: %v", err)
	}
	if want := 2 + ext4HeadroomMiB; got != want {
		t.Errorf("size = %d MiB, want %d", got, want)
	}
	// A larger MinSizeMiB wins as the floor.
	if got, _ := ext4SizeMiB(src, 4096); got != 4096 {
		t.Errorf("floor not honored: got %d, want 4096", got)
	}
}

// TestBuild_InjectFiles bakes host-provided files into the rootfs before
// mkfs — the mechanism the Firecracker cold-boot path uses to put the
// agent + init shim into a stock OCI image. We assert the files land in
// bundle/rootfs at the right path/mode/content (the fake mkfs's -d source
// is exactly that tree, so this proves they'd be captured into the ext4).
func TestBuild_InjectFiles(t *testing.T) {
	cfg, _ := happyConfig(t)
	b, _ := New(cfg)
	hostBin := filepath.Join(t.TempDir(), "toolboxd")
	if err := os.WriteFile(hostBin, []byte("ELF-ish"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "rootfs.ext4")
	res, err := b.Build(context.Background(), BuildRequest{
		ImageRef: "docker://alpine:3.20",
		OutPath:  out,
		InjectFiles: []InjectFile{
			{HostPath: hostBin, GuestPath: "/usr/local/bin/toolboxd", Mode: 0o755},
			{Content: []byte("SB_TOOLBOX_TOKEN='abc'\n"), GuestPath: "/etc/toolboxd.env", Mode: 0o600},
		},
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	defer res.CleanupDir()
	root := filepath.Join(res.StagingDir, "bundle", "rootfs")

	bin := filepath.Join(root, "usr/local/bin/toolboxd")
	gotBin, err := os.ReadFile(bin)
	if err != nil || string(gotBin) != "ELF-ish" {
		t.Fatalf("injected binary content=%q err=%v", gotBin, err)
	}
	if fi, _ := os.Stat(bin); fi.Mode().Perm() != 0o755 {
		t.Errorf("injected binary mode = %v, want 0755", fi.Mode().Perm())
	}
	env := filepath.Join(root, "etc/toolboxd.env")
	if gotEnv, _ := os.ReadFile(env); string(gotEnv) != "SB_TOOLBOX_TOKEN='abc'\n" {
		t.Errorf("injected env content = %q", gotEnv)
	}
	if fi, _ := os.Stat(env); fi.Mode().Perm() != 0o600 {
		t.Errorf("injected env mode = %v, want 0600", fi.Mode().Perm())
	}
}

// TestInjectFiles_ClampsEscape guards path hygiene: a GuestPath that tries
// to climb out of the rootfs (via ..) is clamped to the rootfs (absolute,
// .. collapsed) and never scribbles on the host tree. The sibling temp dir
// stands in for "the host filesystem above the rootfs".
func TestInjectFiles_ClampsEscape(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "rootfs")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := injectFiles(root, []InjectFile{
		{Content: []byte("x"), GuestPath: "../../etc/passwd", Mode: 0o644},
	}); err != nil {
		t.Fatalf("injectFiles: %v", err)
	}
	// Must land inside the rootfs (clamped), not above it.
	if _, err := os.Stat(filepath.Join(root, "etc/passwd")); err != nil {
		t.Errorf("clamped file not inside rootfs: %v", err)
	}
	if _, err := os.Stat(filepath.Join(base, "etc/passwd")); err == nil {
		t.Error("escape NOT prevented: file written above rootfs")
	}
}

// TestInjectFiles_RejectsSymlinkRedirect guards the critical boundary:
// injected bytes are host-trusted data written into an untrusted image tree,
// so the image must not be able to redirect the write through a symlink.
func TestInjectFiles_RejectsSymlinkRedirect(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "rootfs")
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(filepath.Join(root, "usr/local"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "usr/local/bin")); err != nil {
		t.Fatal(err)
	}
	err := injectFiles(root, []InjectFile{
		{Content: []byte("toolboxd"), GuestPath: "/usr/local/bin/toolboxd", Mode: 0o755},
	})
	if err == nil {
		t.Fatal("expected symlink-parent rejection")
	}
	if _, statErr := os.Stat(filepath.Join(outside, "toolboxd")); statErr == nil {
		t.Fatal("injected file followed symlink outside rootfs")
	}
}

func TestInjectFiles_RejectsSymlinkDestination(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "rootfs")
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(filepath.Join(root, "usr/local/bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "toolboxd"), filepath.Join(root, "usr/local/bin/toolboxd")); err != nil {
		t.Fatal(err)
	}
	err := injectFiles(root, []InjectFile{
		{Content: []byte("toolboxd"), GuestPath: "/usr/local/bin/toolboxd", Mode: 0o755},
	})
	if err == nil {
		t.Fatal("expected symlink-destination rejection")
	}
	if _, statErr := os.Stat(filepath.Join(outside, "toolboxd")); statErr == nil {
		t.Fatal("injected file followed symlink destination outside rootfs")
	}
}

// TestInjectFiles_ReplaceExisting: a file marked ReplaceExisting takes the
// place of a symlink the image has at its path (/etc/resolv.conf to a stub
// resolver, #1792), and the link's target is never written, whether it
// dangles, points at a host file by an absolute path, or climbs out with
// "..". A symlinked parent is still refused: only the last part may be a
// link. Other shapes at the path are in TestInjectFiles_ReplaceExistingShapes
// (and, for a FIFO, builder_unix_test.go).
func TestInjectFiles_ReplaceExisting(t *testing.T) {
	const body = "nameserver 10.0.0.2\n"
	for _, tc := range []struct {
		name   string
		target func(base string) string
	}{
		{"dangling", func(string) string { return "../run/systemd/resolve/stub-resolv.conf" }},
		{"absolute path to a host file", func(base string) string { return filepath.Join(base, "host-file") }},
		{"climbs out of the rootfs", func(string) string { return "../../host-file" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			root := filepath.Join(base, "rootfs")
			hostFile := filepath.Join(base, "host-file")
			if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(hostFile, []byte("host\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(root, "etc/resolv.conf")
			if err := os.Symlink(tc.target(base), link); err != nil {
				t.Fatal(err)
			}
			if err := injectFiles(root, []InjectFile{
				{Content: []byte(body), GuestPath: "/etc/resolv.conf", Mode: 0o644, ReplaceExisting: true},
			}); err != nil {
				t.Fatalf("injectFiles: %v", err)
			}
			info, err := os.Lstat(link)
			if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o644 {
				t.Fatalf("resolv.conf = %v, %v; want a regular 0644 file", info, err)
			}
			if got, _ := os.ReadFile(link); string(got) != body {
				t.Fatalf("resolv.conf = %q, want %q", got, body)
			}
			if got, _ := os.ReadFile(hostFile); string(got) != "host\n" {
				t.Fatalf("the link's target was written: %q", got)
			}
		})
	}

	t.Run("a regular file is replaced too", func(t *testing.T) {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "etc/resolv.conf"), []byte("nameserver 127.0.0.11\noptions ndots:0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := injectFiles(root, []InjectFile{
			{Content: []byte(body), GuestPath: "/etc/resolv.conf", ReplaceExisting: true},
		}); err != nil {
			t.Fatalf("injectFiles: %v", err)
		}
		if got, _ := os.ReadFile(filepath.Join(root, "etc/resolv.conf")); string(got) != body {
			t.Fatalf("resolv.conf = %q, want %q", got, body)
		}
	})

	t.Run("a symlinked parent is still refused", func(t *testing.T) {
		base := t.TempDir()
		root := filepath.Join(base, "rootfs")
		outside := filepath.Join(base, "outside")
		if err := os.MkdirAll(root, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(outside, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(root, "etc")); err != nil {
			t.Fatal(err)
		}
		err := injectFiles(root, []InjectFile{
			{Content: []byte(body), GuestPath: "/etc/resolv.conf", ReplaceExisting: true},
		})
		if err == nil {
			t.Fatal("expected symlink-parent rejection")
		}
		if _, statErr := os.Lstat(filepath.Join(outside, "resolv.conf")); statErr == nil {
			t.Fatal("injected file followed a symlinked parent outside the rootfs")
		}
	})

	t.Run("a link that cannot be removed fails the build", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root may remove an entry from a read-only folder")
		}
		root := t.TempDir()
		etc := filepath.Join(root, "etc")
		if err := os.MkdirAll(etc, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/run/systemd/resolve/stub-resolv.conf", filepath.Join(etc, "resolv.conf")); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(etc, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(etc, 0o755) })
		err := injectFiles(root, []InjectFile{
			{Content: []byte(body), GuestPath: "/etc/resolv.conf", ReplaceExisting: true},
		})
		if err == nil || !strings.Contains(err.Error(), "oci: inject replace") {
			t.Fatalf("injectFiles = %v, want an inject replace error", err)
		}
	})
}

// TestInjectFiles_ReplaceExistingShapes: what else an image can have at
// /etc/resolv.conf. A read-only file and an empty directory are replaced by
// the new file, as a symlink is; a directory that is not empty fails the
// build with an error that says so. Before ReplaceExisting removed every
// entry, a directory failed the open and a 0444 file failed a rootless
// build.
func TestInjectFiles_ReplaceExistingShapes(t *testing.T) {
	const body = "nameserver 10.0.0.2\n"
	for _, tc := range []struct {
		name    string
		plant   func(t *testing.T, path string)
		wantErr string
	}{
		{name: "a read-only file", plant: func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("nameserver 127.0.0.11\n"), 0o444); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "an empty directory", plant: func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o755); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a directory that is not empty", plant: func(t *testing.T, path string) {
			if err := os.MkdirAll(filepath.Join(path, "keep"), 0o755); err != nil {
				t.Fatal(err)
			}
		}, wantErr: "the image has a directory there that is not empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, "etc/resolv.conf")
			tc.plant(t, path)
			err := injectFiles(root, []InjectFile{
				{Content: []byte(body), GuestPath: "/etc/resolv.conf", Mode: 0o644, ReplaceExisting: true},
			})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("injectFiles = %v, want an error saying %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("injectFiles: %v", err)
			}
			assertInjectedResolvConf(t, path, body)
		})
	}
}

// assertInjectedResolvConf: path is a regular 0644 file holding body.
func assertInjectedResolvConf(t *testing.T, path, body string) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o644 {
		t.Fatalf("resolv.conf = %v, %v; want a regular 0644 file", info, err)
	}
	if got, _ := os.ReadFile(path); string(got) != body {
		t.Fatalf("resolv.conf = %q, want %q", got, body)
	}
}

// TestBuild_StageFailure_SurfacesTail confirms a non-zero exit from any
// stage carries the binary's stderr in the returned error. Operators
// staring at a failed sandbox create need this; without it the only
// signal is "exit status 1".
func TestBuild_StageFailure_SurfacesTail(t *testing.T) {
	cfg, _ := happyConfig(t)
	// Replace skopeo with a fake that fails with a diagnostic.
	cfg.SkopeoBin = writeFake(t, t.TempDir(), "skopeo", `
echo "FATAL: unauthorized: authentication required" >&2
exit 1
`)
	b, _ := New(cfg)
	_, err := b.Build(context.Background(), BuildRequest{
		ImageRef: "docker://private/image:1.0",
		OutPath:  filepath.Join(t.TempDir(), "out.ext4"),
	})
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "skopeo") {
		t.Errorf("error does not name the failing stage: %v", err)
	}
	if !strings.Contains(msg, "unauthorized") {
		t.Errorf("error does not surface stderr tail: %v", err)
	}
}

// TestBuild_RejectsEmptyInputs confirms the wrapper fails before
// touching any subprocess for missing fields. Defense against a buggy
// caller that builds a BuildRequest from a partial wire DTO.
func TestBuild_RejectsEmptyInputs(t *testing.T) {
	cfg, _ := happyConfig(t)
	b, _ := New(cfg)
	for _, tc := range []struct {
		name string
		req  BuildRequest
	}{
		{"no ref", BuildRequest{OutPath: "/x"}},
		{"no out", BuildRequest{ImageRef: "docker://x"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := b.Build(context.Background(), tc.req); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

// TestCappedBuffer_OciDuplicate confirms the local cappedBuffer behaves
// identically to the runtime/firecracker one. (The two are intentional
// duplicates to avoid an import cycle; this test pins their parity.)
func TestCappedBuffer_OciDuplicate(t *testing.T) {
	b := newCappedBuffer(4)
	_, _ = b.Write([]byte("ABCD"))
	_, _ = b.Write([]byte("EFGH"))
	got := b.String()
	if !strings.HasPrefix(got, "ABCD\n[... ") {
		t.Errorf("head-keep broke: %q", got)
	}
	if !strings.Contains(got, "4 more bytes dropped") {
		t.Errorf("drop counter broke: %q", got)
	}
}

func TestCleanupDir_Empty(t *testing.T) {
	r := Result{}
	if err := r.CleanupDir(); err != nil {
		t.Fatal(err)
	}
}

func TestBuild_UmociFailure(t *testing.T) {
	cfg, _ := happyConfig(t)
	cfg.UmociBin = writeFake(t, t.TempDir(), "umoci", "exit 1")
	b, _ := New(cfg)
	if _, err := b.Build(context.Background(), BuildRequest{ImageRef: "ref", OutPath: "out"}); err == nil {
		t.Fatal("expected error")
	}
}

func TestBuild_MkfsFailure(t *testing.T) {
	cfg, _ := happyConfig(t)
	cfg.Mkfs4Bin = writeFake(t, t.TempDir(), "mkfs", "exit 1")
	b, _ := New(cfg)
	if _, err := b.Build(context.Background(), BuildRequest{ImageRef: "ref", OutPath: "out"}); err == nil {
		t.Fatal("expected error")
	}
}

func TestBuild_StatFailure(t *testing.T) {
	cfg, _ := happyConfig(t)
	// Make mkfs NOT create the out path, but exit 0
	cfg.Mkfs4Bin = writeFake(t, t.TempDir(), "mkfs", "exit 0")
	b, _ := New(cfg)
	if _, err := b.Build(context.Background(), BuildRequest{ImageRef: "ref", OutPath: filepath.Join(t.TempDir(), "missing")}); err == nil {
		t.Fatal("expected error")
	}
}

func TestRunStage_EmptyBinary(t *testing.T) {
	if err := runStage(context.Background(), "label", "", nil); err == nil {
		t.Fatal("expected error")
	}
}

func TestCappedBuffer_Overflow(t *testing.T) {
	b := newCappedBuffer(4)
	b.Write([]byte("ABC"))
	b.Write([]byte("DEF"))
	got := b.String()
	if !strings.HasPrefix(got, "ABCD\n[... ") {
		t.Errorf("head-keep broke: %q", got)
	}
}

func TestInjectFiles_ValidationAndDefaults(t *testing.T) {
	root := filepath.Join(t.TempDir(), "rootfs")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := injectFiles(root, []InjectFile{{Content: []byte("x"), GuestPath: ""}}); err == nil {
		t.Fatal("expected error for empty GuestPath")
	}
	if err := injectFiles(root, []InjectFile{{Content: []byte("x"), GuestPath: "/"}}); err == nil {
		t.Fatal("expected error for root GuestPath")
	}

	if err := injectFiles(root, []InjectFile{{Content: []byte("plain"), GuestPath: "/etc/default-mode"}}); err != nil {
		t.Fatalf("injectFiles default mode: %v", err)
	}
	fi, err := os.Stat(filepath.Join(root, "etc/default-mode"))
	if err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("default mode = %v err=%v, want 0644", fi.Mode().Perm(), err)
	}

	missing := filepath.Join(t.TempDir(), "missing-bin")
	if err := injectFiles(root, []InjectFile{{HostPath: missing, GuestPath: "/bin/missing", Mode: 0o755}}); err == nil {
		t.Fatal("expected error for unreadable HostPath")
	}

	// The writes go through the rootfs opened as an os.Root, so a rootfs
	// that is not there fails at once; with nothing to write it is never
	// opened.
	noRoot := filepath.Join(t.TempDir(), "no-rootfs")
	if err := injectFiles(noRoot, []InjectFile{{Content: []byte("x"), GuestPath: "/etc/x"}}); err == nil || !strings.Contains(err.Error(), "oci: inject rootfs "+noRoot) {
		t.Fatalf("injectFiles on a missing rootfs = %v, want an inject rootfs error", err)
	}
	if err := injectFiles(noRoot, nil); err != nil {
		t.Fatalf("injectFiles with nothing to write = %v", err)
	}

	// A look-up that fails for another reason than a missing name stops
	// the walk, at a parent folder and at the entry. A name longer than
	// any file system takes fails that way, root or not.
	long := strings.Repeat("n", 300)
	for _, guest := range []string{"/" + long + "/x", "/etc/" + long} {
		if err := injectFiles(root, []InjectFile{{Content: []byte("x"), GuestPath: guest}}); err == nil || !strings.Contains(err.Error(), "oci: inject stat") {
			t.Fatalf("injectFiles(%.12s...) = %v, want an inject stat error", guest, err)
		}
	}
}

func TestInjectFiles_ParentNotDirectory(t *testing.T) {
	root := filepath.Join(t.TempDir(), "rootfs")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "usr"), []byte("file"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := injectFiles(root, []InjectFile{
		{Content: []byte("x"), GuestPath: "/usr/local/bin/toolboxd", Mode: 0o755},
	})
	if err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("injectFiles = %v, want parent-not-directory error", err)
	}
}

func TestInjectFiles_DestinationIsDirectory(t *testing.T) {
	root := filepath.Join(t.TempDir(), "rootfs")
	if err := os.MkdirAll(filepath.Join(root, "opt"), 0o755); err != nil {
		t.Fatal(err)
	}
	err := injectFiles(root, []InjectFile{
		{Content: []byte("x"), GuestPath: "/opt", Mode: 0o644},
	})
	if err == nil {
		t.Fatal("expected error when destination path is a directory")
	}
}

// TestEntryKind: the refusal names what the image had at the path, devices
// included (a test cannot make a device node without root).
func TestEntryKind(t *testing.T) {
	for _, tc := range []struct {
		mode os.FileMode
		want string
	}{
		{os.ModeSymlink | 0o777, "a symlink"},
		{os.ModeDir | 0o755, "a directory"},
		{os.ModeNamedPipe | 0o644, "a named pipe (FIFO)"},
		{os.ModeSocket | 0o755, "a socket"},
		{os.ModeDevice | os.ModeCharDevice | 0o666, "a character device"},
		{os.ModeDevice | 0o660, "a block device"},
		{os.ModeIrregular, "an irregular file"},
	} {
		if got := entryKind(tc.mode); got != tc.want {
			t.Errorf("entryKind(%v) = %q, want %q", tc.mode, got, tc.want)
		}
	}
}

func TestBuild_InjectFailureCleansStaging(t *testing.T) {
	cfg, _ := happyConfig(t)
	b, _ := New(cfg)
	out := filepath.Join(t.TempDir(), "rootfs.ext4")
	_, err := b.Build(context.Background(), BuildRequest{
		ImageRef:    "docker://alpine:3.20",
		OutPath:     out,
		InjectFiles: []InjectFile{{Content: []byte("x"), GuestPath: ""}},
	})
	if err == nil {
		t.Fatal("expected inject validation error")
	}
	entries, _ := os.ReadDir(cfg.WorkDir)
	if len(entries) != 0 {
		t.Fatalf("staging dir not cleaned up after inject failure: %d entries in %q", len(entries), cfg.WorkDir)
	}
}

func TestBuild_WorkDirErrors(t *testing.T) {
	cfg, _ := happyConfig(t)

	t.Run("mkdir workdir fails", func(t *testing.T) {
		base := t.TempDir()
		cfg.WorkDir = filepath.Join(base, "blocked", "work")
		if err := os.WriteFile(filepath.Join(base, "blocked"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		b, _ := New(cfg)
		_, err := b.Build(context.Background(), BuildRequest{ImageRef: "ref", OutPath: filepath.Join(t.TempDir(), "out.ext4")})
		if err == nil || !strings.Contains(err.Error(), "mkdir workdir") {
			t.Fatalf("Build = %v, want mkdir workdir error", err)
		}
	})

	t.Run("mkdtemp fails", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root may make a folder in a read-only folder")
		}
		work := filepath.Join(t.TempDir(), "nowrite")
		if err := os.Mkdir(work, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(work, 0o755) })
		cfg.WorkDir = work
		b, _ := New(cfg)
		_, err := b.Build(context.Background(), BuildRequest{ImageRef: "ref", OutPath: filepath.Join(t.TempDir(), "out.ext4")})
		if err == nil || !strings.Contains(err.Error(), "mkdtemp") {
			t.Fatalf("Build = %v, want mkdtemp error", err)
		}
	})
}

func TestRunMkfs_MissingRootfs(t *testing.T) {
	cfg, _ := happyConfig(t)
	b, _ := New(cfg)
	missing := filepath.Join(t.TempDir(), "missing-rootfs")
	err := b.runMkfs(context.Background(), missing, filepath.Join(t.TempDir(), "out.ext4"), 0)
	if err == nil || !strings.Contains(err.Error(), "size rootfs") {
		t.Fatalf("runMkfs = %v, want size rootfs error", err)
	}
}

func TestExt4SizeMiB_WalkError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may read a folder with no permissions")
	}
	src := filepath.Join(t.TempDir(), "root")
	sub := filepath.Join(src, "blocked")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "f"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sub, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sub, 0o755) })

	if _, err := ext4SizeMiB(src, 0); err == nil {
		t.Fatal("expected walk error for unreadable subdirectory")
	}
}

func TestBuild_DefaultTag(t *testing.T) {
	cfg, _ := happyConfig(t)
	b, _ := New(cfg)
	out := filepath.Join(t.TempDir(), "rootfs.ext4")
	res, err := b.Build(context.Background(), BuildRequest{
		ImageRef: "docker://alpine:3.20",
		OutPath:  out,
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	defer res.CleanupDir()
	if _, err := os.Stat(filepath.Join(res.StagingDir, "bundle", "rootfs", "etc", "oci-meta")); err != nil {
		t.Fatalf("umoci did not run with default latest tag: %v", err)
	}
	meta, _ := os.ReadFile(filepath.Join(res.StagingDir, "bundle", "rootfs", "etc", "oci-meta"))
	if !strings.Contains(string(meta), "img=") {
		t.Fatalf("unexpected oci-meta: %q", meta)
	}
}

// TestBuild_MkfsSeam: with Config.Mkfs set (privilege mode split), the
// image is made through it, with the unpacked rootfs, the output and the
// size the pipeline worked out, and mkfs.ext4 is not run here.
func TestBuild_MkfsSeam(t *testing.T) {
	cfg, _ := happyConfig(t)
	cfg.Mkfs4Bin = writeFake(t, t.TempDir(), "mkfs.ext4", "echo ran >&2; exit 1")
	var gotSrc, gotOut string
	var gotSize int
	cfg.Mkfs = func(_ context.Context, src, out string, size int) error {
		gotSrc, gotOut, gotSize = src, out, size
		return os.WriteFile(out, []byte("image"), 0o600)
	}
	b, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "rootfs.ext4")
	res, err := b.Build(context.Background(), BuildRequest{ImageRef: "docker://alpine", OutPath: out, MinSizeMiB: 300})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.CleanupDir() }()
	if gotOut != out || filepath.Base(gotSrc) != "rootfs" || gotSize != 300 {
		t.Fatalf("seam got %q %q %d", gotSrc, gotOut, gotSize)
	}
	cfg.Mkfs = func(context.Context, string, string, int) error { return os.ErrPermission }
	b, _ = New(cfg)
	if _, err := b.Build(context.Background(), BuildRequest{ImageRef: "docker://alpine", OutPath: out}); err == nil ||
		!strings.Contains(err.Error(), "mkfs.ext4") {
		t.Fatalf("a seam that fails: %v", err)
	}
}
