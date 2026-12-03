package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// chowns records the ownership calls the unpacker makes (they need root,
// which the tests do not have), by name relative to the root.
var chowns = map[string][2]int{}

func TestMain(m *testing.M) {
	lchownIn = func(_ *os.Root, name string, uid, gid int) error {
		chowns[name] = [2]int{uid, gid}
		return nil
	}
	os.Exit(m.Run())
}

// entry is one tar entry of a test layer.
type entry struct {
	name string
	typ  byte
	body string
	link string
	mode int64
	uid  int
}

func file(name, body string) entry {
	return entry{name: name, typ: tar.TypeReg, body: body, mode: 0o644}
}
func dir(name string) entry { return entry{name: name, typ: tar.TypeDir, mode: 0o755} }
func symlink(name, to string) entry {
	return entry{name: name, typ: tar.TypeSymlink, link: to, mode: 0o777}
}
func hardlink(name, to string) entry { return entry{name: name, typ: tar.TypeLink, link: to} }

// tarOf is a tar of entries, as a layer holds them.
func tarOf(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Linkname: e.link, Mode: e.mode, Uid: e.uid, Gid: e.uid,
			Size: int64(len(e.body)), ModTime: time.Unix(1700000000, 0), Format: tar.FormatPAX}
		if e.typ != tar.TypeReg {
			h.Size = 0
		}
		if e.typ == tar.TypeXGlobalHeader {
			h = &tar.Header{Typeflag: e.typ, PAXRecords: map[string]string{"comment": "x"}, Format: tar.FormatPAX}
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			if _, err := io.WriteString(w, e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func gzipOf(t *testing.T, raw []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	if _, err := z.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func digestOf(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// testImage is an image as a registry holds it, and the drive the host
// writes from it.
type testImage struct {
	index, manifest, config, agent []byte
	layers                         [][]byte
	// blobs is what the drive carries for each layer; nil is layers.
	blobs [][]byte
}

// newImage makes an OCI image of gzip layers.
func newImage(t *testing.T, layers ...[]entry) *testImage {
	t.Helper()
	img := &testImage{config: []byte(`{"architecture":"amd64","os":"linux"}`), agent: []byte("#!agent binary\n")}
	var descs []descriptor
	for _, l := range layers {
		blob := gzipOf(t, tarOf(t, l...))
		img.layers = append(img.layers, blob)
		descs = append(descs, descriptor{MediaType: mediaOCILayerGzip, Digest: digestOf(blob), Size: int64(len(blob))})
	}
	img.setManifest(t, imageManifest{SchemaVersion: 2, MediaType: mediaOCIManifest,
		Config: descriptor{MediaType: mediaOCIConfig, Digest: digestOf(img.config), Size: int64(len(img.config))}, Layers: descs})
	return img
}

func (img *testImage) setManifest(t *testing.T, m imageManifest) {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	img.manifest = raw
}

// withIndex puts the image behind an index whose linux/amd64 entry it is,
// next to an arm64 one.
func (img *testImage) withIndex(t *testing.T, entries ...descriptor) *testImage {
	t.Helper()
	if entries == nil {
		entries = []descriptor{
			{MediaType: mediaOCIManifest, Digest: digestOf([]byte("arm")), Size: 3, Platform: &platform{Architecture: "arm64", OS: "linux"}},
			{MediaType: mediaOCIManifest, Digest: digestOf(img.manifest), Size: int64(len(img.manifest)), Platform: &platform{Architecture: "amd64", OS: "linux"}},
		}
	}
	raw, err := json.Marshal(imageIndex{SchemaVersion: 2, MediaType: mediaOCIIndex, Manifests: entries})
	if err != nil {
		t.Fatal(err)
	}
	img.index = raw
	return img
}

// digest is what the create names: the index's, or else the manifest's.
func (img *testImage) digest() string {
	if img.index != nil {
		return digestOf(img.index)
	}
	return digestOf(img.manifest)
}

// driveEntry is one entry of the image drive.
type driveEntry struct {
	name string
	body []byte
	size int64 // the header's size; 0 is len(body)
}

func (img *testImage) entries() []driveEntry {
	var out []driveEntry
	if img.index != nil {
		out = append(out, driveEntry{name: driveIndex, body: img.index})
	}
	out = append(out, driveEntry{name: driveManifest, body: img.manifest}, driveEntry{name: driveConfig, body: img.config})
	blobs := img.blobs
	if blobs == nil {
		blobs = img.layers
	}
	for _, b := range blobs {
		out = append(out, driveEntry{name: driveLayer, body: b})
	}
	return append(out, driveEntry{name: driveAgent, body: img.agent})
}

// driveOf is the drive for entries, as the host writes it.
func driveOf(t *testing.T, entries []driveEntry) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, e := range entries {
		size := e.size
		if size == 0 {
			size = int64(len(e.body))
		}
		if err := w.WriteHeader(&tar.Header{Name: e.name, Typeflag: tar.TypeReg, Mode: 0o444, Size: size, Format: tar.FormatPAX}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(e.body); err != nil && !errors.Is(err, tar.ErrWriteTooLong) {
			t.Fatal(err)
		}
	}
	// A short entry (size over its body) cannot be closed: the drive just
	// ends there, as a cut one would.
	_ = w.Close()
	return b.Bytes()
}

func (img *testImage) drive(t *testing.T) []byte { return driveOf(t, img.entries()) }

// install runs installImage on drive into a fresh root.
func install(t *testing.T, drive []byte, digest string) (string, imageResult, error) {
	t.Helper()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	res, err := installImage(bytes.NewReader(drive), digest, root)
	if err != nil && res.agentFile != nil {
		t.Error("a failed install handed back the agent's file")
	}
	if res.agentFile != nil {
		t.Cleanup(func() { _ = res.agentFile.Close() })
	}
	return dir, res, err
}

func readIn(t *testing.T, dir, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(raw)
}

func TestInstallImage(t *testing.T) {
	base := []entry{dir("etc"), file("etc/os-release", "ID=test\n"), dir("bin"), file("bin/sh", "shell"), dir("usr/local/bin"),
		file("usr/local/bin/toolboxd", "the image's own agent")}
	top := []entry{file("etc/motd", "hi\n"), {name: "etc/os-release", typ: tar.TypeReg, body: "ID=top\n", mode: 0o600}}
	t.Run("a manifest: every layer unpacked in order, the agent last", func(t *testing.T) {
		img := newImage(t, base, top)
		root, res, err := install(t, img.drive(t), img.digest())
		if err != nil {
			t.Fatal(err)
		}
		if got := readIn(t, root, "etc/os-release"); got != "ID=top\n" {
			t.Errorf("the top layer did not win: %q", got)
		}
		if got := readIn(t, root, "usr/local/bin/toolboxd"); got != string(img.agent) {
			t.Errorf("the image's file is where the agent belongs: %q", got)
		}
		if res.agent != digestOf(img.agent) {
			t.Errorf("agent digest %s, want %s", res.agent, digestOf(img.agent))
		}
		if body, err := io.ReadAll(res.agentFile); err != nil || string(body) != string(img.agent) {
			t.Errorf("the agent's open file holds %q (%v)", body, err)
		}
		if fi, err := os.Stat(filepath.Join(root, "usr/local/bin/toolboxd")); err != nil || fi.Mode().Perm() != 0o755 {
			t.Errorf("agent mode %v (%v)", fi, err)
		}
	})
	t.Run("an index: its linux/amd64 image", func(t *testing.T) {
		img := newImage(t, base).withIndex(t)
		root, _, err := install(t, img.drive(t), img.digest())
		if err != nil {
			t.Fatal(err)
		}
		if got := readIn(t, root, "bin/sh"); got != "shell" {
			t.Errorf("bin/sh %q", got)
		}
	})
	t.Run("plain tar layers and Docker media types", func(t *testing.T) {
		img := newImage(t)
		plain := tarOf(t, file("a", "plain"))
		gz := gzipOf(t, tarOf(t, file("b", "docker")))
		img.layers = [][]byte{plain, gz}
		img.setManifest(t, imageManifest{SchemaVersion: 2, MediaType: mediaDockerV2,
			Config: descriptor{MediaType: mediaDockerConfig, Digest: digestOf(img.config), Size: int64(len(img.config))},
			Layers: []descriptor{{MediaType: mediaOCILayer, Digest: digestOf(plain), Size: int64(len(plain))},
				{MediaType: mediaDockerLayer, Digest: digestOf(gz), Size: int64(len(gz))}}})
		root, _, err := install(t, img.drive(t), img.digest())
		if err != nil {
			t.Fatal(err)
		}
		if readIn(t, root, "a") != "plain" || readIn(t, root, "b") != "docker" {
			t.Error("a layer is missing")
		}
	})
}

// Every way the drive can differ from what the create named fails, and
// says how.
func TestInstallImageRefuses(t *testing.T) {
	layer := []entry{file("etc/hosts", "x")}
	other := digestOf([]byte("another image"))
	edit := func(f func(img *testImage)) *testImage {
		img := newImage(t, layer)
		f(img)
		return img
	}
	setLayers := func(img *testImage, descs ...descriptor) {
		img.setManifest(t, imageManifest{SchemaVersion: 2, MediaType: mediaOCIManifest,
			Config: descriptor{MediaType: mediaOCIConfig, Digest: digestOf(img.config), Size: int64(len(img.config))}, Layers: descs})
	}
	good := newImage(t, layer)
	goodLayer := descriptor{MediaType: mediaOCILayerGzip, Digest: digestOf(good.layers[0]), Size: int64(len(good.layers[0]))}
	for _, tc := range []struct {
		name   string
		drive  func() ([]byte, string) // the drive, and the digest the create names ("": good's)
		digest string                  // instead of drive's
		want   string
	}{
		{"the create named another image", func() ([]byte, string) { return good.drive(t), "" }, other, "manifest: digest sha256:"},
		{"a layer that is not the one the manifest names", func() ([]byte, string) {
			img := edit(func(img *testImage) {
				img.blobs = [][]byte{gzipOf(t, tarOf(t, file("etc/hosts", "y")))}
			})
			return img.drive(t), img.digest()
		}, good.digest(), "layer 0 ("},
		{"a layer changed after the tar's end", func() ([]byte, string) {
			img := edit(func(img *testImage) {
				b := append([]byte(nil), img.layers[0]...)
				b[len(b)-1] ^= 1 // gzip's trailer: the size, not the content
				img.blobs = [][]byte{b}
			})
			return img.drive(t), img.digest()
		}, good.digest(), "layer 0"},
		{"a cut drive", func() ([]byte, string) { d := good.drive(t); return d[:len(d)/2], "" }, "", "layer 0"},
		{"an empty drive", func() ([]byte, string) { return nil, "" }, "", "the drive ends early"},
		{"a manifest over its bound", func() ([]byte, string) {
			return driveOf(t, []driveEntry{{name: driveManifest, body: []byte("{}"), size: maxManifest + 1}}), ""
		}, "", "manifest: 4194305 bytes on the drive"},
		{"a layer longer on the drive than in the manifest", func() ([]byte, string) {
			es := good.entries()
			es[2].body = append(append([]byte(nil), es[2].body...), 0)
			return driveOf(t, es), ""
		}, "", "bytes on the drive, the manifest says"},
		{"the config where the manifest belongs", func() ([]byte, string) {
			es := good.entries()
			es[0], es[1] = es[1], es[0]
			return driveOf(t, es), ""
		}, "", `the drive holds "config" where the manifest belongs`},
		{"something after the agent", func() ([]byte, string) {
			return driveOf(t, append(good.entries(), driveEntry{name: "extra", body: []byte("x")})), ""
		}, "", `the drive holds "extra" after the agent`},
		{"no agent", func() ([]byte, string) {
			es := good.entries()
			return driveOf(t, es[:len(es)-1]), ""
		}, "", "the drive ends early"},
		{"an empty agent", func() ([]byte, string) {
			img := edit(func(img *testImage) { img.agent = nil })
			return img.drive(t), img.digest()
		}, good.digest(), "the agent is 0 bytes"},
		{"a layer named otherwise", func() ([]byte, string) {
			es := good.entries()
			es[2].name = "blob"
			return driveOf(t, es), ""
		}, "", `the drive holds "blob" where layer 0 belongs`},
		{"the agent named otherwise", func() ([]byte, string) {
			es := good.entries()
			es[len(es)-1].name = "toolboxd"
			return driveOf(t, es), ""
		}, "", `where the agent belongs`},
		{"a zstd layer", func() ([]byte, string) {
			img := edit(func(img *testImage) {
				d := goodLayer
				d.MediaType = "application/vnd.oci.image.layer.v1.tar+zstd"
				setLayers(img, d)
			})
			return img.drive(t), img.digest()
		}, "", "is zstd"},
		{"a foreign layer", func() ([]byte, string) {
			img := edit(func(img *testImage) {
				d := goodLayer
				d.URLs = []string{"https://example.com/layer"}
				setLayers(img, d)
			})
			return img.drive(t), img.digest()
		}, "", "a foreign layer"},
		{"no layers", func() ([]byte, string) {
			img := edit(func(img *testImage) { setLayers(img) })
			return img.drive(t), img.digest()
		}, "", "0 layers"},
		{"too many layers", func() ([]byte, string) {
			img := edit(func(img *testImage) {
				descs := make([]descriptor, maxLayers+1)
				for i := range descs {
					descs[i] = goodLayer
				}
				setLayers(img, descs...)
			})
			return img.drive(t), img.digest()
		}, "", "129 layers"},
		{"an unknown layer type", func() ([]byte, string) {
			img := edit(func(img *testImage) {
				d := goodLayer
				d.MediaType = "application/x-tar"
				setLayers(img, d)
			})
			return img.drive(t), img.digest()
		}, "", `media type "application/x-tar"`},
		{"an index with no linux/amd64 image", func() ([]byte, string) {
			img := newImage(t, layer).withIndex(t, descriptor{MediaType: mediaOCIManifest, Digest: other, Size: 1,
				Platform: &platform{Architecture: "arm64", OS: "linux"}})
			return img.drive(t), img.digest()
		}, "", "no linux/amd64 image"},
		{"a nested index", func() ([]byte, string) {
			img := newImage(t, layer).withIndex(t, descriptor{MediaType: mediaOCIIndex, Digest: other, Size: 1,
				Platform: &platform{Architecture: "amd64", OS: "linux"}})
			return img.drive(t), img.digest()
		}, "", "its linux/amd64 entry is a"},
		{"an index naming another manifest", func() ([]byte, string) {
			img := newImage(t, layer)
			img.withIndex(t, descriptor{MediaType: mediaOCIManifest, Digest: other, Size: int64(len(img.manifest)),
				Platform: &platform{Architecture: "amd64", OS: "linux"}})
			return img.drive(t), img.digest()
		}, "", "manifest: digest"},
		{"a manifest that is a list", func() ([]byte, string) {
			img := newImage(t, layer)
			img.manifest = []byte(`{"schemaVersion":2,"mediaType":"` + mediaOCIIndex + `","manifests":[]}`)
			return img.drive(t), img.digest()
		}, "", "not an image manifest"},
		{"a manifest that is not JSON", func() ([]byte, string) {
			img := newImage(t, layer)
			img.manifest = []byte("{")
			return img.drive(t), img.digest()
		}, "", "manifest: not JSON"},
		{"a config with a bad digest", func() ([]byte, string) {
			img := edit(func(img *testImage) { img.config = bytes.Repeat([]byte("x"), len(img.config)) })
			return img.drive(t), img.digest()
		}, "", "config: digest"},
		{"a drive entry that is a link", func() ([]byte, string) {
			var b bytes.Buffer
			w := tar.NewWriter(&b)
			_ = w.WriteHeader(&tar.Header{Name: driveManifest, Typeflag: tar.TypeSymlink, Linkname: "/etc/shadow"})
			_ = w.Close()
			return b.Bytes(), ""
		}, "", "is not a regular file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			drive, digest := tc.drive()
			if tc.digest != "" {
				digest = tc.digest
			}
			if digest == "" {
				digest = good.digest()
			}
			_, _, err := install(t, drive, digest)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("installImage = %v, want %q", err, tc.want)
			}
		})
	}
}

// unpack applies layers, each a tar, to a fresh root.
func unpack(t *testing.T, layers ...[]entry) (string, int, error) {
	t.Helper()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	skipped := 0
	for i, l := range layers {
		n, err := applyLayer(root, tar.NewReader(bytes.NewReader(tarOf(t, l...))))
		skipped += n
		if err != nil {
			return dir, skipped, err
		}
		_ = i
	}
	return dir, skipped, nil
}

func exists(dir, name string) bool {
	_, err := os.Lstat(filepath.Join(dir, name))
	return err == nil
}

// Nothing in a layer lands outside the root: not by "..", not through a
// symbolic link to "/" or out of the root, not by a hard link.
func TestApplyLayerStaysInTheRoot(t *testing.T) {
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret")
	if err := os.WriteFile(secret, []byte("host"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		layers [][]entry
		want   string // the error; "" is none
		check  func(t *testing.T, root string)
	}{
		{name: "a .. name", layers: [][]entry{{file("../escape", "x")}}, want: "leaves the sandbox's root"},
		{name: "a .. in the middle", layers: [][]entry{{file("a/../../escape", "x")}}, want: "leaves the sandbox's root"},
		{name: "an absolute name stays inside", layers: [][]entry{{file("/etc/abs", "x")}},
			check: func(t *testing.T, root string) {
				if readIn(t, root, "etc/abs") != "x" {
					t.Error("not written at the root's etc/abs")
				}
			}},
		{name: "a link to / then a file through it", layers: [][]entry{{symlink("up", "/")}, {file("up/via-root", "x")}},
			check: func(t *testing.T, root string) {
				if readIn(t, root, "via-root") != "x" {
					t.Error("the link to / did not mean the root")
				}
			}},
		{name: "a link far up, then a file through it", layers: [][]entry{{symlink("up", "../../../../..")}, {file("up/via-dots", "x")}},
			check: func(t *testing.T, root string) {
				if readIn(t, root, "via-dots") != "x" {
					t.Error(".. through the link did not stop at the root")
				}
			}},
		{name: "a link to the host's folder, then a file through it", layers: [][]entry{{symlink("host", outside)}, {file("host/secret", "tenant")}},
			check: func(t *testing.T, root string) {
				if readIn(t, root, strings.TrimPrefix(secret, "/")) != "tenant" {
					t.Error("not written under the root")
				}
			}},
		{name: "an absolute folder link, as Debian's /var/run", layers: [][]entry{{dir("run"), dir("var"), symlink("var/run", "/run")}, {file("var/run/pid", "1")}},
			check: func(t *testing.T, root string) {
				if readIn(t, root, "run/pid") != "1" {
					t.Error("var/run/pid did not land in run/")
				}
			}},
		{name: "a file over a link writes the file, not through the link", layers: [][]entry{{symlink("passwd", outside+"/secret")}, {file("passwd", "mine")}},
			check: func(t *testing.T, root string) {
				if fi, err := os.Lstat(filepath.Join(root, "passwd")); err != nil || !fi.Mode().IsRegular() {
					t.Errorf("passwd is %v (%v), want a file", fi, err)
				}
			}},
		{name: "a hard link with ..", layers: [][]entry{{hardlink("h", "../outside")}}, want: "hard link to \"../outside\""},
		{name: "a hard link through a link out of the root", layers: [][]entry{{symlink("host", outside)}, {hardlink("h", "host/secret")}},
			want: "hard link to \"host/secret\""},
		{name: "a hard link to a file in the root", layers: [][]entry{{file("a", "same")}, {hardlink("b", "a")}},
			check: func(t *testing.T, root string) {
				a, _ := os.Stat(filepath.Join(root, "a"))
				b, _ := os.Stat(filepath.Join(root, "b"))
				if !os.SameFile(a, b) {
					t.Error("b is not a hard link to a")
				}
			}},
		{name: "a hard link to a folder", layers: [][]entry{{dir("d")}, {hardlink("h", "d")}}, want: "hard link to the folder"},
		{name: "a link loop", layers: [][]entry{{symlink("a", "b"), symlink("b", "a")}, {file("a/x", "x")}}, want: "more than 40 symbolic links"},
		{name: "an entry that replaces the root", layers: [][]entry{{file(".", "x")}}, want: "an entry replaces the root"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, _, err := unpack(t, tc.layers...)
			if tc.want == "" && err != nil {
				t.Fatal(err)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("applyLayer = %v, want %q", err, tc.want)
			}
			if raw, _ := os.ReadFile(secret); string(raw) != "host" {
				t.Fatalf("the host's file outside the root was changed: %q", raw)
			}
			if entries, _ := os.ReadDir(outside); len(entries) != 1 {
				t.Fatalf("the folder outside the root holds %d entries", len(entries))
			}
			if exists(filepath.Dir(root), "escape") {
				t.Fatal("a file landed next to the root")
			}
			if tc.check != nil {
				tc.check(t, root)
			}
		})
	}
}

// Whiteouts remove what the layers below made; an opaque folder keeps what
// its own layer made in it.
func TestApplyLayerWhiteouts(t *testing.T) {
	lower := []entry{dir("etc"), file("etc/a", "a"), file("etc/b", "b"), dir("opt"), dir("opt/old"), file("opt/old/x", "x"), file("opt/keep-not", "y")}
	root, _, err := unpack(t, lower,
		[]entry{file("etc/.wh.a", ""), file("opt/new", "n"), file("opt/.wh..wh..opq", ""), file("etc/.wh.missing", "")})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"etc/a": false, "etc/b": true, "opt/old": false, "opt/keep-not": false, "opt/new": true,
		"etc/.wh.a": false, "opt/.wh..wh..opq": false} {
		if exists(root, name) != want {
			t.Errorf("%s exists %v, want %v", name, !want, want)
		}
	}
	// A whiteout through a link resolves inside the root, like any name.
	root, _, err = unpack(t, []entry{dir("real"), file("real/f", "f"), symlink("alias", "/real")}, []entry{file("alias/.wh.f", "")})
	if err != nil || exists(root, "real/f") {
		t.Fatalf("whiteout through a link: %v, real/f exists %v", err, exists(root, "real/f"))
	}
	for _, bad := range []string{".wh.", "d/.wh..wh..wh.x"} {
		if _, _, err := unpack(t, []entry{file(bad, "")}); err == nil || !strings.Contains(err.Error(), "names nothing") {
			t.Errorf("whiteout %q = %v", bad, err)
		}
	}
	// A whiteout of ".." would remove its folder's parent, or the root.
	for _, bad := range []string{".wh...", "a/.wh...", "a/b/.wh..."} {
		root, _, err := unpack(t, []entry{file("keep", "k"), dir("a"), dir("a/b"), file(bad, "")})
		if !errors.Is(err, errEscape) {
			t.Errorf("whiteout %q = %v, want %v", bad, err, errEscape)
		}
		if !exists(root, "keep") || !exists(root, "a/b") {
			t.Errorf("whiteout %q removed something", bad)
		}
	}
	// An opaque whiteout in a folder no layer made is nothing to do.
	if _, _, err := unpack(t, []entry{file("none/.wh..wh..opq", "")}); err != nil {
		t.Errorf("opaque whiteout of a missing folder: %v", err)
	}
}

// Kinds replace each other, devices are skipped, and modes, owners and
// times are the layer's.
func TestApplyLayerKinds(t *testing.T) {
	clear(chowns)
	root, skipped, err := unpack(t,
		[]entry{dir("a"), file("a/inner", "x"), file("b", "file"), file("c", "c")},
		[]entry{
			file("a", "a file where a folder was"),
			dir("b"),
			symlink("c", "target"),
			{name: "dev/null", typ: tar.TypeChar}, {name: "dev/sda", typ: tar.TypeBlock}, {name: "fifo", typ: tar.TypeFifo},
			{name: "bin/su", typ: tar.TypeReg, body: "su", mode: 0o4755, uid: 0},
			{name: "home/u/f", typ: tar.TypeReg, body: "u", mode: 0o640, uid: 1000},
			{name: "tmp", typ: tar.TypeDir, mode: 0o1777},
			{typ: tar.TypeXGlobalHeader, name: "pax_global_header"},
		})
	if err != nil {
		t.Fatal(err)
	}
	if skipped != 3 || exists(root, "dev/null") || exists(root, "fifo") {
		t.Errorf("skipped %d, device or FIFO made", skipped)
	}
	if fi, _ := os.Lstat(filepath.Join(root, "a")); fi == nil || !fi.Mode().IsRegular() {
		t.Error("a is not the file that replaced the folder")
	}
	if fi, _ := os.Lstat(filepath.Join(root, "b")); fi == nil || !fi.IsDir() {
		t.Error("b is not the folder that replaced the file")
	}
	if link, err := os.Readlink(filepath.Join(root, "c")); err != nil || link != "target" {
		t.Errorf("c = %q (%v)", link, err)
	}
	if fi, _ := os.Stat(filepath.Join(root, "bin/su")); fi == nil || fi.Mode()&fs.ModeSetuid == 0 || fi.ModTime().Unix() != 1700000000 {
		t.Errorf("bin/su %v", fi)
	}
	if fi, _ := os.Stat(filepath.Join(root, "tmp")); fi == nil || fi.Mode()&fs.ModeSticky == 0 {
		t.Errorf("tmp %v", fi)
	}
	if chowns["home/u/f"] != [2]int{1000, 1000} || chowns["bin/su"] != [2]int{0, 0} {
		t.Errorf("owners %v", chowns)
	}
	// Unknown entry kinds are refused.
	if _, _, err := unpack(t, []entry{{name: "x", typ: 'Z'}}); err == nil || !strings.Contains(err.Error(), "tar entry type") {
		t.Errorf("unknown kind = %v", err)
	}
	if _, _, err := unpack(t, []entry{{name: "", typ: tar.TypeReg}}); err == nil || !strings.Contains(err.Error(), "an empty or NUL name") {
		t.Errorf("empty name = %v", err)
	}
}

// writeInRoot replaces the image's file, never through its link.
func TestWriteInRoot(t *testing.T) {
	outside := t.TempDir()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "usr/local"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "usr/local/bin")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/proc/self/fd/0", filepath.Join(dir, "etc/resolv.conf")); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := writeInRoot(root, agentPath, strings.NewReader("agent"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeInRoot(root, resolvPath, strings.NewReader("nameserver 1.1.1.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Fatal("the agent went through the image's link out of the root")
	}
	if readIn(t, dir, strings.TrimPrefix(outside, "/")+"/toolboxd") != "agent" {
		t.Error("the agent is not where the link points inside the root")
	}
	if fi, _ := os.Lstat(filepath.Join(dir, "etc/resolv.conf")); fi == nil || !fi.Mode().IsRegular() {
		t.Error("resolv.conf is still the image's link")
	}
	if err := writeInRoot(root, "../x", strings.NewReader(""), 0o644); !errors.Is(err, errEscape) {
		t.Errorf("writeInRoot ../x = %v", err)
	}
}

// More ways a drive or a layer can be wrong; each fails, and says how.
func TestInstallImageRefusesMore(t *testing.T) {
	layer := []entry{file("etc/hosts", "x")}
	good := newImage(t, layer)
	withIndexBytes := func(raw []byte) ([]byte, string) {
		es := append([]driveEntry{{name: driveIndex, body: raw}}, good.entries()...)
		return driveOf(t, es), digestOf(raw)
	}
	for _, tc := range []struct {
		name  string
		drive func() ([]byte, string)
		want  string
	}{
		{"an index that is not JSON", func() ([]byte, string) { return withIndexBytes([]byte("{")) }, "index: not JSON"},
		{"an index of another schema", func() ([]byte, string) {
			return withIndexBytes([]byte(`{"schemaVersion":1,"manifests":[]}`))
		}, "not an image index"},
		{"an index whose amd64 entry has a bad digest", func() ([]byte, string) {
			return withIndexBytes([]byte(`{"schemaVersion":2,"manifests":[{"mediaType":"` + mediaOCIManifest +
				`","digest":"sha256:short","size":1,"platform":{"architecture":"amd64","os":"linux"}}]}`))
		}, `digest "sha256:short"`},
		{"an index the create did not name", func() ([]byte, string) {
			d, _ := withIndexBytes([]byte(`{"schemaVersion":2,"manifests":[]}`))
			return d, digestOf([]byte("other"))
		}, "index: digest"},
		{"the drive ends after the index", func() ([]byte, string) {
			raw := newImage(t, layer).withIndex(t).index
			return driveOf(t, []driveEntry{{name: driveIndex, body: raw}}), digestOf(raw)
		}, "the drive ends early"},
		{"the drive ends after the manifest", func() ([]byte, string) {
			return driveOf(t, good.entries()[:1]), good.digest()
		}, "the drive ends early"},
		{"the drive ends before a layer", func() ([]byte, string) {
			return driveOf(t, good.entries()[:2]), good.digest()
		}, "the drive ends early"},
		{"a manifest cut short", func() ([]byte, string) {
			d := good.drive(t)
			return d[:512+10], good.digest()
		}, "manifest: cut short"},
		{"something after the manifest that is not the config", func() ([]byte, string) {
			es := good.entries()
			es[1].name = "layer"
			return driveOf(t, es), good.digest()
		}, `where the config belongs`},
		{"a config of another media type", func() ([]byte, string) {
			img := newImage(t, layer)
			img.setManifest(t, imageManifest{SchemaVersion: 2, Config: descriptor{MediaType: "text/plain", Digest: digestOf(img.config), Size: int64(len(img.config))},
				Layers: []descriptor{{MediaType: mediaOCILayerGzip, Digest: digestOf(img.layers[0]), Size: int64(len(img.layers[0]))}}})
			return img.drive(t), img.digest()
		}, `config media type "text/plain"`},
		{"a corrupt header after the agent", func() ([]byte, string) {
			d := good.drive(t)
			d = append(d[:len(d)-1024], bytes.Repeat([]byte{'z'}, 1024)...)
			return d, good.digest()
		}, "after the agent"},
		{"a layer whose tar is corrupt", func() ([]byte, string) {
			img := newImage(t)
			blob := gzipOf(t, bytes.Repeat([]byte{'z'}, 1024))
			img.layers = [][]byte{blob}
			img.setManifest(t, imageManifest{SchemaVersion: 2, Config: descriptor{MediaType: mediaOCIConfig, Digest: digestOf(img.config), Size: int64(len(img.config))},
				Layers: []descriptor{{MediaType: mediaOCILayerGzip, Digest: digestOf(blob), Size: int64(len(blob))}}})
			return img.drive(t), img.digest()
		}, "layer 0"},
		{"a layer that is not gzip", func() ([]byte, string) {
			img := newImage(t)
			blob := []byte("plain bytes, not gzip")
			img.layers = [][]byte{blob}
			img.setManifest(t, imageManifest{SchemaVersion: 2, Config: descriptor{MediaType: mediaOCIConfig, Digest: digestOf(img.config), Size: int64(len(img.config))},
				Layers: []descriptor{{MediaType: mediaOCILayerGzip, Digest: digestOf(blob), Size: int64(len(blob))}}})
			return img.drive(t), img.digest()
		}, "gzip"},
		{"a layer that blocks the agent's folder", func() ([]byte, string) {
			img := newImage(t, []entry{dir("usr"), dir("usr/local"), file("usr/local/bin", "a file where the folder goes")})
			return img.drive(t), img.digest()
		}, "agent: "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			drive, digest := tc.drive()
			if _, _, err := install(t, drive, digest); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("installImage = %v, want %q", err, tc.want)
			}
		})
	}
	// A manifest with no media type is OCI's.
	img := newImage(t, layer)
	img.setManifest(t, imageManifest{SchemaVersion: 2, Config: descriptor{MediaType: mediaOCIConfig, Digest: digestOf(img.config), Size: int64(len(img.config))},
		Layers: []descriptor{{MediaType: mediaOCILayerGzip, Digest: digestOf(img.layers[0]), Size: int64(len(img.layers[0]))}}})
	if _, _, err := install(t, img.drive(t), img.digest()); err != nil {
		t.Fatalf("a manifest with no media type: %v", err)
	}
}

// The unpacker's own failures fail the layer: a link target's "." and
// ".." resolve inside the root, a folder that is a file, an owner the
// kernel refuses, a whiteout through a loop, an opaque whiteout on a file.
func TestApplyLayerFailures(t *testing.T) {
	root, _, err := unpack(t, []entry{dir("d"), dir("x"), symlink("d/l", "./../x/./")}, []entry{file("d/l/f", "via")})
	if err != nil || readIn(t, root, "x/f") != "via" {
		t.Fatalf("a link with . and .. in its target: %v", err)
	}
	for _, tc := range []struct {
		name   string
		layers [][]entry
		want   string
	}{
		{"a file where a folder is needed", [][]entry{{file("a", "x")}, {file("a/b", "y")}}, "a/b"},
		{"a folder below a file", [][]entry{{file("a", "x")}, {file("a/b/c", "y")}}, "a/b/c"},
		{"a whiteout through a link loop", [][]entry{{symlink("a", "b"), symlink("b", "a")}, {file("a/.wh.x", "")}}, "more than 40 symbolic links"},
		{"an opaque whiteout on a file", [][]entry{{file("f", "x")}, {file("f/.wh..wh..opq", "")}}, ".wh..wh..opq"},
		{"a hard link to nothing", [][]entry{{hardlink("h", "missing")}}, `hard link to "missing"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := unpack(t, tc.layers...); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("applyLayer = %v, want %q", err, tc.want)
			}
		})
	}
	t.Run("the kernel refuses an owner", func(t *testing.T) {
		old := lchownIn
		lchownIn = func(*os.Root, string, int, int) error { return errors.New("EPERM") }
		defer func() { lchownIn = old }()
		if _, _, err := unpack(t, []entry{file("a", "x")}); err == nil || !strings.Contains(err.Error(), "EPERM") {
			t.Fatalf("applyLayer = %v", err)
		}
		dir := t.TempDir()
		r, _ := os.OpenRoot(dir)
		defer r.Close()
		if err := writeInRoot(r, agentPath, strings.NewReader("x"), 0o755); err == nil {
			t.Fatal("writeInRoot took a refused owner")
		}
	})
}

// One digest names one image: a document that is both an index (it names
// manifests) and a manifest (it names a config or layers) is refused,
// whichever way the drive reads it and whatever the keys' case.
func TestInstallImageRefusesAnIndexThatIsAManifest(t *testing.T) {
	a := newImage(t, []entry{file("which", "A, through the index")})
	b := newImage(t, []entry{file("which", "B, as the manifest")})
	var bm imageManifest
	if err := json.Unmarshal(b.manifest, &bm); err != nil {
		t.Fatal(err)
	}
	amd64 := []descriptor{{MediaType: mediaOCIManifest, Digest: digestOf(a.manifest), Size: int64(len(a.manifest)),
		Platform: &platform{Architecture: "amd64", OS: "linux"}}}
	for _, keys := range [][3]string{
		{"manifests", "config", "layers"},
		{"manifests", "", "layers"},
		{"manifests", "config", ""},
		{"Manifests", "CONFIG", "Layers"},
		{"manifests", "", "layer\u017f"}, // encoding/json takes "layerſ" for "layers"
	} {
		doc := map[string]any{"schemaVersion": 2, keys[0]: amd64}
		if keys[1] != "" {
			doc[keys[1]] = bm.Config
		}
		if keys[2] != "" {
			doc[keys[2]] = bm.Layers
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		asIndex := append([]driveEntry{{name: driveIndex, body: raw}}, a.entries()...)
		asManifest := append([]driveEntry{{name: driveManifest, body: raw}}, b.entries()[1:]...)
		for way, drive := range map[string][]driveEntry{"as an index": asIndex, "as a manifest": asManifest} {
			root, _, err := install(t, driveOf(t, drive), digestOf(raw))
			if err == nil || !strings.Contains(err.Error(), "one digest, two images") {
				t.Errorf("%v %s: install = %v", keys, way, err)
			}
			if exists(root, "which") {
				t.Errorf("%v %s: a layer was unpacked", keys, way)
			}
		}
	}
}

// Hostile layers (the review's cases): nothing outside the root changes,
// and a whiteout of ".." is refused.
func TestApplyLayerHostileNames(t *testing.T) {
	layout := func(t *testing.T) (base, root, outside string) {
		base = t.TempDir()
		root, outside = filepath.Join(base, "root"), filepath.Join(base, "outside")
		for _, d := range []string{root, outside} {
			if err := os.Mkdir(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("host"), 0o600); err != nil {
			t.Fatal(err)
		}
		return base, root, outside
	}
	for _, tc := range []struct {
		name   string
		layers func(outside string) [][]entry
		escape bool // refused as leaving the root
	}{
		{"a whiteout of .. at the root", func(string) [][]entry { return [][]entry{{file(".wh...", "")}} }, true},
		{"a whiteout of .. in a folder", func(string) [][]entry { return [][]entry{{dir("a/b"), file("a/b/.wh...", "")}} }, true},
		{"a whiteout through a link to the host's folder", func(o string) [][]entry {
			return [][]entry{{symlink("host", o)}, {file("host/.wh.secret", "")}}
		}, false},
		{"an opaque whiteout through a relative link out", func(string) [][]entry {
			return [][]entry{{symlink("host", "../outside")}, {file("host/.wh..wh..opq", "")}}
		}, false},
		{"a hard link to a link out, then a file over it", func(o string) [][]entry {
			return [][]entry{{symlink("s", filepath.Join(o, "secret"))}, {hardlink("h", "s")}, {file("h", "new")}}
		}, false},
		{"a hard link to a relative link out, then a file below it", func(string) [][]entry {
			return [][]entry{{symlink("s", "../outside")}, {hardlink("h", "s")}, {file("h/secret", "new")}}
		}, false},
		{"a folder over a link out", func(string) [][]entry {
			return [][]entry{{symlink("d", "../outside")}, {{name: "d/", typ: tar.TypeDir, mode: 0o777}}}
		}, false},
		{"a chain of relative and absolute links", func(string) [][]entry {
			return [][]entry{{symlink("a", "b/../../.."), symlink("b", "/c/../../.."), dir("c")}, {file("a/outside/secret", "new")}}
		}, false},
		{"a link over a folder by its trailing slash", func(string) [][]entry {
			return [][]entry{{dir("d"), file("d/f", "x")}, {{name: "d/", typ: tar.TypeSymlink, link: "../outside"}}, {file("d/secret", "new")}}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, root, outside := layout(t)
			r, err := os.OpenRoot(root)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			for _, l := range tc.layers(outside) {
				if _, err = applyLayer(r, tar.NewReader(bytes.NewReader(tarOf(t, l...)))); err != nil {
					break
				}
			}
			if tc.escape && !errors.Is(err, errEscape) {
				t.Errorf("applyLayer = %v, want %v", err, errEscape)
			}
			if raw, rerr := os.ReadFile(filepath.Join(outside, "secret")); rerr != nil || string(raw) != "host" {
				t.Fatalf("the host's file changed: %q %v", raw, rerr)
			}
			if es, _ := os.ReadDir(outside); len(es) != 1 {
				t.Fatalf("the host's folder holds %d entries", len(es))
			}
			if es, _ := os.ReadDir(base); len(es) != 2 {
				t.Fatalf("the root's parent holds %d entries", len(es))
			}
		})
	}
}

// writeAgent hands back the file it wrote, so the init runs that file and
// not whatever the agent's name means later. Here the image makes the
// agent's folder a link into /proc: the agent lands under the root's proc,
// which the init's /proc mount then covers, and by name /usr/local/bin/
// toolboxd would be the image's own binary.
func TestWriteAgent(t *testing.T) {
	root, _, err := unpack(t, []entry{dir("proc"), dir("opt/evil"), file("opt/evil/toolboxd", "the image's"), dir("usr/local"),
		symlink("usr/local/bin", "/proc/self/root/opt/evil")})
	if err != nil {
		t.Fatal(err)
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	agent, err := writeAgent(r, strings.NewReader("the measured agent"))
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close()
	if body, err := io.ReadAll(agent); err != nil || string(body) != "the measured agent" {
		t.Fatalf("the agent's file holds %q (%v)", body, err)
	}
	if readIn(t, root, "proc/self/root/opt/evil/toolboxd") != "the measured agent" || readIn(t, root, "opt/evil/toolboxd") != "the image's" {
		t.Error("the agent is not where the root's link points")
	}
	written, _ := os.Stat(filepath.Join(root, "proc/self/root/opt/evil/toolboxd"))
	if fi, err := agent.Stat(); err != nil || !os.SameFile(fi, written) {
		t.Error("the open file is not the file written")
	}

	// A hard link the image put at the agent's name is replaced, not
	// written through.
	root, _, err = unpack(t, []entry{file("victim", "xxxx")}, []entry{dir("usr/local/bin"), hardlink("usr/local/bin/toolboxd", "victim")})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Close()
	agent2, err := writeAgent(r2, strings.NewReader("AGENT"))
	if err != nil {
		t.Fatal(err)
	}
	_ = agent2.Close()
	if readIn(t, root, "victim") != "xxxx" || readIn(t, root, "usr/local/bin/toolboxd") != "AGENT" {
		t.Error("the agent was written through the image's hard link")
	}

	// A name that leaves the root is refused before anything is written.
	old := lchownIn
	lchownIn = func(*os.Root, string, int, int) error { return errors.New("EPERM") }
	defer func() { lchownIn = old }()
	if _, err := writeAgent(r2, strings.NewReader("x")); err == nil {
		t.Error("writeAgent took a refused owner")
	}
}

// The init mounts on dev, proc, sys and tmp: each is made a real folder,
// whatever the image put there; a real one keeps what it holds.
func TestMountPoints(t *testing.T) {
	outside := t.TempDir()
	root, _, err := unpack(t, []entry{symlink("dev", outside), file("proc", "a file"), dir("tmp"), file("tmp/kept", "k")})
	if err != nil {
		t.Fatal(err)
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := mountPoints(r); err != nil {
		t.Fatal(err)
	}
	for _, name := range rootMounts {
		if fi, err := os.Lstat(filepath.Join(root, name)); err != nil || !fi.IsDir() {
			t.Errorf("%s is %v (%v), want a folder", name, fi, err)
		}
	}
	if readIn(t, root, "tmp/kept") != "k" {
		t.Error("the image's tmp lost its file")
	}
	if es, _ := os.ReadDir(outside); len(es) != 0 {
		t.Error("a folder was made through the image's link")
	}
	// A root the init cannot change fails the boot.
	if err := os.Remove(filepath.Join(root, "sys")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(root, 0o755)
	if os.Geteuid() != 0 {
		if err := mountPoints(r); err == nil || !strings.Contains(err.Error(), "/sys") {
			t.Errorf("mountPoints in a read-only root = %v", err)
		}
	}
}
