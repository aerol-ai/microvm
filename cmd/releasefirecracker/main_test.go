package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/nodeupgrade"
)

// upstream is a fake GitHub and CI bucket serving one Firecracker release
// for both CPU types, with the pins that match it.
type upstream struct {
	files map[string][]byte // URL path → body
	pins  []nodeupgrade.FirecrackerPin
	srv   *httptest.Server
}

func tgz(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	names := make([]string, 0, len(entries))
	for n := range entries {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		typ := byte(tar.TypeReg)
		if strings.HasSuffix(n, "/") {
			typ = tar.TypeDir
		}
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o755, Size: int64(len(entries[n])), Typeflag: typ}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(entries[n]); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func newUpstream(t *testing.T) *upstream {
	t.Helper()
	u := &upstream{files: map[string][]byte{}}
	for _, a := range []struct{ arch, ua string }{{"amd64", "x86_64"}, {"arm64", "aarch64"}} {
		v := "v1.15.1"
		fc, jailer := []byte("firecracker "+a.ua), []byte("jailer "+a.ua)
		dir := "release-" + v + "-" + a.ua + "/"
		tarball := tgz(t, map[string][]byte{
			dir:                                   nil,
			dir + "firecracker-" + v + "-" + a.ua: fc,
			dir + "jailer-" + v + "-" + a.ua:      jailer,
			dir + "seccompiler-bin-" + v + "-" + a.ua: []byte("not shipped"),
		})
		kernel := []byte("vmlinux " + a.ua)
		config := []byte("# a config\nCONFIG_VMGENID=y\nCONFIG_X=y\n")
		u.files["/gh/"+v+"/firecracker-"+v+"-"+a.ua+".tgz"] = tarball
		u.files["/ci/v1.15/"+a.ua+"/vmlinux-5.10.245"] = kernel
		u.files["/ci/v1.15/"+a.ua+"/vmlinux-5.10.245.config"] = config
		u.pins = append(u.pins, nodeupgrade.FirecrackerPin{
			Arch: a.arch, UpstreamArch: a.ua, Version: v, TarballSHA256: sum(tarball),
			FirecrackerSHA256: sum(fc), JailerSHA256: sum(jailer),
			KernelCIVersion: "v1.15", KernelVersion: "5.10.245",
			KernelSHA256: sum(kernel), KernelConfigSHA256: sum(config),
		})
	}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := u.files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(u.srv.Close)
	orig := pins
	t.Cleanup(func() { pins = orig })
	pins = func() []nodeupgrade.FirecrackerPin { return u.pins }
	return u
}

func lowerCap(t *testing.T, n int64) {
	t.Helper()
	orig := maxDownload
	t.Cleanup(func() { maxDownload = orig })
	maxDownload = n
}

func (u *upstream) run(t *testing.T, dist string, extra ...string) (int, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	args := append([]string{"-dist", dist, "-github", u.srv.URL + "/gh", "-bucket", u.srv.URL + "/ci"}, extra...)
	code := run(context.Background(), args, u.srv.Client(), &stdout, &stderr)
	return code, stdout.String() + stderr.String()
}

// The eight files land under the names the upgrader takes, at install.sh's
// modes, each the pinned bytes, and stdout is checksums.txt's form.
func TestWritesEachPinnedFile(t *testing.T) {
	u := newUpstream(t)
	dist := t.TempDir()
	code, out := u.run(t, dist)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	entries, err := os.ReadDir(dist)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 8 {
		t.Fatalf("wrote %d files: %v", len(entries), entries)
	}
	for _, p := range u.pins {
		want := map[string]struct {
			sha  string
			mode os.FileMode
		}{
			"firecracker":   {p.FirecrackerSHA256, 0o755},
			"jailer":        {p.JailerSHA256, 0o755},
			"kernel":        {p.KernelSHA256, 0o644},
			"kernel_config": {p.KernelConfigSHA256, 0o644},
		}
		for role, name := range nodeupgrade.FirecrackerAssets(p.Arch) {
			path := filepath.Join(dist, name)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			fi, _ := os.Stat(path)
			if sum(data) != want[role].sha || fi.Mode().Perm() != want[role].mode {
				t.Errorf("%s: sha256 %s mode %o; want %s %o", name, sum(data), fi.Mode().Perm(), want[role].sha, want[role].mode)
			}
			if !strings.Contains(out, want[role].sha+"  "+name+"\n") {
				t.Errorf("stdout lacks %s's line:\n%s", name, out)
			}
		}
	}
	// A second run into the same folder stops rather than overwrite.
	if code, out := u.run(t, dist); code != 1 || !strings.Contains(out, "file exists") {
		t.Fatalf("second run: exit %d: %s", code, out)
	}
}

// Any download that is not its pin, a tarball without a binary, or a config
// without CONFIG_VMGENID=y stops the release with nothing written.
func TestRefusesWhatIsNotPinned(t *testing.T) {
	for _, tc := range []struct {
		name string
		bend func(u *upstream)
		want string
	}{
		{"a changed tarball", func(u *upstream) {
			u.files["/gh/v1.15.1/firecracker-v1.15.1-aarch64.tgz"] = []byte("not the tarball")
		}, "firecracker-v1.15.1-aarch64.tgz has sha256"},
		{"a binary that is not its pin", func(u *upstream) {
			tarball := tgz(t, map[string][]byte{
				"release-v1.15.1-x86_64/firecracker-v1.15.1-x86_64": []byte("another firecracker"),
				"release-v1.15.1-x86_64/jailer-v1.15.1-x86_64":      []byte("jailer x86_64"),
			})
			u.files["/gh/v1.15.1/firecracker-v1.15.1-x86_64.tgz"] = tarball
			u.pins[0].TarballSHA256 = sum(tarball)
		}, "firecracker has sha256"},
		{"a jailer that is not its pin", func(u *upstream) {
			u.pins[1].JailerSHA256 = strings.Repeat("0", 64)
		}, "jailer has sha256"},
		{"a tarball without the jailer", func(u *upstream) {
			tarball := tgz(t, map[string][]byte{"release-v1.15.1-x86_64/firecracker-v1.15.1-x86_64": []byte("firecracker x86_64")})
			u.files["/gh/v1.15.1/firecracker-v1.15.1-x86_64.tgz"] = tarball
			u.pins[0].TarballSHA256 = sum(tarball)
		}, "the tarball has no file release-v1.15.1-x86_64/jailer-v1.15.1-x86_64"},
		{"a jailer that is a link", func(u *upstream) {
			var buf bytes.Buffer
			zw := gzip.NewWriter(&buf)
			tw := tar.NewWriter(zw)
			_ = tw.WriteHeader(&tar.Header{Name: "release-v1.15.1-x86_64/firecracker-v1.15.1-x86_64", Mode: 0o755, Size: 18, Typeflag: tar.TypeReg})
			_, _ = tw.Write([]byte("firecracker x86_64"))
			_ = tw.WriteHeader(&tar.Header{Name: "release-v1.15.1-x86_64/jailer-v1.15.1-x86_64", Linkname: "/bin/sh", Typeflag: tar.TypeSymlink})
			_ = tw.Close()
			_ = zw.Close()
			u.files["/gh/v1.15.1/firecracker-v1.15.1-x86_64.tgz"] = buf.Bytes()
			u.pins[0].TarballSHA256 = sum(buf.Bytes())
		}, "the tarball has no file release-v1.15.1-x86_64/jailer-v1.15.1-x86_64"},
		{"not a gzip", func(u *upstream) {
			u.files["/gh/v1.15.1/firecracker-v1.15.1-x86_64.tgz"] = []byte("a plain file, not a gzip")
			u.pins[0].TarballSHA256 = sum([]byte("a plain file, not a gzip"))
		}, "gzip"},
		{"a changed kernel", func(u *upstream) {
			u.files["/ci/v1.15/aarch64/vmlinux-5.10.245"] = []byte("another kernel")
		}, "vmlinux-5.10.245 has sha256"},
		{"a missing config", func(u *upstream) {
			delete(u.files, "/ci/v1.15/x86_64/vmlinux-5.10.245.config")
		}, "404 Not Found"},
		{"a config without VMGENID", func(u *upstream) {
			c := []byte("CONFIG_X=y\n# CONFIG_VMGENID is not set\n")
			u.files["/ci/v1.15/x86_64/vmlinux-5.10.245.config"] = c
			u.pins[0].KernelConfigSHA256 = sum(c)
		}, "does not set CONFIG_VMGENID=y"},
		{"no pins", func(u *upstream) { u.pins = nil }, "no pins"},
		{"a download over the cap", func(*upstream) { lowerCap(t, 12) }, "more than"},
		{"a binary over the cap", func(*upstream) { lowerCap(t, 200) }, "more than"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := newUpstream(t)
			tc.bend(u)
			dist := t.TempDir()
			code, out := u.run(t, dist)
			if code != 1 || !strings.Contains(out, tc.want) {
				t.Fatalf("exit %d: %s; want a refusal naming %q", code, out, tc.want)
			}
			if entries, _ := os.ReadDir(dist); len(entries) != 0 {
				t.Fatalf("wrote %v after a refusal", entries)
			}
		})
	}
	t.Run("an upstream that is down", func(t *testing.T) {
		u := newUpstream(t)
		u.srv.Close()
		if code, _ := u.run(t, t.TempDir()); code != 1 {
			t.Fatalf("exit %d", code)
		}
	})
	t.Run("a bad URL", func(t *testing.T) {
		if _, err := fetch(context.Background(), http.DefaultClient, "http://\x7f", ""); err == nil {
			t.Fatal("fetched a bad URL")
		}
	})
}

func TestUsage(t *testing.T) {
	newUpstream(t)
	for _, args := range [][]string{nil, {"-dist", t.TempDir(), "extra"}, {"-nope"}} {
		var out bytes.Buffer
		if code := run(context.Background(), args, http.DefaultClient, &out, &out); code != 2 {
			t.Errorf("%v: exit %d: %s", args, code, out.String())
		}
	}
	if err := writeNew(filepath.Join(t.TempDir(), "no-such-folder", "f"), asset{mode: 0o644}); err == nil {
		t.Fatal("wrote into a missing folder")
	}
	if hasLine([]byte("CONFIG_VMGENID=yes\n"), "CONFIG_VMGENID=y") {
		t.Fatal("a near match passed")
	}
}

// The real pins are the upgrader's: one entry per CPU type the upgrader
// names assets for, so the release ships what an upgrade asks for.
func TestRealPinsHaveAssetNames(t *testing.T) {
	for _, p := range nodeupgrade.FirecrackerPins() {
		if len(nodeupgrade.FirecrackerAssets(p.Arch)) != 4 || p.UpstreamArch == "" || p.Version == "" {
			t.Errorf("pin %+v", p)
		}
	}
}
