package main

import (
	"archive/zip"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const testModule = "example.com/Patched/m"

// upstreamZip writes a module zip as a proxy serves it and returns its path.
func upstreamZip(t *testing.T, version string, files map[string]string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), version+".zip")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	w := zip.NewWriter(f)
	for name, body := range files {
		fw, err := w.Create(testModule + "@" + version + "/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

// tree writes files under a new folder and returns it.
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

var upstream = map[string]string{
	"go.mod":     "module " + testModule + "\n\ngo 1.21\n",
	"m.go":       "package m\n\nfunc Answer() int { return 41 }\n",
	"sub/doc.go": "// Package sub is a subfolder.\npackage sub\n",
}

func patched() map[string]string {
	p := map[string]string{}
	for k, v := range upstream {
		p[k] = v
	}
	p["m.go"] = "package m\n\nfunc Answer() int { return 42 }\n"
	return p
}

// The go command must accept what modzip serves, with the hashes modzip
// printed: they are what the build writes into go.sum, and a mismatch there
// fails the build. Offline: the proxy is a folder.
func TestTheGoCommandDownloadsWhatModzipServes(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go command")
	}
	proxy := t.TempDir()
	r, err := run(options{
		zip: upstreamZip(t, "v1.2.3", upstream), module: testModule, from: "v1.2.3", to: "v1.2.3-aerolvm.1",
		src: tree(t, patched()), proxy: proxy, infoTime: "2026-01-02T03:04:05Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	cache := t.TempDir()
	cmd := exec.Command(gobin, "mod", "download", "-json", testModule+"@v1.2.3-aerolvm.1")
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(),
		"GOPROXY=file://"+filepath.ToSlash(proxy), "GOSUMDB=off", "GOFLAGS=-modcacherw",
		"GOMODCACHE="+cache, "GOWORK=off", "GO111MODULE=on", "GOTOOLCHAIN=local", "GOPRIVATE=", "GONOPROXY=")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go mod download: %v\n%s", err, out)
	}
	var got struct{ Sum, GoModSum, Dir string }
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got.Sum != r.zipSum || got.GoModSum != r.goModSum {
		t.Errorf("go computed %s and %s; modzip printed %s and %s", got.Sum, got.GoModSum, r.zipSum, r.goModSum)
	}
	body, err := os.ReadFile(filepath.Join(got.Dir, "m.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "return 42") {
		t.Errorf("the downloaded module has the upstream m.go, not the patched one:\n%s", body)
	}
	// The upper-case letter in the path is escaped the way proxies do.
	if _, err := os.Stat(filepath.Join(proxy, "example.com", "!patched", "m", "@v", "list")); err != nil {
		t.Error(err)
	}
}

// The same inputs give the same hash, whatever the folder: the hash is what
// the manifest pins.
func TestModzipHashIsStable(t *testing.T) {
	zipPath := upstreamZip(t, "v1.2.3", upstream)
	var sums []string
	for range 2 {
		r, err := run(options{zip: zipPath, module: testModule, from: "v1.2.3", to: "v1.2.3-aerolvm.1", src: tree(t, patched()), proxy: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		sums = append(sums, r.zipSum)
	}
	if sums[0] != sums[1] {
		t.Errorf("two runs gave %s and %s", sums[0], sums[1])
	}
	// The unpatched tree gives another hash: the content is in it.
	r, err := run(options{zip: zipPath, module: testModule, from: "v1.2.3", to: "v1.2.3-aerolvm.1", src: tree(t, upstream), proxy: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if r.zipSum == sums[0] {
		t.Error("the patched and the upstream tree hash the same")
	}
}

func TestModzipRefuses(t *testing.T) {
	withExtra := patched()
	withExtra["new.go"] = "package m\n"
	withoutOne := patched()
	delete(withoutOne, "sub/doc.go")
	good := upstreamZip(t, "v1.2.3", upstream)
	for _, tc := range []struct {
		name string
		o    options
		want string
	}{
		{"a patch that adds a file", options{zip: good, from: "v1.2.3", to: "v1.2.3-aerolvm.1", src: tree(t, withExtra)}, "may not add files"},
		{"a patch that removes a file", options{zip: good, from: "v1.2.3", to: "v1.2.3-aerolvm.1", src: tree(t, withoutOne)}, "may not remove files"},
		{"a zip of another version", options{zip: upstreamZip(t, "v1.2.4", upstream), from: "v1.2.3", to: "v1.2.3-aerolvm.1", src: tree(t, patched())}, "outside"},
		{"a zip entry that climbs out", options{zip: upstreamZip(t, "v1.2.3", map[string]string{"../escape.go": "package m\n"}), from: "v1.2.3", to: "v1.2.3-aerolvm.1", src: tree(t, patched())}, "not a plain relative path"},
		{"a zip entry that climbs out from a subfolder", options{zip: upstreamZip(t, "v1.2.3", map[string]string{"sub/../../escape.go": "package m\n"}), from: "v1.2.3", to: "v1.2.3-aerolvm.1", src: tree(t, patched())}, "not a plain relative path"},
		{"a zip entry with a backslash", options{zip: upstreamZip(t, "v1.2.3", map[string]string{`sub\m.go`: "package m\n"}), from: "v1.2.3", to: "v1.2.3-aerolvm.1", src: tree(t, patched())}, "not a plain relative path"},
		{"the same version", options{zip: good, from: "v1.2.3", to: "v1.2.3", src: tree(t, patched())}, "must differ"},
		{"a bad time", options{zip: good, from: "v1.2.3", to: "v1.2.3-aerolvm.1", src: tree(t, patched()), infoTime: "yesterday"}, "-time"},
		{"no source", options{zip: good, from: "v1.2.3", to: "v1.2.3-aerolvm.1"}, "-src is required"},
		{"a version a proxy cannot name", options{zip: good, from: "v1.2.3", to: "v1.2.3-aerolvm!1", src: tree(t, patched())}, "cannot name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.o.module = testModule
			if tc.o.proxy == "" {
				tc.o.proxy = t.TempDir()
			}
			_, err := run(tc.o)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want an error with %q", err, tc.want)
			}
		})
	}
}

// The command line prints the two hashes on one line (the build script
// reads them), and says why it failed otherwise.
func TestCLI(t *testing.T) {
	zipPath := upstreamZip(t, "v1.2.3", upstream)
	var out, errb strings.Builder
	code := cli([]string{"-zip", zipPath, "-module", testModule, "-from", "v1.2.3", "-to", "v1.2.3-aerolvm.1",
		"-src", tree(t, patched()), "-proxy", t.TempDir(), "-time", "2026-01-02T03:04:05Z"}, &out, &errb)
	if f := strings.Fields(out.String()); code != 0 || len(f) != 2 || !strings.HasPrefix(f[0], "h1:") || !strings.HasPrefix(f[1], "h1:") {
		t.Errorf("exit %d, stdout %q, stderr %q", code, out.String(), errb.String())
	}
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"-no-such-flag"}, 2, "not defined"},
		{[]string{"-zip", filepath.Join(t.TempDir(), "none.zip"), "-module", testModule, "-from", "v1", "-to", "v2", "-src", "x", "-proxy", "y"}, 1, "modzip:"},
		{[]string{"-zip", zipPath, "-module", "/abs", "-from", "v1.2.3", "-to", "v1.2.3-aerolvm.1", "-src", "x", "-proxy", "y"}, 1, "cannot name"},
	} {
		out.Reset()
		errb.Reset()
		if code := cli(tc.args, &out, &errb); code != tc.code || !strings.Contains(errb.String(), tc.want) {
			t.Errorf("%v: exit %d, stderr %q; want exit %d with %q", tc.args, code, errb.String(), tc.code, tc.want)
		}
	}
}

// A proxy folder that cannot be written fails the run.
func TestModzipProxyNotWritable(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := run(options{zip: upstreamZip(t, "v1.2.3", upstream), module: testModule, from: "v1.2.3", to: "v1.2.3-aerolvm.1", src: tree(t, patched()), proxy: blocker})
	if err == nil {
		t.Error("a proxy path under a file was accepted")
	}
}

// A module with no go.mod is served with the one the go command would make.
func TestModzipNoGoMod(t *testing.T) {
	files := map[string]string{"m.go": "package m\n"}
	proxy := t.TempDir()
	if _, err := run(options{zip: upstreamZip(t, "v1.0.0", files), module: testModule, from: "v1.0.0", to: "v1.0.0-aerolvm.1", src: tree(t, files), proxy: proxy}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(proxy, "example.com", "!patched", "m", "@v", "v1.0.0-aerolvm.1.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "module " + testModule + "\n"; string(got) != want {
		t.Errorf(".mod is %q, want %q", got, want)
	}
}

// A symlink in the patched tree is refused, even one that stands where the
// upstream zip has a file: the zip must hold what the patches wrote, not
// what a link points at.
func TestModzipRefusesASymlink(t *testing.T) {
	src := tree(t, patched())
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("not module code\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := filepath.Join(src, "m.go")
	if err := os.Remove(m); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, m); err != nil {
		t.Skip("no symlinks here:", err)
	}
	_, err := run(options{zip: upstreamZip(t, "v1.2.3", upstream), module: testModule, from: "v1.2.3", to: "v1.2.3-aerolvm.1", src: src, proxy: t.TempDir()})
	if err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("got %v, want a refusal of the symlink", err)
	}
}

// Two dots inside a name are fine; only a ".." element climbs out.
func TestModzipTakesDotsInsideAName(t *testing.T) {
	files := map[string]string{"go.mod": "module " + testModule + "\n", "a..b.go": "package m\n", "sub/c..d/e.go": "package e\n"}
	if _, err := run(options{zip: upstreamZip(t, "v1.0.0", files), module: testModule, from: "v1.0.0", to: "v1.0.0-aerolvm.1", src: tree(t, files), proxy: t.TempDir()}); err != nil {
		t.Fatal(err)
	}
}

func TestPlainName(t *testing.T) {
	for name, want := range map[string]bool{
		"m.go": true, "sub/m.go": true, "a..b.go": true, "..m.go": true, "sub/...": true,
		"": false, "../m.go": false, "sub/../../m.go": false, "sub/..": false, "./m.go": false,
		"sub//m.go": false, "/m.go": false, `sub\m.go`: false, "sub/": false,
	} {
		if got := plainName(name); got != want {
			t.Errorf("plainName(%q) = %v, want %v", name, got, want)
		}
	}
}

// A second run for the same version leaves one line in @v/list.
func TestAddToListOnce(t *testing.T) {
	f := filepath.Join(t.TempDir(), "list")
	for _, v := range []string{"v1.0.0-aerolvm.1", "v1.0.0-aerolvm.1", "v1.0.0-aerolvm.2"} {
		if err := addToList(f, v); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	if want := "v1.0.0-aerolvm.1\nv1.0.0-aerolvm.2\n"; string(got) != want {
		t.Errorf("list is %q, want %q", got, want)
	}
}
