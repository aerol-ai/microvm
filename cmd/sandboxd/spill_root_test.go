package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/auditlog"
)

// The spill-root init container's step (#2273): it makes the two folders,
// or takes them as sandboxd made them, and refuses anything else with no
// link followed and nothing changed.
func TestSpillRoot(t *testing.T) {
	type tc struct {
		name string
		// setup prepares data (the data folder) and out (a folder outside
		// it, which must stay as it was).
		setup    func(t *testing.T, data, out string)
		otherUID bool
		code     int
		want     string
		made     int
	}
	mkdir := func(t *testing.T, p string, mode os.FileMode) {
		t.Helper()
		if err := os.Mkdir(p, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	link := func(t *testing.T, to, at string) {
		t.Helper()
		if err := os.Symlink(to, at); err != nil {
			t.Fatal(err)
		}
	}
	file := func(t *testing.T, p string) {
		t.Helper()
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	spill := auditlog.WorkerSpillDirName
	for _, c := range []tc{
		{name: "a new volume: both made", code: 0, made: 2},
		{name: "a kept volume, as sandboxd made it", setup: func(t *testing.T, data, _ string) {
			mkdir(t, filepath.Join(data, "audit"), 0o700)
			mkdir(t, filepath.Join(data, "audit", spill), 0o700)
		}, code: 0},
		{name: "audit kept, the spill root made", setup: func(t *testing.T, data, _ string) {
			mkdir(t, filepath.Join(data, "audit"), 0o700)
		}, code: 0, made: 1},
		{name: "audit is a link to a folder", setup: func(t *testing.T, data, out string) {
			link(t, out, filepath.Join(data, "audit"))
		}, code: 1, want: "audit is a link"},
		{name: "audit is a link to nothing", setup: func(t *testing.T, data, out string) {
			link(t, filepath.Join(out, "missing"), filepath.Join(data, "audit"))
		}, code: 1, want: "audit is a link"},
		{name: "the spill root is a link", setup: func(t *testing.T, data, out string) {
			mkdir(t, filepath.Join(data, "audit"), 0o700)
			link(t, out, filepath.Join(data, "audit", spill))
		}, code: 1, want: spill + " is a link"},
		{name: "audit is a file", setup: func(t *testing.T, data, _ string) {
			file(t, filepath.Join(data, "audit"))
		}, code: 1, want: "audit is not a folder"},
		{name: "the spill root is a file", setup: func(t *testing.T, data, _ string) {
			mkdir(t, filepath.Join(data, "audit"), 0o700)
			file(t, filepath.Join(data, "audit", spill))
		}, code: 1, want: spill + " is not a folder"},
		{name: "audit open to its group", setup: func(t *testing.T, data, _ string) {
			mkdir(t, filepath.Join(data, "audit"), 0o750)
		}, code: 1, want: "mode 0750"},
		{name: "the spill root open to others", setup: func(t *testing.T, data, _ string) {
			mkdir(t, filepath.Join(data, "audit"), 0o700)
			mkdir(t, filepath.Join(data, "audit", spill), 0o701)
		}, code: 1, want: "mode 0701"},
		{name: "another user's folders", setup: func(t *testing.T, data, _ string) {
			mkdir(t, filepath.Join(data, "audit"), 0o700)
		}, otherUID: true, code: 1, want: "want the agent's alone"},
	} {
		t.Run(c.name, func(t *testing.T) {
			base := t.TempDir()
			data, out := filepath.Join(base, "data"), filepath.Join(base, "out")
			mkdir(t, data, 0o755)
			mkdir(t, out, 0o700)
			if c.setup != nil {
				c.setup(t, data, out)
			}
			if c.otherUID {
				orig := spillRootUID
				spillRootUID = func() int { return orig() + 1 }
				t.Cleanup(func() { spillRootUID = orig })
			}
			var stdout, stderr bytes.Buffer
			code := runSpillRootCLI([]string{data}, &stdout, &stderr)
			if code != c.code || !strings.Contains(stderr.String(), c.want) || strings.Count(stdout.String(), "made ") != c.made {
				t.Fatalf("code %d, want %d; stdout %q; stderr %q, want %q", code, c.code, stdout.String(), stderr.String(), c.want)
			}
			// Nothing was made or changed through a link.
			if names, err := os.ReadDir(out); err != nil || len(names) != 0 {
				t.Fatalf("the folder outside holds %v (%v)", names, err)
			}
			if c.code != 0 {
				return
			}
			for _, p := range []string{filepath.Join(data, "audit"), filepath.Join(data, "audit", spill)} {
				st, err := os.Lstat(p)
				if err != nil || !st.IsDir() || st.Mode().Perm() != 0o700 {
					t.Fatalf("%s: %v, %v; want a folder, 0700", p, st, err)
				}
			}
			if !strings.Contains(stdout.String(), "is ready") {
				t.Fatalf("stdout %q", stdout.String())
			}
		})
	}
}

func TestSpillRootRefusesTheDataFolder(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(base, "linked")
	if err := os.Symlink(real, linked); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, data, want string }{
		{"missing", filepath.Join(base, "missing"), "open the data folder"},
		{"a link", linked, "open the data folder"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := runSpillRootCLI([]string{c.data}, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), c.want) {
				t.Fatalf("code %d, stderr %q", code, stderr.String())
			}
		})
	}
	if names, _ := os.ReadDir(real); len(names) != 0 {
		t.Fatalf("made %v through the link", names)
	}
	t.Run("a folder it cannot write", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root writes into a read-only folder")
		}
		ro := filepath.Join(base, "ro")
		if err := os.Mkdir(ro, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(ro, 0o700) })
		var stdout, stderr bytes.Buffer
		if code := runSpillRootCLI([]string{ro}, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "make "+filepath.Join(ro, "audit")) {
			t.Fatalf("code %d, stderr %q", code, stderr.String())
		}
	})
}

func TestSpillRootUsage(t *testing.T) {
	for _, c := range []struct {
		args []string
		code int
	}{
		{nil, 2},
		{[]string{"relative"}, 2},
		{[]string{"/var/lib/../lib/sandboxd"}, 2},
		{[]string{"/a", "/b"}, 2},
		{[]string{"--help"}, 0},
		{[]string{"-h"}, 0},
	} {
		var stdout, stderr bytes.Buffer
		if code := runSpillRootCLI(c.args, &stdout, &stderr); code != c.code || !strings.Contains(stdout.String()+stderr.String(), "usage: sandboxd spill-root") {
			t.Errorf("%v: code %d, want %d; %q %q", c.args, code, c.code, stdout.String(), stderr.String())
		}
	}
}

// main runs it and exits with its code.
func TestMainSpillRootDispatch(t *testing.T) {
	origArgs, origExit := os.Args, osExit
	t.Cleanup(func() { os.Args, osExit = origArgs, origExit })
	code := -1
	osExit = func(c int) { code = c }
	os.Args = []string{"sandboxd", spillRootSubcommand}
	main()
	if code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
	code = -1
	os.Args = []string{"sandboxd", spillRootSubcommand, t.TempDir()}
	main()
	if code != -1 {
		t.Fatalf("exit %d on success", code)
	}
}
