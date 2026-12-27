//go:build unix

package wasm

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// workGroup is a group this test may give a file to that is not the
// file's group already when there is one (a second group of this user),
// so the walk's chgrp is seen; else this user's own.
func workGroup() int {
	own := os.Getgid()
	if own == 0 {
		return shareGID()
	}
	groups, _ := os.Getgroups()
	for _, g := range groups {
		if g != own && g != 0 {
			return g
		}
	}
	return own
}

// fileState is a file's mode (type bits dropped, set-id bits kept) and
// group.
func fileState(t *testing.T, path string) (os.FileMode, int) {
	t.Helper()
	st, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode() & (os.ModePerm | os.ModeSetgid | os.ModeSetuid | os.ModeSticky), int(st.Sys().(*syscall.Stat_t).Gid)
}

// singleWork lays out a /work as a sandbox single started leaves it once
// systemd gave the run folder to sandboxd: everything sandboxd's, in its
// own group, with the modes the guest asked for. outside is a folder
// beside it a link in it names.
func singleWork(t *testing.T, work, outside string) {
	t.Helper()
	mk := func(path string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	mkdir := func(path string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	mkdir(work, 0o700)
	mk(filepath.Join(work, "file"), 0o644)
	mk(filepath.Join(work, "secret"), 0o600)
	mk(filepath.Join(work, "readonly"), 0o400)
	mk(filepath.Join(work, "setuid"), os.ModeSetuid|0o755)
	mk(filepath.Join(work, "sub", "deep"), 0o600)
	mkdir(filepath.Join(work, "sub", "inner"), 0o700)
	mkdir(filepath.Join(work, "sub"), 0o755)
	mk(filepath.Join(work, "hard"), 0o600)
	if err := os.Link(filepath.Join(work, "hard"), filepath.Join(work, "hard2")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(work, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	mk(filepath.Join(outside, "target"), 0o600)
	mkdir(filepath.Join(outside, "dir"), 0o700)
	for name, to := range map[string]string{"link": filepath.Join(outside, "target"), "dirlink": filepath.Join(outside, "dir"), "loop": "loop"} {
		if err := os.Symlink(to, filepath.Join(work, name)); err != nil {
			t.Fatal(err)
		}
	}
}

// TestSplitGivesSingleWorkSplitsLayout (#2341): the first split start of a
// /work single made gives each folder and plain file sandboxd owns the
// workers' group and the group's bits, follows no link, leaves what it
// must, and marks /work last; a /work split made is never walked.
func TestSplitGivesSingleWorkSplitsLayout(t *testing.T) {
	d, _, _, _ := splitDriver(t)
	g := workGroup()
	d.cfg.Worker.GID = g
	var logs bytes.Buffer
	d.logger = slog.New(slog.NewTextHandler(&logs, nil))
	work := filepath.Join(d.cfg.RunDir, "sb-1")
	outside := t.TempDir()
	singleWork(t, work, outside)

	if err := d.ensureWorkDir(work); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]os.FileMode{
		".":         os.ModeSetgid | 0o770,
		"file":      0o664,
		"secret":    0o660,
		"readonly":  0o440,
		"setuid":    0o775,
		"sub":       os.ModeSetgid | 0o775,
		"sub/deep":  0o660,
		"sub/inner": os.ModeSetgid | 0o770,
	} {
		if mode, gid := fileState(t, filepath.Join(work, name)); mode != want || gid != g {
			t.Errorf("%s: %v group %d, want %v group %d", name, mode, gid, want, g)
		}
	}
	// What it must leave keeps single's layout: a file with a second
	// name, a FIFO, and what the links name outside /work.
	for name, want := range map[string]os.FileMode{
		"hard": 0o600, "fifo": 0o600, filepath.Join(outside, "target"): 0o600, filepath.Join(outside, "dir"): 0o700,
	} {
		path := name
		if !filepath.IsAbs(path) {
			path = filepath.Join(work, name)
		}
		if mode, _ := fileState(t, path); mode != want {
			t.Errorf("%s: %v, want it left at %v", name, mode, want)
		}
	}
	if !strings.Contains(logs.String(), "gave a /work privilege mode single made split's layout") ||
		!strings.Contains(logs.String(), "changed=7") || !strings.Contains(logs.String(), "left_as_they_were=3") {
		t.Fatalf("log: %s", logs.String())
	}

	// Marked: the next start does not walk it.
	logs.Reset()
	if err := os.Chmod(filepath.Join(work, "file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.ensureWorkDir(work); err != nil {
		t.Fatal(err)
	}
	if mode, _ := fileState(t, filepath.Join(work, "file")); mode != 0o600 || logs.Len() != 0 {
		t.Fatalf("a marked /work was walked: file %v, log %q", mode, logs.String())
	}

	// Stopped half way (the mark not set yet): the next start walks again,
	// finishes what is left, and changes nothing twice.
	if err := os.Chmod(work, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := d.ensureWorkDir(work); err != nil {
		t.Fatal(err)
	}
	if mode, _ := fileState(t, filepath.Join(work, "file")); mode != 0o660 || !strings.Contains(logs.String(), "changed=1 ") {
		t.Fatalf("second walk: file %v, log %q", mode, logs.String())
	}

	// A /work split made is never walked.
	logs.Reset()
	fresh := filepath.Join(d.cfg.RunDir, "sb-2")
	if err := d.ensureWorkDir(fresh); err != nil {
		t.Fatal(err)
	}
	if err := d.ensureWorkDir(fresh); err != nil || logs.Len() != 0 {
		t.Fatalf("a split /work: %v, log %q", err, logs.String())
	}
}

// TestShareSingleWorkDirMarkNeedsTheGroup: the mark is both halves, the
// workers' group and the setgid bit. A /work single made that is setgid
// with sandboxd's own group is not split's layout yet, and is walked.
func TestShareSingleWorkDirMarkNeedsTheGroup(t *testing.T) {
	d, _, _, _ := splitDriver(t)
	g := workGroup()
	own := os.Getgid()
	if own == g {
		t.Skip("needs a group other than this user's own for the workers")
	}
	d.cfg.Worker.GID = g
	var logs bytes.Buffer
	d.logger = slog.New(slog.NewTextHandler(&logs, nil))
	work := filepath.Join(d.cfg.RunDir, "sb-1")
	singleWork(t, work, t.TempDir())
	if err := os.Lchown(work, -1, own); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(work, os.ModeSetgid|0o700); err != nil {
		t.Fatal(err)
	}
	if mode, gid := fileState(t, work); mode != os.ModeSetgid|0o700 || gid != own {
		t.Fatalf("set up: /work %v group %d", mode, gid)
	}
	if err := d.ensureWorkDir(work); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]os.FileMode{".": os.ModeSetgid | 0o770, "file": 0o664} {
		if mode, gid := fileState(t, filepath.Join(work, name)); mode != want || gid != g {
			t.Errorf("%s: %v group %d, want %v group %d: not walked", name, mode, gid, want, g)
		}
	}
	if !strings.Contains(logs.String(), "gave a /work privilege mode single made split's layout") {
		t.Fatalf("log: %s", logs.String())
	}
}

// TestShareSingleWorkDirBounds: a /work that is a link is refused; a tree
// deeper than the bound, and a folder the walk cannot list, keep
// single's layout below, and the start goes on.
func TestShareSingleWorkDirBounds(t *testing.T) {
	d, _, _, _ := splitDriver(t)
	d.cfg.Worker.GID = workGroup()
	d.logger = nil
	work := filepath.Join(d.cfg.RunDir, "sb-1")
	if err := os.MkdirAll(filepath.Join(work, "a", "b", "c"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(work, "shut"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(work, "shut"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(work, "shut"), 0o700) })
	old := maxWorkShareDepth
	maxWorkShareDepth = 2
	t.Cleanup(func() { maxWorkShareDepth = old })
	if err := d.ensureWorkDir(work); err != nil {
		t.Fatal(err)
	}
	if mode, _ := fileState(t, filepath.Join(work, "a", "b")); mode != os.ModeSetgid|0o770 {
		t.Fatalf("a/b %v", mode)
	}
	if mode, _ := fileState(t, filepath.Join(work, "a", "b", "c")); mode != 0o700 {
		t.Fatalf("a/b/c is past the bound and was changed: %v", mode)
	}
	if os.Geteuid() != 0 {
		// Its owner may change its mode, but not list it.
		if mode, _ := fileState(t, filepath.Join(work, "shut")); mode != os.ModeSetgid|0o070 {
			t.Fatalf("shut %v", mode)
		}
	}

	link := filepath.Join(d.cfg.RunDir, "sb-link")
	if err := os.Symlink(work, link); err != nil {
		t.Fatal(err)
	}
	if err := d.shareSingleWorkDir(link); err == nil || !strings.Contains(err.Error(), "to give it split's layout") {
		t.Fatalf("a /work that is a link: %v", err)
	}
	if err := d.shareSingleWorkDir(filepath.Join(d.cfg.RunDir, "missing")); err == nil {
		t.Fatal("a /work that is not there")
	}
}

func TestSplitWorkMode(t *testing.T) {
	for _, tc := range []struct {
		dir       bool
		mode, out uint32
	}{
		{false, 0o644, 0o664}, {false, 0o600, 0o660}, {false, 0o400, 0o440}, {false, 0o200, 0o220},
		{false, 0o4755, 0o775}, {false, 0o2600, 0o660}, {false, 0o000, 0o000},
		{true, 0o755, 0o2775}, {true, 0o700, 0o2770}, {true, 0o1777, 0o2777}, {true, 0, 0o2070},
	} {
		if got := splitWorkMode(tc.dir, tc.mode); got != tc.out {
			t.Errorf("splitWorkMode(%v, %#o) = %#o, want %#o", tc.dir, tc.mode, got, tc.out)
		}
	}
}

// TestShareSingleWorkDirCannotChange: an entry the walk may not change,
// or may not look into, keeps single's layout, and the walk goes on.
func TestShareSingleWorkDirCannotChange(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may change and enter anything")
	}
	d, _, _, _ := splitDriver(t)
	var logs bytes.Buffer
	d.logger = slog.New(slog.NewTextHandler(&logs, nil))
	work := filepath.Join(d.cfg.RunDir, "sb-1")
	// A folder its owner may list but not search: what is in it cannot
	// be looked at.
	inner := filepath.Join(work, "nosearch", "f")
	if err := os.MkdirAll(filepath.Dir(inner), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inner, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(inner), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Dir(inner), 0o700) })
	d.cfg.Worker.GID = workGroup()
	if err := d.shareSingleWorkDir(work); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(filepath.Dir(inner), 0o700)
	if mode, _ := fileState(t, inner); mode != 0o600 {
		t.Fatalf("a file in a folder the walk may not search was changed: %v", mode)
	}
	if !strings.Contains(logs.String(), "left_as_they_were=1") {
		t.Fatalf("log: %s", logs.String())
	}

	// A group sandboxd is not in: nothing can go to it, and each entry is
	// left as it was.
	logs.Reset()
	d.cfg.Worker.GID = 4242424
	if err := d.shareSingleWorkDir(work); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "changed=0") || !strings.Contains(logs.String(), "left_as_they_were=1") {
		t.Fatalf("log: %s", logs.String())
	}
}
