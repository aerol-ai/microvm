package nodeops

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A bootstrap reads the archive once. Changed after that, at any step
// (in place, as a writer of the backup volume would), the run still
// restores the bytes whose SHA-256 it checked: another cell's valid backup
// does not land, and bytes that are no archive at all change nothing.
func TestBootstrapReadsTheArchiveOnce(t *testing.T) {
	b := newCellBackup(t, cellOpts{})
	clean := t.TempDir()
	o := b.opts(t)
	o.TargetRoot = clean
	if _, out, err := bootstrap(t, o); err != nil {
		t.Fatalf("clean run: %v\n%s", err, out)
	}
	want := settled(t, clean)
	other := newCellBackup(t, cellOpts{})
	for _, step := range []string{"copied", "checked", "marked"} {
		for _, swap := range []struct{ name, body string }{
			{"another cell's backup", read(t, other.archive)},
			{"not an archive", "not a backup"},
		} {
			t.Run(step+"/"+swap.name, func(t *testing.T) {
				input := filepath.Join(t.TempDir(), "backup.tar.gz")
				write(t, input, read(t, b.archive))
				dst := t.TempDir()
				o := b.opts(t)
				o.Input, o.TargetRoot = input, dst
				o.stop = func(s string) error {
					if s == step {
						write(t, input, swap.body)
					}
					return nil
				}
				if _, out, err := bootstrap(t, o); err != nil {
					t.Fatalf("the archive changed at %s: %v\n%s", step, err, out)
				}
				if got := settled(t, dst); strings.Join(got, "\n") != strings.Join(want, "\n") {
					t.Errorf("the archive changed at %s, and the restore took the change:\n%s\nwant:\n%s", step, strings.Join(got, "\n"), strings.Join(want, "\n"))
				}
				if exists(filepath.Join(dst, "var", "lib", "sandboxd", restoreInputDir)) {
					t.Errorf("the copy's folder is still there: %v", tree(t, dst))
				}
			})
		}
	}
}

// A plain restore reads its archive once too: the scan and the extract
// read one copy.
func TestRestoreReadsTheArchiveOnce(t *testing.T) {
	src := newDefaultNode(t, "SB_NODE_ID=node-a\n")
	makeDB(t, filepath.Join(src.lib, "state.db"), "restored")
	archive := src.backup(t, BackupOptions{}).Output
	other := newDefaultNode(t, "SB_NODE_ID=node-b\n")
	makeDB(t, filepath.Join(other.lib, "state.db"), "swapped")
	otherArchive := other.backup(t, BackupOptions{}).Output
	for _, step := range []string{"copied", "scanned"} {
		for _, swap := range []struct{ name, body string }{
			{"another backup", read(t, otherArchive)},
			{"not an archive", "not a backup"},
		} {
			t.Run(step+"/"+swap.name, func(t *testing.T) {
				input := filepath.Join(t.TempDir(), "backup.tar.gz")
				write(t, input, read(t, archive))
				setRestoreHook(t, func(stage, p string) {
					if stage == step && p == input {
						write(t, input, swap.body)
					}
				})
				dst := t.TempDir()
				if _, out, err := restore(t, RestoreOptions{Input: input, TargetRoot: dst}); err != nil {
					t.Fatalf("restore: %v\n%s", err, out)
				}
				lib := filepath.Join(dst, "var", "lib", "sandboxd")
				if got := dbRows(t, filepath.Join(lib, "state.db")); strings.Join(got, ",") != "restored" {
					t.Errorf("state.db rows %v, want the archive's as it was scanned", got)
				}
				if env := read(t, filepath.Join(dst, "etc", "sandboxd", "sandboxd.env")); !strings.Contains(env, "SB_NODE_ID=node-a\n") {
					t.Errorf("sandboxd.env is not the scanned archive's:\n%s", env)
				}
				if exists(filepath.Join(lib, restoreInputDir)) {
					t.Errorf("the copy's folder is still there: %v", tree(t, dst))
				}
			})
		}
	}
}

// While a bootstrap runs, its copy is in a 0700 folder and has no name:
// nothing can open it, swap it or write it.
func TestArchiveCopyHasNoName(t *testing.T) {
	b := newCellBackup(t, cellOpts{})
	dst := t.TempDir()
	o := b.opts(t)
	o.TargetRoot = dst
	dir := filepath.Join(dst, "var", "lib", "sandboxd", restoreInputDir)
	var seen bool
	o.stop = func(s string) error {
		if s != "copied" {
			return nil
		}
		seen = true
		if m := mode(t, dir); m.Perm() != 0o700 {
			t.Errorf("the copy's folder is %v, want 0700", m)
		}
		if names, err := os.ReadDir(dir); err != nil || len(names) != 0 {
			t.Errorf("the copy's folder holds %v (%v), want nothing: the copy is unlinked once open", names, err)
		}
		return nil
	}
	if _, out, err := bootstrap(t, o); err != nil {
		t.Fatalf("bootstrap: %v\n%s", err, out)
	}
	if !seen {
		t.Fatal("the bootstrap never stopped at copied")
	}
}

func TestCopyArchive(t *testing.T) {
	body := strings.Repeat("archive bytes ", 100)
	size := uint64(len(body))
	for _, tc := range []struct {
		name string
		// setup makes the target and the input; it returns the input.
		setup func(t *testing.T, root string) string
		free  uint64
		// freeErr fails the free-space check.
		freeErr error
		// during runs when the free space is asked: after the input's size
		// is read, before the copy.
		during  func(t *testing.T, input string)
		want    string // a part of the error; "" is success
		noSpace bool   // the error is errNoSpace
	}{
		{name: "room for the copy and no more", free: size},
		// The copy holds the size that was checked against the free space.
		{name: "a file that grows while it is read", free: size, during: func(t *testing.T, input string) {
			write(t, input, body+"and more bytes than the disk was asked for")
		}},
		{name: "a file that shrinks while it is read", free: size, want: "got shorter while it was read", during: func(t *testing.T, input string) {
			write(t, input, body[:10])
		}},
		{name: "one byte short", free: size - 1, want: "the restore's one copy of the archive needs 1400 bytes, and 1399 are free", noSpace: true},
		{name: "the free space is unknown", free: size, freeErr: errors.New("statfs broke"), want: "statfs broke"},
		{name: "a folder a stopped run left", free: size, setup: func(t *testing.T, root string) string {
			write(t, filepath.Join(root, "var", "lib", "sandboxd", restoreInputDir, "archive"), "a stopped run's copy")
			return ""
		}},
		{name: "a file where the data folder goes", free: size, want: "not a directory", setup: func(t *testing.T, root string) string {
			write(t, filepath.Join(root, "var", "lib", "sandboxd"), "a file")
			return ""
		}},
		{name: "a stopped run's folder it cannot remove", free: size, want: "which a restore that was stopped left", setup: func(t *testing.T, root string) string {
			if os.Geteuid() == 0 {
				t.Skip("root removes it anyway")
			}
			dir := filepath.Join(root, "var", "lib", "sandboxd", restoreInputDir)
			write(t, filepath.Join(dir, "x", "archive"), "a stopped run's copy")
			if err := os.Chmod(filepath.Join(dir, "x"), 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(filepath.Join(dir, "x"), 0o700) })
			return ""
		}},
		{name: "a data folder it cannot make", free: size, want: "permission denied", setup: func(t *testing.T, root string) string {
			readOnly(t, filepath.Join(root, "var"))
			return ""
		}},
		{name: "a data folder it cannot write", free: size, want: "permission denied", setup: func(t *testing.T, root string) string {
			readOnly(t, filepath.Join(root, "var", "lib", "sandboxd"))
			return ""
		}},
		// The folder is swapped for one that is not the restore's own after
		// the free space is asked: nothing is copied, and the folders the
		// copy made are gone.
		{name: "a copy folder that is not the restore's own", free: size, want: "is not a folder only this restore can open", during: func(t *testing.T, _ string) {
			geteuid = func() int { return os.Geteuid() + 1 }
			t.Cleanup(func() { geteuid = os.Geteuid })
		}},
		{name: "not a file", free: size, want: "is not a file", setup: func(t *testing.T, _ string) string {
			return t.TempDir()
		}},
		{name: "no such file", free: size, want: "no such file", setup: func(t *testing.T, _ string) string {
			return filepath.Join(t.TempDir(), "gone")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			input := filepath.Join(t.TempDir(), "backup.tar.gz")
			write(t, input, body)
			if tc.setup != nil {
				if in := tc.setup(t, root); in != "" {
					input = in
				}
			}
			before := tree(t, root)
			lib := filepath.Join(root, "var", "lib", "sandboxd")
			var asked string
			c, err := copyArchive(input, lib, func(dir string) (uint64, error) {
				asked = dir
				if tc.during != nil {
					tc.during(t, input)
				}
				return tc.free, tc.freeErr
			})
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("err = %v, want it to say %q", err, tc.want)
				}
				var full *errNoSpace
				if errors.As(err, &full) != tc.noSpace {
					t.Errorf("err = %#v, errNoSpace %v", err, tc.noSpace)
				}
				if after := tree(t, root); strings.Join(after, "\n") != strings.Join(before, "\n") && tc.setup == nil {
					t.Errorf("a refused copy changed the target:\nbefore %v\nafter  %v", before, after)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			// Asked of the nearest folder there is: lib itself is made only
			// once the copy fits.
			if tc.setup == nil && asked != root {
				t.Errorf("free space asked of %s, want %s", asked, root)
			}
			if want := sha256.Sum256([]byte(body)); c.sum != hex.EncodeToString(want[:]) {
				t.Errorf("sum = %s, want the SHA-256 of the bytes checked, %x", c.sum, want)
			}
			// Each reader reads the whole copy from its start.
			for i := 0; i < 2; i++ {
				got, err := io.ReadAll(c.reader())
				if err != nil || string(got) != body {
					t.Fatalf("read %d: %q, %v", i, got, err)
				}
			}
			c.close()
			if got := tree(t, root); len(got) != 1 && tc.setup == nil {
				t.Errorf("after close the target holds %v, want nothing", got)
			}
			if exists(filepath.Join(lib, restoreInputDir)) {
				t.Errorf("the copy's folder is still there: %v", tree(t, root))
			}
		})
	}
}

// A disk whose file system cannot keep the copy's folder private: a
// bootstrap refuses with its code, so the operator stops instead of trying
// again every 30 s; a plain restore says the same in an error. Neither
// leaves anything. The euid seam stands in for a file system that reports
// another owner (root squash), which a test cannot mount.
func TestNoPrivateFolderForTheCopy(t *testing.T) {
	geteuid = func() int { return os.Geteuid() + 1 }
	t.Cleanup(func() { geteuid = os.Geteuid })
	b := newCellBackup(t, cellOpts{})
	dst := t.TempDir()
	o := b.opts(t)
	o.TargetRoot = dst
	_, out, err := bootstrap(t, o)
	var refused *RefusalError
	if !errors.As(err, &refused) || refused.Code != RefusedCopyNotPrivate ||
		!strings.Contains(refused.Msg, "is not a folder only this restore can open") || !strings.Contains(refused.Msg, "POSIX owners and modes") {
		t.Fatalf("err = %v, want a refusal %s\n%s", err, RefusedCopyNotPrivate, out)
	}
	if got := tree(t, dst); len(got) != 1 {
		t.Errorf("a bootstrap with no private folder left %v", got)
	}

	src := newDefaultNode(t, "SB_NODE_ID=node-a\n")
	makeDB(t, filepath.Join(src.lib, "state.db"), "restored")
	dst = t.TempDir()
	_, out, err = restore(t, RestoreOptions{Input: src.backup(t, BackupOptions{}).Output, TargetRoot: dst})
	if err == nil || errors.As(err, &refused) || !strings.Contains(err.Error(), "POSIX owners and modes") {
		t.Fatalf("err = %v, want no private folder\n%s", err, out)
	}
	if got := tree(t, dst); len(got) != 1 {
		t.Errorf("a restore with no private folder left %v", got)
	}
}

// A disk with no room for the copy: a bootstrap refuses with its code, a
// plain restore with an error that says so, and neither writes anything.
func TestNoRoomForTheCopy(t *testing.T) {
	full := func(string) (uint64, error) { return 10, nil }
	b := newCellBackup(t, cellOpts{})
	dst := t.TempDir()
	o := b.opts(t)
	o.TargetRoot, o.freeSpace = dst, full
	_, out, err := bootstrap(t, o)
	var refused *RefusalError
	// The words name the folder, the bytes the copy needs and the bytes free.
	room := regexp.MustCompile(`^` + regexp.QuoteMeta(dst) + `: the restore's one copy of the archive needs [1-9][0-9]* bytes, and 10 are free: `)
	if !errors.As(err, &refused) || refused.Code != RefusedNoSpace || !room.MatchString(refused.Msg) {
		t.Fatalf("err = %v, want a refusal %s\n%s", err, RefusedNoSpace, out)
	}
	if got := tree(t, dst); len(got) != 1 {
		t.Errorf("a bootstrap with no room wrote %v", got)
	}

	src := newDefaultNode(t, "SB_NODE_ID=node-a\n")
	makeDB(t, filepath.Join(src.lib, "state.db"), "restored")
	dst = t.TempDir()
	_, out, err = restore(t, RestoreOptions{Input: src.backup(t, BackupOptions{}).Output, TargetRoot: dst, freeSpace: full})
	room = regexp.MustCompile(`(^|: )` + regexp.QuoteMeta(dst) + `: the restore's one copy of the archive needs [1-9][0-9]* bytes, and 10 are free: `)
	if err == nil || !room.MatchString(err.Error()) {
		t.Fatalf("err = %v, want no room\n%s", err, out)
	}
	if got := tree(t, dst); len(got) != 1 {
		t.Errorf("a restore with no room wrote %v", got)
	}
}

// Room for the copy but not for the files the restore writes: refused
// after the scan and before anything else is written (the bootstrap's
// marker included), with the code the copy's refusal has. The first ask
// is the copy's; every later one finds 10 bytes.
func TestNoRoomForTheFiles(t *testing.T) {
	fillsUp := func() func(string) (uint64, error) {
		asked := 0
		return func(string) (uint64, error) {
			if asked++; asked == 1 {
				return 1 << 40, nil
			}
			return 10, nil
		}
	}
	b := newCellBackup(t, cellOpts{})
	dst := t.TempDir()
	o := b.opts(t)
	o.TargetRoot, o.freeSpace = dst, fillsUp()
	_, out, err := bootstrap(t, o)
	var refused *RefusalError
	// The files of etc/ sort first, so the disk is named by the target.
	room := regexp.MustCompile(`^` + regexp.QuoteMeta(dst) + `: the files this restore writes on that disk need at least [1-9][0-9]* bytes, and 10 are free: `)
	if !errors.As(err, &refused) || refused.Code != RefusedNoSpace || !room.MatchString(refused.Msg) {
		t.Fatalf("err = %v, want a refusal %s\n%s", err, RefusedNoSpace, out)
	}
	if got := tree(t, dst); len(got) != 1 {
		t.Errorf("a bootstrap with no room wrote %v", got)
	}

	src := newDefaultNode(t, "SB_NODE_ID=node-a\n")
	makeDB(t, filepath.Join(src.lib, "state.db"), "restored")
	dst = t.TempDir()
	_, out, err = restore(t, RestoreOptions{Input: src.backup(t, BackupOptions{}).Output, TargetRoot: dst, freeSpace: fillsUp()})
	if err == nil || !strings.Contains(err.Error(), ": the files this restore writes on that disk need at least ") {
		t.Fatalf("err = %v, want no room\n%s", err, out)
	}
	if got := tree(t, dst); len(got) != 1 {
		t.Errorf("a restore with no room wrote %v", got)
	}
}

// roomToRestore adds up each disk's files on its own. Two disks are faked
// under one folder: lib (and what is below it) is disk 2, the rest disk 1.
func TestRoomToRestore(t *testing.T) {
	root := t.TempDir()
	lib := filepath.Join(root, "var", "lib", "sandboxd")
	if err := os.MkdirAll(lib, 0o755); err != nil {
		t.Fatal(err)
	}
	// A link to nowhere and a file, each where a folder goes: the restore
	// replaces both, so their files land in usr/.
	usr := filepath.Join(root, "usr")
	symlink(t, filepath.Join(root, "nowhere"), filepath.Join(usr, "tls"))
	write(t, filepath.Join(usr, "file"), "x")
	devErr := errors.New("stat broke")
	for _, tc := range []struct {
		name    string
		sizes   map[string]int64
		free    map[string]uint64 // by the folder asked; a folder not here has none
		freeErr error
		devErr  bool
		want    string // a part of the error; "" is success
		noSpace *errNoSpace
	}{
		{name: "nothing to write", sizes: map[string]int64{}},
		{name: "each disk just room for its own files",
			sizes: map[string]int64{"etc/sandboxd/sandboxd.env": 30, "var/lib/sandboxd/state.db": 500, "var/lib/sandboxd/raft/raft.db": 200},
			free:  map[string]uint64{root: 30, lib: 700}},
		{name: "the data disk a byte short",
			sizes:   map[string]int64{"etc/sandboxd/sandboxd.env": 30, "var/lib/sandboxd/state.db": 500, "var/lib/sandboxd/raft/raft.db": 200},
			free:    map[string]uint64{root: 1000, lib: 699},
			noSpace: &errNoSpace{dir: lib, free: 699, need: 700, files: true}},
		{name: "the other disk a byte short",
			sizes:   map[string]int64{"etc/sandboxd/sandboxd.env": 30, "var/lib/sandboxd/state.db": 500},
			free:    map[string]uint64{root: 29, lib: 1 << 20},
			noSpace: &errNoSpace{dir: root, free: 29, need: 30, files: true}},
		// A folder not made yet is asked of the nearest that is there.
		{name: "folders not made yet",
			sizes:   map[string]int64{"var/lib/sandboxd/db/deep/state.db": 10, "opt/x/y": 5},
			free:    map[string]uint64{root: 4, lib: 10},
			noSpace: &errNoSpace{dir: root, free: 4, need: 5, files: true}},
		{name: "a link and a file where folders go",
			sizes:   map[string]int64{"usr/tls/ca.crt": 3, "usr/file/x": 3},
			free:    map[string]uint64{usr: 5},
			noSpace: &errNoSpace{dir: usr, free: 5, need: 6, files: true}},
		{name: "a size below zero counts none", sizes: map[string]int64{"var/lib/sandboxd/x": -5}, free: map[string]uint64{lib: 0}},
		{name: "the free space is unknown", sizes: map[string]int64{"var/lib/sandboxd/x": 1}, freeErr: errors.New("statfs broke"), want: "free space in " + lib + ": statfs broke"},
		{name: "the disk is unknown", sizes: map[string]int64{"var/lib/sandboxd/x": 1}, devErr: true, want: "stat " + lib + ": stat broke"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deviceOf = func(dir string) (uint64, error) {
				if tc.devErr {
					return 0, devErr
				}
				if dir == lib || strings.HasPrefix(dir, lib+string(filepath.Separator)) {
					return 2, nil
				}
				return 1, nil
			}
			t.Cleanup(func() { deviceOf = deviceOfFS })
			err := roomToRestore(root, tc.sizes, func(dir string) (uint64, error) { return tc.free[dir], tc.freeErr })
			var full *errNoSpace
			switch {
			case tc.noSpace != nil:
				if !errors.As(err, &full) || *full != *tc.noSpace {
					t.Fatalf("err = %#v, want %#v", err, tc.noSpace)
				}
			case tc.want != "":
				if err == nil || errors.As(err, &full) || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("err = %v, want it to say %q", err, tc.want)
				}
			case err != nil:
				t.Fatal(err)
			}
		})
	}
	// The real deviceOf: one disk for the folder and its files, and an
	// error for a path that is not there.
	a, errA := deviceOfFS(root)
	b, errB := deviceOfFS(filepath.Join(usr, "file"))
	if errA != nil || errB != nil || a != b {
		t.Errorf("devices %d (%v), %d (%v), want one", a, errA, b, errB)
	}
	if _, err := deviceOfFS(filepath.Join(root, "nowhere")); err == nil {
		t.Error("a path that is not there has a device")
	}
	// A target that is a link is followed, as the restore follows it: its
	// files are asked of the link, not of the folder that holds it.
	link := filepath.Join(t.TempDir(), "target")
	symlink(t, root, link)
	err := roomToRestore(link, map[string]int64{"x": 5}, func(dir string) (uint64, error) {
		if dir == link {
			return 4, nil
		}
		return 1 << 20, nil
	})
	var full *errNoSpace
	if !errors.As(err, &full) || *full != (errNoSpace{dir: link, free: 4, need: 5, files: true}) {
		t.Errorf("a target that is a link: err = %#v", err)
	}
}

// The copy is made only in a folder this user owns and no one else may
// open: a folder put in its place with another mode or owner, or a link,
// is refused.
func TestOpenUnlinked(t *testing.T) {
	mkdir := func(mode os.FileMode) func(t *testing.T, dir string) {
		return func(t *testing.T, dir string) {
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, mode); err != nil {
				t.Fatal(err)
			}
		}
	}
	const notOurs = "is not a folder only this restore can open"
	for _, tc := range []struct {
		name  string
		make  func(t *testing.T, dir string)
		other bool   // the folder's owner is not this process's user
		want  string // a part of the error; "" is success
	}{
		{name: "the restore's folder", make: mkdir(0o700)},
		{name: "a folder anyone may read", make: mkdir(0o755), want: notOurs},
		{name: "a folder the group may write", make: mkdir(0o720), want: notOurs},
		{name: "a folder another user owns", make: mkdir(0o700), other: true, want: notOurs},
		// Its own, but with no write bit: the check passes, the create fails.
		{name: "a folder of its own it cannot write", want: "make ", make: func(t *testing.T, dir string) {
			readOnly(t, dir)
		}},
		{name: "a link to a 0700 folder", want: "open ", make: func(t *testing.T, dir string) {
			other := filepath.Join(t.TempDir(), "elsewhere")
			if err := os.Mkdir(other, 0o700); err != nil {
				t.Fatal(err)
			}
			symlink(t, other, dir)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), restoreInputDir)
			tc.make(t, dir)
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
			if tc.other {
				geteuid = func() int { return os.Geteuid() + 1 }
				t.Cleanup(func() { geteuid = os.Geteuid })
			}
			f, err := openUnlinked(dir)
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("err = %v, want it to say %q", err, tc.want)
				}
				// The bootstrap's refusal code rides on this type: a
				// folder not ours alone, and only that.
				var shared *errNotPrivate
				if errors.As(err, &shared) != (tc.want == notOurs) {
					t.Errorf("err = %#v, errNotPrivate %v", err, tc.want == notOurs)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if names, err := os.ReadDir(dir); err != nil || len(names) != 0 {
				t.Errorf("the folder holds %v (%v), want nothing", names, err)
			}
			if _, err := f.WriteString("x"); err != nil {
				t.Errorf("the copy is not writable: %v", err)
			}
		})
	}
}

// readOnly makes dir, then takes away its write bit for the test. Root
// writes there anyway, so the test is skipped as root.
func readOnly(t *testing.T, dir string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root writes in a read-only folder")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
}

func TestFreeBytes(t *testing.T) {
	if n, err := freeBytes(t.TempDir()); err != nil || n == 0 {
		t.Errorf("freeBytes = %d, %v; want some room", n, err)
	}
	if _, err := freeBytes(filepath.Join(t.TempDir(), "gone")); err == nil {
		t.Error("freeBytes of a missing folder: no error")
	}
}
