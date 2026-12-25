package nodeops

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/raftlogdir"
)

// podWAL is a server pod's SB_RAFT_WAL_DIR with servers.logStorage: a
// folder on the log volume, which the operator mounts at
// /var/lib/aerolvm-raft-log (operator podspec.go raftLogDir).
const podWAL = "/var/lib/aerolvm-raft-log/raft-wal"

// walNames is walFixture's names, in the order the move copies them.
func walNames() []string {
	var names []string
	for n := range walFixture {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// walRun is a bootstrap run in a server pod whose log volume is mounted:
// the pod's own SB_DB_PATH and SB_RAFT_WAL_DIR.
func walRun(t *testing.T, b cellBackup, dst string) BootstrapOptions {
	t.Helper()
	o := b.opts(t)
	o.TargetRoot, o.liveRoot = dst, dst
	o.getenv = func(k string) string {
		return map[string]string{"SB_DB_PATH": podDB, "SB_RAFT_WAL_DIR": podWAL}[k]
	}
	if err := os.MkdirAll(filepath.Join(dst, filepath.Dir(podWAL)), 0o755); err != nil {
		t.Fatal(err)
	}
	return o
}

// podPlaces are a pod's database folder, its Raft folder, and the log's
// folder on the volume, under dst.
func podPlaces(dst string) (db, raft, disk string) {
	db = filepath.Join(dst, "var", "lib", "sandboxd", "db")
	return db, filepath.Join(db, "raft"), filepath.Join(dst, podWAL)
}

// On a pod with servers.logStorage the bootstrap moves the restored log onto
// the log volume and records it there, as sandboxd itself would have:
// sandboxd then opens the log in its own volume, and the marker named that
// folder while the move ran.
func TestBootstrapMovesTheLogToItsVolume(t *testing.T) {
	b := newCellBackup(t, cellOpts{dbPath: podDB, wal: true})
	dst := t.TempDir()
	o := walRun(t, b, dst)
	db, raft, disk := podPlaces(dst)
	var mark string
	o.stop = func(step string) error {
		if step == "restored" {
			mark = read(t, filepath.Join(db, BootstrapMarker))
		}
		return nil
	}
	res, out, err := bootstrap(t, o)
	if err != nil {
		t.Fatalf("bootstrap: %v\n%s", err, out)
	}
	for name, body := range walFixture {
		if got := read(t, filepath.Join(disk, name)); got != body {
			t.Errorf("%s on the volume = %q, want %q", name, got, body)
		}
	}
	if entries, _ := os.ReadDir(disk); len(entries) != len(walFixture) {
		t.Errorf("the log's folder holds %d entries, want the log's %d: %v", len(entries), len(walFixture), tree(t, disk))
	}
	// What raftlogdir.Resolve accepts: a record naming SB_RAFT_WAL_DIR, and
	// a log there.
	if rec, err := raftlogdir.Recorded(raft); err != nil || rec != podWAL {
		t.Errorf("the record names %q (%v), want %s", rec, err, podWAL)
	}
	if st, err := os.Lstat(filepath.Join(raft, raftlogdir.LocationFile)); err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0o600 {
		t.Errorf("the record is %v (%v), want a 0600 file", st, err)
	}
	if !raftlogdir.HoldsLog(disk) {
		t.Error("the volume holds no log")
	}
	for _, p := range []string{filepath.Join(raft, walAside), filepath.Join(db, BootstrapMarker)} {
		if exists(p) {
			t.Errorf("%s is still there", p)
		}
	}
	if res.RaftWALDir != podWAL {
		t.Errorf("RaftWALDir = %q", res.RaftWALDir)
	}
	if !strings.Contains(mark, markWALKey+podWAL+"\n") || !strings.Contains(mark, markSHAKey+b.sum+"\n") {
		t.Errorf("the marker did not name the archive and the log's folder while the move ran:\n%s", mark)
	}
	if !strings.Contains(out, "moved the Raft log to "+podWAL) || strings.Contains(out, "WARNING") {
		t.Errorf("output:\n%s", out)
	}
}

// Every step of the move is on the disk before the next relies on it: each
// copy synced before its rename, the folder synced before the old log is set
// aside, the record synced before its rename and before the old log goes.
func TestBootstrapMoveSyncsBeforeItRelies(t *testing.T) {
	b := newCellBackup(t, cellOpts{dbPath: podDB, wal: true})
	dst := t.TempDir()
	o := walRun(t, b, dst)
	var notes []string
	o.note = func(op, p string) { notes = append(notes, op+" "+strings.ReplaceAll(p, dst, "")) }
	if _, out, err := bootstrap(t, o); err != nil {
		t.Fatalf("bootstrap: %v\n%s", err, out)
	}
	const r = "/var/lib/sandboxd/db/raft"
	want := []string{"sync " + filepath.Dir(podWAL)}
	for _, n := range walNames() {
		tmp := podWAL + "/" + walTmp(n)
		want = append(want, "sync "+tmp, "rename "+tmp+" -> "+podWAL+"/"+n)
	}
	want = append(want, "sync "+podWAL, "rename "+r+"/raft-wal -> "+r+"/"+walAside, "sync "+r,
		"sync "+r+"/.raft-wal.bootstrap-tmp", "rename "+r+"/.raft-wal.bootstrap-tmp -> "+r+"/raft-wal", "sync "+r)
	for _, n := range walNames() {
		want = append(want, "remove "+r+"/"+walAside+"/"+n)
	}
	want = append(want, "remove "+r+"/"+walAside, "sync "+r)
	if strings.Join(notes, "\n") != strings.Join(want, "\n") {
		t.Errorf("the move did:\n%s\nwant:\n%s", strings.Join(notes, "\n"), strings.Join(want, "\n"))
	}
}

// A crash at any point of the move leaves a node sandboxd will not start
// (the marker), and that would not open an empty log even without it. Run
// again, the bootstrap ends the same as one clean run, and removes from the
// log's folder only what the crashed run put there.
func TestBootstrapMoveRunsAgainAfterACrash(t *testing.T) {
	b := newCellBackup(t, cellOpts{dbPath: podDB, wal: true})
	clean := t.TempDir()
	if _, out, err := bootstrap(t, walRun(t, b, clean)); err != nil {
		t.Fatalf("clean run: %v\n%s", err, out)
	}
	want := settled(t, clean)
	names := walNames()
	crash := errors.New("killed")
	for _, tc := range []struct {
		step    string
		moving  bool     // a crash inside the move
		removed []string // what the rerun removes from the log's folder
	}{
		{step: "marked"},
		{step: "restored"},
		{step: "wal-temp", moving: true, removed: []string{walTmp(names[0])}},
		{step: "wal-file", moving: true, removed: names[:1]},
		{step: "wal-copied", moving: true, removed: names},
		{step: "wal-aside", moving: true, removed: names},
		{step: "wal-recorded", moving: true, removed: names},
		{step: "wal-moved", moving: true, removed: names},
		{step: "rehomed", removed: names},
		{step: "peers", removed: names},
	} {
		t.Run(tc.step, func(t *testing.T) {
			dst := t.TempDir()
			o := walRun(t, b, dst)
			o.stop = func(s string) error {
				if s == tc.step {
					return crash
				}
				return nil
			}
			if _, _, err := bootstrap(t, o); !errors.Is(err, crash) {
				t.Fatalf("err = %v, want the crash", err)
			}
			db, raft, disk := podPlaces(dst)
			if err := BootstrapInProgress(db); err == nil {
				t.Fatal("sandboxd would start on a half-moved log")
			}
			if tc.moving {
				// Without the marker: either the record names the volume,
				// which holds the log, or raftlogdir.Resolve refuses.
				if rec, err := raftlogdir.Recorded(raft); err != nil {
					t.Fatal(err)
				} else if rec != "" {
					if rec != podWAL || !raftlogdir.HoldsLog(disk) {
						t.Fatalf("the record names %s, and the volume holds a log: %v", rec, raftlogdir.HoldsLog(disk))
					}
				} else if _, err := raftlogdir.Resolve(raft, disk); err == nil {
					t.Fatalf("with no record, sandboxd would open a log: %v", tree(t, dst))
				}
			}
			var removed []string
			o.stop = nil
			o.note = func(op, p string) {
				if op == "remove" && filepath.Dir(p) == disk {
					removed = append(removed, filepath.Base(p))
				}
			}
			if _, out, err := bootstrap(t, o); err != nil {
				t.Fatalf("second run: %v\n%s", err, out)
			}
			if got := settled(t, dst); strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("after a crash at %s:\n%s\nwant:\n%s", tc.step, strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			if strings.Join(removed, ",") != strings.Join(tc.removed, ",") {
				t.Errorf("the rerun removed %v from the log's folder, want %v", removed, tc.removed)
			}
		})
	}
}

// A file someone put in the log's folder between two runs is not the
// bootstrap's to delete: the rerun refuses before the marker is written
// again, and the file and the crashed run's copy stay as they were.
func TestBootstrapLeavesAStrayFileInTheLogFolder(t *testing.T) {
	b := newCellBackup(t, cellOpts{dbPath: podDB, wal: true})
	dst := t.TempDir()
	o := walRun(t, b, dst)
	crash := errors.New("killed")
	o.stop = func(s string) error {
		if s == "wal-file" {
			return crash
		}
		return nil
	}
	if _, _, err := bootstrap(t, o); !errors.Is(err, crash) {
		t.Fatalf("err = %v, want the crash", err)
	}
	_, _, disk := podPlaces(dst)
	write(t, filepath.Join(disk, "notes.txt"), "the operator's")
	before := tree(t, dst)
	o.stop = nil
	_, out, err := bootstrap(t, o)
	var refused *RefusalError
	if !errors.As(err, &refused) || refused.Code != RefusedWALDirNotEmpty || !strings.Contains(refused.Msg, "holds notes.txt") {
		t.Fatalf("err = %v, want %s naming notes.txt\n%s", err, RefusedWALDirNotEmpty, out)
	}
	if after := tree(t, dst); strings.Join(after, "\n") != strings.Join(before, "\n") {
		t.Errorf("the refusal changed the disk:\n%s\nwas:\n%s", strings.Join(after, "\n"), strings.Join(before, "\n"))
	}
}

// SB_RAFT_WAL_DIR changed between two runs, or is gone: the log goes where
// this run's setting says, and the old folder, which the marker named, is
// left as it was and named.
func TestBootstrapWarnsWhenTheLogFolderChanged(t *testing.T) {
	b := newCellBackup(t, cellOpts{dbPath: podDB, wal: true})
	for _, tc := range []struct {
		name string
		env  string // SB_RAFT_WAL_DIR on the run again
	}{
		{name: "another folder", env: "/var/lib/aerolvm-raft-log/raft-wal-2"},
		{name: "none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := t.TempDir()
			o := walRun(t, b, dst)
			crash := errors.New("killed")
			o.stop = func(s string) error {
				if s == "wal-copied" {
					return crash
				}
				return nil
			}
			if _, _, err := bootstrap(t, o); !errors.Is(err, crash) {
				t.Fatalf("err = %v, want the crash", err)
			}
			_, raft, old := podPlaces(dst)
			before := tree(t, old)
			if len(before) == 0 {
				t.Fatal("the crash left no copy in the old folder")
			}
			o.stop = nil
			o.getenv = func(k string) string {
				return map[string]string{"SB_DB_PATH": podDB, "SB_RAFT_WAL_DIR": tc.env}[k]
			}
			res, out, err := bootstrap(t, o)
			if err != nil {
				t.Fatalf("second run: %v\n%s", err, out)
			}
			log := filepath.Join(raft, raftlogdir.DefaultName)
			now := "this run leaves the log in " + log
			if tc.env != "" {
				log, now = filepath.Join(dst, tc.env), "SB_RAFT_WAL_DIR is now "+tc.env
			}
			if res.RaftWALDir != tc.env || !raftlogdir.HoldsLog(log) {
				t.Errorf("the log is not in %s (RaftWALDir %q): %v", log, res.RaftWALDir, tree(t, dst))
			}
			if rec, _ := raftlogdir.Recorded(raft); rec != tc.env {
				t.Errorf("the record names %q", rec)
			}
			if tc.env == "" {
				if got, err := raftlogdir.Resolve(raft, ""); err != nil || got != log {
					t.Errorf("sandboxd opens %q (%v), want %s", got, err, log)
				}
			}
			if after := tree(t, old); strings.Join(after, "\n") != strings.Join(before, "\n") {
				t.Errorf("the old folder changed:\n%s\nwas:\n%s", strings.Join(after, "\n"), strings.Join(before, "\n"))
			}
			if want := "WARNING: the run that did not finish copied the Raft log into " + podWAL + "; " + now + ", so that copy is not used: empty " + podWAL + " by hand"; !strings.Contains(out, want) {
				t.Errorf("no warning naming the old folder; want %q in:\n%s", want, out)
			}
		})
	}
}

// moveWAL stops, with nothing set aside or recorded, on a disk it did not
// expect; as root with no stand-in, it changes the real owners.
func TestMoveWALStopsOnAnUnexpectedDisk(t *testing.T) {
	names := walNames()
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, raft, disk string)
		root  bool   // euid 0, owners changed for real
		msg   string // "" is success
	}{
		{name: "no restored log", setup: func(t *testing.T, raft, _ string) {
			if err := os.MkdirAll(raft, 0o700); err != nil {
				t.Fatal(err)
			}
		}, msg: "no such file"},
		{name: "the restored log is a file", setup: func(t *testing.T, raft, _ string) {
			write(t, filepath.Join(raft, raftlogdir.DefaultName), "not a folder\n")
		}, msg: "is not the restored log's folder"},
		{name: "one of its names in the folder is not a file", setup: func(t *testing.T, _, disk string) {
			write(t, filepath.Join(disk, names[0], "x"), "x")
		}, msg: "is not a file"},
		{name: "a restored log file that is not a file", setup: func(t *testing.T, raft, _ string) {
			p := filepath.Join(raft, raftlogdir.DefaultName, names[0])
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			write(t, filepath.Join(p, "x"), "x")
		}, msg: "is not a file"},
		{name: "an aside in the way", setup: func(t *testing.T, raft, _ string) {
			write(t, filepath.Join(raft, walAside, "x"), "x")
		}, msg: "is in the way"},
		{name: "no parent for the folder", setup: func(t *testing.T, _, disk string) {
			if err := os.Remove(filepath.Dir(disk)); err != nil {
				t.Fatal(err)
			}
		}, msg: "no such file"},
		{name: "as root", root: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			raft := filepath.Join(root, "var", "lib", "sandboxd", "db", "raft")
			disk := filepath.Join(root, podWAL)
			if tc.name != "no restored log" && tc.name != "the restored log is a file" {
				for n, body := range walFixture {
					write(t, filepath.Join(raft, raftlogdir.DefaultName, n), body)
				}
			}
			if err := os.MkdirAll(filepath.Dir(disk), 0o755); err != nil {
				t.Fatal(err)
			}
			if tc.setup != nil {
				tc.setup(t, raft, disk)
			}
			o := BootstrapOptions{}
			if tc.root {
				// Each file's owner is this user's already: chown to it is
				// allowed without privilege.
				o.euid = func() int { return 0 }
			}
			o.defaults()
			err := o.moveWAL(root, raft, walMove{dir: podWAL, files: names})
			if tc.msg == "" {
				if err != nil {
					t.Fatal(err)
				}
				if rec, _ := raftlogdir.Recorded(raft); rec != podWAL {
					t.Errorf("the record names %q", rec)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.msg) {
				t.Fatalf("err = %v, want %q", err, tc.msg)
			}
			if rec, _ := raftlogdir.Recorded(raft); rec != "" {
				t.Errorf("a failed move recorded %s", rec)
			}
		})
	}
}

// moveWAL itself removes only the bootstrap's own names, whatever else the
// folder holds: the check before the marker is not its only guard.
func TestMoveWALRemovesOnlyItsOwnFiles(t *testing.T) {
	root := t.TempDir()
	raft := filepath.Join(root, "var", "lib", "sandboxd", "db", "raft")
	names := walNames()
	for n, body := range walFixture {
		write(t, filepath.Join(raft, raftlogdir.DefaultName, n), body)
	}
	disk := filepath.Join(root, podWAL)
	write(t, filepath.Join(disk, names[0]), "half")
	write(t, filepath.Join(disk, walTmp(names[1])), "half")
	write(t, filepath.Join(disk, "notes.txt"), "the operator's")
	o := BootstrapOptions{}
	o.defaults()
	if err := o.moveWAL(root, raft, walMove{dir: podWAL, files: names}); err != nil {
		t.Fatal(err)
	}
	if read(t, filepath.Join(disk, "notes.txt")) != "the operator's" {
		t.Error("the move changed a file it did not write")
	}
	for n, body := range walFixture {
		if read(t, filepath.Join(disk, n)) != body {
			t.Errorf("%s is not the restored one", n)
		}
	}
	if exists(filepath.Join(disk, walTmp(names[1]))) {
		t.Error("the old copy's temp file is still there")
	}
}

// Each refusal comes before the marker: the disk is as it was, and the code
// names the fix (the setting or the mount, the backup, or the folder).
func TestBootstrapWALRefusals(t *testing.T) {
	good := newCellBackup(t, cellOpts{dbPath: podDB, wal: true})
	nested := newCellBackup(t, cellOpts{dbPath: podDB, walNested: true})
	seg := walNames()[0]
	// An unfinished run of this archive, which copied seg.
	marker := func(lines string) func(t *testing.T, dst string) {
		return func(t *testing.T, dst string) {
			db, _, disk := podPlaces(dst)
			write(t, filepath.Join(db, BootstrapMarker), "2026-12-25T09:00:00Z\n"+markSHAKey+good.sum+"\n"+lines)
			write(t, filepath.Join(disk, seg), "half")
		}
	}
	// That run's folder, with one more entry in it.
	ours := func(stray string) func(t *testing.T, dst string) {
		return func(t *testing.T, dst string) {
			marker(markWALKey+podWAL+"\n")(t, dst)
			_, _, disk := podPlaces(dst)
			write(t, filepath.Join(disk, stray), "theirs")
		}
	}
	const otherSeg = "00000000000000000003-0000000000000201.wal"
	for _, tc := range []struct {
		name    string
		b       *cellBackup
		env     string // SB_RAFT_WAL_DIR; "" is podWAL
		noMount bool
		setup   func(t *testing.T, dst string)
		want    string
		msg     string
	}{
		{name: "not an absolute path", env: "aerolvm-raft-log/raft-wal", want: RefusedWALDirUnusable, msg: "is not an absolute path"},
		{name: "in /var/lib/sandboxd", env: "/var/lib/sandboxd/raft-log", want: RefusedWALDirUnusable, msg: "is in /var/lib/sandboxd or holds it"},
		{name: "holding /var/lib/sandboxd", env: "/var/lib", want: RefusedWALDirUnusable, msg: "is in /var/lib/sandboxd or holds it"},
		{name: "the root", env: "/", want: RefusedWALDirUnusable, msg: "is in /var/lib/sandboxd or holds it"},
		{name: "the log volume not mounted", noMount: true, want: RefusedWALDirUnusable, msg: "its parent folder /var/lib/aerolvm-raft-log is not there"},
		{name: "a link", want: RefusedWALDirUnusable, msg: "is a symbolic link", setup: func(t *testing.T, dst string) {
			_, _, disk := podPlaces(dst)
			write(t, filepath.Join(dst, "elsewhere"), "x")
			symlink(t, filepath.Join(dst, "elsewhere"), disk)
		}},
		{name: "a file", want: RefusedWALDirUnusable, msg: "is not a folder", setup: func(t *testing.T, dst string) {
			_, _, disk := podPlaces(dst)
			write(t, disk, "x")
		}},
		{name: "another node's log", want: RefusedWALDirNotEmpty, msg: "holds wal-meta.db, which this restore did not write", setup: func(t *testing.T, dst string) {
			_, _, disk := podPlaces(dst)
			write(t, filepath.Join(disk, "wal-meta.db"), "theirs")
		}},
		{name: "another file", want: RefusedWALDirNotEmpty, msg: "holds README", setup: func(t *testing.T, dst string) {
			_, _, disk := podPlaces(dst)
			write(t, filepath.Join(disk, "README"), "keep")
		}},
		{name: "a marker that names no folder", want: RefusedWALDirNotEmpty, msg: "holds " + seg, setup: marker("")},
		{name: "a marker that names another folder", want: RefusedWALDirNotEmpty, msg: "holds " + seg, setup: marker(markWALKey + "/var/lib/other-log\n")},
		// The folder is that run's, and these names look like its own, but
		// the archive has no such file: they are some other log's.
		{name: "its folder, with a segment the backup does not have", want: RefusedWALDirNotEmpty, msg: "holds " + otherSeg + ", which this restore did not write", setup: ours(otherSeg)},
		{name: "its folder, with the temp file of a file the backup does not have", want: RefusedWALDirNotEmpty, msg: "holds " + walTmp("x.wal") + ", which this restore did not write", setup: ours(walTmp("x.wal"))},
		{name: "one of its names, not a file", want: RefusedWALDirNotEmpty, msg: "holds wal-meta.db, which is not a file", setup: func(t *testing.T, dst string) {
			marker(markWALKey+podWAL+"\n")(t, dst)
			_, _, disk := podPlaces(dst)
			write(t, filepath.Join(disk, "wal-meta.db", "x"), "x")
		}},
		{name: "a log that is not a folder of files", b: &nested, want: RefusedBadArchive, msg: "which is not a file of the log"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := good
			if tc.b != nil {
				b = *tc.b
			}
			dst := t.TempDir()
			o := walRun(t, b, dst)
			if tc.env != "" {
				o.getenv = func(k string) string {
					return map[string]string{"SB_DB_PATH": podDB, "SB_RAFT_WAL_DIR": tc.env}[k]
				}
			}
			if tc.noMount {
				if err := os.Remove(filepath.Join(dst, filepath.Dir(podWAL))); err != nil {
					t.Fatal(err)
				}
			}
			if tc.setup != nil {
				tc.setup(t, dst)
			}
			db, _, _ := podPlaces(dst)
			marked := exists(filepath.Join(db, BootstrapMarker))
			before := tree(t, dst)
			_, out, err := bootstrap(t, o)
			var refused *RefusalError
			if !errors.As(err, &refused) || refused.Code != tc.want || !strings.Contains(refused.Msg, tc.msg) {
				t.Fatalf("err = %v, want %s saying %q\n%s", err, tc.want, tc.msg, out)
			}
			if after := tree(t, dst); strings.Join(after, "\n") != strings.Join(before, "\n") {
				t.Errorf("the refusal changed the disk:\n%s\nwas:\n%s", strings.Join(after, "\n"), strings.Join(before, "\n"))
			}
			if !marked && exists(filepath.Join(db, BootstrapMarker)) {
				t.Error("a refusal wrote the marker")
			}
		})
	}
}

// The log stays in the Raft folder when nothing asks for it elsewhere: no
// SB_RAFT_WAL_DIR, a run onto another root, SB_RAFT_WAL_DIR naming the
// default place, or a backup with no log.
func TestBootstrapLeavesTheLogInPlace(t *testing.T) {
	withLog := newCellBackup(t, cellOpts{dbPath: podDB, wal: true})
	noLog := newCellBackup(t, cellOpts{dbPath: podDB})
	for _, tc := range []struct {
		name     string
		b        cellBackup
		env      map[string]string
		otherRun bool // the target root is not this node
		inRaft   bool // the log is in <raft>/raft-wal after
	}{
		{name: "no SB_RAFT_WAL_DIR", b: withLog, env: map[string]string{"SB_DB_PATH": podDB}, inRaft: true},
		{name: "another root", b: withLog, env: map[string]string{"SB_DB_PATH": podDB, "SB_RAFT_WAL_DIR": podWAL}, otherRun: true, inRaft: true},
		{name: "the default place", b: withLog, env: map[string]string{"SB_DB_PATH": podDB, "SB_RAFT_WAL_DIR": "/var/lib/sandboxd/db/raft/raft-wal/"}, inRaft: true},
		{name: "a backup with no log", b: noLog, env: map[string]string{"SB_DB_PATH": podDB, "SB_RAFT_WAL_DIR": podWAL}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := t.TempDir()
			o := walRun(t, tc.b, dst)
			o.getenv = func(k string) string { return tc.env[k] }
			if tc.otherRun {
				o.liveRoot = t.TempDir()
			}
			db, raft, disk := podPlaces(dst)
			var mark string
			o.stop = func(step string) error {
				if step == "marked" {
					mark = read(t, filepath.Join(db, BootstrapMarker))
				}
				return nil
			}
			res, out, err := bootstrap(t, o)
			if err != nil {
				t.Fatalf("bootstrap: %v\n%s", err, out)
			}
			if res.RaftWALDir != "" || exists(disk) || strings.Contains(mark, markWALKey) || strings.Contains(out, "moved the Raft log") {
				t.Errorf("the log moved: RaftWALDir=%q, marker:\n%s\noutput:\n%s", res.RaftWALDir, mark, out)
			}
			if got := raftlogdir.HoldsLog(filepath.Join(raft, raftlogdir.DefaultName)); got != tc.inRaft {
				t.Errorf("a log in the Raft folder: %v, want %v", got, tc.inRaft)
			}
			if strings.Contains(out, "WARNING") {
				t.Errorf("output:\n%s", out)
			}
		})
	}
}

// As root, the log's copies, its new folder and the record get the owner of
// what they replace: in privilege mode split sandboxd's user reads them.
func TestBootstrapMoveKeepsTheOwners(t *testing.T) {
	b := newCellBackup(t, cellOpts{dbPath: podDB, wal: true})
	dst := t.TempDir()
	o := walRun(t, b, dst)
	o.euid = func() int { return 0 }
	var got []string
	o.chown = func(p string, uid, gid int) error {
		if uid != os.Getuid() || gid != os.Getgid() {
			t.Errorf("%s given %d:%d, want the restored files' %d:%d", p, uid, gid, os.Getuid(), os.Getgid())
		}
		got = append(got, strings.TrimPrefix(p, dst))
		return nil
	}
	if _, out, err := bootstrap(t, o); err != nil {
		t.Fatalf("bootstrap: %v\n%s", err, out)
	}
	want := []string{podWAL}
	for _, n := range walNames() {
		want = append(want, podWAL+"/"+walTmp(n))
	}
	want = append(want, "/var/lib/sandboxd/db/raft/.raft-wal.bootstrap-tmp")
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("owners set on:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// A failed owner change stops the run with the marker in place.
	dst = t.TempDir()
	o = walRun(t, b, dst)
	o.euid = func() int { return 0 }
	o.chown = func(string, int, int) error { return errors.New("not permitted") }
	if _, _, err := bootstrap(t, o); err == nil || !strings.Contains(err.Error(), "not permitted") {
		t.Fatalf("err = %v, want the owner change's", err)
	}
	db, _, _ := podPlaces(dst)
	if BootstrapInProgress(db) == nil {
		t.Error("the marker is gone after a failed move")
	}
}

// walFiles takes only a flat folder of files with plain names; entryName
// already refuses a ".." part, and walFiles checks the name again before it
// becomes a path on the log's disk.
func TestWALFiles(t *testing.T) {
	dir := archiveRaft + "/" + raftlogdir.DefaultName
	for _, tc := range []struct {
		name    string
		entries []string
		dirs    []string // entries that are not files
		want    string   // the files, or the error's text
	}{
		{name: "a log", entries: []string{dir, dir + "/wal-meta.db", dir + "/1.wal", archiveRaft + "/raft-stable.bolt"}, dirs: []string{dir}, want: "1.wal,wal-meta.db"},
		{name: "no log", entries: []string{archiveRaft + "/raft-stable.bolt"}, want: ""},
		{name: "a folder in it", entries: []string{dir + "/old"}, dirs: []string{dir + "/old"}, want: "which is not a file of the log"},
		{name: "a file below a folder", entries: []string{dir + "/old/1.wal"}, want: "which is not a file of the log"},
		{name: "two dots in a name", entries: []string{dir + "/a..wal"}, want: "which is not a log file's name"},
	} {
		x := &archiveIndex{names: map[string]bool{}, notFile: map[string]bool{}}
		for _, e := range tc.entries {
			x.names[e] = true
		}
		for _, d := range tc.dirs {
			x.notFile[d] = true
		}
		files, err := x.walFiles()
		got := strings.Join(files, ",")
		if err != nil {
			got = err.Error()
		}
		if !strings.Contains(got, tc.want) || (err == nil && got != tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestReadMarker(t *testing.T) {
	dir := t.TempDir()
	sha := strings.Repeat("ab", 32)
	for _, tc := range []struct {
		name, body string
		want       unfinished
		err        bool
	}{
		{name: "none", err: true},
		{name: "a folder", err: true},
		{name: "too large", body: strings.Repeat("x", 4097), err: true},
		{name: "no lines", body: "2026-12-25T10:00:00Z\n"},
		{name: "the archive", body: "2026-12-25T10:00:00Z\n" + markSHAKey + sha + "\n", want: unfinished{sha: sha}},
		{name: "both", body: "2026-12-25T10:00:00Z\n" + markSHAKey + sha + "\n" + markWALKey + podWAL + "\n", want: unfinished{sha: sha, walDir: podWAL}},
	} {
		p := filepath.Join(dir, tc.name)
		switch {
		case tc.name == "a folder":
			if err := os.Mkdir(p, 0o700); err != nil {
				t.Fatal(err)
			}
		case tc.body != "":
			write(t, p, tc.body)
		}
		got, err := readMarker(p)
		if (err != nil) != tc.err || got != tc.want {
			t.Errorf("%s: %+v (%v), want %+v, an error: %v", tc.name, got, err, tc.want, tc.err)
		}
	}
}

// The runbook lists every refusal code with its fix: the operator shows the
// code, and the runbook is where its reader goes.
func TestRunbookListsEveryRefusal(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "setup", "runbooks", "backup-restore.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range refusalCodes {
		if !strings.Contains(string(raw), "| `"+code+"` |") {
			t.Errorf("setup/runbooks/backup-restore.md has no row for %s", code)
		}
	}
}
