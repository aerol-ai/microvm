package nodeops

import (
	"archive/tar"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/aerol-ai/microvm/internal/raftlogdir"
)

// dbArchive is a backup whose env files name dbPath as SB_DB_PATH (none
// when empty), with a database that says "restored".
func dbArchive(t *testing.T, dbPath string) string {
	t.Helper()
	env := ""
	if dbPath != "" {
		env = "SB_DB_PATH=" + dbPath + "\n"
	}
	return envArchive(t, env)
}

// envArchive is dbArchive with env added to the env file.
func envArchive(t *testing.T, env string) string {
	t.Helper()
	archive := filepath.Join(t.TempDir(), "b.tgz")
	writeTar(t, archive,
		tarEntry{name: "./"}, tarEntry{name: "./MANIFEST.txt", body: "created_utc=x\n"},
		tarEntry{name: "./etc/sandboxd/", mode: 0o755},
		tarEntry{name: "./etc/sandboxd/sandboxd.env", body: "SB_NODE_ID=server-0\n" + env, mode: 0o600},
		tarEntry{name: "./var/"}, tarEntry{name: "./var/lib/"}, tarEntry{name: "./var/lib/sandboxd/"},
		tarEntry{name: "./var/lib/sandboxd/state.db", body: "restored", mode: 0o600},
		tarEntry{name: "./var/lib/sandboxd/raft/", mode: 0o700},
		tarEntry{name: "./var/lib/sandboxd/raft/raft-stable.bolt", body: "stable", mode: 0o600},
	)
	return archive
}

// The restore puts the database where the restored env files tell
// sandboxd to open it. A Kubernetes server pod opens
// /var/lib/sandboxd/db/state.db; before, the restore left the database at
// the archive's fixed name and sandboxd opened the old one, or an empty
// one on a new disk.
func TestRestorePutsTheDatabaseAtSBDBPath(t *testing.T) {
	const fixed = "var/lib/sandboxd/state.db"
	for _, tc := range []struct {
		name, dbPath string
		want         string // where the database lands, under the root
	}{
		{name: "a Kubernetes server pod", dbPath: "/var/lib/sandboxd/db/state.db", want: "var/lib/sandboxd/db/state.db"},
		{name: "deeper in the data folder", dbPath: "/var/lib/sandboxd/a/b/node.db", want: "var/lib/sandboxd/a/b/node.db"},
		{name: "the default, written out", dbPath: "/var/lib/sandboxd/state.db", want: fixed},
		{name: "no SB_DB_PATH", want: fixed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := t.TempDir()
			res, out, err := restore(t, RestoreOptions{Input: dbArchive(t, tc.dbPath), TargetRoot: dst})
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if got := read(t, filepath.Join(dst, filepath.FromSlash(tc.want))); got != "restored" {
				t.Fatalf("database at %s = %q\n%s", tc.want, got, out)
			}
			if tc.want != fixed && exists(filepath.Join(dst, filepath.FromSlash(fixed))) {
				t.Errorf("a database was also left at the fixed name")
			}
			if len(res.MovedAside) != 0 {
				t.Errorf("moved aside on an empty target: %v", res.MovedAside)
			}
		})
	}
}

// files lists every name under root with its content ("/" for a folder).
func files(t *testing.T, root string) map[string]string {
	t.Helper()
	got := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == root {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if d.IsDir() {
			got[rel] = "/"
		} else {
			got[rel] = read(t, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// The Raft log lands where the restored node reads it, as sandboxd
// resolves it: SB_RAFT_DATA_DIR, else SB_DB_PATH's folder + /raft. A
// Kubernetes server pod sets SB_DB_PATH=/var/lib/sandboxd/db/state.db and
// no SB_RAFT_DATA_DIR, so it reads /var/lib/sandboxd/db/raft; the archive
// keeps the log at var/lib/sandboxd/raft, where the restore used to put it,
// and the restored database started beside the old Raft log, or an empty
// one. The restore request for the next start goes with the log.
func TestRestorePutsTheRaftLogWhereTheNodeReadsIt(t *testing.T) {
	const fixed = "var/lib/sandboxd/raft"
	for _, tc := range []struct {
		name, env, want string
	}{
		{name: "a Kubernetes server pod", env: "SB_DB_PATH=/var/lib/sandboxd/db/state.db\n", want: "var/lib/sandboxd/db/raft"},
		{name: "SB_RAFT_DATA_DIR", env: "SB_RAFT_DATA_DIR=/var/lib/sandboxd/log\n", want: "var/lib/sandboxd/log"},
		{name: "SB_RAFT_DATA_DIR over SB_DB_PATH", env: "SB_DB_PATH=/var/lib/sandboxd/db/state.db\nSB_RAFT_DATA_DIR=/var/lib/sandboxd/log\n", want: "var/lib/sandboxd/log"},
		{name: "the default", want: fixed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := t.TempDir()
			if tc.want != fixed {
				// In place: the log the node reads is replaced, and a log
				// at the fixed name, which it does not read, is left alone.
				write(t, filepath.Join(dst, filepath.FromSlash(tc.want), "raft-stable.bolt"), "live")
				write(t, filepath.Join(dst, filepath.FromSlash(fixed), "raft-stable.bolt"), "not read")
			}
			_, out, err := restore(t, RestoreOptions{Input: envArchive(t, tc.env), TargetRoot: dst})
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			node, err := ReadNode(filepath.Join(dst, "etc", "sandboxd"))
			if err != nil {
				t.Fatal(err)
			}
			raft := filepath.Join(dst, filepath.FromSlash(tc.want))
			if node.RaftDir != "/"+tc.want {
				t.Fatalf("the restored node reads its Raft log from %s, want /%s", node.RaftDir, tc.want)
			}
			if got := read(t, filepath.Join(raft, "raft-stable.bolt")); got != "stable" {
				t.Errorf("the Raft log at %s = %q, want the restored one\n%s", tc.want, got, out)
			}
			if !exists(filepath.Join(raft, raftlogdir.RestoreRequestName)) {
				t.Errorf("no restore request beside the restored log")
			}
			if tc.want != fixed {
				if got := read(t, filepath.Join(dst, filepath.FromSlash(fixed), "raft-stable.bolt")); got != "not read" {
					t.Errorf("the fixed place changed: %q", got)
				}
				if !strings.Contains(out, "moved aside: "+raft+" -> "+raft+".pre-restore-") {
					t.Errorf("the replaced log was not moved aside:\n%s", out)
				}
			}
		})
	}
}

// Any other place for the database or the Raft log refuses the restore
// before anything on the node changes, naming the path and the rule it
// breaks. Writing either anywhere else would leave sandboxd opening another
// database or Raft log than the ones restored; and the paths come from the
// archive, which must not choose where root writes.
func TestRestoreRefusesAnUnsafePlace(t *testing.T) {
	q := strconv.Quote
	db := func(p, rule string) string { return "SB_DB_PATH " + q(p) + " " + rule }
	raft := func(p, rule string) string { return "Raft folder " + q(p) + " " + rule }
	for _, tc := range []struct {
		name, env, want string
	}{
		{name: "database: a relative path", env: "SB_DB_PATH=var/lib/sandboxd/db/state.db\n", want: db("var/lib/sandboxd/db/state.db", "is not an absolute path")},
		{name: "database: a path that climbs out", env: "SB_DB_PATH=/var/lib/sandboxd/../../../etc/cron.d/x\n", want: db("/var/lib/sandboxd/../../../etc/cron.d/x", `is not a clean path (clean, it is "/etc/cron.d/x")`)},
		{name: "database: a doubled slash", env: "SB_DB_PATH=/var/lib/sandboxd//db/state.db\n", want: db("/var/lib/sandboxd//db/state.db", "is not a clean path")},
		{name: "database: outside the data folder", env: "SB_DB_PATH=/data/sandboxd/state.db\n", want: db("/data/sandboxd/state.db", "is not in /var/lib/sandboxd")},
		{name: "database: beside the data folder", env: "SB_DB_PATH=/var/lib/sandboxd-other/state.db\n", want: db("/var/lib/sandboxd-other/state.db", "is not in /var/lib/sandboxd")},
		{name: "database: the data folder itself", env: "SB_DB_PATH=/var/lib/sandboxd\n", want: db("/var/lib/sandboxd", "is the data folder itself")},
		{name: "database: the server key's name", env: "SB_DB_PATH=/var/lib/sandboxd/" + keyName + "\n", want: db("/var/lib/sandboxd/"+keyName, "is a server key file's name")},
		{name: "database: the key ring's name", env: "SB_DB_PATH=/var/lib/sandboxd/" + ringName + "\n", want: db("/var/lib/sandboxd/"+ringName, "is a server key file's name")},
		{name: "database: the wrapped key's name", env: "SB_DB_PATH=/var/lib/sandboxd/" + wrappedName + "\n", want: db("/var/lib/sandboxd/"+wrappedName, "is a server key file's name")},
		{name: "Raft: a relative path", env: "SB_RAFT_DATA_DIR=var/lib/sandboxd/raft\n", want: raft("var/lib/sandboxd/raft", "is not an absolute path")},
		{name: "Raft: a path that is not clean", env: "SB_RAFT_DATA_DIR=/var/lib/sandboxd/raft/\n", want: raft("/var/lib/sandboxd/raft/", "is not a clean path")},
		{name: "Raft: outside the data folder", env: "SB_RAFT_DATA_DIR=/data/raft\n", want: raft("/data/raft", "is not in /var/lib/sandboxd")},
		{name: "Raft: the data folder itself", env: "SB_RAFT_DATA_DIR=/var/lib/sandboxd\n", want: raft("/var/lib/sandboxd", "is the data folder itself")},
		{name: "Raft: a server key's name", env: "SB_RAFT_DATA_DIR=/var/lib/sandboxd/" + wrappedName + "\n", want: raft("/var/lib/sandboxd/"+wrappedName, "is a server key file's name")},
		{name: "the database in the Raft folder", env: "SB_DB_PATH=/var/lib/sandboxd/raft/state.db\nSB_RAFT_DATA_DIR=/var/lib/sandboxd/raft\n", want: "overlap"},
		{name: "the Raft folder in the database's place", env: "SB_DB_PATH=/var/lib/sandboxd/x\nSB_RAFT_DATA_DIR=/var/lib/sandboxd/x/raft\n", want: "overlap"},
		{name: "one place for both", env: "SB_DB_PATH=/var/lib/sandboxd/both\nSB_RAFT_DATA_DIR=/var/lib/sandboxd/both\n", want: "overlap"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := t.TempDir()
			lib := filepath.Join(dst, "var", "lib", "sandboxd")
			write(t, filepath.Join(lib, "state.db"), "live")
			write(t, filepath.Join(lib, "state.db-wal"), "live-wal")
			write(t, filepath.Join(lib, "raft", "raft-stable.bolt"), "live")
			before := files(t, dst)
			_, out, err := restore(t, RestoreOptions{Input: envArchive(t, tc.env), TargetRoot: dst})
			if err == nil {
				t.Fatalf("restored:\n%s", out)
			}
			if !strings.Contains(err.Error(), "the backup's ") || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
			after := files(t, dst)
			if len(after) != len(before) {
				t.Errorf("the node changed: %v, was %v", after, before)
			}
			for p, v := range before {
				if after[p] != v {
					t.Errorf("%s = %q, was %q", p, after[p], v)
				}
			}
		})
	}
}

// On a Kubernetes pod the pod's own SB_DB_PATH and SB_RAFT_DATA_DIR win
// over the restored env files (the start script applies them last). A
// backup of another layout restored into the pod would land where its
// sandboxd never looks, and it would start on its old files with the
// restore reported done. So a restore into this node compares the places
// with this environment's, and refuses a difference before any write.
func TestRestoreRefusesAnotherLayout(t *testing.T) {
	const pod = "/var/lib/sandboxd/db/state.db"
	for _, tc := range []struct {
		name      string
		archive   string            // the archive's env lines
		env       map[string]string // this process's environment
		elsewhere bool              // a restore onto another root
		want      string            // a refusal naming this, or "" to restore
		lands     string            // with want "", where the database lands
	}{
		{name: "a machine's backup into a server pod", env: map[string]string{"SB_DB_PATH": pod},
			want: "opens its database at " + pod + " (from SB_DB_PATH or SB_RAFT_DATA_DIR in this environment, which win over the env files), but the backup's database goes to /var/lib/sandboxd/state.db"},
		{name: "a pod-mode backup into a server pod", archive: "SB_DB_PATH=/var/lib/sandboxd/state/state.db\n", env: map[string]string{"SB_DB_PATH": pod},
			want: "but the backup's database goes to /var/lib/sandboxd/state/state.db"},
		{name: "a server pod's backup onto a machine with SB_DB_PATH set", archive: "SB_DB_PATH=" + pod + "\n", env: map[string]string{"SB_DB_PATH": "/var/lib/sandboxd/state.db"},
			want: "opens its database at /var/lib/sandboxd/state.db"},
		{name: "the same database, another Raft folder", archive: "SB_DB_PATH=" + pod + "\n", env: map[string]string{"SB_RAFT_DATA_DIR": "/var/lib/sandboxd/raft"},
			want: "opens its Raft log at /var/lib/sandboxd/raft (from SB_DB_PATH or SB_RAFT_DATA_DIR in this environment, which win over the env files), but the backup's Raft log goes to /var/lib/sandboxd/db/raft"},
		{name: "the same database, the Raft folder its env file names", archive: "SB_DB_PATH=" + pod + "\nSB_RAFT_DATA_DIR=/var/lib/sandboxd/log\n", env: map[string]string{"SB_DB_PATH": pod},
			lands: "var/lib/sandboxd/db/state.db"},
		{name: "a server pod's backup into a server pod", archive: "SB_DB_PATH=" + pod + "\n", env: map[string]string{"SB_DB_PATH": pod},
			lands: "var/lib/sandboxd/db/state.db"},
		{name: "the same place, written another way", archive: "SB_DB_PATH=" + pod + "\n", env: map[string]string{"SB_DB_PATH": "/var/lib/sandboxd/./db/state.db"},
			lands: "var/lib/sandboxd/db/state.db"},
		{name: "a machine: nothing in its environment", lands: "var/lib/sandboxd/state.db"},
		{name: "onto another disk: this environment is not its", env: map[string]string{"SB_DB_PATH": pod}, elsewhere: true,
			lands: "var/lib/sandboxd/state.db"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := t.TempDir()
			lib := filepath.Join(dst, "var", "lib", "sandboxd")
			write(t, filepath.Join(lib, "db", "state.db"), "live")
			write(t, filepath.Join(lib, "db", "raft", "raft-stable.bolt"), "live")
			before := files(t, dst)
			live := dst
			if tc.elsewhere {
				live = t.TempDir()
			}
			_, out, err := restore(t, RestoreOptions{Input: envArchive(t, tc.archive), TargetRoot: dst, liveRoot: live,
				getenv: func(k string) string { return tc.env[k] }})
			if tc.want == "" {
				if err != nil {
					t.Fatalf("restore: %v\n%s", err, out)
				}
				if got := read(t, filepath.Join(dst, filepath.FromSlash(tc.lands))); got != "restored" {
					t.Errorf("%s = %q, want the restored database", tc.lands, got)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "restore a backup of a node with the same layout") {
				t.Fatalf("err = %v, want %q\n%s", err, tc.want, out)
			}
			after := files(t, dst)
			if len(after) != len(before) {
				t.Errorf("the node changed: %v, was %v", after, before)
			}
			for p, v := range before {
				if after[p] != v {
					t.Errorf("%s = %q, was %q", p, after[p], v)
				}
			}
		})
	}
}

// A refused path is refused only when the archive carries a database: a
// backup that holds none writes no database, wherever SB_DB_PATH points.
func TestRestoreWithNoDatabaseIgnoresSBDBPath(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "b.tgz")
	writeTar(t, archive,
		tarEntry{name: "./etc/sandboxd/", mode: 0o755},
		tarEntry{name: "./etc/sandboxd/sandboxd.env", body: "SB_DB_PATH=/data/state.db\n", mode: 0o600},
	)
	if _, out, err := restore(t, RestoreOptions{Input: archive, TargetRoot: t.TempDir()}); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// A hard link in the archive to the database's fixed name links to where
// the database landed, from where the Raft tree landed: the fixed names
// hold nothing.
func TestRestoreHardLinkToTheMovedDatabase(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "b.tgz")
	writeTar(t, archive,
		tarEntry{name: "./etc/sandboxd/", mode: 0o755},
		tarEntry{name: "./etc/sandboxd/sandboxd.env", body: "SB_DB_PATH=/var/lib/sandboxd/db/state.db\n", mode: 0o600},
		tarEntry{name: "./var/lib/sandboxd/state.db", body: "restored", mode: 0o600},
		tarEntry{name: "./var/lib/sandboxd/raft/", mode: 0o700},
		tarEntry{name: "./var/lib/sandboxd/raft/copy", typ: tar.TypeLink, link: "./var/lib/sandboxd/state.db"},
	)
	dst := t.TempDir()
	if _, out, err := restore(t, RestoreOptions{Input: archive, TargetRoot: dst}); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := read(t, filepath.Join(dst, "var", "lib", "sandboxd", "db", "raft", "copy")); got != "restored" {
		t.Fatalf("db/raft/copy = %q", got)
	}
}

// In place, the database being replaced is the one sandboxd opens, with
// its WAL: they are moved aside at SB_DB_PATH, so SQLite does not replay
// the old WAL onto the restored database.
func TestRestoreMovesTheOpenDatabaseAside(t *testing.T) {
	dst := t.TempDir()
	db := filepath.Join(dst, "var", "lib", "sandboxd", "db", "state.db")
	for _, f := range []string{"", "-wal", "-shm"} {
		write(t, db+f, "live"+f)
	}
	res, out, err := restore(t, RestoreOptions{Input: dbArchive(t, "/var/lib/sandboxd/db/state.db"), TargetRoot: dst})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := read(t, db); got != "restored" {
		t.Fatalf("database = %q", got)
	}
	for _, f := range []string{"-wal", "-shm"} {
		if exists(db + f) {
			t.Errorf("state.db%s is still beside the restored database", f)
		}
	}
	var aside []string
	for _, p := range res.MovedAside {
		if strings.HasPrefix(p, db) {
			aside = append(aside, strings.TrimPrefix(p, db))
		}
	}
	if len(aside) != 3 {
		t.Errorf("moved aside at SB_DB_PATH: %v (all: %v)", aside, res.MovedAside)
	}
}

// The database's and the Raft log's folders are reached as every data file
// is, with no link followed, and so is what is moved aside there: a link
// where SB_DB_PATH's folder goes stops the restore before anything moves,
// and the place it points to keeps what it held. In privilege mode split
// sandboxd's user owns the data folder and can put a link there.
func TestRestoreDatabaseFolderLink(t *testing.T) {
	dst := t.TempDir()
	elsewhere := t.TempDir()
	write(t, filepath.Join(elsewhere, "state.db"), "not the node's")
	lib := filepath.Join(dst, "var", "lib", "sandboxd")
	write(t, filepath.Join(lib, "raft", "raft-stable.bolt"), "live")
	symlink(t, elsewhere, filepath.Join(lib, "db"))
	_, out, err := restore(t, RestoreOptions{Input: dbArchive(t, "/var/lib/sandboxd/db/state.db"), TargetRoot: dst})
	if err == nil || !strings.Contains(err.Error(), "move "+filepath.Join(lib, "db", "state.db")+" aside") || !strings.Contains(err.Error(), "is a link") {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if got := files(t, elsewhere); len(got) != 1 || got["state.db"] != "not the node's" {
		t.Errorf("the link's target changed: %v", got)
	}
	if got := read(t, filepath.Join(lib, "raft", "raft-stable.bolt")); got != "live" {
		t.Errorf("the Raft log changed: %q", got)
	}
}

// When a write fails, what the restore wrote is removed and what it moved
// aside is put back, each through the folder that holds it, with no link
// followed: a link put in place of a folder during the restore leaves the
// place it points to as it was, and the operator is told what was not put
// back.
func TestRestorePutBackFollowsNoLink(t *testing.T) {
	dst := t.TempDir()
	lib := filepath.Join(dst, "var", "lib", "sandboxd")
	db := filepath.Join(lib, "db")
	write(t, filepath.Join(db, "state.db"), "live")
	write(t, filepath.Join(db, "raft", "raft-stable.bolt"), "live")
	elsewhere := t.TempDir()
	write(t, filepath.Join(elsewhere, "state.db"), "not the node's")
	write(t, filepath.Join(elsewhere, "raft", "keep"), "not the node's")
	// Once the database's folder is open, its name becomes a link: the
	// Raft entries after it cannot be written, and the restore undoes.
	setRestoreHook(t, func(stage, p string) {
		if stage == "write" && p == filepath.Join(db, "state.db") {
			if err := os.Rename(db, db+".real"); err != nil {
				t.Error(err)
			}
			symlink(t, elsewhere, db)
		}
	})
	_, out, err := restore(t, RestoreOptions{Input: dbArchive(t, "/var/lib/sandboxd/db/state.db"), TargetRoot: dst})
	if err == nil || !strings.Contains(err.Error(), "is a link") {
		t.Fatalf("err = %v\n%s", err, out)
	}
	want := map[string]string{"state.db": "not the node's", "raft": "/", filepath.Join("raft", "keep"): "not the node's"}
	if got := files(t, elsewhere); len(got) != len(want) {
		t.Errorf("the link's target changed: %v", got)
	} else {
		for p, v := range want {
			if got[p] != v {
				t.Errorf("the link's target changed: %s = %q", p, got[p])
			}
		}
	}
	for _, name := range []string{"state.db", "raft"} {
		if !strings.Contains(out, "could not put "+filepath.Join(db, name)+".pre-restore-") {
			t.Errorf("no word that %s was not put back:\n%s", name, out)
		}
	}
}

// Put back with no link in the way: what the restore wrote is gone, a
// folder with all it holds, and what was moved aside is back.
func TestRestorePutBackRemovesWhatWasWritten(t *testing.T) {
	dst := t.TempDir()
	db := filepath.Join(dst, "var", "lib", "sandboxd", "db")
	write(t, filepath.Join(db, "state.db"), "live")
	write(t, filepath.Join(db, "raft", "raft-stable.bolt"), "live")
	write(t, filepath.Join(dst, "etc", "sandboxd", "tls", "node.crt"), "cert")
	archive := filepath.Join(t.TempDir(), "b.tgz")
	writeTar(t, archive,
		tarEntry{name: "./etc/sandboxd/", mode: 0o755},
		tarEntry{name: "./etc/sandboxd/sandboxd.env", body: "SB_DB_PATH=/var/lib/sandboxd/db/state.db\n", mode: 0o600},
		tarEntry{name: "./var/lib/sandboxd/state.db", body: "restored", mode: 0o600},
		tarEntry{name: "./var/lib/sandboxd/raft/", mode: 0o700},
		tarEntry{name: "./var/lib/sandboxd/raft/sub/", mode: 0o700},
		tarEntry{name: "./var/lib/sandboxd/raft/sub/a", body: "restored", mode: 0o600},
		// A file where the node has a folder cannot be written.
		tarEntry{name: "./etc/sandboxd/tls", body: "a file where the node has a folder"},
	)
	_, out, err := restore(t, RestoreOptions{Input: archive, TargetRoot: dst})
	if err == nil {
		t.Fatalf("restored:\n%s", out)
	}
	want := map[string]string{"state.db": "live", "raft": "/", filepath.Join("raft", "raft-stable.bolt"): "live"}
	got := files(t, db)
	if len(got) != len(want) {
		t.Errorf("db/ holds %v, want %v\n%s", got, want, out)
	}
	for p, v := range want {
		if got[p] != v {
			t.Errorf("%s = %q, want %q", p, got[p], v)
		}
	}
}

// Not root, the restore cannot chmod a config folder it does not own: on
// Kubernetes that is the pod volume's mount point. It goes on and says so.
// As root, or for any other error, it stops as before.
func TestRestoreConfigFolderMode(t *testing.T) {
	eperm := &fs.PathError{Op: "chmod", Path: "/etc/sandboxd", Err: syscall.EPERM}
	for _, tc := range []struct {
		name    string
		euid    int
		err     error
		wantErr bool
		note    bool
	}{
		{name: "not root, a mount point", euid: 65532, err: eperm, note: true},
		{name: "root", euid: 0, err: eperm, wantErr: true},
		{name: "not root, another error", euid: 65532, err: &fs.PathError{Op: "chmod", Path: "/etc/sandboxd", Err: syscall.EIO}, wantErr: true},
		{name: "not root, the chmod works", euid: 65532},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := t.TempDir()
			var chmodded []string
			o := RestoreOptions{Input: dbArchive(t, ""), TargetRoot: dst,
				euid:  func() int { return tc.euid },
				chown: func(string, int, int) error { return nil },
				chmod: func(p string, m fs.FileMode) error {
					chmodded = append(chmodded, p)
					if tc.err != nil {
						return tc.err
					}
					return os.Chmod(p, m)
				}}
			_, out, err := restore(t, o)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error %v\n%s", err, tc.wantErr, out)
			}
			if tc.wantErr {
				if !errors.Is(err, tc.err.(*fs.PathError).Err) {
					t.Errorf("err = %v", err)
				}
				return
			}
			if noted := strings.Contains(out, "keeps its mode"); noted != tc.note {
				t.Errorf("note = %v, want %v:\n%s", noted, tc.note, out)
			}
			if len(chmodded) != 1 || chmodded[0] != filepath.Join(dst, "etc", "sandboxd") {
				t.Errorf("chmod asked for %v", chmodded)
			}
			if got := read(t, filepath.Join(dst, "etc", "sandboxd", "sandboxd.env")); !strings.Contains(got, "SB_NODE_ID=server-0") {
				t.Errorf("sandboxd.env = %q", got)
			}
		})
	}
}
