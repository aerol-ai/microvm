package nodeops

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/raftlogdir"
)

// onlineRaftFiles is what onlineRaftCopy writes, by its name under raft/:
// the shape of a running server's copy (internal/cluster BackupRaft). Its
// test there starts a real server from such a copy.
var onlineRaftFiles = map[string]string{
	"snapshots/7-41-1767000000000/meta.json":        `{"Index":41,"Term":7}`,
	"snapshots/7-41-1767000000000/state.bin":        "fresh snapshot",
	"recovery/" + strings.Repeat("a", 64) + ".json": `{"sandbox_id":"sb-1"}`,
	"recovery/snapshots.json":                       `{"snapshots":[]}`,
	"raft-stable.bolt":                              "term 9",
}

// onlineRaftCopy stands in for the running server: it writes the copy
// into dir, which must be new.
func onlineRaftCopy(ctx context.Context, dir string) (RaftSnapshotInfo, error) {
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		return RaftSnapshotInfo{}, errors.New("the copy's folder exists already")
	}
	for name, body := range onlineRaftFiles {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return RaftSnapshotInfo{}, err
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			return RaftSnapshotInfo{}, err
		}
	}
	return RaftSnapshotInfo{Index: 41, Term: 7}, ctx.Err()
}

// An online backup of a running server stops nothing. Its raft/ is the
// server's copy, made in the backup's own temporary folder, and none of
// the live folder: not its log, not its older snapshots. The manifest says
// so, and the output names the snapshot instead of warning of a live copy.
func TestBackupOnlineTakesTheRaftCopy(t *testing.T) {
	n := newNode(t, "SB_NODE_ID=node-a\nSB_RAFT_WAL_DIR="+filepath.Join(t.TempDir(), "wal")+"\n")
	makeDB(t, filepath.Join(n.lib, "state.db"), "a", "b")
	write(t, filepath.Join(n.lib, "raft", "raft-log.bolt"), "live log")
	write(t, filepath.Join(n.lib, "raft", "raft-stable.bolt"), "live stable")
	write(t, filepath.Join(n.lib, "raft", "snapshots", "1-2-3", "state.bin"), "old snapshot")
	// A record of the log's own disk that a backup at rest would refuse
	// (TestBackupRefusesABadLogRecord): an online backup reads no log.
	write(t, filepath.Join(n.lib, "raft", raftlogdir.LocationFile), "relative/dir\n")
	h := &fakeHost{active: true}
	var out bytes.Buffer
	var gotDir string
	res := n.backup(t, BackupOptions{Host: h, Out: &out, RaftSnapshot: func(ctx context.Context, dir string) (RaftSnapshotInfo, error) {
		gotDir = dir
		return onlineRaftCopy(ctx, dir)
	}})
	if h.called("stop") || h.called("start") {
		t.Fatalf("an online backup stopped sandboxd: %v", h.calls)
	}
	if !strings.HasPrefix(gotDir, filepath.Dir(res.Output)+string(filepath.Separator)+".sandboxd-backup-") {
		t.Fatalf("the copy was asked for in %s, not the backup's own temporary folder", gotDir)
	}
	if res.Raft.Index != 41 || res.Raft.Term != 7 || res.Raft.RecoveryMissing != 0 || res.Raft.Summary != nil {
		t.Fatalf("result %+v", res.Raft)
	}
	files, _ := readArchive(t, res.Output)
	var raft []string
	for name := range files {
		if rest, ok := strings.CutPrefix(name, archiveRaft+"/"); ok {
			raft = append(raft, rest)
		}
	}
	slices.Sort(raft)
	want := slices.Sorted(func(yield func(string) bool) {
		for k := range onlineRaftFiles {
			if !yield(k) {
				return
			}
		}
	})
	if !slices.Equal(raft, want) {
		t.Fatalf("raft/ holds %v, want the copy's %v", raft, want)
	}
	for name, body := range onlineRaftFiles {
		if files[archiveRaft+"/"+name] != body {
			t.Errorf("%s = %q, want %q", name, files[archiveRaft+"/"+name], body)
		}
	}
	for _, line := range []string{
		"included=" + filepath.Join(n.lib, "raft") + "\n",
		"raft_copy=snapshot\nraft_snapshot_index=41\nraft_snapshot_term=7\nraft_recovery_missing=0\n",
	} {
		if !strings.Contains(files[manifestName], line) {
			t.Errorf("manifest lacks %q:\n%s", line, files[manifestName])
		}
	}
	if strings.Contains(files[manifestName], "raft_wal_dir=") {
		t.Errorf("an online backup named a log folder:\n%s", files[manifestName])
	}
	if s := out.String(); strings.Contains(s, "copied while sandboxd runs") || strings.Contains(s, "warning:") || !strings.Contains(s, "copied the Raft state from a snapshot at index 41, term 7") {
		t.Errorf("output:\n%s", s)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(res.Output), ".*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// A server that lost payloads its snapshot names: the backup goes on, and
// the manifest and the output say how many.
func TestBackupOnlineCountsMissingPayloads(t *testing.T) {
	n := newNode(t, "SB_NODE_ID=node-a\n")
	makeDB(t, filepath.Join(n.lib, "state.db"), "a")
	var out bytes.Buffer
	res := n.backup(t, BackupOptions{Host: &fakeHost{active: true}, Out: &out, RaftSnapshot: func(ctx context.Context, dir string) (RaftSnapshotInfo, error) {
		info, err := onlineRaftCopy(ctx, dir)
		info.RecoveryMissing = 3
		return info, err
	}})
	files, _ := readArchive(t, res.Output)
	if !strings.Contains(files[manifestName], "raft_snapshot_term=7\nraft_recovery_missing=3\n") {
		t.Errorf("manifest:\n%s", files[manifestName])
	}
	if !strings.Contains(out.String(), "warning: the snapshot names 3 recovery payloads this server does not have") {
		t.Errorf("output:\n%s", out.String())
	}
}

func TestBackupOnlineRefusals(t *testing.T) {
	n := newNode(t, "")
	write(t, filepath.Join(n.lib, "raft", "raft-stable.bolt"), "x")
	out := filepath.Join(n.dir, "out", "b.tgz")
	o := BackupOptions{ConfigDir: n.etc, Output: out, Host: &fakeHost{active: true}, Stop: true, RaftSnapshot: onlineRaftCopy}
	if _, err := Backup(context.Background(), o); !errors.Is(err, ErrUsage) {
		t.Fatalf("--stop with an online backup: %v", err)
	}
	refused := errors.New("raft backup: a backup is already running on this server")
	o.Stop, o.RaftSnapshot = false, func(context.Context, string) (RaftSnapshotInfo, error) { return RaftSnapshotInfo{}, refused }
	if _, err := Backup(context.Background(), o); !errors.Is(err, refused) {
		t.Fatalf("the server's refusal: %v", err)
	}
	if exists(out) {
		t.Fatal("a refused backup wrote an archive")
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(out), ".*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// A new cell starts from an online backup as from one taken at rest. In a
// server pod with its log on its own volume, the archive brings no log to
// move: the snapshot lands in the Raft folder, the log's volume stays
// empty for sandboxd to start a log in, and server 0 is the only voter.
func TestBootstrapFromAnOnlineBackup(t *testing.T) {
	b := newCellBackup(t, cellOpts{dbPath: podDB, online: true})
	dst := t.TempDir()
	o := walRun(t, b, dst)
	_, raft, disk := podPlaces(dst)
	res, out, err := bootstrap(t, o)
	if err != nil {
		t.Fatalf("bootstrap: %v\n%s", err, out)
	}
	for name, body := range onlineRaftFiles {
		if got := read(t, filepath.Join(raft, filepath.FromSlash(name))); got != body {
			t.Errorf("%s = %q, want %q", name, got, body)
		}
	}
	if raftlogdir.HoldsLog(disk) || exists(filepath.Join(raft, raftlogdir.DefaultName)) || exists(filepath.Join(raft, "raft-log.bolt")) {
		t.Errorf("a log appeared from a backup that holds none: %v", tree(t, dst))
	}
	if !exists(filepath.Join(raft, peersFile)) || res.RaftAddress == "" {
		t.Errorf("no peers.json: %+v\n%s", res, out)
	}
	if strings.Contains(out, "WARNING") {
		t.Errorf("output:\n%s", out)
	}
}

// A backup with no log moves none, but sandboxd starts its new log in
// SB_RAFT_WAL_DIR, so the folder is checked as for a move: an old log
// there would be read under the restored snapshot. Each refusal leaves the
// disk as it was.
func TestBootstrapFromAnOnlineBackupChecksTheLogFolder(t *testing.T) {
	b := newCellBackup(t, cellOpts{dbPath: podDB, online: true})
	for _, tc := range []struct {
		name, env string // env: SB_RAFT_WAL_DIR; "" is podWAL
		noMount   bool
		setup     func(t *testing.T, dst string)
		want, msg string
	}{
		{name: "another node's log", want: RefusedWALDirNotEmpty, msg: "holds wal-meta.db, which this restore did not write", setup: func(t *testing.T, dst string) {
			_, _, disk := podPlaces(dst)
			write(t, filepath.Join(disk, "wal-meta.db"), "theirs")
		}},
		{name: "not an absolute path", env: "aerolvm-raft-log/raft-wal", want: RefusedWALDirUnusable, msg: "is not an absolute path"},
		{name: "in /var/lib/sandboxd", env: "/var/lib/sandboxd/raft-log", want: RefusedWALDirUnusable, msg: "is in /var/lib/sandboxd or holds it"},
		{name: "the log volume not mounted", noMount: true, want: RefusedWALDirUnusable, msg: "its parent folder /var/lib/aerolvm-raft-log is not there"},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
			before := tree(t, dst)
			_, out, err := bootstrap(t, o)
			var refused *RefusalError
			if !errors.As(err, &refused) || refused.Code != tc.want || !strings.Contains(refused.Msg, tc.msg) {
				t.Fatalf("err = %v, want %s saying %q\n%s", err, tc.want, tc.msg, out)
			}
			if after := tree(t, dst); strings.Join(after, "\n") != strings.Join(before, "\n") {
				t.Errorf("the refusal changed the disk:\n%s\nwas:\n%s", strings.Join(after, "\n"), strings.Join(before, "\n"))
			}
		})
	}
	// An empty folder there is taken, and nothing is written in it.
	dst := t.TempDir()
	o := walRun(t, b, dst)
	db, raft, disk := podPlaces(dst)
	if err := os.MkdirAll(disk, 0o700); err != nil {
		t.Fatal(err)
	}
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
	if left, _ := os.ReadDir(disk); len(left) != 0 || res.RaftWALDir != "" || exists(filepath.Join(raft, raftlogdir.LocationFile)) {
		t.Errorf("the log folder holds %v, result %q", left, res.RaftWALDir)
	}
	if strings.Contains(mark, markWALKey) {
		t.Errorf("the marker names a log folder with no log to move:\n%s", mark)
	}
}

// An online backup that may not fit is refused before anything is
// written: the server runs on the disk it would fill. The estimate is the
// biggest snapshot on disk, the recovery files and the database, twice:
// staged, then in the archive.
func TestBackupOnlineChecksTheRoom(t *testing.T) {
	n := newNode(t, "")
	db := filepath.Join(n.lib, "state.db")
	makeDB(t, db, "a", "b")
	// Counted, never opened: a refused backup reads no database.
	fake := filepath.Join(n.lib, "big.db")
	write(t, fake, strings.Repeat("d", 2000))
	write(t, fake+"-wal", strings.Repeat("w", 100))
	raftDir := filepath.Join(n.lib, "raft")
	write(t, filepath.Join(raftDir, "snapshots", "1-2-3", "state.bin"), strings.Repeat("o", 1000))
	write(t, filepath.Join(raftDir, "snapshots", "2-5-6", "state.bin"), strings.Repeat("n", 3000))
	write(t, filepath.Join(raftDir, "recovery", strings.Repeat("a", 64)+".json"), strings.Repeat("r", 500))
	write(t, filepath.Join(raftDir, "recovery", "nested", "x"), "a folder is not counted")
	need := uint64(2 * (3000 + 500 + 2000 + 100))

	out := filepath.Join(n.dir, "out", "b.tgz")
	var asked string
	copied := false
	o := BackupOptions{ConfigDir: n.etc, Output: out, StateDB: fake, RaftDir: raftDir, Host: &fakeHost{active: true},
		RaftSnapshot: func(ctx context.Context, dir string) (RaftSnapshotInfo, error) {
			copied = true
			return onlineRaftCopy(ctx, dir)
		}}
	for _, tc := range []struct {
		free     uint64
		err      error
		want     error
		contains string
	}{
		{free: need - 1, want: ErrBackupNoSpace, contains: fmt.Sprintf("has %d bytes free, and an online backup may need %d", need-1, need)},
		{err: errors.New("statfs: no such device"), contains: "free space in"},
	} {
		o.freeSpace = func(dir string) (uint64, error) { asked = dir; return tc.free, tc.err }
		_, err := Backup(context.Background(), o)
		if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) || !strings.Contains(err.Error(), tc.contains) {
			t.Fatalf("free %d, %v: %v", tc.free, tc.err, err)
		}
		if copied || exists(out) {
			t.Fatal("a refused backup copied the Raft state or wrote an archive")
		}
		if left, _ := filepath.Glob(filepath.Join(filepath.Dir(out), ".*")); len(left) != 0 {
			t.Errorf("left behind: %v", left)
		}
	}
	if asked != filepath.Dir(out) {
		t.Errorf("free space asked of %s, want the archive's folder %s", asked, filepath.Dir(out))
	}
	// One that fits runs. It needs the room of its real database.
	o.StateDB = db
	need = uint64(2 * (3000 + 500 + fileSize(db) + fileSize(db+"-wal")))
	o.freeSpace = func(string) (uint64, error) { return need, nil }
	if _, err := Backup(context.Background(), o); err != nil || !copied || !exists(out) {
		t.Fatalf("a backup that fits: %v", err)
	}
}

// The Raft copy's state summary goes into MANIFEST.txt line for line,
// after the copy's own lines. A line that is not state.<key>=<value>
// would corrupt the manifest: the backup fails and writes nothing.
func TestBackupOnlineWritesTheStateSummary(t *testing.T) {
	summary := []string{"state.action_log_head=", "state.raft_index=41", "state.records.Rows=2"}
	n := newNode(t, "SB_NODE_ID=node-a\n")
	makeDB(t, filepath.Join(n.lib, "state.db"), "a")
	res := n.backup(t, BackupOptions{Host: &fakeHost{active: true}, Out: io.Discard, RaftSnapshot: func(ctx context.Context, dir string) (RaftSnapshotInfo, error) {
		info, err := onlineRaftCopy(ctx, dir)
		info.Summary = summary
		return info, err
	}})
	files, _ := readArchive(t, res.Output)
	if want := "raft_recovery_missing=0\n" + strings.Join(summary, "\n") + "\n"; !strings.Contains(files[manifestName], want) {
		t.Errorf("manifest lacks %q:\n%s", want, files[manifestName])
	}

	for _, bad := range []string{"raft_index=41", "state.raft_index", "state.a=1\nstate.b=2", "other.state.x=1"} {
		t.Run(bad, func(t *testing.T) {
			out := filepath.Join(n.dir, "bad", "b.tgz")
			o := BackupOptions{ConfigDir: n.etc, Output: out, Host: &fakeHost{active: true}, Out: io.Discard,
				RaftSnapshot: func(ctx context.Context, dir string) (RaftSnapshotInfo, error) {
					info, err := onlineRaftCopy(ctx, dir)
					info.Summary = []string{"state.ok=1", bad}
					return info, err
				}}
			if _, err := Backup(context.Background(), o); err == nil || !strings.Contains(err.Error(), "is not a state.<key>=<value> line") {
				t.Fatalf("err = %v", err)
			}
			if exists(out) {
				t.Fatal("the backup wrote an archive")
			}
		})
	}
}
