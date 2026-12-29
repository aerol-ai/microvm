package nodeops

import (
	"bytes"
	"context"
	"errors"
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
	if res.Raft != (RaftSnapshotInfo{Index: 41, Term: 7}) {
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
		"raft_copy=snapshot\nraft_snapshot_index=41\nraft_snapshot_term=7\n",
	} {
		if !strings.Contains(files[manifestName], line) {
			t.Errorf("manifest lacks %q:\n%s", line, files[manifestName])
		}
	}
	if strings.Contains(files[manifestName], "raft_wal_dir=") {
		t.Errorf("an online backup named a log folder:\n%s", files[manifestName])
	}
	if s := out.String(); strings.Contains(s, "copied while sandboxd runs") || !strings.Contains(s, "copied the Raft state from a snapshot at index 41, term 7") {
		t.Errorf("output:\n%s", s)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(res.Output), ".*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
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
