package nodeops

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/aerol-ai/microvm/internal/raftlogdir"
)

// writeSnapshotMeta writes a Raft snapshot meta.json under raftDir, in
// hashicorp/raft's FileSnapshotStore layout, with the given voters and one
// nonvoter.
func writeSnapshotMeta(t *testing.T, raftDir string, index uint64, voters ...string) {
	t.Helper()
	type server struct {
		Suffrage int
		ID       string
		Address  string
	}
	servers := []server{{Suffrage: 1, ID: "nonvoter", Address: "10.0.0.9:7000"}}
	for _, v := range voters {
		servers = append(servers, server{ID: v, Address: v + ":7000"})
	}
	meta := map[string]any{
		"Version": 1, "ID": fmt.Sprintf("1-%d-1", index), "Index": index, "Term": 1,
		"Configuration": map[string]any{"Servers": servers}, "ConfigurationIndex": 1, "Size": 0,
	}
	b, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(raftDir, "snapshots", fmt.Sprintf("1-%d-1", index), "meta.json"), string(b))
}

// TestNewestSnapshotVoters: the newest snapshot's voters, nonvoters left
// out; nothing to read gives false.
func TestNewestSnapshotVoters(t *testing.T) {
	dir := t.TempDir()
	if _, ok := newestSnapshotVoters(dir); ok {
		t.Fatal("a directory with no snapshots gave voters")
	}
	writeSnapshotMeta(t, dir, 5, "node-a", "node-b", "node-c")
	writeSnapshotMeta(t, dir, 9, "node-a")
	write(t, filepath.Join(dir, "snapshots", "broken", "meta.json"), "{")
	write(t, filepath.Join(dir, "snapshots", "stray-file"), "x")
	// A link in a snapshot's place, or in its meta.json's, is not followed:
	// both point at a newer snapshot with three voters.
	elsewhere := t.TempDir()
	writeSnapshotMeta(t, elsewhere, 20, "node-x", "node-y", "node-z")
	symlink(t, filepath.Join(elsewhere, "snapshots", "1-20-1"), filepath.Join(dir, "snapshots", "1-20-1"))
	symlink(t, filepath.Join(elsewhere, "snapshots", "1-20-1", "meta.json"), filepath.Join(dir, "snapshots", "1-21-1", "meta.json"))
	// A fifo in meta.json's place is not read: a read would wait for a
	// writer.
	if err := os.MkdirAll(filepath.Join(dir, "snapshots", "1-22-1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "snapshots", "1-22-1", "meta.json"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, ok := newestSnapshotVoters(dir)
	if !ok || strings.Join(got, ",") != "node-a" {
		t.Fatalf("voters = %v, %v", got, ok)
	}
}

// TestReportRestoredGeneration: what the operator reads before starting
// sandboxd, for each case, and the split-brain warning only for a one-voter
// backup on a node that lists peers (design note 1.3, P3-11).
func TestReportRestoredGeneration(t *testing.T) {
	node := Node{NodeID: "node-a"}
	cases := []struct {
		name     string
		voters   []string
		peers    string
		want     string
		wantWarn bool
	}{
		{"no snapshot", nil, "", "no snapshot to read", false},
		{"one voter, this node", []string{"node-a"}, "", "the cell gets a new generation id", false},
		{"one voter, peers listed", []string{"node-a"}, " 10.0.0.2:7946 , ,10.0.0.3:7946", "the cell gets a new generation id", true},
		{"three voters", []string{"node-a", "node-b", "node-c"}, "10.0.0.2:7946", "3 voters, not this node alone", false},
		{"one voter, another node", []string{"node-b"}, "10.0.0.2:7946", "1 voters, not this node alone", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.voters != nil {
				writeSnapshotMeta(t, dir, 7, tc.voters...)
			}
			var out, errOut bytes.Buffer
			voters, ok := newestSnapshotVoters(dir)
			reportRestoredGeneration(&out, &errOut, voters, ok, node, tc.peers)
			if !strings.Contains(out.String(), tc.want) {
				t.Fatalf("output %q, want %q", out.String(), tc.want)
			}
			if warned := strings.Contains(errOut.String(), "WARNING"); warned != tc.wantWarn {
				t.Fatalf("warning = %q", errOut.String())
			}
			if tc.wantWarn && !strings.Contains(errOut.String(), "SB_BOOTSTRAP_PEERS=10.0.0.2:7946,10.0.0.3:7946") {
				t.Fatalf("warning does not name the peers: %q", errOut.String())
			}
		})
	}
}

// TestRestoreAsksTheNextBootAboutTheGeneration: a restore that puts Raft
// files back leaves the request for sandboxd's next start and says which
// case the backup points to.
func TestRestoreAsksTheNextBootAboutTheGeneration(t *testing.T) {
	src := newDefaultNode(t, "SB_NODE_ID=node-a\nSB_BOOTSTRAP_PEERS=10.0.0.2:7946\n")
	makeDB(t, filepath.Join(src.lib, "state.db"), "restored")
	writeSnapshotMeta(t, filepath.Join(src.lib, "raft"), 12, "node-a")
	archive := src.backup(t, BackupOptions{}).Output

	dst := t.TempDir()
	_, out, err := restore(t, RestoreOptions{Input: archive, TargetRoot: dst})
	if err != nil {
		t.Fatalf("restore: %v\n%s", err, out)
	}
	req := filepath.Join(dst, "var", "lib", "sandboxd", "raft", raftlogdir.RestoreRequestName)
	if _, err := os.Stat(req); err != nil {
		t.Fatalf("no restore request: %v", err)
	}
	if !strings.Contains(out, "the cell gets a new generation id") || !strings.Contains(out, "WARNING: this node's settings list peers to join") {
		t.Fatalf("output:\n%s", out)
	}
}

// TestRestoreRequestFollowsNoLink (#2169): the request is written through
// the restored Raft folder's handle, reached as every restore write is. A
// link put in the folder's place before that step is refused, and nothing
// is written where it points.
func TestRestoreRequestFollowsNoLink(t *testing.T) {
	src := newDefaultNode(t, "SB_NODE_ID=node-a\n")
	makeDB(t, filepath.Join(src.lib, "state.db"), "restored")
	writeSnapshotMeta(t, filepath.Join(src.lib, "raft"), 12, "node-a")
	archive := src.backup(t, BackupOptions{}).Output

	dst := t.TempDir()
	raftDir := filepath.Join(dst, "var", "lib", "sandboxd", "raft")
	elsewhere := t.TempDir()
	setRestoreHook(t, func(stage, _ string) {
		if stage == "keys" {
			rename(t, raftDir, raftDir+".real")
			symlink(t, elsewhere, raftDir)
		}
	})
	_, out, err := restore(t, RestoreOptions{Input: archive, TargetRoot: dst})
	if err == nil || !strings.Contains(err.Error(), "is a link") {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if got := files(t, elsewhere); len(got) != 0 {
		t.Fatalf("written through the link: %v", got)
	}
}

// TestRestoreReportReadsTheFolderItWrote (#2169): the report reads the
// snapshot through the same handle the request went through. A link put
// in the Raft folder's place after the request is written is not read: the
// report is the restored backup's (one voter, this node), not the three
// voters of the folder the link points to.
func TestRestoreReportReadsTheFolderItWrote(t *testing.T) {
	src := newDefaultNode(t, "SB_NODE_ID=node-a\n")
	makeDB(t, filepath.Join(src.lib, "state.db"), "restored")
	writeSnapshotMeta(t, filepath.Join(src.lib, "raft"), 12, "node-a")
	archive := src.backup(t, BackupOptions{}).Output

	dst := t.TempDir()
	raftDir := filepath.Join(dst, "var", "lib", "sandboxd", "raft")
	elsewhere := t.TempDir()
	writeSnapshotMeta(t, elsewhere, 30, "node-x", "node-y", "node-z")
	swapped := false
	setRestoreHook(t, func(stage, p string) {
		if stage == "temp" && strings.Contains(filepath.Base(p), raftlogdir.RestoreRequestName) {
			rename(t, raftDir, raftDir+".real")
			symlink(t, elsewhere, raftDir)
			swapped = true
		}
	})
	_, out, err := restore(t, RestoreOptions{Input: archive, TargetRoot: dst})
	if err != nil || !swapped {
		t.Fatalf("restore: %v (swapped %v)\n%s", err, swapped, out)
	}
	if !strings.Contains(out, "this node is the only voter") || strings.Contains(out, "3 voters") {
		t.Fatalf("the report read through the link:\n%s", out)
	}
	if _, err := os.Lstat(filepath.Join(raftDir+".real", raftlogdir.RestoreRequestName)); err != nil {
		t.Fatalf("the request is not in the folder the walk opened: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(elsewhere, raftlogdir.RestoreRequestName)); err == nil {
		t.Fatal("the request was written through the link")
	}
}
