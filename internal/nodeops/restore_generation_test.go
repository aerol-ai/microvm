package nodeops

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
			reportRestoredGeneration(&out, &errOut, dir, node, tc.peers)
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
