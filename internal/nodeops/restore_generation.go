package nodeops

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/aerol-ai/microvm/internal/raftlogdir"
)

// A restore that puts Raft files back may rewind the cell's history. The
// next sandboxd start decides, from the whole restored log, whether the cell
// gets a new generation id (internal/cluster/cell_generation_marker.go); the
// request file tells it to look. This file also tells the operator, before
// sandboxd starts, which case the backup's newest snapshot points to.

// raftSnapshotMeta is the part of a Raft snapshot's meta.json read here
// (hashicorp/raft's FileSnapshotStore layout).
type raftSnapshotMeta struct {
	Index         uint64
	Term          uint64
	Configuration struct {
		Servers []struct {
			// Suffrage 0 is a voter.
			Suffrage int
			ID       string
		}
	}
}

// writeRestoreRequest leaves the request in the restored Raft directory.
// sandboxd only checks that the file is there and then removes it, so its
// owner and mode do not matter.
func writeRestoreRequest(raftDir string, stamp string) error {
	return writeFileAtomic(filepath.Join(raftDir, raftlogdir.RestoreRequestName), []byte("restored "+stamp+"\n"), 0o600)
}

// newestSnapshotVoters is the voter ids of the newest snapshot under
// raftDir; ok is false when there is none to read.
func newestSnapshotVoters(raftDir string) (voters []string, ok bool) {
	dirs, err := os.ReadDir(filepath.Join(raftDir, "snapshots"))
	if err != nil {
		return nil, false
	}
	var best *raftSnapshotMeta
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(raftDir, "snapshots", d.Name(), "meta.json"))
		if err != nil {
			continue
		}
		var m raftSnapshotMeta
		if json.Unmarshal(b, &m) != nil {
			continue
		}
		if best == nil || m.Index > best.Index || (m.Index == best.Index && m.Term > best.Term) {
			best = &m
		}
	}
	if best == nil {
		return nil, false
	}
	for _, s := range best.Configuration.Servers {
		if s.Suffrage == 0 {
			voters = append(voters, s.ID)
		}
	}
	return voters, true
}

// reportRestoredGeneration prints which case the restored Raft files point
// to. node is the restored node's settings. A one-voter backup on a node
// whose settings name peers to join is the split-brain case (design note
// 1.3, P3-11): a loud warning, not a refusal (--force is already required).
func reportRestoredGeneration(out, errOut io.Writer, raftDir string, node Node, bootstrapPeers string) {
	voters, ok := newestSnapshotVoters(raftDir)
	switch {
	case !ok:
		fmt.Fprintln(out, "the restored Raft log has no snapshot to read: when sandboxd starts it decides whether the cell gets a new generation id")
		return
	case len(voters) == 1 && voters[0] == node.NodeID:
		fmt.Fprintln(out, "this node is the only voter in the restored Raft configuration: when sandboxd starts, the cell gets a new generation id and every node reloads its copy of the cell's state (setup/runbooks/backup-restore.md)")
	default:
		fmt.Fprintf(out, "the restored Raft configuration has %d voters, not this node alone: sandboxd treats it as a restore into a live cell, and the cell keeps its generation id\n", len(voters))
		return
	}
	var others []string
	for _, p := range strings.Split(bootstrapPeers, ",") {
		if p = strings.TrimSpace(p); p != "" {
			others = append(others, p)
		}
	}
	if len(others) > 0 {
		fmt.Fprintf(errOut, "WARNING: this node's settings list peers to join (SB_BOOTSTRAP_PEERS=%s), but the backup's Raft configuration has one voter, this node. "+
			"If those servers still run this cell, starting sandboxd here splits the cell into two. Restore only when the cell's other servers are gone, as setup/runbooks/backup-restore.md says.\n",
			strings.Join(others, ","))
	}
}
