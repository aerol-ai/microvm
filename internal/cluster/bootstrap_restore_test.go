package cluster

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hashicorp/raft"

	"github.com/aerol-ai/microvm/internal/raftlogdir"
)

// TestBootstrapForgetsTheseGossipCaches: `sandboxd restore --bootstrap`
// removes the gossip caches by name (nodeops oldGossipCaches), so a server
// restored beside the old cell does not join its gossip. A rename here
// must be made there too.
func TestBootstrapForgetsTheseGossipCaches(t *testing.T) {
	if gossipPeerCacheFile != "gossip-peers.json" || gossipMemberCacheFile != "gossip-members.json" {
		t.Fatalf("the gossip caches are now %s and %s: update oldGossipCaches in internal/nodeops/bootstrap.go", gossipPeerCacheFile, gossipMemberCacheFile)
	}
}

// TestBootstrapFromBackupLeadsAlone pins what `sandboxd restore
// --bootstrap` (internal/nodeops/bootstrap.go) leaves on a new cell's
// server 0, against real Raft: the old cell's Raft files, whose
// configuration names three voters at the old cell's addresses; a restore
// request; and a peers.json, in the shape nodeops writes, that names this
// server alone at its new address. The server leads alone at the new
// address, and the cell gets one new generation whose parent is the
// backup's: nodes still on the old cell's history reset to it.
//
// The restore request alone would not do it: it sees three voters and
// takes the backup for a restore into a live cell. The new generation
// comes from the peers file, as recover-quorum's does.
func TestBootstrapFromBackupLeadsAlone(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	a := genID('a')
	dir := t.TempDir()
	raftDir := filepath.Join(dir, "raft")
	old := []raft.Server{
		{ID: bootTestNode, Address: "srv-1.cell-a.old.svc:7000", Suffrage: raft.Voter},
		{ID: "srv-2", Address: "srv-2.cell-a.old.svc:7000", Suffrage: raft.Voter},
		{ID: "srv-3", Address: "srv-3.cell-a.old.svc:7000", Suffrage: raft.Voter},
	}
	writeBootDisk(t, raftDir, bootDisk{log: []raft.Log{
		cmdEntry(t, genChangeCmd(genBoot(a))),
		{Type: raft.LogConfiguration, Data: raft.EncodeConfiguration(raft.Configuration{Servers: old})},
		filler(t),
		filler(t),
	}, snaps: []uint64{3}, servers: old})
	if err := os.WriteFile(filepath.Join(raftDir, raftlogdir.RestoreRequestName), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", pickFreeTCPPort(t))
	peers := fmt.Sprintf("[\n  {\n    \"id\": %q,\n    \"address\": %q,\n    \"non_voter\": false,\n    \"suffrage\": \"Voter\"\n  }\n]\n", bootTestNode, addr)
	if err := os.WriteFile(raftRecoveryPeersPath(raftDir), []byte(peers), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := testClusterConfig(t, bootTestNode, false, nil, fmt.Sprintf("http://127.0.0.1:%d", pickFreeTCPPort(t)), dir)
	cfg.RaftBindAddr, cfg.RaftAdvertiseAddr = addr, addr
	c, cleanup := newTestClusterFromConfig(t, cfg)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	deadline := time.Now().Add(10 * time.Second)
	for c.cellGenerationMarkerPending() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if c.cellGenerationMarkerPending() {
		t.Fatal("the marker is still pending")
	}

	f := c.raft.raft.GetConfiguration()
	if err := f.Error(); err != nil {
		t.Fatal(err)
	}
	if s := f.Configuration().Servers; len(s) != 1 || s[0].ID != bootTestNode || string(s[0].Address) != addr || s[0].Suffrage != raft.Voter {
		t.Fatalf("configuration = %+v, want %s alone at %s", s, bootTestNode, addr)
	}
	hist := c.fsm.cellGenerationHistory()
	if len(hist) != 2 {
		t.Fatalf("history = %+v, want the backup's and one new", hist)
	}
	if r := hist[1]; r.From != a || r.CutIndex != 4 || r.Reason != CellGenerationRecoverQuorum || r.Index <= 4 {
		t.Fatalf("new generation = %+v", r)
	}
	if v := cellGenerationVerdict(hist, a, false); v.Kind != verdictReset || v.Cut.Index != 4 {
		t.Fatalf("a node on the old history gets %+v", v)
	}
	for _, p := range []string{filepath.Join(raftDir, raftlogdir.RestoreRequestName), raftRecoveryPeersPath(raftDir), cellGenerationMarkerPath(raftDir)} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s left behind: %v", filepath.Base(p), err)
		}
	}
}
