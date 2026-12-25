package cluster

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/raft"
	raftboltdb "github.com/hashicorp/raft-boltdb/v2"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// A server refuses to start on a build below the cluster's active version
// (boot_version_guard.go). These tests put a server's Raft state on disk as
// a real history would leave it (snapshots taken from an FSM that applied
// the log, the log in the node's own store) and start it with setupRaft.

const bootTestNode = "srv-1"

var (
	above = fsmOpsVersion + 1 // a newer build's version
	below = fsmOpsVersion - 1
)

// bootDisk is a server's Raft state: log entries 1..n, the indexes a
// snapshot was taken at (each one the FSM after the entries up to it), and
// the first entry still in the log (0: all of them).
type bootDisk struct {
	log      []raft.Log
	snaps    []uint64
	keepFrom uint64
	// rollout is in the FSM before entry 1.
	rollout *RolloutRecord
	// bolt keeps the log in raft-log.bolt, as a node set up before
	// raft-wal does, instead of raft-wal.
	bolt bool
	// servers is the configuration the snapshots hold; empty is this
	// server alone.
	servers []raft.Server
}

func cmdEntry(t *testing.T, c command) raft.Log {
	t.Helper()
	data, err := encodeCommand(c)
	if err != nil {
		t.Fatal(err)
	}
	return raft.Log{Type: raft.LogCommand, Data: data}
}

func bootSetActive(t *testing.T, fv, expect int, release string) raft.Log {
	return cmdEntry(t, command{Op: opSetActiveVersion, ActiveVersion: &ActiveVersionCommand{FV: fv, ExpectFV: expect, Release: release}})
}

func finalizeTo(t *testing.T, rolloutID string, fv int, release string) raft.Log {
	return cmdEntry(t, command{Op: opRolloutCommand, RolloutCmd: &RolloutCommand{Event: evFinalize, RolloutID: rolloutID, Active: &ActiveVersion{FV: fv, Release: release}}})
}

// filler is an ordinary entry that has nothing to do with the version.
func filler(t *testing.T) raft.Log {
	return cmdEntry(t, command{Op: opSetNodeDrainState, NodeID: "wrk-1", Drained: true})
}

func noop() raft.Log { return raft.Log{Type: raft.LogNoop} }

// doneRollout is a rollout every node finished, waiting for finalize.
func doneRollout() *RolloutRecord {
	return &RolloutRecord{
		ID: "r1", State: upgradewire.StateDone, Direction: upgradewire.DirectionUpgrade, TargetVersion: "v9.9.9",
		Nodes: map[string]*RolloutNodeRecord{bootTestNode: {NodeID: bootTestNode, Tier: rolloutTierServer, State: upgradewire.NodeDone}},
	}
}

func writeBootDisk(t *testing.T, dir string, d bootDisk) {
	t.Helper()
	if d.bolt {
		// openRaftLogStore keeps using a raft-log.bolt it finds.
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		b, err := raftboltdb.NewBoltStore(filepath.Join(dir, raftLogBoltFilename))
		if err != nil {
			t.Fatal(err)
		}
		if err := b.Close(); err != nil {
			t.Fatal(err)
		}
	}
	logs, err := openRaftLogStore(dir, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer logs.Close()
	snaps, err := raft.NewFileSnapshotStore(dir, 3, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	addr, trans := raft.NewInmemTransport("127.0.0.1:1")
	defer trans.Close()
	conf := raft.Configuration{Servers: []raft.Server{{ID: bootTestNode, Address: addr}}}
	if len(d.servers) > 0 {
		conf.Servers = d.servers
	}
	fsm := newPlacementFSM()
	fsm.rollout = cloneRollout(d.rollout)
	for i := range d.log {
		e := d.log[i]
		e.Index, e.Term = uint64(i+1), 1
		if e.Type == raft.LogCommand {
			fsm.Apply(&e)
		}
		if slices.Contains(d.snaps, e.Index) {
			snap, err := fsm.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			sink, err := snaps.Create(raft.SnapshotVersionMax, e.Index, 1, conf, 1, trans)
			if err != nil {
				t.Fatal(err)
			}
			if err := snap.Persist(sink); err != nil {
				t.Fatal(err)
			}
			snap.Release()
		}
		if e.Index >= d.keepFrom {
			if err := logs.StoreLog(&e); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// startServer starts Raft on dir as setupRaft does at a server's start.
func startServer(t *testing.T, dir string) (*placementFSM, error) {
	t.Helper()
	skipRealRaftUnderSkew(t)
	fsm := newPlacementFSM()
	rn, err := setupRaft(raftSetupConfig{NodeID: bootTestNode, BindAddr: "127.0.0.1:0", DataDir: dir}, fsm, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil {
		t.Cleanup(func() { _ = rn.Close() })
	}
	return fsm, err
}

// TestServerRefusesToStartBelowTheActiveVersion: a server starts only when
// the active version its state holds, after the entries Raft applies next,
// is not above this build. It refuses at the snapshot or at the entry that
// moves it, names the version, the release and the way out, and leaves
// Raft unstarted. An entry the FSM refuses does not count.
func TestServerRefusesToStartBelowTheActiveVersion(t *testing.T) {
	cases := []struct {
		name string
		disk func(t *testing.T) bootDisk
		// want is where the refusal found the version ("" starts).
		want    string
		wantFV  int
		release string
	}{
		{name: "fresh node: no snapshot, no log", disk: func(*testing.T) bootDisk { return bootDisk{} }},
		{name: "active version never written", disk: func(t *testing.T) bootDisk {
			return bootDisk{log: []raft.Log{filler(t), noop()}, snaps: []uint64{1}}
		}},
		{name: "snapshot at this build", disk: func(t *testing.T) bootDisk {
			return bootDisk{log: []raft.Log{bootSetActive(t, fsmOpsVersion, 0, "v1")}, snaps: []uint64{1}}
		}},
		{name: "snapshot below this build (the build is newer)", disk: func(t *testing.T) bootDisk {
			return bootDisk{log: []raft.Log{bootSetActive(t, below, 0, "v0"), filler(t)}, snaps: []uint64{1}}
		}},
		{name: "snapshot above this build", want: "this server's Raft snapshot", wantFV: above, release: "v9.9.9", disk: func(t *testing.T) bootDisk {
			return bootDisk{log: []raft.Log{bootSetActive(t, fsmOpsVersion, 0, "v1"), bootSetActive(t, above, fsmOpsVersion, "v9.9.9"), filler(t)}, snaps: []uint64{2}}
		}},
		{name: "no snapshot, the log moves it above", want: "Raft log entry 3", wantFV: above, release: "v9.9.9", disk: func(t *testing.T) bootDisk {
			return bootDisk{log: []raft.Log{filler(t), bootSetActive(t, fsmOpsVersion, 0, "v1"), bootSetActive(t, above, fsmOpsVersion, "v9.9.9"), filler(t)}}
		}},
		{name: "no snapshot, the log stays at this build", disk: func(t *testing.T) bootDisk {
			return bootDisk{log: []raft.Log{filler(t), bootSetActive(t, below, 0, "v0"), bootSetActive(t, fsmOpsVersion, below, "v1")}}
		}},
		{name: "the entry after the snapshot moves it above", want: "Raft log entry 4", wantFV: above, release: "v9.9.9", disk: func(t *testing.T) bootDisk {
			return bootDisk{log: []raft.Log{bootSetActive(t, fsmOpsVersion, 0, "v1"), filler(t), noop(), bootSetActive(t, above, fsmOpsVersion, "v9.9.9")}, snaps: []uint64{2}}
		}},
		{name: "an entry after the snapshot the FSM refused (stale expect)", disk: func(t *testing.T) bootDisk {
			return bootDisk{log: []raft.Log{bootSetActive(t, fsmOpsVersion, 0, "v1"), filler(t), bootSetActive(t, above, below, "v9.9.9")}, snaps: []uint64{2}}
		}},
		{name: "a finalize after the snapshot moves it above", want: "Raft log entry 3", wantFV: above, release: "v9.9.9", disk: func(t *testing.T) bootDisk {
			return bootDisk{rollout: doneRollout(), log: []raft.Log{bootSetActive(t, fsmOpsVersion, 0, "v1"), filler(t), finalizeTo(t, "r1", above, "v9.9.9")}, snaps: []uint64{1}}
		}},
		{name: "a finalize the FSM refused, then a rollback", disk: func(t *testing.T) bootDisk {
			d := bootDisk{rollout: doneRollout(), log: []raft.Log{
				bootSetActive(t, fsmOpsVersion, 0, "v1"),
				cmdEntry(t, command{Op: opRolloutCommand, RolloutCmd: &RolloutCommand{Event: evRollback, RolloutID: "r1"}}),
				finalizeTo(t, "r1", above, "v9.9.9"),
			}, snaps: []uint64{1}}
			return d
		}},
		{name: "an entry the snapshot already holds is not applied again", disk: func(t *testing.T) bootDisk {
			// Entry 1 expected this build's version before there was one,
			// so the FSM refused it; entry 2 wrote this build's version.
			// The snapshot at 2 holds both. Applied again on top of it,
			// entry 1 would now pass: Raft applies from 3 on, and so must
			// the guard.
			return bootDisk{log: []raft.Log{bootSetActive(t, above, fsmOpsVersion, "v9.9.9"), bootSetActive(t, fsmOpsVersion, 0, "v1"), filler(t)}, snaps: []uint64{2}}
		}},
		{name: "the newest snapshot is refused, and so is the older one", want: "this server's Raft snapshot", wantFV: above, release: "v9.9.9", disk: func(t *testing.T) bootDisk {
			// Without the log after it, the older snapshot alone would
			// look fine: the refusal must stick.
			return bootDisk{log: []raft.Log{bootSetActive(t, fsmOpsVersion, 0, "v1"), bootSetActive(t, above, fsmOpsVersion, "v9.9.9"), filler(t)}, snaps: []uint64{1, 2}, keepFrom: 3}
		}},
		{name: "the record does not name a release", want: "this server's Raft snapshot", wantFV: above, disk: func(t *testing.T) bootDisk {
			return bootDisk{log: []raft.Log{bootSetActive(t, above, 0, "")}, snaps: []uint64{1}}
		}},
		// A node set up before raft-wal keeps its log in raft-log.bolt, and
		// the guard reads it there.
		{name: "bolt log: the entry after the snapshot moves it above", want: "Raft log entry 3", wantFV: above, release: "v9.9.9", disk: func(t *testing.T) bootDisk {
			return bootDisk{bolt: true, log: []raft.Log{bootSetActive(t, fsmOpsVersion, 0, "v1"), filler(t), bootSetActive(t, above, fsmOpsVersion, "v9.9.9")}, snaps: []uint64{2}}
		}},
		{name: "bolt log: no snapshot, the log moves it above", want: "Raft log entry 2", wantFV: above, release: "v9.9.9", disk: func(t *testing.T) bootDisk {
			return bootDisk{bolt: true, log: []raft.Log{filler(t), bootSetActive(t, above, 0, "v9.9.9")}}
		}},
		{name: "bolt log: the log stays at this build", disk: func(t *testing.T) bootDisk {
			return bootDisk{bolt: true, log: []raft.Log{bootSetActive(t, fsmOpsVersion, 0, "v1"), filler(t), filler(t)}, snaps: []uint64{1}}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			disk := tc.disk(t)
			writeBootDisk(t, dir, disk)
			if disk.bolt && detectRaftLogStoreFormat(dir) != "bolt" {
				t.Fatal("the log is not in raft-log.bolt")
			}
			restores := raftSnapshotRestore.Value()
			fsm, err := startServer(t, dir)
			// Raft restores the newest snapshot at a start, and each older
			// one after a refusal. The guard's replay restores into a
			// throwaway FSM from the bytes Raft already read: it is not a
			// restore of this node and must not show in its metrics.
			wantRestores := min(len(disk.snaps), 1)
			if tc.want != "" {
				wantRestores = len(disk.snaps)
			}
			if got := raftSnapshotRestore.Value() - restores; got != int64(wantRestores) {
				t.Fatalf("snapshot restores counted: %d, want %d (Raft's own)", got, wantRestores)
			}
			if tc.want == "" {
				if err != nil {
					t.Fatalf("setupRaft: %v, want a start", err)
				}
				if fsm.bootGuard.Load() != nil {
					t.Fatal("the guard is still armed after the start")
				}
				return
			}
			var ref *BelowActiveVersionError
			if !errors.As(err, &ref) || !errors.Is(err, ErrBelowActiveVersion) {
				t.Fatalf("setupRaft: %v, want a refusal", err)
			}
			if ref.Where != tc.want || ref.ActiveFV != tc.wantFV || ref.Release != tc.release ||
				ref.BuildFV != fsmOpsVersion || ref.NodeID != bootTestNode {
				t.Fatalf("refusal = %+v, want where %q, fv %d, release %q", ref, tc.want, tc.wantFV, tc.release)
			}
			// Refused before Restore changed anything.
			if got := fsm.activeFVValue(); got != 0 {
				t.Fatalf("the FSM holds active version %d after a refusal, want 0", got)
			}
			// The refusal closed the stores and wrote nothing: a second
			// start opens them again (Bolt would wait forever on a store
			// left open) and refuses the same way.
			_, again := startServer(t, dir)
			var ref2 *BelowActiveVersionError
			if !errors.As(again, &ref2) || *ref2 != *ref {
				t.Fatalf("second start: %v, want the same refusal %+v", again, ref)
			}
		})
	}
}

// TestBootRefusalMessage: the refusal says what this build applies, what
// the cluster runs, the release to install and the way out, in words an
// operator can act on.
func TestBootRefusalMessage(t *testing.T) {
	cases := []struct {
		name string
		err  *BelowActiveVersionError
		want []string
	}{
		{name: "release named", err: &BelowActiveVersionError{NodeID: "srv-2", Build: "v0.7.9", BuildFV: 29, ActiveFV: 30, Release: "v0.7.10", Where: "Raft log entry 7"},
			want: []string{
				"refusing to start server srv-2", "this sandboxd (v0.7.9) applies FSM ops version 29",
				"the cluster's active version is 30, set for release v0.7.10 (found in Raft log entry 7)",
				"Its Raft state was not changed",
				"Install release v0.7.10 or newer (`sandboxd version` shows fsm ops version 30 or more) on this node, then start sandboxd again",
				"`aerolvm delete node srv-2`",
			}},
		{name: "no release", err: &BelowActiveVersionError{NodeID: "srv-2", Build: "dev", BuildFV: 29, ActiveFV: 31, Where: "this server's Raft snapshot"},
			want: []string{
				"the cluster's active version is 31 (found in this server's Raft snapshot)",
				"Install a release whose `sandboxd version` shows fsm ops version 31 or more on this node",
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg := tc.err.Error()
			for _, w := range tc.want {
				if !strings.Contains(msg, w) {
					t.Errorf("message has no %q:\n%s", w, msg)
				}
			}
			if !errors.Is(fmt.Errorf("start cluster mode: %w", tc.err), ErrBelowActiveVersion) {
				t.Fatal("a wrapped refusal is not ErrBelowActiveVersion")
			}
		})
	}
}

func snapshotIDs(t *testing.T, dir string) []string {
	t.Helper()
	snaps, err := raft.NewFileSnapshotStore(dir, 3, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	list, err := snaps.List()
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, m := range list {
		ids = append(ids, m.ID)
	}
	return ids
}

func lastLogIndex(t *testing.T, dir string) uint64 {
	t.Helper()
	logs, err := openRaftLogStore(dir, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer logs.Close()
	last, err := logs.LastIndex()
	if err != nil {
		t.Fatal(err)
	}
	return last
}

// TestLostQuorumRecoveryRefusesBelowTheActiveVersion: recovery applies the
// whole local log with this build and saves the result as the new
// snapshot. A build below the active version is refused before it writes:
// peers.json, the snapshots and the log stay as they were, so recovery
// runs once a new enough build is installed. At this build it runs.
func TestLostQuorumRecoveryRefusesBelowTheActiveVersion(t *testing.T) {
	cases := []struct {
		name string
		disk func(t *testing.T) bootDisk
		want string // "" recovers
	}{
		{name: "snapshot above this build", want: "this server's Raft snapshot", disk: func(t *testing.T) bootDisk {
			return bootDisk{log: []raft.Log{bootSetActive(t, above, 0, "v9.9.9"), filler(t)}, snaps: []uint64{1}}
		}},
		{name: "no snapshot, the log moves it above", want: "Raft log entry 2", disk: func(t *testing.T) bootDisk {
			return bootDisk{log: []raft.Log{filler(t), bootSetActive(t, above, 0, "v9.9.9"), filler(t)}}
		}},
		{name: "the entry after the snapshot moves it above", want: "Raft log entry 3", disk: func(t *testing.T) bootDisk {
			return bootDisk{log: []raft.Log{bootSetActive(t, fsmOpsVersion, 0, "v1"), filler(t), bootSetActive(t, above, fsmOpsVersion, "v9.9.9")}, snaps: []uint64{2}}
		}},
		{name: "at this build", disk: func(t *testing.T) bootDisk {
			return bootDisk{log: []raft.Log{bootSetActive(t, fsmOpsVersion, 0, "v1"), filler(t)}, snaps: []uint64{1}}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeBootDisk(t, dir, tc.disk(t))
			peers := raftRecoveryPeersPath(dir)
			if err := os.WriteFile(peers, []byte(`[{"id":"`+bootTestNode+`","address":"127.0.0.1:1"}]`), 0o600); err != nil {
				t.Fatal(err)
			}
			beforeSnaps, beforeLast := snapshotIDs(t, dir), lastLogIndex(t, dir)
			_, err := startServer(t, dir)
			_, statErr := os.Stat(peers)
			// A one-voter recovery names a new generation; a refused one
			// leaves no marker, or a later boot without peers.json would
			// give the cell a new id for a recovery that never ran.
			marker, markerErr := readCellGenerationMarker(dir)
			if markerErr != nil {
				t.Fatal(markerErr)
			}
			if tc.want == "" {
				if err != nil {
					t.Fatalf("setupRaft: %v, want a recovery", err)
				}
				if !os.IsNotExist(statErr) {
					t.Fatalf("peers.json is still there after a recovery: %v", statErr)
				}
				if marker == nil || marker.Reason != CellGenerationRecoverQuorum || marker.CutIndex != beforeLast {
					t.Fatalf("marker after a recovery = %+v, want recover_quorum at %d", marker, beforeLast)
				}
				return
			}
			if marker != nil {
				t.Fatalf("a refused recovery left a marker: %+v", marker)
			}
			var ref *BelowActiveVersionError
			if !errors.As(err, &ref) || ref.Where != tc.want || ref.ActiveFV != above {
				t.Fatalf("setupRaft: %v, want a refusal at %q", err, tc.want)
			}
			if statErr != nil {
				t.Fatalf("peers.json is gone after a refused recovery: %v", statErr)
			}
			if got := snapshotIDs(t, dir); !slices.Equal(got, beforeSnaps) {
				t.Fatalf("snapshots %v after a refused recovery, want %v", got, beforeSnaps)
			}
			if got := lastLogIndex(t, dir); got != beforeLast {
				t.Fatalf("last log index %d after a refused recovery, want %d", got, beforeLast)
			}
		})
	}
}

// TestBootGuardLeavesALaterSnapshotAlone: the check is the start's alone.
// Once Raft runs, a snapshot the leader sends restores as before, whatever
// its version (the leader keeps a server below it out of Raft).
func TestBootGuardLeavesALaterSnapshotAlone(t *testing.T) {
	dir := t.TempDir()
	writeBootDisk(t, dir, bootDisk{log: []raft.Log{bootSetActive(t, fsmOpsVersion, 0, "v1")}, snaps: []uint64{1}})
	fsm, err := startServer(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	newer := newPlacementFSM()
	e := bootSetActive(t, above, 0, "v9.9.9")
	e.Index = 1
	newer.Apply(&e)
	snap, err := newer.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	var sink memSnapshotSink
	if err := snap.Persist(&sink); err != nil {
		t.Fatal(err)
	}
	if err := fsm.Restore(io.NopCloser(bytes.NewReader(sink.Bytes()))); err != nil {
		t.Fatalf("a snapshot after the start: %v", err)
	}
	if got := fsm.activeFVValue(); got != above {
		t.Fatalf("active version %d after the later restore, want %d", got, above)
	}
}

// TestOnlyAServerChecksTheActiveVersion: the check lives in setupRaft, which
// only a server's cluster.New reaches. The same Raft state that refuses a
// server is never read with cluster mode off, or by a worker, which keeps
// no Raft log; a worker starts on it.
func TestOnlyAServerChecksTheActiveVersion(t *testing.T) {
	skipRealRaftUnderSkew(t)
	if testing.Short() {
		t.Skip("starts a cluster")
	}
	refused := func(t *testing.T) (string, config.Config) {
		t.Helper()
		dir := t.TempDir()
		writeBootDisk(t, filepath.Join(dir, "raft"), bootDisk{log: []raft.Log{bootSetActive(t, above, 0, "v9.9.9")}, snaps: []uint64{1}})
		return dir, testClusterConfig(t, bootTestNode, false, nil, fmt.Sprintf("http://127.0.0.1:%d", pickFreeTCPPort(t)), dir)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("server", func(t *testing.T) {
		_, cfg := refused(t)
		_, err := New(cfg, logger, nil)
		if !errors.Is(err, ErrBelowActiveVersion) || !strings.HasPrefix(err.Error(), "cluster.New: raft: refusing to start server "+bootTestNode) {
			t.Fatalf("cluster.New: %v, want the refusal", err)
		}
	})
	t.Run("cluster mode off", func(t *testing.T) {
		_, cfg := refused(t)
		cfg.EnableCluster = false
		_, err := New(cfg, logger, nil)
		if err == nil || errors.Is(err, ErrBelowActiveVersion) {
			t.Fatalf("cluster.New with cluster mode off: %v, want the NewNoop error", err)
		}
	})
	t.Run("worker", func(t *testing.T) {
		_, cfg := refused(t)
		cfg.NodeRole = "worker"
		_, err := New(cfg, logger, nil)
		if err == nil || errors.Is(err, ErrBelowActiveVersion) {
			t.Fatalf("cluster.New for a worker: %v, want the NewAgent error", err)
		}
		cfg.RaftBindAddr, cfg.RaftAdvertiseAddr, cfg.ClusterBootstrap = "", "", false
		testClusterMu.Lock()
		a, err := NewAgent(cfg, logger, nil)
		testClusterMu.Unlock()
		if err != nil {
			t.Fatalf("a worker on the same state: %v, want a start", err)
		}
		guardClusterConfig(t, &a.cfg)
		testClusterMu.Lock()
		defer testClusterMu.Unlock()
		_ = a.Close()
	})
}

// TestRaisesActiveAbove: the scan picks out an entry that may move the
// active version above the build, and nothing else. The keys it looks for
// are the JSON tags of the two fields, so a renamed tag fails here.
func TestRaisesActiveAbove(t *testing.T) {
	enc := func(c command) []byte {
		b, err := encodeCommand(c)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	const fv = 29
	cases := []struct {
		name string
		data []byte
		want bool
	}{
		{"set active above", enc(command{Op: opSetActiveVersion, ActiveVersion: &ActiveVersionCommand{FV: 30, ExpectFV: 29}}), true},
		{"set active at the build", enc(command{Op: opSetActiveVersion, ActiveVersion: &ActiveVersionCommand{FV: 29}}), false},
		{"finalize above", enc(command{Op: opRolloutCommand, RolloutCmd: &RolloutCommand{Event: evFinalize, Active: &ActiveVersion{FV: 30}}}), true},
		{"finalize at the build", enc(command{Op: opRolloutCommand, RolloutCmd: &RolloutCommand{Event: evFinalize, Active: &ActiveVersion{FV: 29}}}), false},
		{"finalize without a version", enc(command{Op: opRolloutCommand, RolloutCmd: &RolloutCommand{Event: evFinalize}}), false},
		{"another rollout command", enc(command{Op: opRolloutCommand, RolloutCmd: &RolloutCommand{Event: evRollback, Active: &ActiveVersion{FV: 30}}}), false},
		{"the key in a sandbox's env", enc(command{Op: opUpsertSpec, SandboxID: "sb", Spec: &models.CreateSandboxRequest{Env: map[string]string{"active_version": "30"}}}), false},
		{"another op that carries the field", enc(command{Op: opPlace, ActiveVersion: &ActiveVersionCommand{FV: 30}}), false},
		{"an ordinary entry", enc(command{Op: opSetNodeDrainState, NodeID: "wrk-1"}), false},
		{"not JSON", []byte(`{"active_version": 30`), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := raisesActiveAbove(tc.data, fv); got != tc.want {
				t.Fatalf("raisesActiveAbove(%s) = %v, want %v", tc.data, got, tc.want)
			}
		})
	}
}

// failingLogStore fails one call, to drive the guard's read errors.
type failingLogStore struct {
	raft.LogStore
	first, last, get error
	getOK            int // GetLog calls that succeed before get fails
	gets             int
}

func (s *failingLogStore) FirstIndex() (uint64, error) {
	if s.first != nil {
		return 0, s.first
	}
	return s.LogStore.FirstIndex()
}

func (s *failingLogStore) LastIndex() (uint64, error) {
	if s.last != nil {
		return 0, s.last
	}
	return s.LogStore.LastIndex()
}

func (s *failingLogStore) GetLog(i uint64, l *raft.Log) error {
	s.gets++
	if s.get != nil && s.gets > s.getOK {
		return s.get
	}
	return s.LogStore.GetLog(i, l)
}

// TestBootGuardReadErrors: a log the guard cannot read fails the start with
// what it could not read, not a refusal; Raft could not read it either.
func TestBootGuardReadErrors(t *testing.T) {
	boom := errors.New("boom")
	memLog := func(t *testing.T) raft.LogStore {
		s := raft.NewInmemStore()
		for i, e := range []raft.Log{filler(t), bootSetActive(t, above, 0, "v9.9.9")} {
			e.Index, e.Term = uint64(i+1), 1
			if err := s.StoreLog(&e); err != nil {
				t.Fatal(err)
			}
		}
		return s
	}
	cases := []struct {
		name  string
		store func(raft.LogStore) *failingLogStore
		raw   []byte
		want  string
	}{
		{name: "first index", store: func(s raft.LogStore) *failingLogStore { return &failingLogStore{LogStore: s, first: boom} }, want: "read the raft log's first index: boom"},
		{name: "last index", store: func(s raft.LogStore) *failingLogStore { return &failingLogStore{LogStore: s, last: boom} }, want: "read the raft log's last index: boom"},
		{name: "an entry in the scan", store: func(s raft.LogStore) *failingLogStore { return &failingLogStore{LogStore: s, get: boom, getOK: 1} }, want: "read raft log entry 2: boom"},
		{name: "an entry in the replay", store: func(s raft.LogStore) *failingLogStore { return &failingLogStore{LogStore: s, get: boom, getOK: 2} }, want: "read raft log entry 1: boom"},
		{name: "the snapshot in the replay", store: func(s raft.LogStore) *failingLogStore { return &failingLogStore{LogStore: s} }, raw: []byte("not a snapshot"), want: "replay the raft snapshot"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := newBootVersionGuard(bootTestNode, fsmOpsVersion, tc.store(memLog(t)))
			err := g.checkTail(tc.raw, 1)
			if err == nil || !strings.Contains(err.Error(), tc.want) || errors.Is(err, ErrBelowActiveVersion) {
				t.Fatalf("checkTail: %v, want %q", err, tc.want)
			}
		})
	}
	t.Run("a refused start is logged with its fields", func(t *testing.T) {
		var buf bytes.Buffer
		g := newBootVersionGuard(bootTestNode, fsmOpsVersion, memLog(t))
		if err := g.refusedOr(boom, slog.New(slog.NewTextHandler(&buf, nil))); err != boom {
			t.Fatalf("refusedOr with no refusal = %v, want the error it was given", err)
		}
		if err := g.checkTail(nil, 1); !errors.Is(err, ErrBelowActiveVersion) {
			t.Fatalf("checkTail: %v, want a refusal", err)
		}
		if err := g.refusedOr(boom, slog.New(slog.NewTextHandler(&buf, nil))); !errors.Is(err, ErrBelowActiveVersion) {
			t.Fatalf("refusedOr = %v, want the refusal", err)
		}
		for _, w := range []string{"level=ERROR", "node_id=" + bootTestNode, fmt.Sprintf("active_fv=%d", above), "active_release=v9.9.9", `found_in="Raft log entry 2"`} {
			if !strings.Contains(buf.String(), w) {
				t.Errorf("log has no %q:\n%s", w, buf.String())
			}
		}
	})
}
