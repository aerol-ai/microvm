package cluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/raft"
	raftboltdb "github.com/hashicorp/raft-boltdb/v2"

	"github.com/aerol-ai/microvm/internal/raftlogdir"
)

// An online backup (plans/managed-sandbox-plane.md Phase 5 item 2, ER19 and
// ER20). `sandboxd backup` copies the database with VACUUM INTO while
// sandboxd runs, but it can copy the Raft files only at rest, with --stop:
// the log and the stable store are open and written while it reads them. On
// Kubernetes a stop swaps the server for a holding process, which on a
// 1-pod trial cell is an outage. BackupRaft is the Raft half of a backup
// that stops nothing: the running server takes a Raft snapshot, the kind it
// takes to trim its log, and writes a copy of its Raft state that holds the
// same history as that snapshot. The copy holds:
//
//   - snapshots/: that one snapshot, written by raft's own snapshot store,
//     so its files are in the format raft reads;
//   - recovery/: every recovery payload file (recovery_store.go). A snapshot
//     names its payloads only by reference, so without them a restored cell
//     has placements it cannot fail over;
//   - raft-stable.bolt: the server's current term and last vote. raft reads
//     its term only from this store and never raises it to the snapshot's,
//     so a restore without it would lead at term 1 under a history whose
//     last term is higher;
//
// and not the log: the snapshot stands in for every entry up to its index.
// A restore (internal/nodeops) treats this copy as it treats Raft files
// copied at rest: `sandboxd restore --bootstrap` and recover-quorum start
// from the newest snapshot and an empty log (raft.RecoverCluster), with a
// new cell generation.
//
// No FSM op, no Raft wire change and no snapshot format change: the
// snapshot is the one raft takes every SnapshotInterval anyway.

// raftBackupFiles names what a Raft backup copy holds, by its name in the
// Raft folder; raftBackupLeftOut names what it leaves out, and why. Every
// name a running server keeps in its Raft folder is in one of the two
// (TestBackupRaftAccountsForEveryRaftFile), so a file added there later is
// a test failure until someone decides whether a backup needs it.
var (
	raftBackupFiles = []string{"snapshots", recoveryDirName, raftStableFilename}

	raftBackupLeftOut = map[string]string{
		raftLogBoltFilename: "the snapshot stands in for the log",
		// The log's folder, or, with SB_RAFT_WAL_DIR, the record naming
		// the log's own disk (raftlogdir.LocationFile has this name too).
		raftLogWALDirname:             "the snapshot stands in for the log",
		gossipPeerCacheFile:           "a cache of the old cell's addresses; a bootstrap drops it",
		gossipMemberCacheFile:         "a cache of the old cell's addresses; a bootstrap drops it",
		raftRecoveryPeersFilename:     "a recover-quorum input, renamed once applied",
		cellGenerationMarkerName:      "a boot-time note, removed once the new generation commits",
		raftlogdir.RestoreRequestName: "a restore writes its own",
	}

	// raftBackupLeftOutPrefixes are left out by the start of their name.
	raftBackupLeftOutPrefixes = map[string]string{
		raftRecoveryPeersFilename + ".applied.": "recover-quorum's applied inputs, kept for the operator",
	}
)

const recoveryDirName = "recovery"

// ErrBackupNotServer is a backup asked of a node that holds no Raft state.
var ErrBackupNotServer = errors.New("this node holds no Raft state: back up a server")

// ErrBackupRunning is a second backup while one runs on this server. Two at
// once would only double the disk and the snapshot work.
var ErrBackupRunning = errors.New("a backup is already running on this server; retry when it ends")

// ErrBackupRetry is a snapshot raft cannot take right now: a membership
// change it has committed but the FSM has not passed yet. It clears with
// the next write.
var ErrBackupRetry = errors.New("raft cannot take a snapshot right now; retry in a few seconds")

// RaftBackup says what BackupRaft wrote.
type RaftBackup struct {
	// SnapshotIndex and SnapshotTerm are the snapshot's: the backup holds
	// the history up to that index.
	SnapshotIndex uint64
	SnapshotTerm  uint64
	SnapshotBytes int64
	// CurrentTerm is the term written to the stable store copy.
	CurrentTerm   uint64
	RecoveryFiles int
	Took          time.Duration
}

// BackupRaft writes a copy of this server's Raft state into dir, which must
// be empty or missing, while the server runs (see the comment above). One
// runs at a time on a server.
func (c *Cluster) BackupRaft(ctx context.Context, dir string) (RaftBackup, error) {
	var res RaftBackup
	if c == nil || c.raft == nil || c.raft.raft == nil || c.fsm == nil {
		return res, ErrBackupNotServer
	}
	if !c.backupMu.TryLock() {
		return res, ErrBackupRunning
	}
	defer c.backupMu.Unlock()
	return c.backupRaftInto(ctx, dir, filepath.Join(c.cfg.RaftDataDir, recoveryDirName), c.raft.stableStr)
}

// backupRaftInto is BackupRaft, with the recovery files read from
// recoverySrc and the term and vote from live.
func (c *Cluster) backupRaftInto(ctx context.Context, dir, recoverySrc string, live stableReader) (RaftBackup, error) {
	var res RaftBackup
	start := time.Now()
	if entries, err := os.ReadDir(dir); err == nil && len(entries) > 0 {
		return res, fmt.Errorf("raft backup: %s is not empty", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return res, fmt.Errorf("raft backup: %w", err)
	}

	// The recovery GC is held from before the snapshot until its payloads
	// are copied: a later snapshot's GC must not remove a payload this one
	// names before the copy has it.
	if store, ok := c.fsm.recoveryStore.(*placementRecoveryFileStore); ok {
		defer store.holdGC()()
	}
	meta, body, err := snapshotForBackup(c.raft.raft)
	if err != nil {
		return res, err
	}
	defer body.Close()
	res.SnapshotIndex, res.SnapshotTerm = meta.Index, meta.Term
	if res.SnapshotBytes, err = writeBackupSnapshot(ctx, dir, meta, body, c.raft.transport, hclogAdapter(c.logger)); err != nil {
		return res, err
	}
	if res.RecoveryFiles, err = copyRecoveryFiles(ctx, recoverySrc, filepath.Join(dir, recoveryDirName)); err != nil {
		return res, err
	}
	if res.CurrentTerm, err = writeStableStoreCopy(live, filepath.Join(dir, raftStableFilename), meta.Term); err != nil {
		return res, err
	}
	res.Took = time.Since(start)
	return res, nil
}

// backupSnapshotter is what snapshotForBackup asks: a *raft.Raft.
type backupSnapshotter interface {
	Snapshot() raft.SnapshotFuture
}

// snapshotForBackup takes a snapshot and opens it.
func snapshotForBackup(r backupSnapshotter) (*raft.SnapshotMeta, io.ReadCloser, error) {
	f := r.Snapshot()
	if err := f.Error(); err != nil {
		return nil, nil, backupSnapshotErr(err)
	}
	meta, body, err := f.Open()
	if err != nil {
		return nil, nil, fmt.Errorf("raft backup: open the snapshot: %w", err)
	}
	return meta, body, nil
}

// backupSnapshotErr says why raft took no snapshot. Two causes clear on
// their own, so they ask for a retry: a server that has applied nothing
// since it started (raft has nothing to snapshot before its first commit),
// and a membership change raft has committed that the FSM has not passed
// yet (raft's takeSnapshot, which has no error value for it; a raft that
// words it otherwise turns this into a plain error, not a wrong backup).
func backupSnapshotErr(err error) error {
	if errors.Is(err, raft.ErrNothingNewToSnapshot) || strings.Contains(err.Error(), "wait until the configuration entry") {
		return fmt.Errorf("raft backup: %w: %v", ErrBackupRetry, err)
	}
	return fmt.Errorf("raft backup: take a snapshot: %w", err)
}

// writeBackupSnapshot writes the snapshot into dir/snapshots with raft's own
// file snapshot store, which also writes its meta.json and checksum. The
// peers field it encodes needs the transport, as raft's own does.
func writeBackupSnapshot(ctx context.Context, dir string, meta *raft.SnapshotMeta, body io.Reader, trans raft.Transport, logger hclog.Logger) (int64, error) {
	store, err := raft.NewFileSnapshotStoreWithLogger(dir, 1, logger)
	if err != nil {
		return 0, fmt.Errorf("raft backup: snapshot store: %w", err)
	}
	sink, err := store.Create(meta.Version, meta.Index, meta.Term, meta.Configuration, meta.ConfigurationIndex, trans)
	if err != nil {
		return 0, fmt.Errorf("raft backup: create the snapshot copy: %w", err)
	}
	n, err := io.Copy(sink, ctxReader{ctx, body})
	if err == nil && n != meta.Size {
		err = fmt.Errorf("copied %d bytes of a %d-byte snapshot", n, meta.Size)
	}
	if err != nil {
		_ = sink.Cancel()
		return 0, fmt.Errorf("raft backup: copy the snapshot: %w", err)
	}
	if err := sink.Close(); err != nil {
		return 0, fmt.Errorf("raft backup: write the snapshot copy: %w", err)
	}
	return n, nil
}

// copyRecoveryFiles copies every payload file and the GC's record of the
// last snapshots' payloads (recovery_store.go), and nothing else: a temp
// file is a Put or a GC record mid-write.
func copyRecoveryFiles(ctx context.Context, src, dst string) (int, error) {
	entries, err := os.ReadDir(src)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("raft backup: list %s: %w", src, err)
	}
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return 0, fmt.Errorf("raft backup: %w", err)
	}
	n := 0
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() || !(isRecoveryBlobFilename(name) || name == recoveryGCManifestName) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return n, err
		}
		raw, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			return n, fmt.Errorf("raft backup: read %s: %w", name, err)
		}
		if err := os.WriteFile(filepath.Join(dst, name), raw, 0o600); err != nil {
			return n, fmt.Errorf("raft backup: %w", err)
		}
		if name != recoveryGCManifestName {
			n++
		}
	}
	return n, nil
}

// stableReader is what writeStableStoreCopy reads of the live stable
// store (a *raftboltdb.BoltStore).
type stableReader interface {
	Get(key []byte) ([]byte, error)
	GetUint64(key []byte) (uint64, error)
}

// writeStableStoreCopy writes a stable store holding this server's term
// and last vote. The vote is read before the term, as raft writes the term
// first: a term read after a vote is never older than it. The live store is
// open; reads beside raft's writes are safe in bolt.
func writeStableStoreCopy(live stableReader, path string, snapshotTerm uint64) (uint64, error) {
	voteTerm, err := live.GetUint64(keyLastVoteTerm)
	if err != nil && !isNotFound(err) {
		return 0, fmt.Errorf("raft backup: read the last vote: %w", err)
	}
	voteCand, err := live.Get(keyLastVoteCand)
	if err != nil && !isNotFound(err) {
		return 0, fmt.Errorf("raft backup: read the last vote: %w", err)
	}
	term, err := live.GetUint64(keyCurrentTerm)
	if err != nil && !isNotFound(err) {
		return 0, fmt.Errorf("raft backup: read the term: %w", err)
	}
	// The snapshot's term is a floor: raft wrote the term before it
	// committed anything in it.
	term = max(term, snapshotTerm)
	out, err := raftboltdb.NewBoltStore(path)
	if err != nil {
		return 0, fmt.Errorf("raft backup: stable store copy: %w", err)
	}
	err = out.SetUint64(keyCurrentTerm, term)
	if err == nil && voteTerm > 0 && len(voteCand) > 0 {
		if err = out.SetUint64(keyLastVoteTerm, voteTerm); err == nil {
			err = out.Set(keyLastVoteCand, voteCand)
		}
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return 0, fmt.Errorf("raft backup: stable store copy: %w", err)
	}
	return term, nil
}

// The stable store's keys, as hashicorp/raft names them (raft.go). They
// are not exported; TestBackupRaftStableKeysAreRafts pins them against a
// store raft wrote.
var (
	keyCurrentTerm  = []byte("CurrentTerm")
	keyLastVoteTerm = []byte("LastVoteTerm")
	keyLastVoteCand = []byte("LastVoteCand")
)

func isNotFound(err error) bool {
	return errors.Is(err, raftboltdb.ErrKeyNotFound)
}

// ctxReader stops a copy when its context ends.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (r ctxReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}
