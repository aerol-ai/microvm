package cluster

import (
	"bytes"
	"context"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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
// 1-pod trial cell is an outage. BeginBackup, then BackupRaft, is the Raft
// half of a backup that stops nothing: the running server takes a Raft
// snapshot, the kind it takes to trim its log, and writes a copy of its
// Raft state that holds the same history as that snapshot. The copy holds:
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
	// RecoveryMissing counts the payload refs the snapshot names that have
	// no file in the copy. The GC is held, so it is a payload the server
	// had already lost: a restored cell cannot fail those placements over.
	RecoveryMissing int
	// Summary is the copy's StateSummary: an online backup writes it
	// into MANIFEST.txt, and `sandboxd state-summary` prints the same
	// lines from the restored folder. Empty when state.bin is larger than
	// maxOnlineSummaryStateBytes.
	Summary []string
	Took    time.Duration
}

// maxOnlineSummaryStateBytes is the largest state.bin an online backup
// summarizes. The summary decodes the snapshot inside the live server, on
// top of the FSM the server already holds, at about 45 bytes of memory per
// byte of state.bin (a 45 MB state.bin took 1.8 GB). A server whose state
// boots well under its memory limit could be killed by its own scheduled
// backup, and a backup must never put the server it copies at risk. Above
// the cap the backup writes no state lines: a restore drill reads that as
// not checked, never as failed. 16 MiB costs about 800 MB.
const maxOnlineSummaryStateBytes = 16 << 20

// summarizesOnline says whether an online backup decodes a state.bin of
// this many bytes for its summary.
func (c *Cluster) summarizesOnline(stateBytes int64) bool {
	return stateBytes <= c.onlineSummaryMax()
}

// onlineSummaryMax is maxOnlineSummaryStateBytes, or a test's lower cap.
func (c *Cluster) onlineSummaryMax() int64 {
	if c.backupSummaryMaxForTest > 0 {
		return c.backupSummaryMaxForTest
	}
	return maxOnlineSummaryStateBytes
}

// BackupRun is one online backup on a server, from BeginBackup to End.
type BackupRun interface {
	// BackupRaft writes a copy of the server's Raft state into dir, which
	// must be empty or missing and outside the live Raft folder, while the
	// server runs (see the comment above). A failed copy leaves nothing in
	// dir.
	BackupRaft(ctx context.Context, dir string) (RaftBackup, error)
	// End lets the next backup start. It may be called again.
	End()
}

// BeginBackup reserves this server for one online backup: its Raft copy,
// and all the caller adds to it (the database copy, the archive, its
// reader), until End. A second gets ErrBackupRunning until then.
func (c *Cluster) BeginBackup() (BackupRun, error) {
	if c == nil || c.raft == nil || c.raft.raft == nil || c.fsm == nil {
		return nil, ErrBackupNotServer
	}
	if !c.backupMu.TryLock() {
		return nil, ErrBackupRunning
	}
	return &backupRun{c: c}, nil
}

type backupRun struct {
	c     *Cluster
	once  sync.Once
	ended atomic.Bool
}

func (b *backupRun) End() {
	b.once.Do(func() {
		b.ended.Store(true)
		b.c.backupMu.Unlock()
	})
}

func (b *backupRun) BackupRaft(ctx context.Context, dir string) (RaftBackup, error) {
	if b.ended.Load() {
		return RaftBackup{}, errors.New("raft backup: this backup has ended; begin another")
	}
	c := b.c
	if err := outsideRaftFolders(dir, c.cfg.RaftDataDir, c.cfg.RaftWALDir); err != nil {
		return RaftBackup{}, err
	}
	res, err := c.backupRaftInto(ctx, dir, filepath.Join(c.cfg.RaftDataDir, recoveryDirName), c.raft.stableStr)
	if err == nil && res.RecoveryMissing > 0 {
		c.logger.Warn("cluster: online backup: the snapshot names recovery payloads this server does not have; a restored cell cannot fail those placements over",
			"missing", res.RecoveryMissing, "snapshot_index", res.SnapshotIndex)
	}
	return res, err
}

// outsideRaftFolders refuses a backup folder in the live Raft folder or
// the log's own, or one that holds either: raft's snapshot store there
// would list the copy as its own, and a cleanup would remove live files.
// Links are followed as far as the path exists.
func outsideRaftFolders(dir string, live ...string) error {
	d := resolvedPath(dir)
	for _, l := range live {
		if l == "" {
			continue
		}
		if r := resolvedPath(l); pathInside(d, r) || pathInside(r, d) {
			return fmt.Errorf("raft backup: %s is in the live Raft folder %s or holds it; write the copy elsewhere", dir, l)
		}
	}
	return nil
}

// resolvedPath is p made absolute, with the links in the part of it that
// exists followed. The walk up stops at the root, which is no link. Abs
// fails only when the working folder is gone; p is then used as it is.
func resolvedPath(p string) string {
	cur := filepath.Clean(p)
	if abs, err := filepath.Abs(p); err == nil {
		cur = abs
	}
	rest := ""
	for ; cur != filepath.Dir(cur); cur = filepath.Dir(cur) {
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(r, rest)
		}
		rest = filepath.Join(filepath.Base(cur), rest)
	}
	return filepath.Join(cur, rest)
}

// pathInside reports whether p is dir or below it; both are clean.
func pathInside(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, string(filepath.Separator))+string(filepath.Separator))
}

// backupRaftInto is BackupRun.BackupRaft, with the recovery files read
// from recoverySrc and the term and vote from live. On a failure it
// removes what it wrote: the folder it made, or what it put in the empty
// one it was given.
func (c *Cluster) backupRaftInto(ctx context.Context, dir, recoverySrc string, live stableReader) (res RaftBackup, err error) {
	start := time.Now()
	entries, rerr := os.ReadDir(dir)
	if rerr == nil && len(entries) > 0 {
		return res, fmt.Errorf("raft backup: %s is not empty", dir)
	}
	made := rerr != nil
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return res, fmt.Errorf("raft backup: %w", err)
	}
	defer func() {
		if err != nil {
			clearBackupDir(dir, made)
		}
	}()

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
	if c.backupAfterSnapshotHook != nil {
		c.backupAfterSnapshotHook()
	}
	res.SnapshotIndex, res.SnapshotTerm = meta.Index, meta.Term
	logger := hclogAdapter(c.logger)
	if res.SnapshotBytes, err = writeBackupSnapshot(ctx, dir, meta, body, c.raft.transport, logger); err != nil {
		return res, err
	}
	recoveryDst := filepath.Join(dir, recoveryDirName)
	if res.RecoveryFiles, err = copyRecoveryFiles(ctx, recoverySrc, recoveryDst); err != nil {
		return res, err
	}
	if res.RecoveryMissing, err = missingRecoveryFiles(dir, recoveryDst, logger); err != nil {
		return res, err
	}
	// Read back from the copy, not the live snapshot: the lines are what a
	// restore of this archive holds. Only up to the cap: the decode runs in
	// this live server (maxOnlineSummaryStateBytes).
	if c.summarizesOnline(res.SnapshotBytes) {
		if res.Summary, err = StateSummary(dir, res.SnapshotIndex); err != nil {
			return res, err
		}
	} else if c.logger != nil {
		c.logger.Info("cluster: online backup: no state summary in MANIFEST.txt: the snapshot is larger than a live server decodes for one; a restore drill reads it as not checked",
			"state_bin_bytes", res.SnapshotBytes, "max_bytes", c.onlineSummaryMax())
	}
	if res.CurrentTerm, err = writeStableStoreCopy(live, filepath.Join(dir, raftStableFilename), meta.Term); err != nil {
		return res, err
	}
	res.Took = time.Since(start)
	return res, nil
}

// clearBackupDir removes a failed copy: the folder itself when the backup
// made it, else what is in it (it was empty).
func clearBackupDir(dir string, made bool) {
	if made {
		_ = os.RemoveAll(dir)
		return
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		_ = os.RemoveAll(filepath.Join(dir, e.Name()))
	}
}

// missingRecoveryFiles counts the payload refs the snapshot copy in dir
// names that have no file in recoveryDir. It reads the copy, not the live
// snapshot, and only the refs: gob skips every other field.
func missingRecoveryFiles(dir, recoveryDir string, logger hclog.Logger) (int, error) {
	store, err := raft.NewFileSnapshotStoreWithLogger(dir, 1, logger)
	if err != nil {
		return 0, fmt.Errorf("raft backup: snapshot store: %w", err)
	}
	list, err := store.List()
	if err != nil || len(list) != 1 {
		return 0, fmt.Errorf("raft backup: the copy holds %d snapshots, want 1: %v", len(list), err)
	}
	_, rc, err := store.Open(list[0].ID)
	if err != nil {
		return 0, fmt.Errorf("raft backup: open the snapshot copy: %w", err)
	}
	defer rc.Close()
	var refs struct {
		Rows       []struct{ Placement struct{ RecoveryRef string } }
		Placements map[string]struct{ RecoveryRef string }
	}
	if err := gob.NewDecoder(rc).Decode(&refs); err != nil {
		return 0, fmt.Errorf("raft backup: read the snapshot copy's recovery refs: %w", err)
	}
	seen := map[string]bool{}
	missing := 0
	check := func(ref string) {
		sum, ok := strings.CutPrefix(ref, placementRecoveryRefPrefix)
		if !ok || seen[ref] {
			return
		}
		seen[ref] = true
		if _, err := os.Stat(filepath.Join(recoveryDir, sum+".json")); err != nil {
			missing++
		}
	}
	for _, r := range refs.Rows {
		check(r.Placement.RecoveryRef)
	}
	for _, p := range refs.Placements {
		check(p.RecoveryRef)
	}
	return missing, nil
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
// and last vote (readTermAndVote). The live store is open; reads beside
// raft's writes are safe in bolt.
func writeStableStoreCopy(live stableReader, path string, snapshotTerm uint64) (uint64, error) {
	term, voteTerm, voteCand, err := readTermAndVote(live)
	if err != nil {
		return 0, err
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

// stableReadTries bounds readTermAndVote: a vote that changes this often is
// an election that has not settled, and the backup is retried after it.
const stableReadTries = 10

// readTermAndVote reads the last vote, the term, then the vote again, and
// starts over when the two reads of the vote differ. raft writes the term
// before the vote, and the vote's term before its candidate (persistVote),
// in separate writes. A read between those writes is torn: a new vote term
// with the old candidate. A restore into a live cell that took it could
// vote a second time in one term. Two equal reads around the term are a
// vote raft wrote whole, and the term read between them is never older
// than it.
func readTermAndVote(live stableReader) (term, voteTerm uint64, voteCand []byte, err error) {
	for range stableReadTries {
		vt, vc, err := readVote(live)
		if err != nil {
			return 0, 0, nil, err
		}
		if term, err = live.GetUint64(keyCurrentTerm); err != nil && !isNotFound(err) {
			return 0, 0, nil, fmt.Errorf("raft backup: read the term: %w", err)
		}
		vt2, vc2, err := readVote(live)
		if err != nil {
			return 0, 0, nil, err
		}
		if vt == vt2 && bytes.Equal(vc, vc2) {
			return term, vt, vc, nil
		}
	}
	return 0, 0, nil, fmt.Errorf("raft backup: %w: the last vote changed on each of %d reads (an election is running)", ErrBackupRetry, stableReadTries)
}

func readVote(live stableReader) (uint64, []byte, error) {
	voteTerm, err := live.GetUint64(keyLastVoteTerm)
	if err != nil && !isNotFound(err) {
		return 0, nil, fmt.Errorf("raft backup: read the last vote: %w", err)
	}
	voteCand, err := live.Get(keyLastVoteCand)
	if err != nil && !isNotFound(err) {
		return 0, nil, fmt.Errorf("raft backup: read the last vote: %w", err)
	}
	return voteTerm, voteCand, nil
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
