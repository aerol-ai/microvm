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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/raft"
	raftboltdb "github.com/hashicorp/raft-boltdb/v2"

	"github.com/aerol-ai/microvm/internal/raftlogdir"
	"github.com/aerol-ai/microvm/pkg/models"
)

// TestBackupRaftRestoresTheSameState takes an online backup of a server
// while placements are written, then starts a new server from the copy the
// way `sandboxd restore --bootstrap` leaves it (a restore request and a
// peers.json naming the server alone at a new address). The new server
// leads alone and holds every placement made before the backup, and every
// placement it holds has its recovery payload. It leads at a term above the
// backup's: the copy carries the term (a stable store with no term would
// lead at term 1, under a history whose last term is higher).
func TestBackupRaftRestoresTheSameState(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	dir := t.TempDir()
	cfg := testClusterConfig(t, bootTestNode, true, nil, fmt.Sprintf("http://127.0.0.1:%d", pickFreeTCPPort(t)), dir)
	c, cleanup := newTestClusterFromConfig(t, cfg)
	closed := false
	defer func() {
		if !closed {
			cleanup()
		}
	}()
	waitForLeader(t, c, 10*time.Second)
	ctx := context.Background()

	place := func(id string) error {
		return c.RecordPlacement(ctx, id, &models.CreateSandboxRequest{Image: "alpine:3.20", Name: id}, PlacementSecrets{})
	}
	var before []string
	for i := range 20 {
		id := fmt.Sprintf("sb-before-%d", i)
		if err := place(id); err != nil {
			t.Fatalf("place %s: %v", id, err)
		}
		before = append(before, id)
	}
	// Writes go on while the backup runs: the copy is of the snapshot,
	// never of files raft is writing.
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var during atomic.Int64
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if place(fmt.Sprintf("sb-during-%d", i)) == nil {
				during.Add(1)
			}
		}
	}()
	for during.Load() < 5 {
		time.Sleep(5 * time.Millisecond)
	}
	backup := filepath.Join(t.TempDir(), "raft")
	got, err := backupRaft(c, ctx, backup)
	close(stop)
	wg.Wait()
	if err != nil {
		t.Fatalf("BackupRaft: %v", err)
	}
	if got.SnapshotIndex == 0 || got.SnapshotTerm == 0 || got.SnapshotBytes == 0 {
		t.Fatalf("backup = %+v", got)
	}
	if got.RecoveryFiles < len(before) {
		t.Fatalf("copied %d recovery files, want at least %d", got.RecoveryFiles, len(before))
	}
	if got.RecoveryMissing != 0 {
		t.Fatalf("%d payloads the snapshot names are missing from the copy", got.RecoveryMissing)
	}
	// The summary the online backup writes into MANIFEST.txt is the copy's,
	// read as `sandboxd state-summary` reads it, and counts the placements.
	if sum, err := StateSummary(backup, got.SnapshotIndex); err != nil || !slices.Equal(sum, got.Summary) {
		t.Fatalf("the copy's summary %v (%v), the backup's %v", sum, err, got.Summary)
	}
	var rows int
	for _, l := range got.Summary {
		if v, ok := strings.CutPrefix(l, "state.records.Rows="); ok {
			fmt.Sscan(v, &rows)
		}
	}
	if rows < len(before) || !slices.Contains(got.Summary, fmt.Sprintf("state.raft_index=%d", got.SnapshotIndex)) {
		t.Fatalf("summary %v: %d rows, want at least %d", got.Summary, rows, len(before))
	}
	if live := c.raft.raft.CurrentTerm(); got.CurrentTerm != live || got.CurrentTerm < got.SnapshotTerm {
		t.Fatalf("copied term %d, live term %d, snapshot term %d", got.CurrentTerm, live, got.SnapshotTerm)
	}
	// The copy holds what raftBackupFiles names, and nothing else.
	var names []string
	ents, err := os.ReadDir(backup)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if want := slices.Sorted(slices.Values(raftBackupFiles)); !slices.Equal(names, want) {
		t.Fatalf("the copy holds %v, want %v", names, want)
	}
	gens := len(c.fsm.cellGenerationHistory())
	cleanup()
	closed = true

	// Start a new cell's server 0 from the copy, as a bootstrap does.
	dir2 := t.TempDir()
	raftDir := filepath.Join(dir2, "raft")
	if err := os.CopyFS(raftDir, os.DirFS(backup)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(raftDir, raftlogdir.RestoreRequestName), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", pickFreeTCPPort(t))
	peers := fmt.Sprintf("[{\"id\": %q, \"address\": %q, \"non_voter\": false}]\n", bootTestNode, addr)
	if err := os.WriteFile(raftRecoveryPeersPath(raftDir), []byte(peers), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg2 := testClusterConfig(t, bootTestNode, false, nil, fmt.Sprintf("http://127.0.0.1:%d", pickFreeTCPPort(t)), dir2)
	cfg2.RaftBindAddr, cfg2.RaftAdvertiseAddr = addr, addr
	r, cleanup2 := newTestClusterFromConfig(t, cfg2)
	defer cleanup2()
	waitForLeader(t, r, 10*time.Second)

	// The restored folder gives the backup's summary, with the new server
	// running on it.
	if sum, err := StateSummary(raftDir, got.SnapshotIndex); err != nil || !slices.Equal(sum, got.Summary) {
		t.Fatalf("the restored folder's summary %v (%v), the backup's %v", sum, err, got.Summary)
	}
	if term := r.raft.raft.CurrentTerm(); term <= got.CurrentTerm {
		t.Fatalf("the restored server leads at term %d, not above the backup's %d", term, got.CurrentTerm)
	}
	// A restore puts the history back, so the cell takes a new generation.
	// Its reason is restore: the snapshot names this server alone, so the
	// restore request decides it before the peers file does (with three
	// voters, TestBootstrapFromBackupLeadsAlone, it is recover-quorum).
	deadline := time.Now().Add(10 * time.Second)
	for r.cellGenerationMarkerPending() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	hist := r.fsm.cellGenerationHistory()
	if r.cellGenerationMarkerPending() || len(hist) != gens+1 {
		t.Fatalf("generations after the restore: %+v (pending %v), want the backup's %d and one new", hist, r.cellGenerationMarkerPending(), gens)
	}
	if last := hist[len(hist)-1]; last.Reason != CellGenerationRestore || last.CutIndex < got.SnapshotIndex {
		t.Fatalf("the new generation is %+v; want a restore that cuts at or after the snapshot's index %d", last, got.SnapshotIndex)
	}
	for _, id := range before {
		if _, ok := r.PlacementOf(id); !ok {
			t.Fatalf("%s, placed before the backup, is not in the restored cell", id)
		}
	}
	all := r.Placements()
	if len(all) < len(before) {
		t.Fatalf("restored %d placements, want at least %d", len(all), len(before))
	}
	for _, p := range all {
		if p.RecoveryRef == "" {
			t.Fatalf("%s has no recovery ref", p.SandboxID)
		}
		rec, ok, err := r.fsm.recoveryStore.Get(p.RecoveryRef)
		if err != nil || !ok || rec.Spec == nil || rec.Spec.Name != p.SandboxID {
			t.Fatalf("%s: recovery payload %s: ok=%v err=%v spec=%+v", p.SandboxID, p.RecoveryRef, ok, err, rec.Spec)
		}
	}
}

// TestBackupRaftAccountsForEveryRaftFile: every name a running server keeps
// in its Raft folder is either copied by an online backup or left out with
// a reason. A file someone adds there later fails this test until they
// decide which.
func TestBackupRaftAccountsForEveryRaftFile(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	for _, n := range raftBackupFiles {
		if _, ok := raftBackupLeftOut[n]; ok {
			t.Fatalf("%s is both copied and left out", n)
		}
	}
	c, cleanup := newTestCluster(t, "srv-files", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	if err := c.RecordPlacement(context.Background(), "sb-files", &models.CreateSandboxRequest{Image: "alpine"}, PlacementSecrets{}); err != nil {
		t.Fatal(err)
	}
	if f := c.raft.raft.Snapshot(); f.Error() != nil {
		t.Fatal(f.Error())
	}
	ents, err := os.ReadDir(c.cfg.RaftDataDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if !raftBackupAccounts(e.Name()) {
			t.Errorf("%s is in a server's Raft folder, but an online backup neither copies it (raftBackupFiles) nor leaves it out with a reason (raftBackupLeftOut)", e.Name())
		}
	}
	for _, n := range []string{"peers.json.applied.1767000000", raftlogdir.RestoreRequestName} {
		if !raftBackupAccounts(n) {
			t.Errorf("%s is not accounted for", n)
		}
	}
}

func raftBackupAccounts(name string) bool {
	if slices.Contains(raftBackupFiles, name) {
		return true
	}
	if _, ok := raftBackupLeftOut[name]; ok {
		return true
	}
	for p := range raftBackupLeftOutPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// TestBackupRaftStableKeysAreRafts pins the stable store's key names,
// which hashicorp/raft does not export, against a store raft wrote.
func TestBackupRaftStableKeysAreRafts(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newTestCluster(t, "srv-keys", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	term, err := c.raft.stableStr.GetUint64(keyCurrentTerm)
	if err != nil || term == 0 || term != c.raft.raft.CurrentTerm() {
		t.Fatalf("%s = %d, %v; raft's term is %d", keyCurrentTerm, term, err, c.raft.raft.CurrentTerm())
	}
	voteTerm, err := c.raft.stableStr.GetUint64(keyLastVoteTerm)
	if err != nil || voteTerm == 0 {
		t.Fatalf("%s = %d, %v", keyLastVoteTerm, voteTerm, err)
	}
	cand, err := c.raft.stableStr.Get(keyLastVoteCand)
	if err != nil || string(cand) == "" {
		t.Fatalf("%s = %q, %v", keyLastVoteCand, cand, err)
	}
}

func TestBackupRaftRefusals(t *testing.T) {
	ctx := context.Background()
	var nilCluster *Cluster
	if _, err := backupRaft(nilCluster, ctx, t.TempDir()); !errors.Is(err, ErrBackupNotServer) {
		t.Fatalf("nil cluster: %v", err)
	}
	if _, err := backupRaft(&Cluster{}, ctx, t.TempDir()); !errors.Is(err, ErrBackupNotServer) {
		t.Fatalf("no raft: %v", err)
	}
	if testing.Short() {
		return
	}
	// The log on a disk of its own (SB_RAFT_WAL_DIR), so the copy is kept
	// out of both live folders.
	cfg := testClusterConfig(t, "srv-refuse", true, nil, fmt.Sprintf("http://127.0.0.1:%d", pickFreeTCPPort(t)), t.TempDir())
	cfg.RaftWALDir = filepath.Join(t.TempDir(), "wal")
	c, cleanup := newTestClusterFromConfig(t, cfg)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	if !raftlogdir.HoldsLog(cfg.RaftWALDir) {
		t.Fatalf("the log is not in %s", cfg.RaftWALDir)
	}

	c.backupMu.Lock()
	_, err := backupRaft(c, ctx, t.TempDir())
	c.backupMu.Unlock()
	if !errors.Is(err, ErrBackupRunning) {
		t.Fatalf("a second backup: %v", err)
	}

	full := t.TempDir()
	if err := os.WriteFile(filepath.Join(full, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := backupRaft(c, ctx, full); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Fatalf("into a folder with a file: %v", err)
	}

	gone, cancel := context.WithCancel(ctx)
	cancel()
	canceled := filepath.Join(t.TempDir(), "raft")
	if _, err := backupRaft(c, gone, canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled backup: %v", err)
	}
	if _, err := os.Stat(canceled); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a cancelled backup left its folder: %v", err)
	}

	// One backup from BeginBackup to End: a second waits for the End, and
	// an ended one copies nothing.
	run, err := c.BeginBackup()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.BeginBackup(); !errors.Is(err, ErrBackupRunning) {
		t.Fatalf("a second backup before the first ended: %v", err)
	}
	run.End()
	run.End()
	if _, err := run.BackupRaft(ctx, filepath.Join(t.TempDir(), "raft")); err == nil || !strings.Contains(err.Error(), "has ended") {
		t.Fatalf("a copy after the end: %v", err)
	}
	if _, err := backupRaft(c, ctx, filepath.Join(t.TempDir(), "raft")); err != nil {
		t.Fatalf("a backup after the end: %v", err)
	}

	// Never in the live Raft folder or the log's, nor a folder that holds
	// one, by any path.
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(c.cfg.RaftDataDir, link); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{
		filepath.Join(c.cfg.RaftDataDir, "backup"),
		filepath.Join(c.cfg.RaftDataDir, "snapshots"),
		filepath.Dir(c.cfg.RaftDataDir),
		filepath.Join(link, "backup", "raft"),
		filepath.Join(cfg.RaftWALDir, "backup"),
		filepath.Dir(cfg.RaftWALDir),
	} {
		if _, err := backupRaft(c, ctx, dir); err == nil || !strings.Contains(err.Error(), "live Raft folder") {
			t.Errorf("a copy at %s: %v", dir, err)
		}
	}
	if _, err := os.Stat(filepath.Join(c.cfg.RaftDataDir, "backup")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused copy made its folder: %v", err)
	}
}

func TestBackupSnapshotErr(t *testing.T) {
	for _, tc := range []struct {
		err   error
		retry bool
	}{
		{raft.ErrNothingNewToSnapshot, true},
		{errors.New("cannot take snapshot now, wait until the configuration entry at 7 has been applied (have applied 6)"), true},
		{raft.ErrRaftShutdown, false},
	} {
		got := backupSnapshotErr(tc.err)
		if errors.Is(got, ErrBackupRetry) != tc.retry || !strings.Contains(got.Error(), tc.err.Error()) {
			t.Errorf("%v -> %v, retry %v", tc.err, got, tc.retry)
		}
	}
}

// TestRecoveryGCHeldKeepsBlobs: while a backup holds the GC, a snapshot's
// GC removes no payload; after the release, the next GC removes what it
// would have. Release runs once however often it is called.
func TestRecoveryGCHeldKeepsBlobs(t *testing.T) {
	s, err := newPlacementRecoveryFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ref, err := s.Put("sb-held", placementRecovery{Spec: &models.CreateSandboxRequest{Image: "alpine"}})
	if err != nil {
		t.Fatal(err)
	}
	release := s.holdGC()
	other := s.holdGC()
	if err := s.RetainSnapshotRefs(nil); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Get(ref); !ok {
		t.Fatal("the GC removed a payload while a backup held it")
	}
	release()
	release()
	if err := s.RetainSnapshotRefs(nil); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Get(ref); !ok {
		t.Fatal("one release ended both holds")
	}
	other()
	if err := s.RetainSnapshotRefs(nil); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Get(ref); ok {
		t.Fatal("the GC kept a payload no snapshot names after every hold ended")
	}
}

// TestCopyRecoveryFiles copies payloads and the GC record, and skips a
// temp file, a folder and a missing source.
func TestCopyRecoveryFiles(t *testing.T) {
	ctx := context.Background()
	if n, err := copyRecoveryFiles(ctx, filepath.Join(t.TempDir(), "none"), t.TempDir()); n != 0 || err != nil {
		t.Fatalf("no source: %d, %v", n, err)
	}
	s, err := newPlacementRecoveryFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.Put("sb-a", placementRecovery{Spec: &models.CreateSandboxRequest{Image: "a"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RetainSnapshotRefs([]string{a}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Put("sb-b", placementRecovery{Spec: &models.CreateSandboxRequest{Image: "b"}}); err != nil {
		t.Fatal(err)
	}
	for _, junk := range []string{".tmp-recovery-1", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(s.dir, junk), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(s.dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "recovery")
	n, err := copyRecoveryFiles(ctx, s.dir, dst)
	if err != nil || n != 2 {
		t.Fatalf("copied %d payloads, %v; want 2", n, err)
	}
	ents, _ := os.ReadDir(dst)
	var got []string
	for _, e := range ents {
		got = append(got, e.Name())
	}
	if !slices.Contains(got, recoveryGCManifestName) || len(got) != 3 {
		t.Fatalf("copied %v, want the 2 payloads and %s", got, recoveryGCManifestName)
	}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := copyRecoveryFiles(gone, s.dir, filepath.Join(t.TempDir(), "r")); !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled copy: %v", err)
	}
}

// TestBackupRaftFailures: a backup that cannot finish says why and lets
// the next one run. raft refuses a snapshot once it is shut down, and
// that is no reason to retry.
func TestBackupRaftFailures(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	ctx := context.Background()
	c, cleanup := newTestCluster(t, "srv-fail", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := backupRaft(c, ctx, filepath.Join(file, "raft")); err == nil {
		t.Fatal("a copy under a file")
	}
	// A failure after the snapshot copy leaves nothing: the folder the
	// backup made is gone, and an empty one it was given is empty again.
	made := filepath.Join(t.TempDir(), "raft")
	if _, err := c.backupRaftInto(ctx, made, file, c.raft.stableStr); err == nil || !strings.Contains(err.Error(), "list") {
		t.Fatalf("recovery files that cannot be listed: %v", err)
	}
	if _, err := os.Stat(made); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a failed backup left its folder: %v", err)
	}
	given := t.TempDir()
	if _, err := c.backupRaftInto(ctx, given, file, c.raft.stableStr); err == nil {
		t.Fatal("recovery files that cannot be listed")
	}
	if left, err := os.ReadDir(given); err != nil || len(left) != 0 {
		t.Fatalf("a failed backup into an empty folder left %v (%v)", left, err)
	}
	recovery := filepath.Join(c.cfg.RaftDataDir, recoveryDirName)
	if _, err := c.backupRaftInto(ctx, filepath.Join(t.TempDir(), "raft"), recovery, stubStable{fail: "CurrentTerm"}); err == nil || !strings.Contains(err.Error(), "read the term") {
		t.Fatalf("a term that cannot be read: %v", err)
	}
	if _, err := backupRaft(c, ctx, filepath.Join(t.TempDir(), "raft")); err != nil {
		t.Fatalf("the backup after the failures: %v", err)
	}
	if err := c.raft.raft.Shutdown().Error(); err != nil {
		t.Fatal(err)
	}
	if _, err := backupRaft(c, ctx, filepath.Join(t.TempDir(), "raft")); err == nil || errors.Is(err, ErrBackupRetry) || !strings.Contains(err.Error(), "take a snapshot") {
		t.Fatalf("raft shut down: %v", err)
	}
}

// TestWriteBackupSnapshot writes a whole snapshot, and refuses a short one
// without leaving it behind.
func TestWriteBackupSnapshot(t *testing.T) {
	ctx := context.Background()
	_, trans := raft.NewInmemTransport("127.0.0.1:1")
	logger := hclog.NewNullLogger()
	meta := &raft.SnapshotMeta{Version: raft.SnapshotVersionMax, Index: 5, Term: 2, Size: 10, ConfigurationIndex: 1}
	if n, err := writeBackupSnapshot(ctx, t.TempDir(), meta, strings.NewReader("0123456789"), trans, logger); n != 10 || err != nil {
		t.Fatalf("a whole snapshot: %d, %v", n, err)
	}
	dir := t.TempDir()
	if _, err := writeBackupSnapshot(ctx, dir, meta, strings.NewReader("01234"), trans, logger); err == nil || !strings.Contains(err.Error(), "copied 5 bytes of a 10-byte snapshot") {
		t.Fatalf("a short snapshot: %v", err)
	}
	if left, _ := os.ReadDir(filepath.Join(dir, "snapshots")); len(left) != 0 {
		t.Fatalf("a short snapshot left %v", left)
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := writeBackupSnapshot(ctx, file, meta, strings.NewReader("0123456789"), trans, logger); err == nil || !strings.Contains(err.Error(), "snapshot store") {
		t.Fatalf("a store under a file: %v", err)
	}
	// raft's store takes version 1 only.
	odd := *meta
	odd.Version = 99
	if _, err := writeBackupSnapshot(ctx, t.TempDir(), &odd, strings.NewReader("0123456789"), trans, logger); err == nil || !strings.Contains(err.Error(), "create the snapshot copy") {
		t.Fatalf("an unknown snapshot version: %v", err)
	}
	// The store's folder is gone by the time the copy is closed.
	dir = t.TempDir()
	body := removeAtEOF{r: strings.NewReader("0123456789"), dir: filepath.Join(dir, "snapshots")}
	if _, err := writeBackupSnapshot(ctx, dir, meta, body, trans, logger); err == nil || !strings.Contains(err.Error(), "write the snapshot copy") {
		t.Fatalf("a copy whose folder went away: %v", err)
	}
}

// removeAtEOF reads r, and removes dir when r ends.
type removeAtEOF struct {
	r   io.Reader
	dir string
}

func (x removeAtEOF) Read(p []byte) (int, error) {
	n, err := x.r.Read(p)
	if err == io.EOF {
		os.RemoveAll(x.dir)
	}
	return n, err
}

// stubSnapshotter is a raft whose snapshot fails, or opens with openErr.
type stubSnapshotter struct{ err, openErr error }

func (s stubSnapshotter) Snapshot() raft.SnapshotFuture { return s }
func (s stubSnapshotter) Error() error                  { return s.err }
func (s stubSnapshotter) Open() (*raft.SnapshotMeta, io.ReadCloser, error) {
	return nil, nil, s.openErr
}

func TestSnapshotForBackup(t *testing.T) {
	if _, _, err := snapshotForBackup(stubSnapshotter{err: raft.ErrNothingNewToSnapshot}); !errors.Is(err, ErrBackupRetry) {
		t.Fatalf("nothing to snapshot yet: %v", err)
	}
	gone := errors.New("snapshot 2-5-1 not found")
	if _, _, err := snapshotForBackup(stubSnapshotter{openErr: gone}); !errors.Is(err, gone) || !strings.Contains(err.Error(), "open the snapshot") {
		t.Fatalf("a snapshot that cannot be opened: %v", err)
	}
}

func TestCopyRecoveryFilesFailures(t *testing.T) {
	ctx := context.Background()
	src := t.TempDir()
	blob := strings.Repeat("a", 64) + ".json"
	if err := os.WriteFile(filepath.Join(src, blob), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := copyRecoveryFiles(ctx, file, t.TempDir()); err == nil || !strings.Contains(err.Error(), "list") {
		t.Fatalf("a source that is a file: %v", err)
	}
	if _, err := copyRecoveryFiles(ctx, src, filepath.Join(file, "recovery")); err == nil {
		t.Fatal("a copy under a file")
	}
	if os.Geteuid() == 0 {
		t.Skip("root reads and writes past file modes")
	}
	ro := t.TempDir()
	if err := os.Chmod(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(ro, 0o700) })
	if _, err := copyRecoveryFiles(ctx, src, ro); err == nil {
		t.Fatal("a copy into a read-only folder")
	}
	if err := os.Chmod(filepath.Join(src, blob), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := copyRecoveryFiles(ctx, src, t.TempDir()); err == nil || !strings.Contains(err.Error(), "read "+blob) {
		t.Fatalf("a payload that cannot be read: %v", err)
	}
}

// stubStable is a live stable store: its keys, or fail on one.
type stubStable struct {
	u    map[string]uint64
	b    map[string]string
	fail string
}

func (s stubStable) GetUint64(k []byte) (uint64, error) {
	if string(k) == s.fail {
		return 0, errors.New("bolt: read failed")
	}
	if v, ok := s.u[string(k)]; ok {
		return v, nil
	}
	return 0, raftboltdb.ErrKeyNotFound
}

func (s stubStable) Get(k []byte) ([]byte, error) {
	if string(k) == s.fail {
		return nil, errors.New("bolt: read failed")
	}
	if v, ok := s.b[string(k)]; ok {
		return []byte(v), nil
	}
	return nil, raftboltdb.ErrKeyNotFound
}

// TestWriteStableStoreCopy: the copy holds the live term, never below the
// snapshot's, and the last vote when there is one. A read that fails, or a
// copy that cannot be made, fails the backup.
func TestWriteStableStoreCopy(t *testing.T) {
	read := func(path string) (term, voteTerm uint64, cand string) {
		t.Helper()
		s, err := raftboltdb.NewBoltStore(path)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		term, _ = s.GetUint64(keyCurrentTerm)
		voteTerm, _ = s.GetUint64(keyLastVoteTerm)
		c, _ := s.Get(keyLastVoteCand)
		return term, voteTerm, string(c)
	}
	path := filepath.Join(t.TempDir(), "stable.bolt")
	if got, err := writeStableStoreCopy(stubStable{}, path, 4); got != 4 || err != nil {
		t.Fatalf("no live term: %d, %v", got, err)
	}
	if term, vt, cand := read(path); term != 4 || vt != 0 || cand != "" {
		t.Fatalf("copy: term %d, vote %d for %q", term, vt, cand)
	}
	live := stubStable{u: map[string]uint64{"CurrentTerm": 9, "LastVoteTerm": 8}, b: map[string]string{"LastVoteCand": "srv-1"}}
	path = filepath.Join(t.TempDir(), "stable.bolt")
	if got, err := writeStableStoreCopy(live, path, 4); got != 9 || err != nil {
		t.Fatalf("a live term above the snapshot's: %d, %v", got, err)
	}
	if term, vt, cand := read(path); term != 9 || vt != 8 || cand != "srv-1" {
		t.Fatalf("copy: term %d, vote %d for %q", term, vt, cand)
	}
	for _, key := range []string{"LastVoteTerm", "LastVoteCand", "CurrentTerm"} {
		if _, err := writeStableStoreCopy(stubStable{fail: key}, filepath.Join(t.TempDir(), "s.bolt"), 1); err == nil {
			t.Errorf("a failed read of %s", key)
		}
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := writeStableStoreCopy(stubStable{}, filepath.Join(file, "s.bolt"), 1); err == nil {
		t.Fatal("a copy under a file")
	}
}

// backupRaft is one whole online backup's Raft copy: begin, copy, end.
func backupRaft(c *Cluster, ctx context.Context, dir string) (RaftBackup, error) {
	run, err := c.BeginBackup()
	if err != nil {
		return RaftBackup{}, err
	}
	defer run.End()
	return run.BackupRaft(ctx, dir)
}

// snapshotCopyIDs is the sandboxes the snapshot copy in dir holds.
func snapshotCopyIDs(t *testing.T, dir string) map[string]bool {
	t.Helper()
	store, err := raft.NewFileSnapshotStoreWithLogger(dir, 1, hclog.NewNullLogger())
	if err != nil {
		t.Fatal(err)
	}
	list, err := store.List()
	if err != nil || len(list) != 1 {
		t.Fatalf("the copy holds %d snapshots: %v", len(list), err)
	}
	_, rc, err := store.Open(list[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	var payload struct {
		Rows []struct{ Placement struct{ SandboxID string } }
	}
	if err := gob.NewDecoder(rc).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, r := range payload.Rows {
		ids[r.Placement.SandboxID] = true
	}
	return ids
}

func placeForBackup(t *testing.T, c *Cluster, id string) {
	t.Helper()
	if err := c.RecordPlacement(context.Background(), id, &models.CreateSandboxRequest{Image: "alpine:3.20", Name: id}, PlacementSecrets{}); err != nil {
		t.Fatalf("place %s: %v", id, err)
	}
}

// TestBackupRaftTakesAFreshSnapshot: the backup takes a snapshot of its
// own, and never copies the newest one raft already has. One taken after
// the first 10 placements is older than the 10 placed after it: a backup
// of it would lose them. A payload the server has lost is counted.
func TestBackupRaftTakesAFreshSnapshot(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	ctx := context.Background()
	c, cleanup := newTestCluster(t, "srv-fresh", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	for i := range 10 {
		placeForBackup(t, c, fmt.Sprintf("sb-old-%d", i))
	}
	if err := c.raft.raft.Snapshot().Error(); err != nil {
		t.Fatal(err)
	}
	for i := range 10 {
		placeForBackup(t, c, fmt.Sprintf("sb-new-%d", i))
	}
	applied := c.raft.raft.AppliedIndex()
	dir := filepath.Join(t.TempDir(), "raft")
	got, err := backupRaft(c, ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.SnapshotIndex < applied {
		t.Fatalf("the backup's snapshot is at index %d, before the last placement's %d", got.SnapshotIndex, applied)
	}
	ids := snapshotCopyIDs(t, dir)
	for i := range 10 {
		if id := fmt.Sprintf("sb-new-%d", i); !ids[id] {
			t.Fatalf("%s, placed before the backup, is not in its snapshot", id)
		}
	}

	// A server that lost one payload: the copy says so.
	p, ok := c.PlacementOf("sb-old-0")
	if !ok || p.RecoveryRef == "" {
		t.Fatalf("sb-old-0: %+v %v", p, ok)
	}
	lost := strings.TrimPrefix(p.RecoveryRef, placementRecoveryRefPrefix) + ".json"
	if err := os.Remove(filepath.Join(c.cfg.RaftDataDir, recoveryDirName, lost)); err != nil {
		t.Fatal(err)
	}
	got, err = backupRaft(c, ctx, filepath.Join(t.TempDir(), "raft"))
	if err != nil || got.RecoveryMissing != 1 {
		t.Fatalf("a lost payload: missing %d, %v", got.RecoveryMissing, err)
	}
}

// TestBackupRaftHoldsTheGC: the GC removes nothing between the backup's
// snapshot and its copy of the payloads. In that gap a placement the
// snapshot holds is deleted, and three snapshots follow without it, which
// is when the GC would remove its payload (it keeps the last three
// snapshots' refs). The copy still has it; once the backup ends, the next
// snapshot's GC removes it.
func TestBackupRaftHoldsTheGC(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	ctx := context.Background()
	c, cleanup := newTestCluster(t, "srv-gc", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	for i := range 5 {
		placeForBackup(t, c, fmt.Sprintf("sb-gc-%d", i))
	}
	p, ok := c.PlacementOf("sb-gc-0")
	if !ok || p.RecoveryRef == "" {
		t.Fatalf("sb-gc-0: %+v %v", p, ok)
	}
	blob := strings.TrimPrefix(p.RecoveryRef, placementRecoveryRefPrefix) + ".json"
	live := filepath.Join(c.cfg.RaftDataDir, recoveryDirName, blob)
	ran := false
	c.backupAfterSnapshotHook = func() {
		ran = true
		if err := c.DeletePlacement(ctx, "sb-gc-0"); err != nil {
			t.Errorf("delete: %v", err)
		}
		for i := range placementRecoverySnapshotRefSets {
			placeForBackup(t, c, fmt.Sprintf("sb-gc-after-%d", i))
			if err := c.raft.raft.Snapshot().Error(); err != nil {
				t.Errorf("snapshot %d: %v", i, err)
			}
		}
	}
	dir := filepath.Join(t.TempDir(), "raft")
	got, err := backupRaft(c, ctx, dir)
	c.backupAfterSnapshotHook = nil
	if err != nil || !ran {
		t.Fatalf("backup: %v (hook ran %v)", err, ran)
	}
	if _, err := os.Stat(filepath.Join(dir, recoveryDirName, blob)); err != nil {
		t.Fatalf("the payload of a placement the backup's snapshot holds is not in the copy: %v", err)
	}
	if got.RecoveryMissing != 0 {
		t.Fatalf("%d payloads missing", got.RecoveryMissing)
	}
	placeForBackup(t, c, "sb-gc-last")
	if err := c.raft.raft.Snapshot().Error(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(live); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the GC kept a payload no snapshot names once the backup ended: %v", err)
	}
}

// TestCtxReaderStopsTheCopy: a cancel stops the snapshot copy by itself,
// though the body would give every byte, and leaves no copy behind.
func TestCtxReaderStopsTheCopy(t *testing.T) {
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	_, trans := raft.NewInmemTransport("127.0.0.1:1")
	meta := &raft.SnapshotMeta{Version: raft.SnapshotVersionMax, Index: 5, Term: 2, Size: 10, ConfigurationIndex: 1}
	dir := t.TempDir()
	if _, err := writeBackupSnapshot(gone, dir, meta, strings.NewReader("0123456789"), trans, hclog.NewNullLogger()); !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled copy: %v", err)
	}
	if left, _ := os.ReadDir(filepath.Join(dir, "snapshots")); len(left) != 0 {
		t.Fatalf("a cancelled copy left %v", left)
	}
	if n, err := (ctxReader{gone, strings.NewReader("x")}).Read(make([]byte, 1)); n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("read %d, %v", n, err)
	}
}

// orderStable is a live stable store that records the keys read, in
// order. before runs ahead of each read, with the reads so far, so a test
// can write between them as raft does.
type orderStable struct {
	stubStable
	reads  []string
	before func(key string, n int)
}

func (s *orderStable) note(k []byte) {
	if s.before != nil {
		s.before(string(k), len(s.reads))
	}
	s.reads = append(s.reads, string(k))
}

func (s *orderStable) GetUint64(k []byte) (uint64, error) {
	s.note(k)
	return s.stubStable.GetUint64(k)
}

func (s *orderStable) Get(k []byte) ([]byte, error) {
	s.note(k)
	return s.stubStable.Get(k)
}

// TestReadTermAndVote: the vote, the term, then the vote again. A vote
// raft is writing when the first read runs (its new term, its old
// candidate) is read again whole. One that never settles asks for a retry.
func TestReadTermAndVote(t *testing.T) {
	stable := func() *orderStable {
		return &orderStable{stubStable: stubStable{u: map[string]uint64{"CurrentTerm": 9, "LastVoteTerm": 9}, b: map[string]string{"LastVoteCand": "srv-1"}}}
	}
	s := stable()
	term, vt, vc, err := readTermAndVote(s)
	if err != nil || term != 9 || vt != 9 || string(vc) != "srv-1" {
		t.Fatalf("term %d vote %d %q: %v", term, vt, vc, err)
	}
	if want := []string{"LastVoteTerm", "LastVoteCand", "CurrentTerm", "LastVoteTerm", "LastVoteCand"}; !slices.Equal(s.reads, want) {
		t.Fatalf("reads %v, want %v", s.reads, want)
	}

	// An election: raft writes the term and the vote's term, the first
	// read sees them with the old candidate, then raft writes the new one.
	s = stable()
	s.before = func(_ string, n int) {
		switch n {
		case 0:
			s.u["CurrentTerm"], s.u["LastVoteTerm"] = 10, 10
		case 3:
			s.b["LastVoteCand"] = "srv-2"
		}
	}
	term, vt, vc, err = readTermAndVote(s)
	if err != nil || term != 10 || vt != 10 || string(vc) != "srv-2" || len(s.reads) != 10 {
		t.Fatalf("a torn vote: term %d vote %d %q after %d reads: %v", term, vt, vc, len(s.reads), err)
	}

	s = stable()
	s.before = func(key string, n int) {
		if key == "LastVoteCand" {
			s.b["LastVoteCand"] = fmt.Sprintf("srv-%d", n)
		}
	}
	if _, _, _, err := readTermAndVote(s); !errors.Is(err, ErrBackupRetry) || len(s.reads) != 5*stableReadTries {
		t.Fatalf("a vote that never settles: %v after %d reads", err, len(s.reads))
	}
	for _, key := range []string{"LastVoteTerm", "LastVoteCand"} {
		s := stable()
		s.before = func(k string, n int) {
			if n >= 3 && k == key {
				s.fail = key
			}
		}
		if _, _, _, err := readTermAndVote(s); err == nil || !strings.Contains(err.Error(), "read the last vote") {
			t.Errorf("a second read of %s that fails: %v", key, err)
		}
	}
}

// TestMissingRecoveryFiles counts each ref the snapshot copy names once,
// in rows and in the older map, and skips one that is not a payload's.
func TestMissingRecoveryFiles(t *testing.T) {
	ctx := context.Background()
	_, trans := raft.NewInmemTransport("127.0.0.1:1")
	logger := hclog.NewNullLogger()
	ref := func(c string) string { return placementRecoveryRefPrefix + strings.Repeat(c, 64) }
	var body bytes.Buffer
	if err := gob.NewEncoder(&body).Encode(fsmSnapshotPayload{
		Rows: []placementSnapshotRow{
			{Placement: Placement{SandboxID: "a", RecoveryRef: ref("a")}},
			{Placement: Placement{SandboxID: "b", RecoveryRef: ref("b")}},
			{Placement: Placement{SandboxID: "b2", RecoveryRef: ref("b")}},
			{Placement: Placement{SandboxID: "none"}},
		},
		Placements: map[string]Placement{"c": {SandboxID: "c", RecoveryRef: ref("c")}},
	}); err != nil {
		t.Fatal(err)
	}
	meta := &raft.SnapshotMeta{Version: raft.SnapshotVersionMax, Index: 5, Term: 2, Size: int64(body.Len()), ConfigurationIndex: 1}
	dir := t.TempDir()
	if _, err := writeBackupSnapshot(ctx, dir, meta, &body, trans, logger); err != nil {
		t.Fatal(err)
	}
	rec := t.TempDir()
	if err := os.WriteFile(filepath.Join(rec, strings.Repeat("a", 64)+".json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := missingRecoveryFiles(dir, rec, logger); n != 2 || err != nil {
		t.Fatalf("missing %d, %v; want b and c", n, err)
	}
	states, _ := filepath.Glob(filepath.Join(dir, "snapshots", "*", "state.bin"))
	if len(states) != 1 {
		t.Fatalf("the copy's state files: %v", states)
	}
	if err := os.Chmod(states[0], 0); err != nil {
		t.Fatal(err)
	}
	if _, err := missingRecoveryFiles(dir, rec, logger); os.Geteuid() != 0 && (err == nil || !strings.Contains(err.Error(), "open the snapshot copy")) {
		t.Fatalf("a copy it cannot open: %v", err)
	}

	if _, err := missingRecoveryFiles(t.TempDir(), rec, logger); err == nil || !strings.Contains(err.Error(), "holds 0 snapshots") {
		t.Fatalf("no snapshot: %v", err)
	}
	junk := t.TempDir()
	meta.Size = 10
	if _, err := writeBackupSnapshot(ctx, junk, meta, strings.NewReader("0123456789"), trans, logger); err != nil {
		t.Fatal(err)
	}
	if _, err := missingRecoveryFiles(junk, rec, logger); err == nil || !strings.Contains(err.Error(), "recovery refs") {
		t.Fatalf("a snapshot that is not the FSM's: %v", err)
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := missingRecoveryFiles(file, rec, logger); err == nil || !strings.Contains(err.Error(), "snapshot store") {
		t.Fatalf("a store under a file: %v", err)
	}
}

// TestOutsideRaftFolders: in a live Raft folder or holding one, by any
// path, is refused; beside it is not, nor a folder that does not exist.
func TestOutsideRaftFolders(t *testing.T) {
	root := t.TempDir()
	raftDir, wal := filepath.Join(root, "lib", "raft"), filepath.Join(root, "log")
	for _, d := range []string{raftDir, wal} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(root, "to-raft")
	if err := os.Symlink(raftDir, link); err != nil {
		t.Fatal(err)
	}
	for dir, ok := range map[string]bool{
		filepath.Join(root, "lib", "online-backup", "x", "raft"): true,
		filepath.Join(root, "lib", "raft-copy"):                  true,
		filepath.Join(raftDir, "x"):                              false,
		raftDir:                                                  false,
		filepath.Join(root, "lib"):                               false,
		filepath.Join(link, "a", "b"):                            false,
		filepath.Join(wal, "x"):                                  false,
		"/aerolvm-no-such-folder/x":                              true,
	} {
		err := outsideRaftFolders(dir, raftDir, "", wal)
		if (err == nil) != ok {
			t.Errorf("%s: %v", dir, err)
		}
	}
}

// An online backup decodes its snapshot copy for the summary inside the
// live server, so it does so only up to maxOnlineSummaryStateBytes. Above
// that it writes no state lines, and the backup itself still succeeds: a
// drill reads no lines as not checked.
func TestBackupRaftSummaryCap(t *testing.T) {
	var c Cluster
	for _, tc := range []struct {
		bytes int64
		want  bool
	}{
		// The cap is 16 MiB, written out: raising it is a decision about
		// a live server's memory, not an edit.
		{1, true},
		{16 << 20, true},
		{16<<20 + 1, false},
	} {
		if got := c.summarizesOnline(tc.bytes); got != tc.want {
			t.Errorf("a %d-byte state.bin: summarized %v, want %v", tc.bytes, got, tc.want)
		}
	}
	c.backupSummaryMaxForTest = 10
	if c.summarizesOnline(10) != true || c.summarizesOnline(11) != false {
		t.Fatal("a test's cap is not the one used")
	}
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}

	ctx := context.Background()
	live, cleanup := newTestCluster(t, "srv-summary-cap", true, nil)
	defer cleanup()
	waitForLeader(t, live, 10*time.Second)
	for i := range 5 {
		placeForBackup(t, live, fmt.Sprintf("sb-cap-%d", i))
	}
	under, err := backupRaft(live, ctx, filepath.Join(t.TempDir(), "raft"))
	if err != nil || len(under.Summary) == 0 {
		t.Fatalf("under the cap: %d lines, %v", len(under.Summary), err)
	}
	live.backupSummaryMaxForTest = under.SnapshotBytes / 2
	dir := filepath.Join(t.TempDir(), "raft")
	over, err := backupRaft(live, ctx, dir)
	if err != nil {
		t.Fatalf("over the cap the backup still succeeds: %v", err)
	}
	if over.SnapshotBytes <= live.backupSummaryMaxForTest || len(over.Summary) != 0 {
		t.Fatalf("over the cap: a %d-byte state.bin, cap %d, %d lines", over.SnapshotBytes, live.backupSummaryMaxForTest, len(over.Summary))
	}
	// The copy is whole: a summary of it on another machine still works.
	if lines, err := StateSummary(dir, over.SnapshotIndex); err != nil || len(lines) == 0 {
		t.Fatalf("the copy over the cap: %d lines, %v", len(lines), err)
	}
}
