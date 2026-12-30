package service

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/privmode"
)

// backupCluster is a server's cluster client for the online backup: its
// BackupRaft writes a small Raft copy, or fails with err.
type backupCluster struct {
	*cluster.Noop
	err   error
	calls int
	held  bool
}

// BeginBackup holds one backup at a time, as the cluster does.
func (c *backupCluster) BeginBackup() (cluster.BackupRun, error) {
	if c.held {
		return nil, cluster.ErrBackupRunning
	}
	c.held = true
	return &backupClusterRun{c: c}, nil
}

type backupClusterRun struct {
	c     *backupCluster
	ended bool
}

func (r *backupClusterRun) BackupRaft(ctx context.Context, dir string) (cluster.RaftBackup, error) {
	return r.c.BackupRaft(ctx, dir)
}

func (r *backupClusterRun) End() {
	if !r.ended {
		r.ended, r.c.held = true, false
	}
}

func (c *backupCluster) BackupRaft(_ context.Context, dir string) (cluster.RaftBackup, error) {
	c.calls++
	if c.err != nil {
		return cluster.RaftBackup{}, c.err
	}
	if err := os.MkdirAll(filepath.Join(dir, "snapshots", "3-17-1"), 0o700); err != nil {
		return cluster.RaftBackup{}, err
	}
	if err := os.WriteFile(filepath.Join(dir, "snapshots", "3-17-1", "state.bin"), []byte("snapshot"), 0o600); err != nil {
		return cluster.RaftBackup{}, err
	}
	return cluster.RaftBackup{SnapshotIndex: 17, SnapshotTerm: 3, Summary: []string{"state.raft_index=17", "state.records.Rows=2"}}, nil
}

// onlineBackupService is a server with a config folder, a data folder
// with a live Raft folder in it, and c as its cluster.
func onlineBackupService(t *testing.T, c cluster.Client) (*Service, string) {
	t.Helper()
	root := t.TempDir()
	etc, lib := filepath.Join(root, "etc"), filepath.Join(root, "lib")
	for _, d := range []string{etc, filepath.Join(lib, "raft")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(etc, "sandboxd.env"), []byte("SB_NODE_ID=server-0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lib, "raft", "raft-log.bolt"), []byte("live log"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &Service{
		cfg: config.Config{
			EnableCluster: true,
			NodeID:        "server-0",
			DBPath:        filepath.Join(lib, "state.db"),
			RaftDataDir:   filepath.Join(lib, "raft"),
		},
		cluster: c,
	}
	s.SetOnlineBackupConfigDirForTest(etc)
	return s, lib
}

// archiveFiles reads a tar.gz into its regular files' names and bodies.
func archiveFiles(t *testing.T, raw []byte) map[string]string {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	files := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return files
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			body, err := io.ReadAll(tr)
			if err != nil {
				t.Fatal(err)
			}
			files[h.Name] = string(body)
		}
	}
}

// A running server backs itself up: the archive holds the Raft copy, not
// the live Raft folder, and its SHA-256 and size are what a reader gets.
// It is on the disk only while it is written, and one backup runs at a
// time until its archive is closed.
func TestOnlineBackupWritesTheArchive(t *testing.T) {
	c := &backupCluster{Noop: cluster.NewNoop("server-0", "", "")}
	s, lib := onlineBackupService(t, c)
	stale := filepath.Join(lib, onlineBackupDirName, ".sandboxd-backup-left-by-a-crash")
	if err := os.MkdirAll(stale, 0o700); err != nil {
		t.Fatal(err)
	}

	b, err := s.OnlineBackup(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(filepath.Join(lib, onlineBackupDirName)); len(left) != 0 {
		t.Errorf("the backup folder still holds %v", left)
	}
	if _, err := s.OnlineBackup(context.Background()); !errors.Is(err, cluster.ErrBackupRunning) {
		t.Fatalf("a second backup while the first is open: %v", err)
	}
	raw, err := io.ReadAll(b)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if b.SHA256 != hex.EncodeToString(sum[:]) || b.Bytes != int64(len(raw)) {
		t.Fatalf("sha %s bytes %d, read %x and %d bytes", b.SHA256, b.Bytes, sum, len(raw))
	}
	if b.NodeID != "server-0" || !strings.HasPrefix(b.Name, "sandboxd-server-0-") || !strings.HasSuffix(b.Name, ".tar.gz") {
		t.Errorf("node %q name %q", b.NodeID, b.Name)
	}
	if b.Raft.Index != 17 || b.Raft.Term != 3 || b.Took <= 0 {
		t.Errorf("raft %+v took %v", b.Raft, b.Took)
	}
	files := archiveFiles(t, raw)
	if files["./var/lib/sandboxd/raft/snapshots/3-17-1/state.bin"] != "snapshot" {
		t.Errorf("the archive lacks the Raft copy: %v", backupArchiveNames(files))
	}
	if _, ok := files["./var/lib/sandboxd/raft/raft-log.bolt"]; ok {
		t.Error("the archive holds the live Raft log")
	}
	if m := files["./MANIFEST.txt"]; !strings.Contains(m, "raft_copy=snapshot\nraft_snapshot_index=17\nraft_snapshot_term=3\nraft_recovery_missing=0\nstate.raft_index=17\nstate.records.Rows=2\n") {
		t.Errorf("manifest:\n%s", m)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatalf("a second close: %v", err)
	}
	b2, err := s.OnlineBackup(context.Background())
	if err != nil {
		t.Fatalf("a backup after the first closed: %v", err)
	}
	b2.Close()
	if c.calls != 2 {
		t.Errorf("BackupRaft ran %d times, want 2", c.calls)
	}
}

func backupArchiveNames(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestOnlineBackupRefusals(t *testing.T) {
	t.Run("cluster mode off", func(t *testing.T) {
		s, _ := onlineBackupService(t, cluster.NewNoop("server-0", "", ""))
		if _, err := s.OnlineBackup(context.Background()); !errors.Is(err, cluster.ErrBackupNotServer) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("privilege mode split", func(t *testing.T) {
		c := &backupCluster{Noop: cluster.NewNoop("server-0", "", "")}
		s, _ := onlineBackupService(t, c)
		s.cfg.PrivilegeMode = privmode.Split
		if _, err := s.OnlineBackup(context.Background()); !errors.Is(err, ErrOnlineBackupSplit) || c.calls != 0 {
			t.Fatalf("got %v after %d Raft copies", err, c.calls)
		}
	})
	t.Run("the Raft copy fails", func(t *testing.T) {
		c := &backupCluster{Noop: cluster.NewNoop("server-0", "", ""), err: cluster.ErrBackupRetry}
		s, lib := onlineBackupService(t, c)
		if _, err := s.OnlineBackup(context.Background()); !errors.Is(err, cluster.ErrBackupRetry) {
			t.Fatalf("got %v", err)
		}
		if left, _ := os.ReadDir(filepath.Join(lib, onlineBackupDirName)); len(left) != 0 {
			t.Errorf("a failed backup left %v", left)
		}
		c.err = nil
		b, err := s.OnlineBackup(context.Background())
		if err != nil {
			t.Fatalf("a failed backup kept the next one out: %v", err)
		}
		b.Close()
	})
	t.Run("the data folder is read-only", func(t *testing.T) {
		c := &backupCluster{Noop: cluster.NewNoop("server-0", "", "")}
		s, lib := onlineBackupService(t, c)
		if err := os.Chmod(lib, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(lib, 0o700) })
		if os.Geteuid() == 0 {
			t.Skip("root writes into a read-only folder")
		}
		if _, err := s.OnlineBackup(context.Background()); err == nil || c.calls != 0 || c.held {
			t.Fatalf("got %v after %d Raft copies; still held: %v", err, c.calls, c.held)
		}
	})
	t.Run("the data folder is not a folder", func(t *testing.T) {
		c := &backupCluster{Noop: cluster.NewNoop("server-0", "", "")}
		s, lib := onlineBackupService(t, c)
		if err := os.WriteFile(filepath.Join(lib, onlineBackupDirName), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(lib, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(lib, 0o700) })
		if os.Geteuid() == 0 {
			t.Skip("root writes into a read-only folder")
		}
		if _, err := s.OnlineBackup(context.Background()); err == nil || c.calls != 0 || c.held {
			t.Fatalf("got %v after %d Raft copies; still held: %v", err, c.calls, c.held)
		}
	})
}

// At start the daemon removes what a backup cut short left: a partial
// copy of the database and the keys. A failure is logged, and the server
// goes on. A service with no database path has no such folder.
func TestRemoveOnlineBackupLeftovers(t *testing.T) {
	s, lib := onlineBackupService(t, &backupCluster{Noop: cluster.NewNoop("server-0", "", "")})
	var logs bytes.Buffer
	s.logger = slog.New(slog.NewTextHandler(&logs, nil))
	dir := filepath.Join(lib, onlineBackupDirName)
	leave := func() {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(dir, ".sandboxd-backup-1", "raft"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "sandboxd-server-0.tar.gz"), []byte("keys"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	leave()
	s.RemoveOnlineBackupLeftovers()
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the backup folder is still there: %v", err)
	}
	if _, err := os.Stat(filepath.Join(lib, "raft", "raft-log.bolt")); err != nil {
		t.Fatalf("the live Raft folder went too: %v", err)
	}
	if logs.Len() != 0 {
		t.Fatalf("a clean removal logged: %s", logs.String())
	}

	// A folder it may not change (root may change any, so the case needs
	// another user): the failure is logged.
	if os.Geteuid() != 0 {
		leave()
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		s.RemoveOnlineBackupLeftovers()
		if !strings.Contains(logs.String(), "could not remove what a backup cut short left") {
			t.Fatalf("a failed removal was not logged: %q", logs.String())
		}
	}

	(&Service{}).RemoveOnlineBackupLeftovers()
}
