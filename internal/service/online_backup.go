package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/nodeops"
	"github.com/aerol-ai/microvm/internal/privmode"
	"github.com/aerol-ai/microvm/internal/version"
	"github.com/aerol-ai/microvm/pkg/backupcrypt"
)

// ErrOnlineBackupSplit: in privilege mode split sandboxd runs as its own
// user, and a backup reads root's env files and key. `sandboxd backup`,
// run as root, backs such a node up.
var ErrOnlineBackupSplit = errors.New("online backup: this node runs in privilege mode split, so sandboxd cannot read the config folder a backup holds; run `sudo sandboxd backup --stop` on the node")

// ErrOnlineBackupNoSpace: the disk the backup is staged on (next to the
// database) may not hold it (nodeops.ErrBackupNoSpace). Nothing was
// written.
var ErrOnlineBackupNoSpace = nodeops.ErrBackupNoSpace

// raftBackuper is a cluster client that can copy its Raft state while it
// runs: a server's *cluster.Cluster. Noop is not one, and a worker's or a
// gateway's answers cluster.ErrBackupNotServer.
type raftBackuper interface {
	BeginBackup() (cluster.BackupRun, error)
}

// onlineBackupDirName is the folder, next to the database, where the
// server writes an archive before it sends it. Only one backup runs at a
// time (cluster.Cluster.BeginBackup, until the archive is closed), so
// whatever the folder holds when one starts is left from a crash, and is
// removed.
const onlineBackupDirName = "online-backup"

// OnlineBackup is one archive a running server wrote of itself: what the
// backup route streams. Read it, then Close it. The file is already gone
// from the folder, so the archive, which holds the server's keys, is on
// the disk only while it is written; Close frees it and lets the next
// backup start.
type OnlineBackup struct {
	NodeID string
	// Name is a file name for the archive.
	Name   string
	Bytes  int64
	SHA256 string
	// Format is backupcrypt.FormatAge when the server encrypted the
	// archive for its SB_BACKUP_RECIPIENTS, and FormatPlain otherwise.
	// Recipients names them (backupcrypt.Describe); empty when plain.
	Format     string
	Recipients string
	Raft       nodeops.RaftSnapshotInfo
	Took       time.Duration

	file    *os.File
	release func()
}

// SetOnlineBackupConfigDirForTest points the backup at a config folder
// other than /etc/sandboxd, for the API's tests.
func (s *Service) SetOnlineBackupConfigDirForTest(dir string) { s.onlineBackupConfigDir = dir }

// RemoveOnlineBackupLeftovers removes what an online backup left when the
// server stopped part way (onlineBackupDirName): a partial copy of the
// database, the Raft state and the keys. The daemon calls it at start,
// before any backup can run, so such files do not wait on the disk for
// the next backup to clear them. A failure is logged, not returned: it
// must not stop the server, and the next backup clears the folder too.
func (s *Service) RemoveOnlineBackupLeftovers() {
	if s.cfg.DBPath == "" {
		return
	}
	if err := os.RemoveAll(filepath.Join(filepath.Dir(s.cfg.DBPath), onlineBackupDirName)); err != nil && s.logger != nil {
		s.logger.Warn("online backup: could not remove what a backup cut short left", "error", err)
	}
}

func (b *OnlineBackup) Read(p []byte) (int, error) { return b.file.Read(p) }

// Close frees the archive and ends the backup. It may be called again.
func (b *OnlineBackup) Close() error {
	err := b.file.Close()
	b.release()
	if errors.Is(err, os.ErrClosed) {
		return nil
	}
	return err
}

// OnlineBackup backs this server up while it runs, as `sandboxd backup`
// does, with its Raft state from a fresh snapshot
// (cluster.BackupRun.BackupRaft): nothing stops. One runs at a time, held
// by the cluster from the snapshot to the close of the archive: a second
// answers cluster.ErrBackupRunning until then.
func (s *Service) OnlineBackup(ctx context.Context) (*OnlineBackup, error) {
	rb, ok := s.Cluster().(raftBackuper)
	if !ok {
		return nil, cluster.ErrBackupNotServer
	}
	if s.cfg.PrivilegeMode == privmode.Split {
		return nil, ErrOnlineBackupSplit
	}
	run, err := rb.BeginBackup()
	if err != nil {
		return nil, err
	}
	b, err := s.writeOnlineBackup(ctx, run)
	if err != nil {
		run.End()
		return nil, err
	}
	b.release = run.End
	return b, nil
}

func (s *Service) writeOnlineBackup(ctx context.Context, run cluster.BackupRun) (*OnlineBackup, error) {
	start := time.Now()
	dir := filepath.Join(filepath.Dir(s.cfg.DBPath), onlineBackupDirName)
	if err := os.RemoveAll(dir); err != nil {
		return nil, fmt.Errorf("online backup: clear %s: %w", dir, err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("online backup: %w", err)
	}
	b := &OnlineBackup{
		NodeID: s.cfg.NodeID,
		Name:   fmt.Sprintf("sandboxd-%s-%s.tar.gz", s.cfg.NodeID, start.UTC().Format("20060102T150405Z")),
		Format: backupcrypt.FormatPlain,
	}
	rs, err := s.backupRecipients()
	if err != nil {
		return nil, err
	}
	if len(rs) > 0 {
		// Encrypted as nodeops writes it: the file in the folder is never
		// the plain archive, and neither is what the route sends.
		b.Name += ".age"
		b.Format, b.Recipients = backupcrypt.FormatAge, backupcrypt.Describe(rs)
	}
	out := filepath.Join(dir, b.Name)
	// Gone from the folder whatever happens below: the open file is all
	// that is left of it.
	defer os.Remove(out)
	res, err := nodeops.Backup(ctx, nodeops.BackupOptions{
		Output:     out,
		ConfigDir:  s.onlineBackupConfigDir,
		StateDB:    s.cfg.DBPath,
		RaftDir:    s.cfg.RaftDataDir,
		Version:    version.Version,
		Recipients: rs,
		RaftSnapshot: func(ctx context.Context, dir string) (nodeops.RaftSnapshotInfo, error) {
			r, err := run.BackupRaft(ctx, dir)
			return nodeops.RaftSnapshotInfo{Index: r.SnapshotIndex, Term: r.SnapshotTerm, RecoveryMissing: r.RecoveryMissing, Summary: r.Summary}, err
		},
	})
	if err != nil {
		return nil, err
	}
	f, err := os.Open(out)
	if err != nil {
		return nil, fmt.Errorf("online backup: %w", err)
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("online backup: read the archive: %w", err)
	}
	b.file, b.Bytes, b.SHA256 = f, n, hex.EncodeToString(h.Sum(nil))
	b.Raft, b.Took = res.Raft, time.Since(start)
	return b, nil
}

// maxRecipientsFile bounds the recipients file: four post-quantum keys
// are about 8 KiB.
const maxRecipientsFile = 64 << 10

// backupRecipients are the keys this backup is encrypted for: the env's,
// or the file's (SB_BACKUP_RECIPIENTS_FILE), read again for every backup
// so a change reaches a running server. With the file named, the backup
// fails unless it reads keys from it: a missing, unreadable or empty
// file, or one that does not parse, fails it, so it never goes on plain
// or for a part of the keys. That holds for every online backup, not only
// the scheduled job's, which checks the format again (--require-format):
// `aerolvm backup` of a cell whose ConfigMap was deleted gets an error,
// not a plain archive. Only a server with neither variable backs up
// plain. The offline `sandboxd backup` reads neither (microvm #2738).
func (s *Service) backupRecipients() ([]backupcrypt.Recipient, error) {
	path := s.cfg.BackupRecipientsFile
	if path == "" {
		return s.cfg.BackupRecipients, nil
	}
	fail := func(err error) error {
		return fmt.Errorf("online backup: the recipients file %s (SB_BACKUP_RECIPIENTS_FILE): %w; the server backs up plain only with no recipients setting at all", path, err)
	}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fail(errors.New("it is missing (on Kubernetes: the cell's backup-recipients ConfigMap is gone)"))
	}
	if err != nil {
		return nil, fail(err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxRecipientsFile+1))
	if err == nil && len(raw) > maxRecipientsFile {
		err = fmt.Errorf("over %d bytes", maxRecipientsFile)
	}
	if err != nil {
		return nil, fail(err)
	}
	rs, err := backupcrypt.ParseRecipients(string(raw))
	if err == nil && len(rs) == 0 {
		err = errors.New("it names no key")
	}
	if err != nil {
		return nil, fail(err)
	}
	return rs, nil
}
