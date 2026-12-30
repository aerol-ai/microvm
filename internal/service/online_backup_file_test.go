package service

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/backupcrypt"
)

// With SB_BACKUP_RECIPIENTS_FILE the server reads its recipients again for
// every backup (#2667), so the operator's change reaches it with no
// restart. A file that does not parse fails the backup, and leaves
// nothing; a missing one is no recipient (the backup job then refuses
// the plain backup when the cell's spec names keys).
func TestOnlineBackupReadsTheRecipientsFile(t *testing.T) {
	first, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	second, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	c := &backupCluster{Noop: cluster.NewNoop("server-0", "", "")}
	s, lib := onlineBackupService(t, c)
	file := filepath.Join(t.TempDir(), "recipients")
	s.cfg.BackupRecipientsFile = file
	backup := func() (*OnlineBackup, []byte, error) {
		t.Helper()
		b, err := s.OnlineBackup(context.Background())
		if err != nil {
			return nil, nil, err
		}
		defer b.Close()
		raw, err := io.ReadAll(b)
		return b, raw, err
	}
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	if b, _, err := backup(); err != nil || b.Format != backupcrypt.FormatPlain {
		t.Fatalf("no file yet: %v, %+v", err, b)
	}
	write("customer=" + first.Recipient().String())
	b, raw, err := backup()
	if err != nil || b.Format != backupcrypt.FormatAge {
		t.Fatalf("the file: %v, %+v", err, b)
	}
	if _, _, err := backupcrypt.Open(bytes.NewReader(raw), []age.Identity{first}); err != nil {
		t.Fatalf("the file's key: %v", err)
	}
	// The operator rewrote the file: the next backup takes the new key,
	// with no restart.
	write("customer=" + second.Recipient().String() + "\n")
	b, raw, err = backup()
	if err != nil || !strings.Contains(b.Recipients, "age1pq-sha256:") {
		t.Fatalf("the new file: %v, %+v", err, b)
	}
	if _, _, err := backupcrypt.Open(bytes.NewReader(raw), []age.Identity{first}); err == nil {
		t.Fatal("the old key opens a backup taken after the change")
	}
	if _, _, err := backupcrypt.Open(bytes.NewReader(raw), []age.Identity{second}); err != nil {
		t.Fatalf("the new key: %v", err)
	}
	for name, content := range map[string]string{
		"a typo":   "customer=age1pq1typo",
		"too long": strings.Repeat("x", maxRecipientsFile+1),
	} {
		write(content)
		if _, _, err := backup(); err == nil || !strings.Contains(err.Error(), "the recipients file") {
			t.Fatalf("%s: %v, want the backup to fail", name, err)
		}
		if left, _ := os.ReadDir(filepath.Join(lib, onlineBackupDirName)); len(left) != 0 {
			t.Fatalf("%s: the staging folder holds %v", name, left)
		}
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(file, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := backup(); err == nil || !strings.Contains(err.Error(), "the recipients file") {
		t.Fatalf("a folder where the file goes: %v", err)
	}
}
