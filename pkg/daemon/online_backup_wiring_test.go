package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// An online backup cut short by a stop leaves a partial copy of the
// database and the keys in online-backup/ next to the database
// (internal/service onlineBackupDirName). The daemon clears it when it
// starts, before any backup can run, so those files never wait on the
// disk for the next backup.
func TestRun_ClearsOnlineBackupLeftovers(t *testing.T) {
	paths := setBaseRunEnv(t)
	left := filepath.Join(filepath.Dir(paths.dbPath), "online-backup")
	if err := os.MkdirAll(filepath.Join(left, "raft"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(left, "raft", "state.bin"), []byte("keys"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runWithAutoCancel(t, 150*time.Millisecond, nil); err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	if _, err := os.Stat(left); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("online-backup/ is still there after a start: %v", err)
	}
}
