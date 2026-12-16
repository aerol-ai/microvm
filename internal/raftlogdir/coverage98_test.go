package raftlogdir

import (
	"path/filepath"
	"testing"
)

// syncDir's open error is the crash window after the record is renamed:
// the directory has to disappear between the rename and the fsync. A
// missing path is that same open failure, without the race.
func TestSyncDirOpenFailure(t *testing.T) {
	if err := syncDir(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("synced a directory that is not there")
	}
}
