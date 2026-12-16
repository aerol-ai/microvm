package ownerlease

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// A zero file-size limit lets CreateTemp make the empty temporary file and
// then refuses the body. That is the only way Write's write error is
// reachable: the temporary file is created and written inside one call.
func TestWriteStopsWhenTheFileCannotGrow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ownership-lease")
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &lim); err != nil {
		t.Fatal(err)
	}
	old := lim
	lim.Cur = 0
	// Growing past the limit delivers SIGXFSZ. Ignored, the write returns
	// EFBIG instead of killing the test process.
	signalIgnoreXFSZ()
	t.Cleanup(signalResetXFSZ)
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &lim); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old) })

	if err := Write(path, Lease{LeaseMs: 1}); err == nil {
		t.Fatal("wrote a lease past a zero file-size limit")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("lease left behind: %v", err)
	}
}
