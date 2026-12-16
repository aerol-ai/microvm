package hostnet

import (
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A directory fails at open. The write-error arm needs a file that opens
// and then rejects the write: RLIMIT_FSIZE of 0 does that, and SIGXFSZ
// has to be ignored or the kernel kills the process instead of returning
// EFBIG. /dev/full is Linux-only.
func TestWriteDisableIPv6HitsTheFileSizeLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "disable_ipv6")
	if err := os.WriteFile(path, []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	signal.Ignore(syscall.SIGXFSZ)
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old) })
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 0, Max: old.Max}); err != nil {
		t.Fatal(err)
	}
	err := writeDisableIPv6(path)
	if err == nil || !strings.Contains(err.Error(), "write "+path) {
		t.Fatalf("writeDisableIPv6 = %v", err)
	}
}
