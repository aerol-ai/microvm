//go:build linux && (amd64 || arm64)

package main

import (
	"os"
	"syscall"
	"testing"
)

// The case walcore is for: pages dropped from the cache (fdatasync, then
// POSIX_FADV_DONTNEED, what memory-cgroup reclaim does to clean pages)
// count as not resident, and a read brings them back. A file system that
// keeps every page (tmpfs) cannot show it, so the test skips there.
func TestResidentSeesDroppedPages(t *testing.T) {
	const fadvDontNeed = 4
	p := writeFile(t, 64*os.Getpagesize())
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Fdatasync(int(f.Fd())); err != nil {
		t.Fatal(err)
	}
	if _, _, e := syscall.Syscall6(syscall.SYS_FADVISE64, f.Fd(), 0, 0, fadvDontNeed, 0, 0); e != 0 {
		t.Fatalf("fadvise: %v", e)
	}
	res, size, err := resident(p)
	if err != nil {
		t.Fatal(err)
	}
	if res == size {
		t.Skipf("the file system kept every page after DONTNEED (tmpfs?): %d of %d", res, size)
	}
	if _, err := os.ReadFile(p); err != nil {
		t.Fatal(err)
	}
	again, _, err := resident(p)
	if err != nil {
		t.Fatal(err)
	}
	if again != size {
		t.Errorf("after DONTNEED %d of %d resident; after a read %d, want all", res, size, again)
	}
}
