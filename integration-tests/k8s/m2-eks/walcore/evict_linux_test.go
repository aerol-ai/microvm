//go:build linux && (amd64 || arm64)

package main

import (
	"os"
	"syscall"
	"testing"
)

// dropPages drops the file's pages in [off, off+n) from the page cache
// (n 0: to the end): fdatasync, then POSIX_FADV_DONTNEED, what
// memory-cgroup reclaim does to clean pages.
func dropPages(t *testing.T, p string, off, n int64) {
	t.Helper()
	const fadvDontNeed = 4
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Fdatasync(int(f.Fd())); err != nil {
		t.Fatal(err)
	}
	if _, _, e := syscall.Syscall6(syscall.SYS_FADVISE64, f.Fd(), uintptr(off), uintptr(n), fadvDontNeed, 0, 0); e != 0 {
		t.Fatalf("fadvise: %v", e)
	}
}

// The case walcore is for: pages dropped from the cache count as not
// resident, and a read brings them back. A file system that keeps every
// page (tmpfs) cannot show it, so the test skips there.
func TestResidentSeesDroppedPages(t *testing.T) {
	p := writeFile(t, 64*os.Getpagesize())
	dropPages(t, p, 0, 0)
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

// The count is exact, page by page, at this machine's page size (one built
// in, such as 16 KiB, miscounts on 4 KiB Linux): half the pages dropped is
// half the file, and a last page the file fills only in part counts its
// own bytes, not a whole page. Up to three tries, as a busy machine can
// drop a page of the kept half too.
func TestResidentCountsExactly(t *testing.T) {
	page := int64(os.Getpagesize())
	for _, tc := range []struct {
		name               string
		size, off, n, want int64
	}{
		{"the second half dropped", 64 * page, 32 * page, 32 * page, 32 * page},
		{"the first half dropped, the last page part full", 64*page + 100, 0, 32 * page, 32*page + 100},
		{"all but the part-full last page dropped", 64*page + 100, 0, 64 * page, 100},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := writeFile(t, int(tc.size))
			var res int64
			for try := 1; try <= 3; try++ {
				// All of it back in the cache, then the range out.
				if _, err := os.ReadFile(p); err != nil {
					t.Fatal(err)
				}
				dropPages(t, p, tc.off, tc.n)
				var err error
				if res, _, err = resident(p); err != nil {
					t.Fatal(err)
				}
				if res == tc.size {
					t.Skipf("the file system kept every page after DONTNEED (tmpfs?): %d of %d", res, tc.size)
				}
				if res == tc.want {
					return
				}
			}
			t.Errorf("res %d of %d after dropping %d bytes at %d, three times; want %d", res, tc.size, tc.n, tc.off, tc.want)
		})
	}
}
