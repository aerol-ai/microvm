//go:build linux && (amd64 || arm64)

package main

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
	"unsafe"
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

// mincoreSays is the test's own mincore(2) call, apart from walcore's code,
// so a break planted in resident() can't bend the yardstick too. It returns
// the cached bytes in [off, off+n) and outside it, with the last page
// counted only as far as the file goes.
func mincoreSays(t *testing.T, p string, off, n int64) (in, out int64) {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	size := fi.Size()
	m, err := syscall.Mmap(int(f.Fd()), 0, int(size), syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Munmap(m)
	page := int64(os.Getpagesize())
	vec := make([]byte, (size+page-1)/page)
	if _, _, e := syscall.Syscall(syscall.SYS_MINCORE, uintptr(unsafe.Pointer(&m[0])), uintptr(len(m)), uintptr(unsafe.Pointer(&vec[0]))); e != 0 {
		t.Fatalf("mincore: %v", e)
	}
	for i, v := range vec {
		if v&1 == 0 { // mincore(2): bit 0 is "in core"; the rest are reserved
			continue
		}
		start := int64(i) * page
		b := min(start+page, size) - start
		if start >= off && start < off+n {
			in += b
		} else {
			out += b
		}
	}
	return in, out
}

// measure asks mincore, then walcore, then mincore again. When the two
// mincore answers match, the cache held still, and walcore must agree with
// it to the byte or the test fails. stable false: the cache moved between
// the calls; sample again.
func measure(t *testing.T, p string, off, n int64) (in, out int64, stable bool) {
	t.Helper()
	in, out = mincoreSays(t, p, off, n)
	res, _, err := resident(p)
	if err != nil {
		t.Fatal(err)
	}
	if in2, out2 := mincoreSays(t, p, off, n); in2 != in || out2 != out {
		return in, out, false
	}
	if res != in+out {
		t.Fatalf("walcore counts %d bytes cached; mincore itself says %d (%d in [%d, %d), %d outside)", res, in+out, in, off, off+n, out)
	}
	return in, out, true
}

// where names the kernel and the file system p is on, for a skip message.
func where(p string) string {
	rel, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	fs := "file system unknown"
	var st syscall.Statfs_t
	if syscall.Statfs(p, &st) == nil {
		fs = fmt.Sprintf("file system magic %#x", st.Type)
		if st.Type == 0x01021994 {
			fs += " (tmpfs)"
		}
	}
	return fmt.Sprintf("kernel %s, %s", strings.TrimSpace(string(rel)), fs)
}

// Why a test can find no clean drop to check walcore against: DONTNEED
// drops only page-cache folios that lie wholly inside the range
// (find_lock_entries), tmpfs keeps every page, and a busy machine can drop
// pages outside the range too.
const keptWhy = "no clean drop to check walcore against; DONTNEED drops only whole page-cache folios inside the range, " +
	"tmpfs keeps every page, and a busy machine can drop pages outside the range too"

// The case walcore is for: pages dropped from the cache count as not
// resident, and a read brings them back. A whole-file drop covers every
// folio, so only tmpfs keeps the pages; the test skips only when its own
// mincore call says the kernel kept them all.
func TestResidentSeesDroppedPages(t *testing.T) {
	size := int64(64 * os.Getpagesize())
	p := writeFile(t, int(size))
	var in int64
	for try := 1; ; try++ {
		dropPages(t, p, 0, 0)
		var stable bool
		if in, _, stable = measure(t, p, 0, size); stable && in < size {
			break
		}
		if try == 3 {
			t.Skipf("mincore itself says %d of %d bytes cached after DONTNEED, three times (%s): %s", in, size, where(p), keptWhy)
		}
	}
	if _, err := os.ReadFile(p); err != nil {
		t.Fatal(err)
	}
	if again, _, stable := measure(t, p, 0, size); stable && again != size {
		t.Errorf("after DONTNEED %d of %d cached; after a read %d, want all", in, size, again)
	}
}

// The count is exact, page by page, at this machine's page size (one built
// in, such as 16 KiB, miscounts on 4 KiB Linux): half the file dropped is
// half the file, and a last page the file fills only in part counts its
// own bytes, not a whole page.
//
// The ranges are in 2 MiB steps. A page-cache folio (a run of pages the
// kernel caches and drops as one) is at most 2 MiB with 4 KiB pages, and it
// starts at a multiple of its own size, so each one lies wholly inside or
// outside these ranges and DONTNEED drops just the range. On GitHub's
// runner (Linux 7.0) a 256 KiB file sat in one folio, and a DONTNEED of
// half of it dropped nothing.
//
// Every try checks walcore against the test's own mincore call. A case
// passes only when that call shows the drop happened as asked; after three
// tries without one (the kernel kept the pages, or a busy machine dropped
// some of the rest too) it skips with the counts.
func TestResidentCountsExactly(t *testing.T) {
	const step = 2 << 20
	for _, tc := range []struct {
		name               string
		size, off, n, want int64
	}{
		{"the second half dropped", 2 * step, step, step, step},
		{"the first half dropped, the last page part full", 2*step + 100, 0, step, step + 100},
		{"all but the part-full last page dropped", 2*step + 100, 0, 2 * step, 100},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := writeFile(t, int(tc.size))
			var in, out int64
			for try := 1; try <= 3; try++ {
				// All of it back in the cache, then the range out.
				if _, err := os.ReadFile(p); err != nil {
					t.Fatal(err)
				}
				dropPages(t, p, tc.off, tc.n)
				var stable bool
				if in, out, stable = measure(t, p, tc.off, tc.n); stable && in == 0 && out == tc.want {
					return
				}
			}
			t.Skipf("after dropping %d bytes at %d, three times, mincore itself says %d of them and %d of the other %d bytes cached (%s): %s",
				tc.n, tc.off, in, out, tc.want, where(p), keptWhy)
		})
	}
}
