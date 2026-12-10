//go:build linux

package store

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The reason for SB_DB_WAL_SIZE_LIMIT, measured: once the WAL has left the
// page cache, commits that go over its old pages read them from disk first
// (a WAL frame is 4120 bytes, so it never covers a whole 4 KiB page), and
// commits that go past the end of a WAL cut back to 0 read nothing. This
// is the method of temp-benchmark/kvm-warm-wal-evict, which found 47 reads
// per warm create after a KVM worker's pause/resume pushed the WAL out.

// procReadBytes is read_bytes from /proc/self/io: what this process made the
// block layer read, including a buffered write's read of a partly written
// page that is not cached. ok is false where there is no such field (no
// task I/O accounting, or a sandbox such as gVisor that does not keep it).
func procReadBytes() (int64, bool) {
	raw, err := os.ReadFile("/proc/self/io")
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if v, found := strings.CutPrefix(line, "read_bytes:"); found {
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			return n, err == nil
		}
	}
	return 0, false
}

// dropFromPageCache writes the file's dirty pages and asks the kernel to
// drop all its pages, as memory-cgroup reclaim drops clean ones. It returns
// how many pages are still cached (mincore), after up to three tries.
func dropFromPageCache(t *testing.T, path string) int {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() == 0 {
		t.Fatalf("%s is empty", path)
	}
	m, err := unix.Mmap(int(f.Fd()), 0, int(fi.Size()), unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		t.Fatalf("mmap %s: %v", path, err)
	}
	defer func() { _ = unix.Munmap(m) }()
	pageSize := os.Getpagesize()
	vec := make([]byte, (len(m)+pageSize-1)/pageSize)
	cached := -1
	for try := 0; try < 3 && cached != 0; try++ {
		if err := unix.Fdatasync(int(f.Fd())); err != nil {
			t.Fatal(err)
		}
		if err := unix.Fadvise(int(f.Fd()), 0, 0, unix.FADV_DONTNEED); err != nil {
			t.Fatal(err)
		}
		if _, _, errno := unix.Syscall(unix.SYS_MINCORE, uintptr(unsafe.Pointer(&m[0])), uintptr(len(m)), uintptr(unsafe.Pointer(&vec[0]))); errno != 0 {
			t.Fatalf("mincore %s: %v", path, errno)
		}
		cached = 0
		for _, b := range vec {
			cached += int(b & 1)
		}
	}
	return cached
}

// Not parallel: read_bytes counts the whole process, so no other test may
// read from disk while it measures.
func TestWALSizeLimitAvoidsDiskReadsAfterEviction(t *testing.T) {
	if _, ok := procReadBytes(); !ok {
		t.Skip("no read_bytes in /proc/self/io here")
	}
	create := func(st *Store, id string) {
		t.Helper()
		if err := st.Create(context.Background(), sampleSandbox(id)); err != nil {
			t.Fatalf("Create %s: %v", id, err)
		}
	}
	for _, tc := range []struct {
		name  string
		opts  []Option
		reads func(int64) bool
		want  string
	}{
		{name: "unset", reads: func(n int64) bool { return n > 0 }, want: "some (the commits go over old pages)"},
		{name: "0", opts: []Option{WithWALSizeLimit(0)}, reads: func(n int64) bool { return n == 0 }, want: "none (the commits go past the end of the file)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, wal := walLimitStore(t, tc.opts...)
			// A WAL that has been around: well past its first megabyte,
			// then copied into the database, so the next commit starts it
			// again (and, with the limit, cuts the file back).
			fillWAL(t, st, wal, 1<<20)
			checkpointWAL(t, st)
			create(st, "sb-restart")
			if cached := dropFromPageCache(t, wal); cached != 0 {
				t.Skipf("%d of the WAL's pages stay in the page cache after a drop (a tmpfs?): nothing to measure", cached)
			}
			// The first commit after the drop may read the one page at
			// the end of the file in either case; the commits after it
			// are the ones that differ.
			create(st, "sb-first")
			before, _ := procReadBytes()
			for i := 0; i < 5; i++ {
				create(st, fmt.Sprintf("sb-measured-%d", i))
			}
			after, _ := procReadBytes()
			got := after - before
			t.Logf("journal_size_limit %s: 5 commits after the WAL left the page cache read %d bytes from disk (WAL now %d bytes)", tc.name, got, walBytes(t, wal))
			if !tc.reads(got) {
				t.Fatalf("5 commits read %d bytes from disk; want %s", got, tc.want)
			}
		})
	}
}
