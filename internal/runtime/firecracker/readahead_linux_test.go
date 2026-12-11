//go:build linux

package firecracker

import (
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// cachedBytes is how much of f, a file of size bytes, is in the page cache.
func cachedBytes(t *testing.T, f *os.File, size int64) int64 {
	t.Helper()
	m, err := unix.Mmap(int(f.Fd()), 0, int(size), unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(m)
	page := int64(os.Getpagesize())
	vec := make([]byte, (size+page-1)/page)
	// x/sys/unix has no Mincore wrapper for Linux.
	if _, _, e := unix.Syscall(unix.SYS_MINCORE, uintptr(unsafe.Pointer(&m[0])), uintptr(len(m)), uintptr(unsafe.Pointer(&vec[0]))); e != 0 {
		t.Fatal(e)
	}
	var n int64
	for _, v := range vec {
		n += int64(v&1) * page
	}
	return n
}

// The guest decides where its memory's holes are. Written one page in
// every 64 KiB, a memory file is all small holes: when the hash read
// through holes under 64 KiB, the start verify cached the whole file in
// sandboxd's memory cgroup, 16 times its data. It must cache the data and
// no hole, and so must the readahead it asks for.
func TestHashFileCachesOnlyTheDataOfAFileOfSmallHoles(t *testing.T) {
	const size = 16 << 20
	path := filepath.Join(t.TempDir(), "snapshot.memory")
	runs := onePagePer64KRuns(size)
	writeSparseFile(t, path, size, runs)
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := unix.Fadvise(int(f.Fd()), 0, 0, unix.FADV_DONTNEED); err != nil {
		t.Fatal(err)
	}
	if n := cachedBytes(t, f, size); n != 0 {
		t.Skipf("%d bytes still cached after FADV_DONTNEED (tmpfs keeps them)", n)
	}
	data := writtenBytes(size, runs)
	var listed int64
	for _, r := range dataRanges(f, size) {
		listed += r.end - r.start
	}
	if listed != data {
		t.Skipf("the filesystem lists %d bytes of data for %d written: it does not keep these holes", listed, data)
	}

	if _, _, err := hashFile(path); err != nil {
		t.Fatalf("hashFile: %v", err)
	}
	if n := cachedBytes(t, f, size); n > data {
		t.Fatalf("hashFile cached %d bytes of a %d-byte file with %d bytes of data", n, int64(size), data)
	}
}
