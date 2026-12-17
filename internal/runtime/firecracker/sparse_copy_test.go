package firecracker

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// diskUseChecked says whether a test may assert how much disk a copy uses.
// Only on Linux, where Firecracker runs: ext4, xfs, btrfs and tmpfs keep
// every zero block a writer skips as a hole. macOS's APFS decides for
// itself: it fills a gap under about 16 MiB with real zero blocks, and a
// write into a hole made by truncate allocates the whole file.
var diskUseChecked = runtime.GOOS == "linux"

// allocated is how much of the disk path really uses, as opposed to its size.
func allocated(t *testing.T, path string) int64 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Skip("no block counts on this platform")
	}
	return int64(st.Blocks) * 512
}

func fileDigest(t *testing.T, path string) [32]byte {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

// sparseDisk writes a file shaped like a VM disk: size bytes, mostly holes,
// with a little data at these offsets (some not block-aligned) and one MiB
// of zeros written out as real blocks. It skips the test on a filesystem
// that keeps no holes, where sparseness cannot be measured.
func sparseDisk(t *testing.T, path string, size int64, data map[int64]string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	if allocated(t, path) >= size/2 {
		t.Skip("this filesystem keeps no holes")
	}
	if _, err := f.WriteAt(make([]byte, 1<<20), 8<<20); err != nil {
		t.Fatal(err)
	}
	for off, s := range data {
		if _, err := f.WriteAt([]byte(s), off); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
}

// The regression: Stop and Start copy a 10 GiB rootfs that holds a few
// hundred MiB. A plain copy wrote every zero, so each copy took the full
// size on the host. The copy must hold the same bytes and use no more disk
// than the data needs, even where the source wrote its zeros out.
func TestCopyFileKeepsTheCopySparse(t *testing.T) {
	const size = 64 << 20
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "rootfs.ext4"), filepath.Join(dir, "copy.ext4")
	sparseDisk(t, src, size, map[int64]string{
		0:            "ext4 superblock",
		5000:         "not block-aligned",
		40<<20 + 123: "a file the guest wrote",
		size - 4:     "tail",
	})
	if err := copyFile(src, dst); err != nil {
		t.Fatalf("copyFile: %v", err)
	}

	if fileDigest(t, dst) != fileDigest(t, src) {
		t.Fatal("the copy's bytes differ from the source's")
	}
	si, _ := os.Stat(src)
	di, _ := os.Stat(dst)
	if di.Size() != size || di.Mode().Perm() != si.Mode().Perm() {
		t.Fatalf("copy size %d mode %v, want %d %v", di.Size(), di.Mode().Perm(), int64(size), si.Mode().Perm())
	}
	// Four blocks hold data. The source also has a MiB of written zeros,
	// which the copy leaves as a hole.
	if got, srcUse := allocated(t, dst), allocated(t, src); diskUseChecked && (got > 256<<10 || got >= srcUse) {
		t.Fatalf("the copy uses %d bytes of disk (source %d) for a %d-byte file with four blocks of data", got, srcUse, int64(size))
	}
}

// Where the filesystem cannot list holes, the whole file is one range and
// the zero-block check alone must keep the copy sparse and correct.
func TestCopySparseWithoutHoleListing(t *testing.T) {
	const size = 16 << 20
	dir := t.TempDir()
	srcPath, dstPath := filepath.Join(dir, "src"), filepath.Join(dir, "dst")
	sparseDisk(t, srcPath, size, map[int64]string{12345: "data", 9 << 20: "more"})
	src, err := os.Open(srcPath)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	dst, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := copySparse(dst, src, []byteRange{{0, size}}, size); err != nil {
		t.Fatalf("copySparse: %v", err)
	}
	if err := dst.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := dst.Close(); err != nil {
		t.Fatal(err)
	}
	if fileDigest(t, dstPath) != fileDigest(t, srcPath) {
		t.Fatal("the copy's bytes differ from the source's")
	}
	if got := allocated(t, dstPath); diskUseChecked && got > 256<<10 {
		t.Fatalf("the copy uses %d bytes of disk for two blocks of data", got)
	}
}

func TestDataRanges(t *testing.T) {
	const size = 32 << 20
	dir := t.TempDir()
	path := filepath.Join(dir, "disk")
	offsets := map[int64]string{100: "a", 20 << 20: "b", size - 1: "c"}
	sparseDisk(t, path, size, offsets)
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	ranges := dataRanges(f, size)

	var covered, last int64
	for _, r := range ranges {
		if r.start < last || r.end <= r.start || r.end > size {
			t.Fatalf("ranges are not in order and inside the file: %v", ranges)
		}
		covered += r.end - r.start
		last = r.end
	}
	for off := range offsets {
		in := false
		for _, r := range ranges {
			in = in || (off >= r.start && off < r.end)
		}
		if !in {
			t.Errorf("data at %d is in no range: %v", off, ranges)
		}
	}
	// The holes between are skipped without being read, where the
	// filesystem lists them (Linux and macOS filesystems all do).
	if covered >= size {
		t.Logf("this filesystem lists no holes; dataRanges read the whole file")
	}

	t.Run("a file that is all hole has nothing to read", func(t *testing.T) {
		hole := filepath.Join(dir, "hole")
		if err := os.WriteFile(hole, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(hole, size); err != nil {
			t.Fatal(err)
		}
		hf, err := os.Open(hole)
		if err != nil {
			t.Fatal(err)
		}
		defer hf.Close()
		var n int64
		for _, r := range dataRanges(hf, size) {
			n += r.end - r.start
		}
		if n == size {
			t.Skip("this filesystem lists no holes")
		}
		if n != 0 {
			t.Fatalf("an all-hole file has %d bytes of data ranges", n)
		}
	})
	t.Run("a file that cannot seek is read whole", func(t *testing.T) {
		cf, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		cf.Close()
		if got := dataRanges(cf, size); len(got) != 1 || got[0] != (byteRange{0, size}) {
			t.Fatalf("dataRanges of a closed file = %v, want the whole file", got)
		}
	})
}

// recordingDest is a copyFileDest that remembers each write.
type recordingDest struct {
	writes []byteRange
	err    error
}

func (r *recordingDest) WriteAt(p []byte, off int64) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	r.writes = append(r.writes, byteRange{off, off + int64(len(p))})
	return len(p), nil
}
func (r *recordingDest) Truncate(int64) error { return nil }
func (r *recordingDest) Sync() error          { return nil }
func (r *recordingDest) Close() error         { return nil }

func TestWriteDataBlocksWritesOnlyDataBlocks(t *testing.T) {
	const b = sparseBlockSize
	block := func(fill byte) []byte { return bytes.Repeat([]byte{fill}, b) }
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	zero, data := block(0), block('x')
	cases := []struct {
		name  string
		chunk []byte
		want  []byteRange // relative to an offset of 1 MiB
	}{
		{"all zeros: no write", cat(zero, zero, zero), nil},
		{"one data block among zeros", cat(zero, data, zero), []byteRange{{b, 2 * b}}},
		{"adjacent data blocks: one write", cat(data, data, zero), []byteRange{{0, 2 * b}}},
		{"data, zero, data: two writes", cat(data, zero, data), []byteRange{{0, b}, {2 * b, 3 * b}}},
		{"one non-zero byte makes its block data", cat(zero, append(make([]byte, b-1), 1)), []byteRange{{b, 2 * b}}},
		{"a short last block with data", cat(zero, []byte("tail")), []byteRange{{b, b + 4}}},
		{"a short last block of zeros", cat(data, make([]byte, 10)), []byteRange{{0, b}}},
	}
	const off = 1 << 20
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dst := &recordingDest{}
			if err := writeDataBlocks(dst, tc.chunk, off); err != nil {
				t.Fatal(err)
			}
			var got []byteRange
			for _, w := range dst.writes {
				got = append(got, byteRange{w.start - off, w.end - off})
			}
			if len(got) != len(tc.want) {
				t.Fatalf("writes %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("writes %v, want %v", got, tc.want)
				}
			}
		})
	}
	t.Run("a failed write is returned", func(t *testing.T) {
		err := writeDataBlocks(&recordingDest{err: io.ErrShortWrite}, cat(data, zero), off)
		if !errors.Is(err, io.ErrShortWrite) || !strings.Contains(err.Error(), "write at ") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("a failed write of the last run is returned", func(t *testing.T) {
		err := writeDataBlocks(&recordingDest{err: io.ErrShortWrite}, cat(zero, data), off)
		if !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("err = %v", err)
		}
	})
}

// This package's walk is sparsefile's, guard included: a file whose seeks
// never move forward (Linux /dev/null answers every lseek with 0) gives the
// whole file as one range instead of looping (#1884).
func TestDataRangesStopsWhenSeeksDoNotMoveForward(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	done := make(chan []byteRange, 1)
	go func() { done <- dataRanges(f, 100) }()
	select {
	case got := <-done:
		if len(got) != 1 || got[0] != (byteRange{0, 100}) {
			t.Fatalf("dataRanges(%s) = %v, want the whole file as one range", os.DevNull, got)
		}
	case <-time.After(10 * time.Second):
		// Exit at once: the walk is still appending, and would take the
		// machine's memory before the package's other tests finish.
		fmt.Fprintf(os.Stderr, "dataRanges(%s) did not return: it loops instead of stopping\n", os.DevNull)
		os.Exit(1)
	}
}

func TestCopySparseFailsOnAShortRead(t *testing.T) {
	err := copySparse(&recordingDest{}, strings.NewReader("short"), []byteRange{{0, 100}}, 100)
	if !errors.Is(err, io.ErrUnexpectedEOF) || !strings.Contains(err.Error(), "read at 0") {
		t.Fatalf("err = %v, want an unexpected EOF at 0", err)
	}
}

// A template create links the template's rootfs into the jail, and copies it
// when it cannot link (the templates folder on another filesystem). That
// copy must keep the holes too.
func TestLinkOrCopyRootfsCopyIsSparse(t *testing.T) {
	const size = 32 << 20
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "template.ext4"), filepath.Join(dir, "rootfs.ext4")
	sparseDisk(t, src, size, map[int64]string{0: "superblock", 30 << 20: "a file"})
	orig := linkRootfsFn
	t.Cleanup(func() { linkRootfsFn = orig })
	linkRootfsFn = func(string, string) error { return syscall.EXDEV }

	if err := linkOrCopyRootfs(src, dst); err != nil {
		t.Fatalf("linkOrCopyRootfs: %v", err)
	}
	if fileDigest(t, dst) != fileDigest(t, src) {
		t.Fatal("the copy's bytes differ from the template's")
	}
	if fi, _ := os.Stat(dst); fi.Size() != size || fi.Mode().Perm() != 0o600 {
		t.Fatalf("copy size %d mode %v, want %d 0600", fi.Size(), fi.Mode().Perm(), int64(size))
	}
	if got := allocated(t, dst); diskUseChecked && got > 256<<10 {
		t.Fatalf("the copy uses %d bytes of disk for two blocks of data", got)
	}
}

// The copy goes by the size it read first. A file that is longer by the
// time its ranges are listed (written to after the stat) must not give
// ranges past that size, or the copy would not match what was stat'ed.
func TestDataRangesStopAtTheGivenSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "disk")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, 12<<20); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteAt([]byte("data past the size"), 8<<20); err != nil {
		t.Fatal(err)
	}
	// 4 MiB ends before the data, 8 MiB + 10 inside its block, 10 MiB after it.
	for _, size := range []int64{4 << 20, 8<<20 + 10, 10 << 20} {
		for _, r := range dataRanges(f, size) {
			if r.start < 0 || r.end > size || r.end <= r.start {
				t.Fatalf("dataRanges(size %d) gave %v, outside [0, %d)", size, r, size)
			}
		}
	}
}

// countingReaderAt counts the bytes read through it.
type countingReaderAt struct {
	r io.ReaderAt
	n int64
}

func (c *countingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	n, err := c.r.ReadAt(p, off)
	c.n += int64(n)
	return n, err
}

// memDest is a copyFileDest held in memory.
type memDest struct{ b []byte }

func (m *memDest) WriteAt(p []byte, off int64) (int, error) {
	if end := off + int64(len(p)); end > int64(len(m.b)) {
		m.b = append(m.b, make([]byte, end-int64(len(m.b)))...)
	}
	return copy(m.b[off:], p), nil
}

func (m *memDest) Truncate(size int64) error {
	if size > int64(len(m.b)) {
		m.b = append(m.b, make([]byte, size-int64(len(m.b)))...)
	}
	m.b = m.b[:size]
	return nil
}
func (m *memDest) Sync() error  { return nil }
func (m *memDest) Close() error { return nil }

// sparseRun is bytes a file holds at off. Everything outside a file's runs
// is a hole.
type sparseRun struct {
	off  int64
	data []byte
}

// pattern is n bytes of data with no zero byte in them.
func pattern(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = 1 + (seed+byte(i%251))%250
	}
	return b
}

// sparseHashCases are the shapes a snapshot file can take: Firecracker's
// memory file is guest RAM, mostly pages never touched, at a page-multiple
// size; its state file is a few KiB of data of any length.
var sparseHashCases = []struct {
	name string
	size int64
	runs []sparseRun
}{
	{"dense", 3*sparseBufSize + 100, []sparseRun{{0, pattern(3*sparseBufSize+100, 1)}}},
	{"leading hole", 4 << 20, []sparseRun{{3 << 20, pattern(1<<20, 2)}}},
	{"trailing hole", 4 << 20, []sparseRun{{0, pattern(64<<10, 3)}}},
	{"all hole", 4 << 20, nil},
	{"zero blocks inside data", 4 << 20, []sparseRun{{1 << 20, bytes.Join([][]byte{
		pattern(sparseBlockSize, 4), make([]byte, 3*sparseBlockSize), pattern(sparseBufSize+sparseBlockSize, 5),
	}, nil)}}},
	{"size not a multiple of 4 KiB", 2<<20 + 1234, []sparseRun{{sparseBlockSize, pattern(100, 6)}, {2<<20 + 1000, pattern(234, 7)}}},
	{"empty", 0, nil},
	{"runs across read buffers", 8 << 20, []sparseRun{
		{0, pattern(sparseBlockSize, 8)}, {sparseBufSize - 10, pattern(sparseBufSize+20, 9)}, {6 << 20, pattern(3*sparseBlockSize, 10)},
	}},
	{"a small hole between data", 4 << 20, []sparseRun{
		{1 << 20, pattern(60<<10, 11)}, {1<<20 + 68<<10, pattern(60<<10, 12)},
	}},
	// A guest that writes one page in every 64 KiB of its memory: every
	// hole is small, and none may be read.
	{"one page in every 64 KiB", 4 << 20, onePagePer64KRuns(4 << 20)},
}

// readerAtFunc is an io.ReaderAt made of a function.
type readerAtFunc func(p []byte, off int64) (int, error)

func (f readerAtFunc) ReadAt(p []byte, off int64) (int, error) { return f(p, off) }

// onePagePer64K is one 4 KiB range at the start of every 64 KiB of size:
// a guest that writes one page in every 64 KiB of its memory.
func onePagePer64K(size int64) []byteRange {
	var ranges []byteRange
	for off := int64(0); off < size; off += 64 << 10 {
		ranges = append(ranges, byteRange{off, off + sparseBlockSize})
	}
	return ranges
}

// onePagePer64KRuns is onePagePer64K as the runs of a file.
func onePagePer64KRuns(size int64) []sparseRun {
	var runs []sparseRun
	for i, r := range onePagePer64K(size) {
		runs = append(runs, sparseRun{r.start, pattern(sparseBlockSize, byte(i))})
	}
	return runs
}

// mergeTouching joins ranges that touch, so two lists that cover the same
// bytes compare equal.
func mergeTouching(ranges []byteRange) []byteRange {
	var out []byteRange
	for _, r := range ranges {
		if n := len(out); n > 0 && out[n-1].end == r.start {
			out[n-1].end = r.end
			continue
		}
		out = append(out, r)
	}
	return out
}

// readAhead asks the kernel to read the data ahead of each read, so an
// uncached verify is not one waited-for read per range. It must ask for
// each data byte once, in order, before it is read; never for a hole; not
// more than readAheadBytes past the read, so what it asks for is still
// cached when it is read; and once per range, or per half a window of a
// large one, not per read.
func TestReadAheadAsksForTheDataAheadOnly(t *testing.T) {
	const k = 1 << 10
	for _, tc := range []struct {
		name   string
		size   int64
		ranges []byteRange
	}{
		{"all hole", 1 << 20, nil},
		{"one large range", 64 << 20, []byteRange{{0, 64 << 20}}},
		{"one page per 64 KiB", 32 << 20, onePagePer64K(32 << 20)},
		{"ranges of every size", 64 << 20, []byteRange{
			{4 * k, 8 * k}, {1 << 20, 9 << 20}, {9<<20 + 4*k, 9<<20 + 8*k}, {20 << 20, 20<<20 + 5*k}, {21 << 20, 64 << 20},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			orig := adviseWillNeed
			t.Cleanup(func() { adviseWillNeed = orig })
			var asked []byteRange
			var askedBytes, readBytes int64
			adviseWillNeed = func(_ *os.File, off, n int64) {
				asked = append(asked, byteRange{off, off + n})
				askedBytes += n
			}
			var dataBytes int64
			for _, r := range tc.ranges {
				dataBytes += r.end - r.start
			}
			src := &readAhead{ranges: tc.ranges, r: readerAtFunc(func(p []byte, off int64) (int, error) {
				readBytes += int64(len(p))
				// Both walk the same ranges in order, so the read is
				// covered when as many bytes were asked for as read.
				if askedBytes < readBytes {
					t.Fatalf("read [%d, %d) before it was asked for (%d asked, %d read)", off, off+int64(len(p)), askedBytes, readBytes)
				}
				if askedBytes-readBytes > readAheadBytes {
					t.Fatalf("%d bytes asked for past the read, want at most %d", askedBytes-readBytes, readAheadBytes)
				}
				return len(p), nil
			})}
			if err := readSparse(src, tc.ranges, tc.size, nil, nil); err != nil {
				t.Fatalf("readSparse: %v", err)
			}
			got, want := mergeTouching(asked), mergeTouching(tc.ranges)
			if len(got) != len(want) {
				t.Fatalf("asked for %v, want the data ranges %v", got, want)
			}
			for i := range got {
				if got[i] != want[i] {
					t.Fatalf("asked for %v, want the data ranges %v", got, want)
				}
			}
			if most := int64(len(tc.ranges)) + dataBytes/(readAheadBytes/2) + 1; int64(len(asked)) > most {
				t.Fatalf("%d calls, want at most %d", len(asked), most)
			}
		})
	}
	// A range out of order is refused by readSparse, not hidden by the
	// readahead: zeros must never be hashed in place of data.
	t.Run("ranges out of order", func(t *testing.T) {
		orig := adviseWillNeed
		t.Cleanup(func() { adviseWillNeed = orig })
		adviseWillNeed = func(*os.File, int64, int64) {}
		ranges := []byteRange{{0, 100 * k}, {10 * k, 50 * k}}
		src := &readAhead{ranges: ranges, r: bytes.NewReader(pattern(100*k, 1))}
		if err := readSparse(src, ranges, 100*k, sha256.New(), nil); err == nil || !strings.Contains(err.Error(), "out of order") {
			t.Fatalf("err = %v, want the ranges refused", err)
		}
	})
}

// sparseContent is a case's bytes, as a plain read gives them, and its runs
// as the byte ranges a filesystem would list.
func sparseContent(size int64, runs []sparseRun) ([]byte, []byteRange) {
	b := make([]byte, size)
	var ranges []byteRange
	for _, r := range runs {
		copy(b[r.off:], r.data)
		ranges = append(ranges, byteRange{r.off, r.off + int64(len(r.data))})
	}
	return b, ranges
}

// The regression: the stop and start hashes read a snapshot's memory file
// whole, holes too. Each hole read adds a page of zeros to sandboxd's
// memory cgroup: a 512 MiB guest's stop charged 512 MiB and evicted
// sandboxd's SQLite WAL. The hash must read only the data and still give
// the digest of a plain read, which every manifest and template row holds.
func TestReadSparseHashesWhatAPlainReadGives(t *testing.T) {
	for _, tc := range sparseHashCases {
		t.Run(tc.name, func(t *testing.T) {
			content, ranges := sparseContent(tc.size, tc.runs)
			want := sha256.Sum256(content)
			var dataBytes int64
			for _, r := range ranges {
				dataBytes += r.end - r.start
			}

			t.Run("hash only", func(t *testing.T) {
				src := &countingReaderAt{r: bytes.NewReader(content)}
				h := sha256.New()
				if err := readSparse(src, ranges, tc.size, h, nil); err != nil {
					t.Fatalf("readSparse: %v", err)
				}
				if got := h.Sum(nil); !bytes.Equal(got, want[:]) {
					t.Fatalf("digest %x, want the plain read's %x", got, want)
				}
				if src.n != dataBytes {
					t.Fatalf("read %d bytes, want only the %d data bytes", src.n, dataBytes)
				}
			})
			t.Run("hash while copying", func(t *testing.T) {
				src := &countingReaderAt{r: bytes.NewReader(content)}
				dst := &memDest{}
				h := sha256.New()
				if err := copySparseSum(dst, src, ranges, tc.size, h); err != nil {
					t.Fatalf("copySparseSum: %v", err)
				}
				if got := h.Sum(nil); !bytes.Equal(got, want[:]) {
					t.Fatalf("digest %x, want the plain read's %x", got, want)
				}
				if !bytes.Equal(dst.b, content) {
					t.Fatal("the copy's bytes differ from the source's")
				}
				if src.n != dataBytes {
					t.Fatalf("read %d bytes, want only the %d data bytes", src.n, dataBytes)
				}
			})
		})
	}
}

// writeSparseFile makes path size bytes long with only runs written.
func writeSparseFile(t *testing.T, path string, size int64, runs []sparseRun) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	for _, r := range runs {
		if _, err := f.WriteAt(r.data, r.off); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
}

// countReads makes hashFile and the copies read through a counter until
// the test ends, and returns what has been read through it so far.
func countReads(t *testing.T) func() int64 {
	t.Helper()
	orig := readerOf
	t.Cleanup(func() { readerOf = orig })
	var counters []*countingReaderAt
	readerOf = func(f *os.File) io.ReaderAt {
		c := &countingReaderAt{r: orig(f)}
		counters = append(counters, c)
		return c
	}
	return func() int64 {
		var n int64
		for _, c := range counters {
			n += c.n
		}
		return n
	}
}

// recordAsks records, until the test ends, the ranges hashFile asks the
// kernel to read ahead, and still asks.
func recordAsks(t *testing.T) *[]byteRange {
	t.Helper()
	orig := adviseWillNeed
	t.Cleanup(func() { adviseWillNeed = orig })
	asked := new([]byteRange)
	adviseWillNeed = func(f *os.File, off, n int64) {
		*asked = append(*asked, byteRange{off, off + n})
		orig(f, off, n)
	}
	return asked
}

// writtenBytes is the bytes of the blocks runs were written to, each run
// rounded out to whole blocks and the last block cut at size: what a
// filesystem that keeps holes lists as data.
func writtenBytes(size int64, runs []sparseRun) int64 {
	blocks := map[int64]bool{}
	for _, r := range runs {
		for b := r.off / sparseBlockSize; b*sparseBlockSize < r.off+int64(len(r.data)); b++ {
			blocks[b] = true
		}
	}
	var n int64
	for b := range blocks {
		n += min(sparseBlockSize, size-b*sparseBlockSize)
	}
	return n
}

// The same on real files: hashFile and copyFileHashed give the digest and
// size io.Copy does, and the copy holds the same bytes. Where the
// filesystem keeps holes (Linux, where Firecracker runs), the hash and the
// copy read no more than the blocks that were written.
func TestHashFileMatchesAPlainRead(t *testing.T) {
	for _, tc := range sparseHashCases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			src, dst := filepath.Join(dir, "snapshot.memory"), filepath.Join(dir, "copy")
			writeSparseFile(t, src, tc.size, tc.runs)
			want := fileDigest(t, src)
			wantHex := hex.EncodeToString(want[:])

			read := countReads(t)
			asked := recordAsks(t)
			got, n, err := hashFile(src)
			if err != nil {
				t.Fatalf("hashFile: %v", err)
			}
			hashRead := read()
			if got != wantHex || n != tc.size {
				t.Fatalf("hashFile = %s, %d; want %s, %d", got, n, wantHex, tc.size)
			}
			sum, err := copyFileHashed(src, dst)
			if err != nil {
				t.Fatalf("copyFileHashed: %v", err)
			}
			copyRead := read() - hashRead
			if sum.digest != wantHex || sum.size != tc.size {
				t.Fatalf("copyFileHashed = %+v; want %s, %d", sum, wantHex, tc.size)
			}
			if fileDigest(t, dst) != want {
				t.Fatal("the copy's bytes differ from the source's")
			}

			// Where the filesystem keeps holes (Linux), the hash and the
			// copy read the written blocks and no hole. The hash asks the
			// kernel to read ahead just what it reads.
			if written := writtenBytes(tc.size, tc.runs); diskUseChecked && (hashRead > written || copyRead > written) {
				t.Fatalf("of a %d-byte file with %d bytes of written blocks, the hash read %d bytes and the copy %d", tc.size, written, hashRead, copyRead)
			}
			var askedBytes int64
			for _, r := range *asked {
				askedBytes += r.end - r.start
			}
			if askedBytes != hashRead {
				t.Fatalf("the hash read %d bytes and asked for %d ahead (%v), want the same", hashRead, askedBytes, *asked)
			}
		})
	}
}

// failingWriter fails every write.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, io.ErrShortWrite }

func TestReadSparseRefusesBadInput(t *testing.T) {
	const size = 3 * sparseBlockSize
	src := bytes.NewReader(pattern(size, 1))
	for _, tc := range []struct {
		name   string
		ranges []byteRange
		sum    io.Writer
		want   string
	}{
		{"ranges out of order", []byteRange{{2 * sparseBlockSize, size}, {0, sparseBlockSize}}, nil, "out of order"},
		{"overlapping ranges", []byteRange{{0, 2 * sparseBlockSize}, {sparseBlockSize, size}}, nil, "out of order"},
		{"a range past the size", []byteRange{{0, size + 1}}, nil, "out of order or past"},
		{"an inverted range", []byteRange{{sparseBlockSize, 0}}, nil, "out of order"},
		{"a hash that fails on data", []byteRange{{0, size}}, failingWriter{}, "hash at 0"},
		{"a hash that fails on zeros", []byteRange{{sparseBlockSize, size}}, failingWriter{}, "hash zeros"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := readSparse(src, tc.ranges, size, tc.sum, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
	t.Run("a directory is not hashed", func(t *testing.T) {
		if _, _, err := hashFile(t.TempDir()); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("a failed stat", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "f")
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		orig := statFile
		t.Cleanup(func() { statFile = orig })
		statFile = func(*os.File) (os.FileInfo, error) { return nil, errors.New("stat boom") }
		if _, _, err := hashFile(path); err == nil || !strings.Contains(err.Error(), "stat "+path+": stat boom") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("a failed read", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "f")
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		orig := readerOf
		t.Cleanup(func() { readerOf = orig })
		readerOf = func(*os.File) io.ReaderAt {
			return readerAtFunc(func([]byte, int64) (int, error) { return 0, errors.New("read boom") })
		}
		if _, _, err := hashFile(path); err == nil || !strings.Contains(err.Error(), "read "+path+": read at 0: read boom") {
			t.Fatalf("err = %v", err)
		}
	})
}
