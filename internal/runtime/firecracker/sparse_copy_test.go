package firecracker

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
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
}

func TestJoinSmallHoles(t *testing.T) {
	const k = 1 << 10
	for _, tc := range []struct {
		name     string
		in, want []byteRange
	}{
		{"nothing", nil, nil},
		{"one range", []byteRange{{0, 4 * k}}, []byteRange{{0, 4 * k}}},
		{"a hole under smallHole is joined", []byteRange{{0, 4 * k}, {8 * k, 12 * k}}, []byteRange{{0, 12 * k}}},
		{"a hole of smallHole stays", []byteRange{{0, 4 * k}, {4*k + smallHole, 8*k + smallHole}}, []byteRange{{0, 4 * k}, {4*k + smallHole, 8*k + smallHole}}},
		{"joins chain", []byteRange{{0, 4 * k}, {8 * k, 12 * k}, {16 * k, 20 * k}, {1 << 20, 1<<20 + 4*k}}, []byteRange{{0, 20 * k}, {1 << 20, 1<<20 + 4*k}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := joinSmallHoles(tc.in)
			if len(got) != len(tc.want) {
				t.Fatalf("joinSmallHoles(%v) = %v, want %v", tc.in, got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("joinSmallHoles(%v) = %v, want %v", tc.in, got, tc.want)
				}
			}
		})
	}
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

// The same on real files: hashFile and copyFileHashed give the digest and
// size io.Copy does, and the copy holds the same bytes. Where the
// filesystem keeps holes (Linux, where Firecracker runs), the hash reads
// no more than the blocks that were written.
func TestHashFileMatchesAPlainRead(t *testing.T) {
	for _, tc := range sparseHashCases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			src, dst := filepath.Join(dir, "snapshot.memory"), filepath.Join(dir, "copy")
			writeSparseFile(t, src, tc.size, tc.runs)
			want := fileDigest(t, src)
			wantHex := hex.EncodeToString(want[:])

			got, n, err := hashFile(src)
			if err != nil {
				t.Fatalf("hashFile: %v", err)
			}
			if got != wantHex || n != tc.size {
				t.Fatalf("hashFile = %s, %d; want %s, %d", got, n, wantHex, tc.size)
			}
			sum, err := copyFileHashed(src, dst)
			if err != nil {
				t.Fatalf("copyFileHashed: %v", err)
			}
			if sum.digest != wantHex || sum.size != tc.size {
				t.Fatalf("copyFileHashed = %+v; want %s, %d", sum, wantHex, tc.size)
			}
			if fileDigest(t, dst) != want {
				t.Fatal("the copy's bytes differ from the source's")
			}

			f, err := os.Open(src)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			// What hashFile reads, counted.
			counted := &countingReaderAt{r: f}
			if err := readSparse(counted, joinSmallHoles(dataRanges(f, tc.size)), tc.size, sha256.New(), nil); err != nil {
				t.Fatal(err)
			}
			// The written blocks (each run rounded out to whole blocks),
			// and the holes under 64 KiB between them. Spelled out here,
			// not with joinSmallHoles, so a change there shows.
			var written, lastEnd int64
			for i, r := range tc.runs {
				start := r.off - r.off%sparseBlockSize
				end := min((r.off+int64(len(r.data))+sparseBlockSize-1)/sparseBlockSize*sparseBlockSize, tc.size)
				if i > 0 && start-lastEnd < 64<<10 {
					written += start - lastEnd
				}
				written += end - start
				lastEnd = end
			}
			if diskUseChecked && counted.n > written {
				t.Fatalf("the hash read %d bytes of a %d-byte file with %d bytes of written blocks and small holes", counted.n, tc.size, written)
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
}
