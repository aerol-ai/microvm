package firecracker

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// A sandbox's rootfs and overlay are sparse: a 10 GiB ext4 image whose
// unwritten blocks are holes, so a new sandbox takes about 90 MiB on the
// host. Stop copies them out of the jailer's chroot and Start copies them
// back in. A plain copy (io.Copy, which is copy_file_range on Linux) reads
// a hole as zeros and writes the zeros, so each copy took the full 10 GiB:
// one Stop and Start turned 90 MiB into 22 GiB, and a second Stop could
// fill the host's disk. copySparse writes only the blocks that hold data.

// sparseBlockSize is the unit copySparse skips: a block of zeros this size
// is left as a hole. 4 KiB is the block size of ext4, xfs and APFS and the
// page size of tmpfs, so it is the smallest hole any of them keeps.
const sparseBlockSize = 4096

// sparseBufSize is how much copySparse reads at a time.
const sparseBufSize = 1 << 20

var zeroBlock = make([]byte, sparseBlockSize)

// byteRange is the half-open byte range [start, end) of a file.
type byteRange struct{ start, end int64 }

// dataRanges returns the ranges of f, a file of size bytes, that may hold
// data. The filesystem lists them (lseek SEEK_DATA / SEEK_HOLE, on ext4, xfs,
// btrfs, tmpfs and APFS), so the holes between them are never read. Where it
// cannot, the rest of the file is one range: still correct, since copySparse
// skips zero blocks it reads, only slower.
func dataRanges(f *os.File, size int64) []byteRange {
	var ranges []byteRange
	for off := int64(0); off < size; {
		data, err := f.Seek(off, unix.SEEK_DATA)
		if errors.Is(err, unix.ENXIO) {
			break // nothing but a hole from off to the end
		}
		if err != nil {
			return append(ranges, byteRange{off, size})
		}
		if data >= size {
			break
		}
		hole, err := f.Seek(data, unix.SEEK_HOLE)
		if err != nil || hole > size {
			hole = size
		}
		ranges = append(ranges, byteRange{data, hole})
		off = hole
	}
	return ranges
}

// copySparse copies the ranges of src to the same offsets in dst, writing
// only the blocks that are not all zeros, then sets dst's length to size.
// Everything it does not write reads back as zeros: dst has src's exact
// bytes, but its zeros are holes, whether src kept them as holes or as
// written blocks. dst must start empty.
func copySparse(dst copyFileDest, src io.ReaderAt, ranges []byteRange, size int64) error {
	return copySparseSum(dst, src, ranges, size, nil)
}

// copySparseSum is copySparse that also gives sum, when it is not nil, the
// size bytes of the copy in order (readSparse). A snapshot's hash is made
// in the same pass as its copy, so nothing reads the copy back to hash it.
func copySparseSum(dst copyFileDest, src io.ReaderAt, ranges []byteRange, size int64, sum io.Writer) error {
	err := readSparse(src, ranges, size, sum, func(chunk []byte, off int64) error {
		return writeDataBlocks(dst, chunk, off)
	})
	if err != nil {
		return err
	}
	// Sets the length a trailing hole would otherwise leave short.
	if err := dst.Truncate(size); err != nil {
		return fmt.Errorf("truncate to %d: %w", size, err)
	}
	return nil
}

// zeroRun is what readSparse gives sum for the bytes it does not read. It
// is never written, so its pages stay the kernel's shared zero page.
var zeroRun [64 << 10]byte

// readSparse reads the ranges of src in order, sparseBufSize at a time,
// and hands each chunk and its offset to fn when fn is not nil. When sum
// is not nil, it gets the size bytes of src in order, just as a plain read
// gives them: each chunk, and zeros for the bytes before, between and
// after the ranges, which are never read.
//
// Why not read the holes: reading a hole through the page cache adds a
// page of zeros, charged to the reader's memory cgroup. A VM's memory
// snapshot is mostly holes, so hashing one with a plain read filled
// sandboxd's cgroup with zero pages at each stop and start, and the
// kernel evicted sandboxd's own files (its SQLite WAL) to make room.
func readSparse(src io.ReaderAt, ranges []byteRange, size int64, sum io.Writer, fn func(chunk []byte, off int64) error) error {
	buf := make([]byte, sparseBufSize)
	done := int64(0) // the bytes of src sum has had
	for _, r := range ranges {
		// Ranges out of order would hash bytes twice or skip them.
		if r.start < done || r.end < r.start || r.end > size {
			return fmt.Errorf("range [%d, %d) is out of order or past %d", r.start, r.end, size)
		}
		if err := writeZeros(sum, r.start-done); err != nil {
			return err
		}
		for off := r.start; off < r.end; {
			chunk := buf[:min(int64(len(buf)), r.end-off)]
			if n, err := src.ReadAt(chunk, off); n < len(chunk) {
				if err == nil || errors.Is(err, io.EOF) {
					err = io.ErrUnexpectedEOF
				}
				return fmt.Errorf("read at %d: %w", off, err)
			}
			if sum != nil {
				if _, err := sum.Write(chunk); err != nil {
					return fmt.Errorf("hash at %d: %w", off, err)
				}
			}
			if fn != nil {
				if err := fn(chunk, off); err != nil {
					return err
				}
			}
			off += int64(len(chunk))
		}
		done = r.end
	}
	return writeZeros(sum, size-done)
}

// smallHole is the largest hole a hash reads through rather than skips.
const smallHole = 64 << 10

// joinSmallHoles joins ranges whose gap is under smallHole, so the hole
// between them is read. Linux takes a read that skips ahead, even by one
// page, as random and stops reading ahead, so a file whose data is broken
// up by small holes was read from disk in many small reads: an uncached
// start verify of a 512 MiB memory file with 128 MiB of data took about
// 0.9 s skipping every hole, against about 0.7 s for a plain read and
// about 0.5 s joined. A joined hole costs at most smallHole of zero pages;
// the large holes, most of a VM's memory, are still never read.
func joinSmallHoles(ranges []byteRange) []byteRange {
	var out []byteRange
	for _, r := range ranges {
		if n := len(out); n > 0 && r.start-out[n-1].end < smallHole {
			out[n-1].end = r.end
			continue
		}
		out = append(out, r)
	}
	return out
}

// writeZeros gives sum n zero bytes, or nothing when sum is nil.
func writeZeros(sum io.Writer, n int64) error {
	if sum == nil {
		return nil
	}
	for n > 0 {
		k := min(n, int64(len(zeroRun)))
		if _, err := sum.Write(zeroRun[:k]); err != nil {
			return fmt.Errorf("hash zeros: %w", err)
		}
		n -= k
	}
	return nil
}

// fileSum is a file's hex sha256 and its size, as hashFile gives them.
type fileSum struct {
	digest string
	size   int64
}

// countingWriter passes writes on to w and counts the bytes.
type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// copyFileHashed is copyFile that also returns the copy's sha256 and size,
// the same answer hashFile(dst) gives, made from the bytes it copies.
func copyFileHashed(src, dst string) (fileSum, error) {
	h := sha256.New()
	counted := &countingWriter{w: h}
	if err := copyFileSum(src, dst, counted); err != nil {
		return fileSum{}, err
	}
	return fileSum{digest: hex.EncodeToString(h.Sum(nil)), size: counted.n}, nil
}

// writeDataBlocks writes chunk, which belongs at off, to dst: each run of
// blocks that are not all zeros in one write, and nothing for a zero block.
func writeDataBlocks(dst io.WriterAt, chunk []byte, off int64) error {
	runStart := -1
	flush := func(end int) error {
		if runStart < 0 {
			return nil
		}
		if _, err := dst.WriteAt(chunk[runStart:end], off+int64(runStart)); err != nil {
			return fmt.Errorf("write at %d: %w", off+int64(runStart), err)
		}
		runStart = -1
		return nil
	}
	for i := 0; i < len(chunk); i += sparseBlockSize {
		block := chunk[i:min(i+sparseBlockSize, len(chunk))]
		if bytes.Equal(block, zeroBlock[:len(block)]) {
			if err := flush(i); err != nil {
				return err
			}
			continue
		}
		if runStart < 0 {
			runStart = i
		}
	}
	return flush(len(chunk))
}
