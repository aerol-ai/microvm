// Package sparsefile hashes and carries disk images that are mostly holes,
// such as a Firecracker template's overlay image: a 10 GiB ext4 filesystem
// of which a few MiB hold data. Both work on the blocks that hold data and
// never read or write the rest, and both give the same answer for a copy
// whose zeros are holes and one whose zeros were written out, so a reflink,
// a sparse copy and a plain copy of one image all hash and travel alike.
package sparsefile

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// BlockSize is the unit of the digest and the encoding: a 4 KiB block of
// zeros counts as a hole. It is the block size of ext4, xfs and APFS, so
// it is the smallest hole any of them keeps.
const BlockSize = 4096

// bufSize is how much is read at a time.
const bufSize = 1 << 20

var zeroBlock = make([]byte, BlockSize)

// Range is the half-open byte range [Start, End) of a file.
type Range struct{ Start, End int64 }

// DataRanges lists the ranges of f, of size bytes, the filesystem says may
// hold data (lseek SEEK_DATA / SEEK_HOLE). Where it cannot, the rest of the
// file is one range: still right, as zero blocks are skipped when read,
// only slower.
func DataRanges(f *os.File, size int64) []Range {
	var out []Range
	for off := int64(0); off < size; {
		data, err := f.Seek(off, unix.SEEK_DATA)
		if errors.Is(err, unix.ENXIO) {
			break
		}
		if err != nil {
			return append(out, Range{off, size})
		}
		if data >= size {
			break
		}
		hole, err := f.Seek(data, unix.SEEK_HOLE)
		if err != nil || hole > size {
			hole = size
		}
		// Each pass must move forward. A file that answers data before off,
		// or a hole at or before its data, would loop here forever, growing
		// out without end: Linux /dev/null answers every lseek with 0, and
		// that ran the CI runner out of memory (#1884). Treat the rest of the
		// file as one range, as when the seek is refused.
		if data < off || hole <= data {
			return append(out, Range{off, size})
		}
		out = append(out, Range{data, hole})
		off = hole
	}
	return out
}

// testAfterRanges, set only by tests, runs in eachDataBlock between the
// listing of the data ranges and their reads. A file that shrinks there is
// what the short-read error is for. Before the listing, a shrink is no error:
// the new end reads as a hole, and less is listed.
var testAfterRanges func()

// eachDataBlock calls fn with the offset and bytes of every BlockSize block
// of f that is not all zeros, in order. Blocks sit at multiples of BlockSize
// whatever the filesystem's ranges look like (the last one may be short).
func eachDataBlock(f *os.File, size int64, fn func(off int64, block []byte) error) error {
	buf := make([]byte, bufSize)
	next := int64(0) // the first offset not yet visited
	ranges := DataRanges(f, size)
	if testAfterRanges != nil {
		testAfterRanges()
	}
	for _, r := range ranges {
		start := max(r.Start-r.Start%BlockSize, next)
		for off := start; off < r.End; {
			n := min(int64(len(buf)), r.End-off)
			// Read whole blocks: round the end up, within the file.
			if rem := (off + n) % BlockSize; rem != 0 {
				n = min(n+BlockSize-rem, size-off)
			}
			chunk := buf[:n]
			if got, err := f.ReadAt(chunk, off); int64(got) < n {
				if err == nil || errors.Is(err, io.EOF) {
					err = io.ErrUnexpectedEOF
				}
				return fmt.Errorf("read at %d: %w", off, err)
			}
			for i := 0; i < len(chunk); i += BlockSize {
				block := chunk[i:min(i+BlockSize, len(chunk))]
				if bytes.Equal(block, zeroBlock[:len(block)]) {
					continue
				}
				if err := fn(off+int64(i), block); err != nil {
					return err
				}
			}
			off += n
			next = off
		}
	}
	return nil
}

// BlockDigest is the hex sha256 of path's size and of every block that
// holds data, each with its offset. Two files with the same bytes have the
// same digest, whichever of their zeros are holes.
func BlockDigest(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	h := sha256.New()
	var word [8]byte
	binary.BigEndian.PutUint64(word[:], uint64(info.Size()))
	h.Write(word[:])
	err = eachDataBlock(f, info.Size(), func(off int64, block []byte) error {
		binary.BigEndian.PutUint64(word[:], uint64(off))
		h.Write(word[:])
		h.Write(block)
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("digest %s: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
