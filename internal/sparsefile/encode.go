package sparsefile

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
)

// The encoding carries a sparse file as its blocks that hold data only, so
// a 10 GiB image of a few MiB of data travels (and lands) as a few MiB.
// It is plain bytes, for a channel that keeps a file's content but not its
// holes or metadata (a tar layer that a container engine unpacks and packs
// again):
//
//	magic   "AVMSPRS1"
//	size    uint64, the file's length
//	count   uint32, the number of ranges
//	ranges  count x (start uint64, end uint64), in order, apart
//	data    each range's bytes, in order
//
// All numbers are big-endian. The ranges are runs of blocks that hold data;
// everything else in the file is zeros.

const magic = "AVMSPRS1"

// headerLen is the encoding's length before its ranges.
const headerLen = len(magic) + 8 + 4

// MaxRanges bounds a decoded table, so a broken header cannot ask for an
// unbounded allocation.
const MaxRanges = 1 << 20

// Encoded is a file planned for Encode: its size and data ranges, read once
// so the encoding's length is known before it is written (a tar entry needs
// it in its header).
type Encoded struct {
	path   string
	size   int64
	ranges []Range
}

// Plan reads path's data blocks into runs and returns them, for Len and
// WriteTo.
func Plan(path string) (*Encoded, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	e := &Encoded{path: path, size: info.Size()}
	err = eachDataBlock(f, e.size, func(off int64, block []byte) error {
		end := off + int64(len(block))
		if n := len(e.ranges); n > 0 && e.ranges[n-1].End == off {
			e.ranges[n-1].End = end
			return nil
		}
		e.ranges = append(e.ranges, Range{off, end})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("plan %s: %w", path, err)
	}
	if len(e.ranges) > MaxRanges {
		return nil, fmt.Errorf("%s has %d data ranges; at most %d", path, len(e.ranges), MaxRanges)
	}
	return e, nil
}

// Len is the encoding's length in bytes.
func (e *Encoded) Len() int64 {
	n := int64(headerLen) + 16*int64(len(e.ranges))
	for _, r := range e.ranges {
		n += r.End - r.Start
	}
	return n
}

// WriteTo writes the encoding to w. The file must not have changed since
// Plan: a range that reads short fails the write.
func (e *Encoded) WriteTo(w io.Writer) (int64, error) {
	head := make([]byte, 0, headerLen+16*len(e.ranges))
	head = append(head, magic...)
	head = binary.BigEndian.AppendUint64(head, uint64(e.size))
	head = binary.BigEndian.AppendUint32(head, uint32(len(e.ranges)))
	for _, r := range e.ranges {
		head = binary.BigEndian.AppendUint64(head, uint64(r.Start))
		head = binary.BigEndian.AppendUint64(head, uint64(r.End))
	}
	written, err := w.Write(head)
	total := int64(written)
	if err != nil {
		return total, err
	}
	f, err := os.Open(e.path)
	if err != nil {
		return total, err
	}
	defer f.Close()
	for _, r := range e.ranges {
		n, err := io.Copy(w, io.NewSectionReader(f, r.Start, r.End-r.Start))
		total += n
		if err == nil && n != r.End-r.Start {
			err = io.ErrUnexpectedEOF
		}
		if err != nil {
			return total, fmt.Errorf("write %s at %d: %w", e.path, r.Start, err)
		}
	}
	return total, nil
}

// Decode reads one encoding of exactly length bytes from r into a new file
// at path (mode 0600; an existing file there is refused), writing only the
// data, so the file stays sparse. maxSize bounds the file it may make. On
// any error the file is removed.
func Decode(r io.Reader, length int64, path string, maxSize int64) (err error) {
	if length < int64(headerLen) {
		return fmt.Errorf("sparse encoding of %d bytes: shorter than its header", length)
	}
	head := make([]byte, headerLen)
	if _, err := io.ReadFull(r, head); err != nil {
		return fmt.Errorf("sparse encoding header: %w", err)
	}
	if string(head[:len(magic)]) != magic {
		return errors.New("not a sparse encoding")
	}
	size := int64(binary.BigEndian.Uint64(head[len(magic):]))
	count := int64(binary.BigEndian.Uint32(head[len(magic)+8:]))
	if size < 0 || size > maxSize {
		return fmt.Errorf("sparse encoding of a %d-byte file; at most %d", size, maxSize)
	}
	if count > MaxRanges || int64(headerLen)+16*count > length {
		return fmt.Errorf("sparse encoding with %d ranges in %d bytes", count, length)
	}
	table := make([]byte, 16*count)
	if _, err := io.ReadFull(r, table); err != nil {
		return fmt.Errorf("sparse encoding table: %w", err)
	}
	ranges := make([]Range, count)
	data, prev := int64(0), int64(0)
	for i := range ranges {
		start, end := int64(binary.BigEndian.Uint64(table[16*i:])), int64(binary.BigEndian.Uint64(table[16*i+8:]))
		if start < prev || end <= start || end > size {
			return fmt.Errorf("sparse encoding: range %d is [%d, %d) in a %d-byte file", i, start, end, size)
		}
		ranges[i], prev, data = Range{start, end}, end, data+end-start
	}
	if int64(headerLen)+16*count+data != length {
		return fmt.Errorf("sparse encoding: %d bytes of data in a %d-byte encoding", data, length)
	}
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(path)
		}
	}()
	buf := make([]byte, bufSize)
	for _, rg := range ranges {
		for off := rg.Start; off < rg.End; {
			chunk := buf[:min(int64(len(buf)), rg.End-off)]
			if _, err := io.ReadFull(r, chunk); err != nil {
				return fmt.Errorf("sparse encoding data at %d: %w", off, err)
			}
			if _, err := out.WriteAt(chunk, off); err != nil {
				return err
			}
			off += int64(len(chunk))
		}
	}
	return out.Truncate(size)
}
