package sparsefile

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeImage makes a size-byte file at path holding data at each offset.
// Everything else is a hole.
func writeImage(t *testing.T, path string, size int64, data map[int64][]byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	for off, b := range data {
		if _, err := f.WriteAt(b, off); err != nil {
			t.Fatal(err)
		}
	}
}

// imageData is a few blocks spread over a 64 MiB image, as an ext4 image
// is: superblock, group descriptors, a block mid-way, one at the end, and a
// short tail block.
func imageData() (int64, map[int64][]byte) {
	const size = 64<<20 + 100
	return size, map[int64][]byte{
		1024:                       bytes.Repeat([]byte("S"), 1024),
		BlockSize:                  bytes.Repeat([]byte("G"), 2*BlockSize),
		20 << 20:                   []byte("middle"),
		(64 << 20) - BlockSize + 7: []byte("near the end"),
		(64 << 20) + 10:            []byte("tail"),
	}
}

func TestBlockDigestIgnoresHowZerosAreStored(t *testing.T) {
	dir := t.TempDir()
	size, data := imageData()
	sparse := filepath.Join(dir, "sparse")
	writeImage(t, sparse, size, data)

	// The same bytes with every zero written out.
	full := filepath.Join(dir, "full")
	raw := make([]byte, size)
	for off, b := range data {
		copy(raw[off:], b)
	}
	if err := os.WriteFile(full, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := BlockDigest(sparse)
	if err != nil {
		t.Fatal(err)
	}
	b, err := BlockDigest(full)
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatalf("digest of the sparse file %s != digest of the same bytes written out %s", a, b)
	}

	// One changed byte, a moved block, or another length change it.
	for name, mutate := range map[string]func(path string){
		"a byte": func(p string) { writeImage(t, p, size, map[int64][]byte{20 << 20: []byte("Middle")}) },
		"the size": func(p string) {
			if err := os.Truncate(p, size+1); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "img")
			writeImage(t, p, size, data)
			mutate(p)
			got, err := BlockDigest(p)
			if err != nil {
				t.Fatal(err)
			}
			if got == a {
				t.Fatalf("changing %s kept the digest", name)
			}
		})
	}
}

func TestBlockDigestEmptyAndErrors(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	holes := filepath.Join(dir, "holes")
	writeImage(t, holes, 1<<20, nil)
	de, err := BlockDigest(empty)
	if err != nil {
		t.Fatal(err)
	}
	dh, err := BlockDigest(holes)
	if err != nil {
		t.Fatal(err)
	}
	if de == dh {
		t.Fatal("an empty file and a 1 MiB file of zeros have one digest; the size must count")
	}
	if _, err := BlockDigest(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file: err = %v", err)
	}
	if _, err := BlockDigest(dir); err == nil {
		t.Fatal("a directory hashed")
	}
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	dir := t.TempDir()
	size, data := imageData()
	src := filepath.Join(dir, "src")
	writeImage(t, src, size, data)

	plan, err := Plan(src)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	n, err := plan.WriteTo(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if n != plan.Len() || int64(buf.Len()) != plan.Len() {
		t.Fatalf("wrote %d bytes (buffer %d), Len says %d", n, buf.Len(), plan.Len())
	}
	// A 64 MiB image of a few blocks travels as a few blocks.
	if plan.Len() > 16*BlockSize {
		t.Fatalf("encoding is %d bytes for a few blocks of data", plan.Len())
	}

	dst := filepath.Join(dir, "dst")
	if err := Decode(&buf, n, dst, 1<<30); err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("decoded file differs from the source")
	}
	if a, _ := BlockDigest(src); a == "" {
		t.Fatal("no digest")
	} else if b, _ := BlockDigest(dst); a != b {
		t.Fatal("decoded file's digest differs")
	}
	if info, err := os.Stat(dst); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("decoded file mode = %v, %v; want 0600", info.Mode(), err)
	}
}

func TestPlanRefusesNonFiles(t *testing.T) {
	dir := t.TempDir()
	if _, err := Plan(dir); err == nil {
		t.Fatal("planned a directory")
	}
	if _, err := Plan(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
}

func TestWriteToFailsWhenTheFileShrank(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	writeImage(t, src, 1<<20, map[int64][]byte{512 << 10: []byte("data")})
	plan, err := Plan(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(src, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := plan.WriteTo(io.Discard); err == nil {
		t.Fatal("WriteTo of a file that shrank since Plan succeeded")
	}
	if err := os.Remove(src); err != nil {
		t.Fatal(err)
	}
	if _, err := plan.WriteTo(io.Discard); err == nil {
		t.Fatal("WriteTo of a removed file succeeded")
	}
}

type failWriter struct{ after int }

func (w *failWriter) Write(p []byte) (int, error) {
	if w.after <= 0 {
		return 0, errors.New("write failed")
	}
	w.after--
	return len(p), nil
}

func TestWriteToReportsWriterErrors(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	writeImage(t, src, 1<<20, map[int64][]byte{0: []byte("data")})
	plan, err := Plan(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, after := range []int{0, 1} {
		if _, err := plan.WriteTo(&failWriter{after: after}); err == nil {
			t.Fatalf("writer failing after %d writes: no error", after)
		}
	}
}

// encoding builds an encoding by hand, to feed Decode broken ones.
func encoding(size int64, count uint32, ranges []Range, data []byte) []byte {
	out := []byte(magic)
	out = binary.BigEndian.AppendUint64(out, uint64(size))
	out = binary.BigEndian.AppendUint32(out, count)
	for _, r := range ranges {
		out = binary.BigEndian.AppendUint64(out, uint64(r.Start))
		out = binary.BigEndian.AppendUint64(out, uint64(r.End))
	}
	return append(out, data...)
}

func TestDecodeRefusesBrokenEncodings(t *testing.T) {
	good := encoding(100, 1, []Range{{10, 14}}, []byte("data"))
	for _, tc := range []struct {
		name   string
		in     []byte
		length int64
		max    int64
		want   string
	}{
		{"short", []byte("AVM"), 3, 1 << 20, "shorter than its header"},
		{"header cut", good[:10], int64(len(good)), 1 << 20, "header"},
		{"bad magic", append([]byte("NOTMAGIC"), good[8:]...), int64(len(good)), 1 << 20, "not a sparse encoding"},
		{"too big a file", good, int64(len(good)), 50, "at most 50"},
		{"too many ranges", encoding(100, 5, nil, nil), int64(headerLen), 1 << 20, "5 ranges"},
		{"table cut", encoding(100, 2, []Range{{0, 4}}, nil), int64(headerLen) + 32, 1 << 20, "table"},
		{"range backwards", encoding(100, 1, []Range{{14, 10}}, nil), int64(headerLen) + 16, 1 << 20, "range 0"},
		{"range past the end", encoding(100, 1, []Range{{90, 110}}, nil), int64(headerLen) + 16, 1 << 20, "range 0"},
		{"ranges overlap", encoding(100, 2, []Range{{0, 10}, {5, 20}}, nil), int64(headerLen) + 32, 1 << 20, "range 1"},
		{"length disagrees", good, int64(len(good)) + 1, 1 << 20, "bytes of data"},
		{"data cut", good[:len(good)-2], int64(len(good)), 1 << 20, "data"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := filepath.Join(t.TempDir(), "out")
			err := Decode(bytes.NewReader(tc.in), tc.length, dst, tc.max)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Decode = %v, want an error with %q", err, tc.want)
			}
			if _, statErr := os.Stat(dst); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("a failed decode left %s behind", dst)
			}
		})
	}
}

func TestDecodeRefusesAnExistingFile(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "out")
	if err := os.WriteFile(dst, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	good := encoding(100, 1, []Range{{10, 14}}, []byte("data"))
	if err := Decode(bytes.NewReader(good), int64(len(good)), dst, 1<<20); !errors.Is(err, os.ErrExist) {
		t.Fatalf("Decode over an existing file = %v, want ErrExist", err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "keep" {
		t.Fatalf("existing file changed to %q", b)
	}
}
