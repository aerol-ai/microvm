package movebundle

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type countWriter struct {
	n    int
	fail error
}

func (w *countWriter) Write(p []byte) (int, error) {
	w.n++
	if w.fail != nil && w.n > 1 {
		return 0, w.fail
	}
	if w.fail != nil && w.n == 1 && w.fail.Error() == "first" {
		return 0, w.fail
	}
	return len(p), nil
}

func TestWriteDirWriterAndMissingFile(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"a": "hello"})

	// The manifest header is the first write. A writer that refuses it
	// fails before any file is copied.
	if err := WriteDir(ctx, &countWriter{fail: errors.New("first")}, dir, "sb-1"); err == nil {
		t.Fatal("a writer that refuses the header succeeded")
	}
	// The header is one 512-byte block. The manifest body is not, so a
	// writer that accepts only those blocks fails on the body itself.
	if err := WriteDir(ctx, &blockWriter{}, dir, "sb-1"); err == nil {
		t.Fatal("a writer that refuses the manifest body succeeded")
	}

	// The file list is taken before anything is written. Removing the file
	// as the manifest goes out makes AddFile's open fail.
	rm := &removeOnWrite{path: filepath.Join(dir, "a")}
	if err := WriteDir(ctx, rm, dir, "sb-1"); err == nil {
		t.Fatal("a file removed before it was copied was written")
	}
}

// blockWriter accepts a tar header block and refuses anything else, which
// is the manifest body: it is shorter than a block and is written as it is.
type blockWriter struct{ n int }

func (w *blockWriter) Write(p []byte) (int, error) {
	// Flush writes a zero-length pad before the first header. That is not
	// the body, and counting it makes the header the write that fails.
	if len(p) == 0 {
		return 0, nil
	}
	w.n++
	if w.n > 1 {
		return 0, errors.New("manifest body")
	}
	return len(p), nil
}

type removeOnWrite struct {
	bytes.Buffer
	path string
	once bool
}

func (r *removeOnWrite) Write(p []byte) (int, error) {
	if !r.once {
		r.once = true
		_ = os.Remove(r.path)
	}
	return r.Buffer.Write(p)
}

func TestAddFileHeaderWriteFails(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	if err := os.WriteFile(path, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(&countWriter{fail: errors.New("first")})
	if err := AddFile(tw, path, "f"); err == nil {
		t.Fatal("a header the writer refused was added")
	}
}

func TestReadDirBrokenStream(t *testing.T) {
	ctx := context.Background()
	good := Manifest{Version: 1, SandboxID: "sb-1", Files: []string{"a"}}
	// A name the manifest accepted still has to stay inside the directory.
	// "/" has no child the cleaned join stays under.
	raw := stream(t, good, &tar.Header{Name: "a", Mode: 0o600, Size: 1, Typeflag: tar.TypeReg})
	if _, err := ReadDir(ctx, bytes.NewReader(raw), "/", "sb-1", NoBound); err == nil {
		t.Fatal("a file was written at /")
	}

	// The header promises more bytes than follow it. Closing the writer
	// would pad the entry out to that size, so the stream stops mid-file.
	var short bytes.Buffer
	tw := tar.NewWriter(&short)
	body, err := json.Marshal(good)
	if err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: ManifestName, Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: "a", Mode: 0o600, Size: 100, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadDir(ctx, bytes.NewReader(short.Bytes()), t.TempDir(), "sb-1", NoBound); err == nil {
		t.Fatal("a short file was created whole")
	}

	// Bytes that are not a header, after a real manifest.
	var buf bytes.Buffer
	tw = tar.NewWriter(&buf)
	body = []byte(`{"version":1,"sandbox_id":"sb-1","files":["a"]}`)
	_ = tw.WriteHeader(&tar.Header{Name: ManifestName, Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(body)
	_ = tw.Flush()
	buf.WriteString("not a tar header!!!!")
	if _, err := ReadDir(ctx, bytes.NewReader(buf.Bytes()), t.TempDir(), "sb-1", NoBound); err == nil || strings.Contains(err.Error(), "missing") {
		t.Fatalf("garbage after the manifest: %v", err)
	}
}
