package sparsefile

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestDataRangesEdgeOffsets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "img")
	// APFS reports the leading hole only on the descriptor that punched it.
	// Reopening the file reports the zeros as data, so the "past the caller's
	// size" stop has to run before this file is closed.
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(int64(2 * BlockSize)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("x"), int64(BlockSize)); err != nil {
		t.Fatal(err)
	}
	if got := DataRanges(f, 100); len(got) != 0 {
		t.Fatalf("data past the caller's size: %+v", got)
	}
	full := filepath.Join(dir, "full")
	if err := os.WriteFile(full, bytes.Repeat([]byte{1}, 2*BlockSize), 0o600); err != nil {
		t.Fatal(err)
	}
	ff, err := os.Open(full)
	if err != nil {
		t.Fatal(err)
	}
	defer ff.Close()
	// The hole (the end of the file) is past the caller's size, so the
	// range is cut there rather than read off the end of what was asked.
	got := DataRanges(ff, 100)
	if len(got) != 1 || got[0].Start != 0 || got[0].End != 100 {
		t.Fatalf("hole past the caller's size: %+v", got)
	}
	ff.Close()
	// A seek that is not "no more data" is the whole remainder: still right.
	if got := DataRanges(ff, 50); len(got) != 1 || got[0] != (Range{0, 50}) {
		t.Fatalf("seek on a closed file: %+v", got)
	}
}

// A file whose seeks never move forward ends the walk with the rest as one
// range. On Linux, /dev/null answers SEEK_DATA and SEEK_HOLE with 0, which
// used to loop forever and eat memory (#1884); macOS refuses SEEK_DATA on
// it, which takes the same answer through the refusal.
func TestDataRangesStopsWhenSeeksDoNotMoveForward(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	done := make(chan []Range, 1)
	go func() { done <- DataRanges(f, 100) }()
	select {
	case got := <-done:
		if len(got) != 1 || got[0] != (Range{0, 100}) {
			t.Fatalf("ranges of %s = %+v, want the whole file as one range", os.DevNull, got)
		}
	case <-time.After(10 * time.Second):
		// Exit at once: the walk is still appending, and would take the
		// machine's memory before the package's other tests finish.
		fmt.Fprintf(os.Stderr, "DataRanges(%s) did not return: it loops instead of stopping\n", os.DevNull)
		os.Exit(1)
	}
}

func TestEachDataBlockReadAndCallbackErrors(t *testing.T) {
	// SEEK_DATA is refused, so the caller's size is read, and the file
	// ends well before it: a short read, not a hole. The size is past
	// either OS's file and not whole blocks, so the read's round-up to a
	// block is cut back to it.
	refused := openSeekDataRefused(t)
	err := eachDataBlock(refused, 64<<10+32, func(int64, []byte) error {
		t.Fatal("a hole was hashed")
		return nil
	})
	if err == nil || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("short read: %v", err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "img")
	if err := os.WriteFile(path, bytes.Repeat([]byte{2}, BlockSize), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	want := errors.New("stop")
	if err := eachDataBlock(f, BlockSize, func(int64, []byte) error { return want }); !errors.Is(err, want) {
		t.Fatalf("callback error: %v", err)
	}
}

// openSeekDataRefused opens seekDataRefusedPath and checks the refusal
// first. A file that answered SEEK_DATA and SEEK_HOLE without moving on
// would keep dataRanges appending empty ranges until the machine ran out
// of memory, instead of failing here.
func openSeekDataRefused(t *testing.T) *os.File {
	t.Helper()
	f, err := os.Open(seekDataRefusedPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	if _, err := f.Seek(0, unix.SEEK_DATA); err == nil || errors.Is(err, unix.ENXIO) {
		t.Fatalf("%s: SEEK_DATA = %v, want it refused", seekDataRefusedPath, err)
	}
	return f
}

// A file that shrinks after its data ranges are listed makes the read short.
// Plan and BlockDigest both wrap that; nothing else they call returns an
// error for a regular file that stays put. The file is cut to half its size
// at that point (testAfterRanges). A writer racing the reads left it to
// chance, and on a busy CI runner Plan could miss the window for the whole
// test (go-tests (rest) on #1888).
func TestPlanAndDigestOfAShrinkingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "img")
	chunk := bytes.Repeat([]byte{3}, 1<<20)
	for _, tc := range []struct {
		name string
		call func(string) error
	}{
		{"BlockDigest", func(p string) error { _, err := BlockDigest(p); return err }},
		{"Plan", func(p string) error { _, err := Plan(p); return err }},
	} {
		if err := os.WriteFile(path, bytes.Repeat(chunk, 8), 0o600); err != nil {
			t.Fatal(err)
		}
		testAfterRanges = func() {
			if err := os.Truncate(path, 4<<20); err != nil {
				t.Error(err)
			}
		}
		err := tc.call(path)
		testAfterRanges = nil
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("%s of a file cut after its size was taken: err = %v, want io.ErrUnexpectedEOF", tc.name, err)
		}
	}
}

// The decode writes the data it was given. A process file-size limit of
// nothing makes that write fail, and the partial file is removed.
func TestDecodeWriteAtHitsTheFileSizeLimit(t *testing.T) {
	signal.Ignore(unix.SIGXFSZ)
	t.Cleanup(func() { signal.Reset(unix.SIGXFSZ) })
	var old unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: 0, Max: old.Max}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Setrlimit(unix.RLIMIT_FSIZE, &old) })
	good := encoding(100, 1, []Range{{0, 4}}, []byte("data"))
	dst := filepath.Join(t.TempDir(), "out")
	if err := Decode(bytes.NewReader(good), int64(len(good)), dst, 1<<20); err == nil {
		t.Fatal("a write past the file-size limit succeeded")
	}
	if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a failed decode left the file")
	}
}
