//go:build linux || darwin

package main

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeFile writes n random bytes to a new file and returns its path:
// pages just written are in the page cache.
func writeFile(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "state.db-wal")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestResident(t *testing.T) {
	page := os.Getpagesize()
	for _, tc := range []struct {
		name string
		size int // -1: no file
	}{
		{"no file", -1},
		{"empty", 0},
		{"one byte", 1},
		{"a page and a bit", page + 7},
		{"64 pages", 64 * page},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "absent")
			if tc.size >= 0 {
				p = writeFile(t, tc.size)
			}
			res, size, err := resident(p)
			if err != nil {
				t.Fatal(err)
			}
			if size != int64(max(tc.size, 0)) {
				t.Errorf("size %d, want %d", size, max(tc.size, 0))
			}
			// Written a moment ago, so in the cache: never more than the
			// file, as its last page counts only its own bytes (the exact
			// count is TestResidentCountsExactly, on Linux).
			if tc.size > 0 && (res <= 0 || res > size) {
				t.Errorf("res %d of %d, want 1..%d", res, size, size)
			}
			if tc.size <= 0 && res != 0 {
				t.Errorf("res %d for a file with nothing in it", res)
			}
		})
	}
}

func TestRun(t *testing.T) {
	p := writeFile(t, 3*os.Getpagesize())
	absent := filepath.Join(t.TempDir(), "absent")
	var out bytes.Buffer
	if rc := run([]string{p, absent}, &out); rc != 0 {
		t.Fatalf("exit %d:\n%s", rc, out.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("want a line a file:\n%s", out.String())
	}
	var res, size int64
	if _, err := fmt.Sscanf(lines[0], p+" res=%d size=%d", &res, &size); err != nil || size != int64(3*os.Getpagesize()) || res <= 0 {
		t.Errorf("first line %q: res %d size %d (%v)", lines[0], res, size, err)
	}
	if lines[1] != absent+" res=0 size=0" {
		t.Errorf("an absent file: %q", lines[1])
	}

	// A folder cannot be mapped: res=unknown and exit 1, and the files
	// after it are still counted.
	out.Reset()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	rc := run([]string{dir, p}, &out)
	if rc != 1 || !strings.HasPrefix(out.String(), dir+" res=unknown size=") || !strings.Contains(out.String(), " err=") ||
		!strings.Contains(out.String(), "\n"+p+" res=") {
		t.Errorf("a folder: exit %d:\n%s", rc, out.String())
	}

	out.Reset()
	if rc := run(nil, &out); rc != 2 || !strings.HasPrefix(out.String(), "usage: walcore") {
		t.Errorf("no file named: exit %d: %q", rc, out.String())
	}
}
