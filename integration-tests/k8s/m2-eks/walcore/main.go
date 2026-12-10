//go:build linux || darwin

// walcore says how much of a file is in the page cache: fincore without
// util-linux, for the m2-eks kit's kvm-n1 diagnostics (M2E_SPA_DIAG,
// M2E_SPA_WAL_WARM). Neither worker image has fincore, so the kit builds
// this (static, linux/amd64) in its local preflight and copies it into each
// KVM worker's runtime container, where its sampler counts the store WAL's
// cached pages every second (m2-eks.sh walcore_ship, IO_SAMPLER, WAL_LOOK).
//
//	walcore <file>...
//
// For each file it prints one line: "<path> res=<cached bytes>
// size=<bytes>". The count comes from mincore(2) over a read-only shared
// mapping of the whole file (the vmtouch method): it reads no page, so it
// changes neither the cache nor any cgroup's memory. A file that is not
// there, or is empty, prints res=0 size=0. A file it cannot map or ask
// prints res=unknown and the error, and the exit code is 1. So does a file
// mincore would not tell the truth about: since Linux 5.0 it reports the
// real pages only to a caller that owns the file, has CAP_FOWNER, or may
// write to it, and says every page is cached to anyone else
// (mincore_linux.go).
//
//	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' .
package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"syscall"
	"unsafe"
)

// resident returns how many bytes of the file at path are in the page
// cache, and its size.
func resident(path string) (res, size int64, err error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, 0, nil
	}
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return 0, 0, err
	}
	if fi.Size() == 0 {
		return 0, 0, nil
	}
	if err := mincoreTellsTheTruth(path, fi); err != nil {
		return 0, fi.Size(), err
	}
	m, err := syscall.Mmap(int(f.Fd()), 0, int(fi.Size()), syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		return 0, fi.Size(), err
	}
	defer func() { _ = syscall.Munmap(m) }()
	page := int64(os.Getpagesize())
	vec := make([]byte, (int64(len(m))+page-1)/page)
	if _, _, e := syscall.Syscall(syscall.SYS_MINCORE, uintptr(unsafe.Pointer(&m[0])), uintptr(len(m)), uintptr(unsafe.Pointer(&vec[0]))); e != 0 {
		return 0, fi.Size(), e
	}
	for i, b := range vec {
		// Bit 0 is "in core" on Linux and on macOS; the other bits are
		// macOS's own (referenced, modified) and say nothing here.
		if b&1 == 1 {
			// The last page counts only the bytes of the file in it.
			res += min(page, fi.Size()-int64(i)*page)
		}
	}
	return res, fi.Size(), nil
}

// run prints each file's line to w and returns the exit code.
func run(paths []string, w io.Writer) int {
	if len(paths) == 0 {
		fmt.Fprintln(w, "usage: walcore <file>...")
		return 2
	}
	rc := 0
	for _, p := range paths {
		res, size, err := resident(p)
		if err != nil {
			fmt.Fprintf(w, "%s res=unknown size=%d err=%v\n", p, size, err)
			rc = 1
			continue
		}
		fmt.Fprintf(w, "%s res=%d size=%d\n", p, res, size)
	}
	return rc
}

func main() { os.Exit(run(os.Args[1:], os.Stdout)) }
