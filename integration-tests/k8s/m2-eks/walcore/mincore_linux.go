//go:build linux

package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// mincoreTellsTheTruth says whether mincore(2) will report the file's real
// pages to this process. Since Linux 5.0 (can_do_mincore in mm/mincore.c,
// against a page-cache side channel) it does so only for a caller that
// owns the file, has CAP_FOWNER, or may open it for writing; for anyone
// else it marks every page as in the cache, which walcore would print as
// the whole file cached. This is the same test, so walcore prints
// res=unknown in that case instead.
func mincoreTellsTheTruth(path string, fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if uint32(os.Geteuid()) == st.Uid || hasCapFowner() {
		return nil
	}
	// access(2) checks with the real IDs; walcore is not set-ID, so they
	// are the effective ones. W_OK also fails on a read-only mount, as the
	// kernel's own write check does.
	if syscall.Access(path, 2 /* W_OK */) == nil {
		return nil
	}
	return fmt.Errorf("mincore would say every page is cached: uid %d does not own the file (uid %d), may not write to it, and has no CAP_FOWNER",
		os.Geteuid(), st.Uid)
}

// hasCapFowner says whether CAP_FOWNER is in this process's effective
// set, from /proc/self/status. If that cannot be read, no.
func hasCapFowner() bool {
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return false
	}
	defer f.Close()
	return capFownerIn(f)
}

// capFownerIn reads a /proc/<pid>/status and says whether its CapEff line
// (the effective set, in hex) has CAP_FOWNER, bit 3. No such line, or one
// that does not parse: no.
func capFownerIn(status io.Reader) bool {
	const capFowner = 3
	s := bufio.NewScanner(status)
	for s.Scan() {
		if v, ok := strings.CutPrefix(s.Text(), "CapEff:"); ok {
			caps, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			return err == nil && caps&(1<<capFowner) != 0
		}
	}
	return false
}
