package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/aerol-ai/microvm/internal/cluster"
)

// `sandboxd state-summary` and `sandboxd sealed-check` are a restore
// drill's checks: run on a disk `sandboxd restore --bootstrap` just
// wrote, they say whether the restore holds the backup's state and whether
// its server key opens what that state keeps sealed. Neither calls an API
// or the network, and neither writes.
const (
	stateSummarySubcommand = "state-summary"
	sealedCheckSubcommand  = "sealed-check"
)

const stateSummaryUsage = `usage: sandboxd state-summary [--raft-dir <dir>] [--index <n>] [--report-file <path>]

Prints what one Raft snapshot of this server holds, as key=value lines that
start with "state.", sorted: the snapshot's Raft index and term, the FSM
version, the action log's last sequence and head hash, and one record count
per kind of record (state.records.<Kind>=<n>). It names no record and
prints no value. An online backup writes the same lines into its
MANIFEST.txt, so a restore drill compares them with this command's output
on the restored disk. It only reads, with sandboxd running or not.

  --raft-dir <dir>      the Raft data directory (default SB_RAFT_DATA_DIR,
                        else raft/ beside SB_DB_PATH)
  --index <n>           the snapshot at this Raft index, as MANIFEST.txt's
                        raft_snapshot_index names it (default the newest); an
                        index no snapshot has is an error, never another one
  --report-file <path>  also write the lines to <path>, or the error's line,
                        at most 4096 bytes (a pod's /dev/termination-log)

Before it decodes, it checks the snapshot's state.bin against this
container's memory limit (cgroup memory.max, else memory.limit_in_bytes).
When decoding would take more than 90% of the limit, it decodes nothing and
prints instead:

  memory_limit_bytes=<limit>
  result=too_big
  state_bin_bytes=<size>

Exit status: 0 on success, 1 when the snapshot cannot be read, 2 for a usage
error, 3 when state.bin is too big to decode under the memory limit.
`

func runStateSummaryCLI(args []string, stdout, stderr io.Writer) int {
	const name = "sandboxd state-summary"
	var rep reportFile
	var raftDir string
	var index uint64
	fs := opsFlags(name)
	fs.StringVar(&raftDir, "raft-dir", "", "")
	fs.Uint64Var(&index, "index", 0, "")
	fs.StringVar(&rep.path, "report-file", "", "")
	if code, ok, line := parseOpsLine(fs, args, stateSummaryUsage, stdout, stderr); !ok {
		return opsUsageReport(&rep, args, code, line, stderr, name)
	}
	indexSet := false
	fs.Visit(func(f *flag.Flag) { indexSet = indexSet || f.Name == "index" })
	if indexSet && index == 0 {
		// Raft indexes start at 1: an explicit 0 is a mistake, not "newest".
		line := name + ": --index must be a Raft index, 1 or more"
		fmt.Fprintf(stderr, "%s\n%s", line, stateSummaryUsage)
		rep.line(line)
		return rep.finish(2, name, stderr)
	}
	if raftDir == "" {
		raftDir = defaultRaftDir()
	}
	limit, err := memoryLimit()
	if err != nil {
		// No limit read is no check: the decode is what it was before
		// the check, and a kill for memory reads as not checked too.
		fmt.Fprintf(stderr, "warning: %s: %v; decoding without a memory check\n", name, err)
	}
	lines, err := cluster.StateSummaryFits(raftDir, index, func(size int64) error {
		if limit > 0 && summaryTooBig(size, limit) {
			return &tooBigError{size: size, limit: limit}
		}
		return nil
	})
	if tb := (*tooBigError)(nil); errors.As(err, &tb) {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		printSorted(rep.tee(stdout), []string{"result=too_big", fmt.Sprintf("state_bin_bytes=%d", tb.size), fmt.Sprintf("memory_limit_bytes=%d", tb.limit)})
		return rep.finish(exitNotChecked, name, stderr)
	}
	if err != nil {
		line := fmt.Sprintf("%s: %v", name, err)
		fmt.Fprintln(stderr, line)
		rep.line(line)
		return rep.finish(1, name, stderr)
	}
	out := rep.tee(stdout)
	for _, l := range lines {
		fmt.Fprintln(out, l)
	}
	return rep.finish(0, name, stderr)
}

// defaultRaftDir is the daemon's Raft folder from the environment, as
// config reads it: SB_RAFT_DATA_DIR, else raft/ beside the database.
func defaultRaftDir() string {
	if d := strings.TrimSpace(os.Getenv("SB_RAFT_DATA_DIR")); d != "" {
		return d
	}
	db := strings.TrimSpace(os.Getenv("SB_DB_PATH"))
	if db == "" {
		db = "/var/lib/sandboxd/state.db"
	}
	return filepath.Join(filepath.Dir(db), "raft")
}

// Decoding a snapshot takes about 80 MB plus about 45 bytes for each byte
// of state.bin (measured up to a 45 MB state.bin). The check uses 50 bytes
// and refuses above 90% of the limit: a decode the kernel kills for memory
// leaves only an OOMKilled pod, while a refusal says what was too big. The
// 10% left is for the Go runtime's own slack and the rest of the process.
const (
	summaryBaseBytes    = 80 << 20
	summaryBytesPerByte = 50
)

// summaryTooBig says whether decoding a state.bin of size bytes needs more
// than 90% of a memory limit of limit bytes.
func summaryTooBig(size, limit int64) bool {
	if size > (math.MaxInt64-summaryBaseBytes)/summaryBytesPerByte {
		return true
	}
	return summaryBaseBytes+summaryBytesPerByte*size > limit-limit/10
}

// tooBigError is a state.bin too big to decode under the memory limit.
type tooBigError struct{ size, limit int64 }

func (e *tooBigError) Error() string {
	return fmt.Sprintf("state.bin is %d bytes: decoding it takes more than 90%% of the %d-byte memory limit; nothing was decoded", e.size, e.limit)
}

// cgroupMemoryFiles hold this process's memory limit: cgroup v2's
// memory.max, then cgroup v1's memory.limit_in_bytes. A container sees its
// own cgroup at these paths.
var cgroupMemoryFiles = []string{"/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"}

// memoryLimit is the memory limit from the first of cgroupMemoryFiles that
// exists: 0 when it is "max" (no limit) or when none exists (not Linux, or
// no cgroup mounted). A file that exists and does not read as a limit is an
// error.
func memoryLimit() (int64, error) {
	for _, p := range cgroupMemoryFiles {
		raw, err := os.ReadFile(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return 0, fmt.Errorf("the memory limit: %w", err)
		}
		s := strings.TrimSpace(string(raw))
		if s == "max" {
			return 0, nil
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("the memory limit in %s: %q is not a number of bytes", p, s)
		}
		return n, nil
	}
	return 0, nil
}
