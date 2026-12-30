package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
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

Exit status: 0 on success, 1 when the snapshot cannot be read, 2 for a usage error.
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
	lines, err := cluster.StateSummary(raftDir, index)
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
