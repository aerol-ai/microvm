package main

import (
	"bytes"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// drillReportBudget is the most of a pod's 4096-byte termination message a
// drill's report may use: the drill's pod spec keeps the rest free.
const drillReportBudget = 3072

// lockDown makes every folder under the roots 0555 and every file 0444 (a
// key file 0400), as a read-only volume is to a user that is not root: the
// kernel refuses each write. The modes go back when the test ends, so its
// folders can be removed.
func lockDown(t *testing.T, keys []string, roots ...string) {
	t.Helper()
	var dirs []string
	for _, root := range roots {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				dirs = append(dirs, p)
				return nil
			}
			mode := fs.FileMode(0o444)
			for _, k := range keys {
				if p == k {
					mode = 0o400
				}
			}
			return os.Chmod(p, mode)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, d := range dirs {
			_ = os.Chmod(d, 0o755)
		}
	})
	for _, d := range dirs {
		if err := os.Chmod(d, 0o555); err != nil {
			t.Fatal(err)
		}
	}
}

// diskState is every path under the roots with its mode, size and time.
func diskState(t *testing.T, roots ...string) string {
	t.Helper()
	var b strings.Builder
	for _, root := range roots {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			fmt.Fprintf(&b, "%s %v %d %d\n", p, info.Mode(), info.Size(), info.ModTime().UnixNano())
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return b.String()
}

// The drill runs both checks as it runs them in its pod: as a user that is
// not root, on the restored disk mounted read only, and with a /tmp they
// must not use (the pod's is a small emptyDir; here it is a folder nobody
// may write). Both succeed, and not a byte of the disk or of /tmp changes:
// the database has no -wal, so it opens immutable, and the Raft snapshot is
// only read.
func TestDrillChecksOnAReadOnlyDisk(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes through any mode")
	}
	n := newSealedNode(t)
	raftDir := summaryRaftDir(t)
	tmp := t.TempDir()
	reports := t.TempDir()
	if _, err := os.Stat(n.db + "-wal"); !os.IsNotExist(err) {
		t.Fatalf("the node's database has a -wal: %v", err)
	}
	lockDown(t, []string{n.keyFile}, n.dir, raftDir, tmp)
	t.Setenv("TMPDIR", tmp)
	before := diskState(t, n.dir, raftDir, tmp)

	var out, errb bytes.Buffer
	if code := runStateSummaryCLI([]string{"--raft-dir", raftDir, "--report-file", filepath.Join(reports, "summary")}, &out, &errb); code != 0 ||
		!strings.Contains(out.String(), "state.raft_index=20\n") {
		t.Fatalf("state-summary: exit %d\n%s\n%s", code, out.String(), errb.String())
	}
	out.Reset()
	errb.Reset()
	if code := runSealedCheckCLI([]string{"--env-file", n.env, "--report-file", filepath.Join(reports, "sealed")}, &out, &errb); code != 0 ||
		out.String() != sealedAllOpen {
		t.Fatalf("sealed-check: exit %d\n%s\n%s", code, out.String(), errb.String())
	}
	if after := diskState(t, n.dir, raftDir, tmp); after != before {
		t.Fatalf("the checks changed the disk or /tmp:\nbefore\n%s\nafter\n%s", before, after)
	}
}

// sealed-check's report fits the drill's budget with every count at its
// widest, and with the most lines it can print (a key line, and the
// not-checked count of cluster secrets).
func TestSealedCheckFitsADrillReport(t *testing.T) {
	var b strings.Builder
	b.WriteString("custody=wrapped\nkey=unusable\nresult=not_checked\n")
	for _, line := range strings.Split(strings.TrimSpace(sealedAllOpen), "\n") {
		k, _, _ := strings.Cut(line, "=")
		if strings.HasPrefix(k, "sealed.") {
			fmt.Fprintf(&b, "%s=%d\n", k, uint64(math.MaxUint64))
		}
	}
	if b.Len() > drillReportBudget {
		t.Fatalf("the widest report is %d bytes, over the drill's %d:\n%s", b.Len(), drillReportBudget, b.String())
	}
}
