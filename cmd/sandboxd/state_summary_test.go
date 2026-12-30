package main

import (
	"bytes"
	"encoding/gob"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/raft"

	"github.com/aerol-ai/microvm/internal/cluster"
)

// summaryRaftDir is a Raft folder with snapshots at index 10 and 20, as a
// restored server's: gob decodes a payload by field name, so a struct with
// some of the FSM snapshot's fields is one.
func summaryRaftDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	snaps, err := raft.NewFileSnapshotStore(dir, 3, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	addr, trans := raft.NewInmemTransport("127.0.0.1:1")
	defer trans.Close()
	conf := raft.Configuration{Servers: []raft.Server{{ID: "server-0", Address: addr}}}
	for _, s := range []struct {
		index   uint64
		drained map[string]bool
	}{{10, map[string]bool{"n1": true}}, {20, map[string]bool{"n1": true, "n2": true}}} {
		sink, err := snaps.Create(raft.SnapshotVersionMax, s.index, 2, conf, 1, trans)
		if err != nil {
			t.Fatal(err)
		}
		if err := gob.NewEncoder(sink).Encode(struct {
			Version      uint64
			DrainedNodes map[string]bool
		}{s.index, s.drained}); err != nil {
			t.Fatal(err)
		}
		if err := sink.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// `sandboxd state-summary` prints cluster.StateSummary's lines, and its
// report file holds the same bytes.
func TestStateSummaryCLI(t *testing.T) {
	dir := summaryRaftDir(t)
	want, err := cluster.StateSummary(dir, 10)
	if err != nil {
		t.Fatal(err)
	}
	rep := filepath.Join(t.TempDir(), "termination-log")
	var stdout, stderr bytes.Buffer
	if code := runStateSummaryCLI([]string{"--raft-dir", dir, "--index", "10", "--report-file", rep}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if stdout.String() != strings.Join(want, "\n")+"\n" {
		t.Fatalf("stdout:\n%s\nwant:\n%s", stdout.String(), strings.Join(want, "\n"))
	}
	if !strings.Contains(stdout.String(), "state.raft_index=10\n") || !strings.Contains(stdout.String(), "state.records.DrainedNodes=1\n") {
		t.Fatalf("stdout:\n%s", stdout.String())
	}
	if raw, err := os.ReadFile(rep); err != nil || string(raw) != stdout.String() {
		t.Fatalf("report %q %v", raw, err)
	}

	// No --index: the newest. The folder comes from the environment.
	t.Setenv("SB_RAFT_DATA_DIR", dir)
	stdout.Reset()
	if code := runStateSummaryCLI(nil, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "state.records.DrainedNodes=2\n") {
		t.Fatalf("exit %d:\n%s\n%s", code, stdout.String(), stderr.String())
	}
}

// An index no snapshot has fails, never falls back to another snapshot,
// and the report is the error's line.
func TestStateSummaryCLIErrors(t *testing.T) {
	dir := summaryRaftDir(t)
	for _, tc := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"an unknown index", []string{"--raft-dir", dir, "--index", "15"}, 1, "sandboxd state-summary: state summary: no Raft snapshot at index 15 in " + filepath.Join(dir, "snapshots") + "; it holds 10, 20\n"},
		{"no Raft folder", []string{"--raft-dir", filepath.Join(dir, "none")}, 1, "sandboxd state-summary: state summary: open "},
		{"index 0", []string{"--raft-dir", dir, "--index", "0"}, 2, "sandboxd state-summary: --index must be a Raft index, 1 or more\n"},
		{"a bad index", []string{"--raft-dir", dir, "--index", "x"}, 2, `sandboxd state-summary: invalid value "x" for flag -index`},
		{"an argument", []string{"--raft-dir", dir, "extra"}, 2, `sandboxd state-summary: unexpected argument "extra"` + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep := filepath.Join(t.TempDir(), "termination-log")
			var stdout, stderr bytes.Buffer
			code := runStateSummaryCLI(append(tc.args, "--report-file="+rep), &stdout, &stderr)
			raw, _ := os.ReadFile(rep)
			if code != tc.code || stdout.Len() != 0 || !strings.HasPrefix(string(raw), tc.want) || !strings.Contains(stderr.String(), strings.TrimSpace(string(raw))) {
				t.Fatalf("exit %d, stdout %q\nstderr %s\nreport %q", code, stdout.String(), stderr.String(), raw)
			}
		})
	}
}

func TestDefaultRaftDir(t *testing.T) {
	t.Setenv("SB_RAFT_DATA_DIR", "")
	t.Setenv("SB_DB_PATH", "")
	if got := defaultRaftDir(); got != "/var/lib/sandboxd/raft" {
		t.Errorf("default = %s", got)
	}
	t.Setenv("SB_DB_PATH", " /var/lib/sandboxd/db/state.db ")
	if got := defaultRaftDir(); got != "/var/lib/sandboxd/db/raft" {
		t.Errorf("beside SB_DB_PATH = %s", got)
	}
	t.Setenv("SB_RAFT_DATA_DIR", "/data/raft")
	if got := defaultRaftDir(); got != "/data/raft" {
		t.Errorf("SB_RAFT_DATA_DIR = %s", got)
	}
}
