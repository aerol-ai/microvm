package cluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The live cell caps (cell_limits_file.go): the file's form, kubelet's
// link swap, a bad or missing file, and the caps reaching the leader's
// checks with no restart.

func TestParseCellLimitsFile(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		want      fileCaps
		err       string
	}{
		{name: "both caps", raw: `{"max_sandboxes": 50, "max_workers": 2, "generation": 7}`, want: fileCaps{50, 2, 7}},
		{name: "zero is no cap", raw: `{"max_sandboxes": 0, "max_workers": 0, "generation": 0}`, want: fileCaps{0, 0, 0}},
		{name: "the bounds", raw: `{"max_sandboxes": 1000000, "max_workers": 10000, "generation": 1}`, want: fileCaps{1_000_000, 10_000, 1}},
		{name: "a field a newer operator adds", raw: `{"max_sandboxes": 5, "max_workers": 1, "generation": 2, "reason": "x"}`, want: fileCaps{5, 1, 2}},
		{name: "a cap left out never reads as no cap", raw: `{"max_workers": 2, "generation": 1}`, err: "must all be set"},
		{name: "no generation", raw: `{"max_sandboxes": 5, "max_workers": 2}`, err: "must all be set"},
		{name: "null", raw: `{"max_sandboxes": null, "max_workers": 2, "generation": 1}`, err: "must all be set"},
		{name: "a negative cap", raw: `{"max_sandboxes": -1, "max_workers": 2, "generation": 1}`, err: "max_sandboxes -1 is not from 0"},
		{name: "a negative worker cap", raw: `{"max_sandboxes": 5, "max_workers": -1, "generation": 1}`, err: "max_workers -1 is not from 0"},
		{name: "too many sandboxes", raw: `{"max_sandboxes": 1000001, "max_workers": 2, "generation": 1}`, err: "max_sandboxes 1000001"},
		{name: "too many workers", raw: `{"max_sandboxes": 5, "max_workers": 10001, "generation": 1}`, err: "max_workers 10001"},
		{name: "a negative generation", raw: `{"max_sandboxes": 5, "max_workers": 1, "generation": -1}`, err: "generation -1"},
		{name: "a cap as text", raw: `{"max_sandboxes": "50", "max_workers": 2, "generation": 1}`, err: "not JSON"},
		{name: "not JSON", raw: `{`, err: "not JSON"},
		{name: "empty", raw: ``, err: "not JSON"},
		{name: "two values", raw: `{"max_sandboxes": 5, "max_workers": 1, "generation": 1} {}`, err: "more than one JSON value"},
	} {
		got, err := parseCellLimitsFile([]byte(tc.raw))
		switch {
		case tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)):
			t.Errorf("%s: err %v, want %q", tc.name, err, tc.err)
		case tc.err == "" && (err != nil || got != tc.want):
			t.Errorf("%s: %+v, %v; want %+v", tc.name, got, err, tc.want)
		}
	}
}

// kubeletDir writes files the way kubelet updates a ConfigMap volume: each
// version in a new hidden folder, ..data a link to it, swapped with a
// rename, and limits.json a link through ..data.
type kubeletDir struct {
	t   *testing.T
	dir string
	n   int
}

func newKubeletDir(t *testing.T) *kubeletDir {
	return &kubeletDir{t: t, dir: t.TempDir()}
}

func (k *kubeletDir) path() string { return filepath.Join(k.dir, "limits.json") }

func (k *kubeletDir) write(content string) {
	k.t.Helper()
	k.n++
	version := fmt.Sprintf("..2026_12_30_%02d", k.n)
	if err := os.Mkdir(filepath.Join(k.dir, version), 0o755); err != nil {
		k.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(k.dir, version, "limits.json"), []byte(content), 0o644); err != nil {
		k.t.Fatal(err)
	}
	tmp := filepath.Join(k.dir, "..data_tmp")
	if err := os.Symlink(version, tmp); err != nil {
		k.t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(k.dir, "..data")); err != nil {
		k.t.Fatal(err)
	}
	if _, err := os.Lstat(k.path()); errors.Is(err, os.ErrNotExist) {
		if err := os.Symlink(filepath.Join("..data", "limits.json"), k.path()); err != nil {
			k.t.Fatal(err)
		}
	}
}

func limitsJSON(sandboxes, workers int, gen int64) string {
	return fmt.Sprintf(`{"max_sandboxes": %d, "max_workers": %d, "generation": %d}`, sandboxes, workers, gen)
}

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// The caps in force through a file's life: the settings until it is
// there, each new version after a link swap, the last good caps through a
// bad version (counted once, not read again until it changes) and through
// a read error (tried again each poll), and still the last good caps when
// it is gone: the settings may be older than them. The gauges follow.
func TestCellLimitsFileReload(t *testing.T) {
	k := newKubeletDir(t)
	c := &Cluster{fsm: newPlacementFSM(), logger: quietLogger(),
		cfg: config.Config{ClusterMaxSandboxes: 5, ClusterMaxWorkers: 2, ClusterLimitsFile: k.path()}}
	in := func(why string, sandboxes, workers int, gen int64) {
		t.Helper()
		if c.sandboxCap() != sandboxes || c.workerCap() != workers {
			t.Fatalf("%s: caps %d and %d, want %d and %d", why, c.sandboxCap(), c.workerCap(), sandboxes, workers)
		}
		if cellMaxSandboxesGauge.Value() != int64(sandboxes) || cellMaxWorkersGauge.Value() != int64(workers) || cellLimitsGenerationGauge.Value() != gen {
			t.Fatalf("%s: gauges %d %d generation %d, want %d %d %d", why, cellMaxSandboxesGauge.Value(), cellMaxWorkersGauge.Value(),
				cellLimitsGenerationGauge.Value(), sandboxes, workers, gen)
		}
	}
	errs := func() int64 { return cellLimitsFileErrors.Value() }

	w := c.readCellLimitsFileFirst()
	if w == nil {
		t.Fatal("no follower for a set file")
	}
	in("no file yet", 5, 2, 0)

	k.write(limitsJSON(50, 3, 1))
	w.poll()
	in("the first version", 50, 3, 1)

	k.write(limitsJSON(10, 1, 2))
	w.poll()
	in("a link swap", 10, 1, 2)
	w.poll()
	in("no change", 10, 1, 2)

	before := errs()
	k.write(`{"max_sandboxes": -1, "max_workers": 1, "generation": 3}`)
	w.poll()
	in("a cap out of bounds", 10, 1, 2)
	w.poll()
	if errs() != before+1 {
		t.Fatalf("a bad version counted %d times, want once", errs()-before)
	}
	k.write(`{"max_workers": 1, "generation": 4}`)
	w.poll()
	in("a cap left out", 10, 1, 2)
	k.write(`not json`)
	w.poll()
	in("not JSON", 10, 1, 2)
	if errs() != before+3 {
		t.Fatalf("three bad versions counted %d times", errs()-before)
	}

	// A read error: tried again each poll, the caps kept.
	if err := os.Remove(k.path()); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(k.path(), 0o755); err != nil {
		t.Fatal(err)
	}
	before = errs()
	w.poll()
	w.poll()
	in("a read error", 10, 1, 2)
	if errs() != before+2 {
		t.Fatalf("a read error counted %d times in two polls, want 2", errs()-before)
	}
	if err := os.Remove(k.path()); err != nil {
		t.Fatal(err)
	}
	big := strings.Repeat(" ", maxCellLimitsFileBytes) + limitsJSON(1, 1, 9)
	if err := os.WriteFile(k.path(), []byte(big), 0o644); err != nil {
		t.Fatal(err)
	}
	w.poll()
	in("a file too large", 10, 1, 2)

	// Gone: the last good caps stay, not the settings the pod was made
	// with.
	if err := os.Remove(k.path()); err != nil {
		t.Fatal(err)
	}
	before = errs()
	w.poll()
	w.poll()
	in("the file gone", 10, 1, 2)
	if errs() != before {
		t.Fatalf("a file gone counted %d errors", errs()-before)
	}
	if err := os.Symlink(filepath.Join("..data", "limits.json"), k.path()); err != nil {
		t.Fatal(err)
	}
	k.write(limitsJSON(0, 0, 6))
	w.poll()
	in("back, with no caps at all", 0, 0, 6)
}

// A path the server cannot look at, and a file it may not open: each poll
// counts an error and keeps the caps in force. Neither is "gone", which
// would put the settings' caps back.
func TestCellLimitsFileStatAndOpenErrors(t *testing.T) {
	dir := t.TempDir()
	notADir := filepath.Join(dir, "plain")
	if err := os.WriteFile(notADir, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := &Cluster{fsm: newPlacementFSM(), logger: quietLogger(),
		cfg: config.Config{ClusterMaxSandboxes: 5, ClusterMaxWorkers: 2, ClusterLimitsFile: filepath.Join(notADir, "limits.json")}}
	before := cellLimitsFileErrors.Value()
	w := c.readCellLimitsFileFirst()
	c.cellFileCaps.Store(&fileCaps{maxSandboxes: 9, maxWorkers: 4, generation: 3})
	w.poll()
	if got := cellLimitsFileErrors.Value() - before; got != 2 {
		t.Fatalf("a path under a plain file: %d errors in two polls, want 2", got)
	}
	if c.sandboxCap() != 9 || c.workerCap() != 4 {
		t.Fatalf("a path under a plain file: caps %d and %d, want the file's 9 and 4 kept", c.sandboxCap(), c.workerCap())
	}

	if os.Geteuid() == 0 {
		t.Skip("root opens a file with no read rights")
	}
	locked := filepath.Join(dir, "locked.json")
	if err := os.WriteFile(locked, []byte(limitsJSON(1, 1, 1)), 0o000); err != nil {
		t.Fatal(err)
	}
	if _, err := readCellLimitsFile(locked); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("a file with no read rights: %v, want a permission error", err)
	}
	w = &cellLimitsFile{c: c, path: locked, log: c.logger}
	before = cellLimitsFileErrors.Value()
	w.poll()
	if got := cellLimitsFileErrors.Value() - before; got != 1 || w.read != nil || c.sandboxCap() != 9 {
		t.Fatalf("a file with no read rights: %d errors, noted as read %v, cap %d; want 1, false, 9", got, w.read != nil, c.sandboxCap())
	}
}

// With no SB_CLUSTER_LIMITS_FILE there is nothing to follow: the settings
// are in force, and the gauges say so, with generation -1 (no file set)
// so the alert leaves the server out.
func TestCellLimitsWithoutAFile(t *testing.T) {
	c := &Cluster{fsm: newPlacementFSM(), logger: quietLogger(), cfg: config.Config{ClusterMaxSandboxes: 7, ClusterMaxWorkers: 3}}
	if w := c.readCellLimitsFileFirst(); w != nil {
		t.Fatal("a follower with no file set")
	}
	c.startCellLimitsFilePoll(nil, time.Millisecond)
	if c.cellLimitsFileStop != nil {
		t.Fatal("a poll started with no file set")
	}
	if c.sandboxCap() != 7 || c.workerCap() != 3 || cellMaxSandboxesGauge.Value() != 7 || cellLimitsGenerationGauge.Value() != -1 {
		t.Fatalf("caps %d %d, gauges %d generation %d", c.sandboxCap(), c.workerCap(), cellMaxSandboxesGauge.Value(), cellLimitsGenerationGauge.Value())
	}
}

// A file past 64 KiB is refused whole: the read stops one byte past the
// bound, so a larger file is never taken as its first 64 KiB.
func TestReadCellLimitsFileBound(t *testing.T) {
	dir := t.TempDir()
	at := filepath.Join(dir, "at.json")
	past := filepath.Join(dir, "past.json")
	if err := os.WriteFile(at, []byte(limitsJSON(1, 1, 1)+strings.Repeat(" ", maxCellLimitsFileBytes-len(limitsJSON(1, 1, 1)))), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(past, []byte(limitsJSON(1, 1, 1)+strings.Repeat(" ", maxCellLimitsFileBytes+1-len(limitsJSON(1, 1, 1)))), 0o644); err != nil {
		t.Fatal(err)
	}
	if raw, err := readCellLimitsFile(at); err != nil || len(raw) != maxCellLimitsFileBytes {
		t.Fatalf("a file of exactly %d bytes: %d bytes, %v", maxCellLimitsFileBytes, len(raw), err)
	}
	if _, err := readCellLimitsFile(past); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("a file one byte past the bound: %v, want refused", err)
	}
}

// Close ends the file's poll: a change after it is not read.
func TestCloseStopsTheCellLimitsFilePoll(t *testing.T) {
	k := newKubeletDir(t)
	k.write(limitsJSON(4, 1, 1))
	c := &Cluster{fsm: newPlacementFSM(), logger: quietLogger(), cfg: config.Config{ClusterLimitsFile: k.path()}}
	c.startCellLimitsFilePoll(c.readCellLimitsFileFirst(), 5*time.Millisecond)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	k.write(limitsJSON(12, 1, 2))
	time.Sleep(50 * time.Millisecond)
	if c.sandboxCap() != 4 {
		t.Fatalf("the poll ran after Close: cap %d", c.sandboxCap())
	}
}

// The poll picks up a change on its own, and stops at Close.
func TestCellLimitsFilePollFollowsAndStops(t *testing.T) {
	k := newKubeletDir(t)
	k.write(limitsJSON(4, 1, 1))
	c := &Cluster{fsm: newPlacementFSM(), logger: quietLogger(), cfg: config.Config{ClusterMaxSandboxes: 9, ClusterLimitsFile: k.path()}}
	w := c.readCellLimitsFileFirst()
	if c.sandboxCap() != 4 {
		t.Fatalf("first read: cap %d, want 4", c.sandboxCap())
	}
	c.startCellLimitsFilePoll(w, 5*time.Millisecond)
	k.write(limitsJSON(8, 1, 2))
	deadline := time.Now().Add(5 * time.Second)
	for c.sandboxCap() != 8 {
		if time.Now().After(deadline) {
			t.Fatalf("the poll did not pick up the change: cap %d", c.sandboxCap())
		}
		time.Sleep(5 * time.Millisecond)
	}
	c.cellLimitsFileStop()
	time.Sleep(20 * time.Millisecond)
	k.write(limitsJSON(12, 1, 3))
	time.Sleep(50 * time.Millisecond)
	if c.sandboxCap() != 8 {
		t.Fatalf("the poll ran after its stop: cap %d", c.sandboxCap())
	}
}

// The sandbox cap from the file binds the leader's admission at once, a
// raise and a lower alike, with no restart: the same checks as the
// settings', read when each admission runs.
func TestCellSandboxCapFromTheFileChangesLive(t *testing.T) {
	k := newKubeletDir(t)
	k.write(limitsJSON(1, 0, 1))
	l := newLedgerLeader(slotWorker("w1", 64, containerAndFC))
	l.c.logger, l.c.cfg.ClusterLimitsFile = quietLogger(), k.path()
	w := l.c.readCellLimitsFileFirst()
	l.applyToFSM(t, 1, ledgerReserve("sb-a", "w1", "inc-a", 1))
	_, err := l.admit(ledgerReserve("sb-b", "w1", "inc-b", 1))
	if !errors.Is(err, ErrCellSandboxLimit) || err.Error() != models.CellSandboxLimitError(1, 1, 1).Error() {
		t.Fatalf("a second create under the file's cap of 1 = %v", err)
	}
	k.write(limitsJSON(3, 0, 2))
	w.poll()
	if _, err := l.admit(ledgerReserve("sb-b", "w1", "inc-b", 1)); err != nil {
		t.Fatalf("a create after the cap was raised to 3 = %v", err)
	}
	k.write(limitsJSON(1, 0, 3))
	w.poll()
	if _, err := l.admit(ledgerReserve("sb-c", "w1", "inc-c", 1)); !errors.Is(err, ErrCellSandboxLimit) {
		t.Fatalf("a create after the cap was lowered to 1 = %v", err)
	}
	// A cap turned off in the file is off, even with the setting on.
	l.c.cfg.ClusterMaxSandboxes = 1
	k.write(limitsJSON(0, 0, 4))
	w.poll()
	if l.c.cellLimitsOn() {
		t.Fatal("cell limits on with the file's cap at 0")
	}
	if _, err := l.admit(ledgerReserve("sb-c", "w1", "inc-c", 1)); err != nil {
		t.Fatalf("a create with the file's cap off = %v", err)
	}
	// Turned on from none, with the setting off too: takes every place
	// through admission again, an unmarked one included.
	l.c.cfg.ClusterMaxSandboxes = 0
	k.write(limitsJSON(2, 0, 5))
	w.poll()
	plain := promoteCmd("sb-z", "w1")
	plain.QuotaAdmit = false
	if !l.c.takesCellLimitAdmission(plain) || !l.c.cellLimitsOn() {
		t.Fatal("a cap turned on in the file does not reach the admission path")
	}
}

// The worker cap from the file, on a real leader: a lowered cap refuses
// the next join, a raised one lets it in, with no restart. The server
// reads the file in New, before it serves.
func TestCellWorkerCapFromTheFileChangesLive(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	k := newKubeletDir(t)
	k.write(limitsJSON(0, 1, 1))
	c, cleanup := newTestClusterWithCfg(t, "wcap-file", true, nil, func(cfg *config.Config) {
		cfg.ClusterMaxWorkers = 5
		cfg.ClusterLimitsFile = k.path()
	})
	defer cleanup()
	if c.workerCap() != 1 || c.cellLimitsFileStop == nil {
		t.Fatalf("after New: worker cap %d, poll started %v; want the file's 1 and a poll", c.workerCap(), c.cellLimitsFileStop != nil)
	}
	waitForLeader(t, c, 10*time.Second)
	ctx := context.Background()
	notAfter := time.Now().Add(time.Hour).UnixNano()
	join := func(id string) error {
		_, err := c.WriteJoin(ctx, JoinWriteRequest{Kind: joinWriteAdmitByCert, Admit: &JoinAdmitCommand{
			NodeID: id, Role: JoinRoleWorker, KeyHash: testKey(id), NotAfterUnixNano: notAfter,
		}})
		return err
	}
	if err := join("wkr-1"); err != nil {
		t.Fatal(err)
	}
	if err := join("wkr-2"); !errors.Is(err, ErrCellWorkerLimit) {
		t.Fatalf("a second worker under the file's cap of 1 = %v", err)
	}
	w := &cellLimitsFile{c: c, path: k.path(), log: quietLogger()}
	k.write(limitsJSON(0, 2, 2))
	w.poll()
	if err := join("wkr-2"); err != nil {
		t.Fatalf("a second worker after the cap was raised to 2 = %v", err)
	}
	k.write(limitsJSON(0, 1, 3))
	w.poll()
	if err := join("wkr-3"); !errors.Is(err, ErrCellWorkerLimit) {
		t.Fatalf("a third worker after the cap was lowered to 1 = %v", err)
	}
	if err := join("wkr-2"); err != nil {
		t.Fatalf("a retried join under the lowered cap = %v, want admitted (it adds no worker)", err)
	}
}

// An edit in place, not kubelet's link swap (a file mounted another way,
// or written by hand): the same file, the same size, a new time. The poll
// reads it again. With the time unchanged too, it is the same version to
// the poll, and is not read.
func TestCellLimitsFileEditInPlace(t *testing.T) {
	p := filepath.Join(t.TempDir(), "limits.json")
	at := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	write := func(content string, mtime time.Time) {
		t.Helper()
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(content); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
	write(limitsJSON(10, 1, 2), at)
	c := &Cluster{fsm: newPlacementFSM(), logger: quietLogger(),
		cfg: config.Config{ClusterMaxSandboxes: 5, ClusterMaxWorkers: 2, ClusterLimitsFile: p}}
	w := c.readCellLimitsFileFirst()
	if c.sandboxCap() != 10 || c.workerCap() != 1 {
		t.Fatalf("first read: %d and %d", c.sandboxCap(), c.workerCap())
	}
	before, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	// Same length, so only the time tells.
	write(limitsJSON(20, 3, 3), at.Add(time.Second))
	if after, err := os.Stat(p); err != nil || !os.SameFile(before, after) || after.Size() != before.Size() {
		t.Fatalf("not an edit in place of the same size: %v", err)
	}
	w.poll()
	if c.sandboxCap() != 20 || c.workerCap() != 3 || cellLimitsGenerationGauge.Value() != 3 {
		t.Fatalf("after an edit in place: %d and %d, generation %d", c.sandboxCap(), c.workerCap(), cellLimitsGenerationGauge.Value())
	}
	write(limitsJSON(30, 4, 4), at.Add(time.Second))
	w.poll()
	if c.sandboxCap() != 20 {
		t.Fatalf("the same size and time read again: %d", c.sandboxCap())
	}
}

// cellLimitsGenerationAtStart is aerolvm_cluster_cell_limits_generation
// as TestMain found it, before any test ran.
var cellLimitsGenerationAtStart int64

// A server that has read no file yet reports generation -1, not 0:
// AerolVMCellLimitsBehind compares only servers at 0 or more, and 0 is a
// file set but not in force (#2696 review r2, P3-3).
func TestCellLimitsGenerationStartsAtMinusOne(t *testing.T) {
	if cellLimitsGenerationAtStart != -1 {
		t.Fatalf("aerolvm_cluster_cell_limits_generation at start = %d, want -1", cellLimitsGenerationAtStart)
	}
}
