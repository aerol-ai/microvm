package firecracker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// fakeFirecracker is a stand-in firecracker binary, as driver_coverage_test.go
// writes them: it answers --version and --snapshot-version, runs a shell
// body for --describe-snapshot, writes each run's first argument to a log,
// and fails while its fail file exists. It uses only shell builtins and
// absolute paths: the describe runs with no environment.
type fakeFirecracker struct {
	bin, runLog, failFile string
}

func newFakeFirecracker(t *testing.T, version, format, describe string) *fakeFirecracker {
	t.Helper()
	dir := t.TempDir()
	fc := &fakeFirecracker{
		bin:      filepath.Join(dir, "firecracker"),
		runLog:   filepath.Join(dir, "runs.log"),
		failFile: filepath.Join(dir, "fail"),
	}
	fc.write(t, version, format, describe)
	return fc
}

func (fc *fakeFirecracker) script(version, format, describe string) string {
	if describe == "" {
		describe = "exit 1"
	}
	return "#!/bin/sh\n" +
		"echo \"$1\" >> '" + fc.runLog + "'\n" +
		"[ -e '" + fc.failFile + "' ] && exit 1\n" +
		"case \"$1\" in\n" +
		"--version) printf 'Firecracker " + version + "\\n\\n' ;;\n" +
		"--snapshot-version) echo " + format + " ;;\n" +
		"--describe-snapshot) " + describe + " ;;\n" +
		"esac\n"
}

// write rewrites the binary in place: same file, new content.
func (fc *fakeFirecracker) write(t *testing.T, version, format, describe string) {
	t.Helper()
	if err := os.WriteFile(fc.bin, []byte(fc.script(version, format, describe)), 0o755); err != nil {
		t.Fatal(err)
	}
}

func (fc *fakeFirecracker) runs(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(fc.runLog)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Fields(string(raw))
}

func (fc *fakeFirecracker) setFailing(t *testing.T, failing bool) {
	t.Helper()
	if !failing {
		if err := os.Remove(fc.failFile); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := os.WriteFile(fc.failFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

// writeHanging rewrites the binary as one that logs its run and then hangs
// on every call.
func (fc *fakeFirecracker) writeHanging(t *testing.T) {
	t.Helper()
	script := "#!/bin/sh\necho \"$1\" >> '" + fc.runLog + "'\nexec /bin/sleep 30\n"
	if err := os.WriteFile(fc.bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
}

// createFormat is the format a VM created now records, with nothing
// changed between its Start and its socket: what Create, Start and
// WarmSpawn do around the VMM's start.
func createFormat(d *Driver) firecracker.SnapshotFormat {
	return d.startedSnapshotFormat(d.latchedProbe())
}

// probedDriver is a driver whose binary is fc, probed as at daemon start.
func probedDriver(t *testing.T, fc *fakeFirecracker) *Driver {
	t.Helper()
	d := New(Config{FirecrackerBinary: fc.bin, RunDir: t.TempDir()}, nil)
	d.ProbeFirecracker(context.Background())
	return d
}

// waitBackgroundProbe returns once the background probe that wrote the
// want-th run has ended: it holds probeMu while it runs. A probe left
// running would write to a test folder being removed.
func waitBackgroundProbe(t *testing.T, d *Driver, fc *fakeFirecracker, want int) {
	t.Helper()
	waitFor(t, func() bool { return len(fc.runs(t)) >= want })
	d.probeMu.Lock()
	d.probeMu.Unlock() //nolint:staticcheck // waits for the probe holding it
}

// The probe runs once for every caller at once: the daemon start, the
// health checks and Start's check share it, and the create path only
// reads it.
func TestFirecrackerProbeRunsOnceForManyCallers(t *testing.T) {
	ctx := context.Background()
	fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", "")
	d := New(Config{FirecrackerBinary: fc.bin, RunDir: t.TempDir()}, nil)

	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for range 16 {
		wg.Add(3)
		go func() {
			defer wg.Done()
			_, err := d.firecrackerProbeNow(ctx)
			errs <- err
		}()
		go func() {
			defer wg.Done()
			errs <- d.requireFirecrackerVersion(ctx, "vmgenid", 1, 8, 0)
		}()
		go func() {
			defer wg.Done()
			d.ProbeFirecracker(ctx)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if runs := fc.runs(t); strings.Join(runs, " ") != "--version --snapshot-version" {
		t.Fatalf("the binary ran %v; want --version and --snapshot-version once each", runs)
	}

	for range 100 {
		if got := createFormat(d); got != "v9.0.0" {
			t.Fatalf("spawn format = %q, want v9.0.0", got)
		}
	}
	err := d.requireFirecrackerVersion(ctx, "the Nitro backend", 1, 18, 0)
	if err == nil || !strings.Contains(err.Error(), "requires Firecracker >= 1.18.0, found 1.15.1") {
		t.Fatalf("version check = %v, want the latched version refused", err)
	}
	if runs := fc.runs(t); len(runs) != 2 {
		t.Fatalf("reads of the latch ran the binary: %v", runs)
	}
}

// A failed probe is not latched: the next caller probes again, and once
// the binary answers, the answer is latched. While nothing is latched a
// spawn records unknown and starts one background probe per interval.
func TestFirecrackerProbeFailureIsNotLatched(t *testing.T) {
	ctx := context.Background()
	fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", "")
	fc.setFailing(t, true)
	d := probedDriver(t, fc)
	if d.probeReady.Load() || d.latchedProbe() != nil {
		t.Fatal("a failed probe was latched")
	}
	if err := d.requireFirecrackerVersion(ctx, "vmgenid", 1, 8, 0); err == nil || !strings.Contains(err.Error(), "failed to exec") {
		t.Fatalf("version check = %v, want the exec failure", err)
	}

	runs := len(fc.runs(t))
	if got := createFormat(d); got != firecracker.SnapshotFormatUnknown {
		t.Fatalf("spawn format with nothing latched = %q, want unknown", got)
	}
	waitBackgroundProbe(t, d, fc, runs+1)
	runs = len(fc.runs(t))
	for range 10 {
		if got := createFormat(d); got != firecracker.SnapshotFormatUnknown {
			t.Fatalf("spawn format = %q, want unknown", got)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if got := len(fc.runs(t)); got != runs {
		t.Fatalf("spawns within the interval started %d more probes, want none", got-runs)
	}

	fc.setFailing(t, false)
	d.probeTriedAt.Store(time.Now().Add(-2 * firecrackerProbeRetryEvery).UnixNano())
	if got := createFormat(d); got != firecracker.SnapshotFormatUnknown {
		t.Fatalf("spawn format = %q; the spawn must not wait for the probe", got)
	}
	waitBackgroundProbe(t, d, fc, runs+2)
	if got := createFormat(d); got != "v9.0.0" {
		t.Fatalf("spawn format after the background probe = %q, want v9.0.0", got)
	}
}

// Each way the probe can fail leaves nothing latched and says why, in the
// words requireFirecrackerVersion's callers and tests look for.
func TestProbeFirecrackerRefuses(t *testing.T) {
	for _, tc := range []struct {
		name, script, want string
	}{
		{"no binary", "", "failed to exec"},
		{"--version fails", "#!/bin/sh\nexit 3\n", "failed to exec"},
		{"--version unparseable", "#!/bin/sh\necho Firecracker\n", "could not parse firecracker version"},
		{"a version past the first line is not the binary's", "#!/bin/sh\nprintf 'Firecracker\\nv1.15.1\\n'\n", "could not parse firecracker version"},
		{"--snapshot-version fails", "#!/bin/sh\n[ \"$1\" = --version ] && echo v1.15.1 && exit 0\nexit 3\n", "--snapshot-version"},
		{"--snapshot-version unparseable", "#!/bin/sh\n[ \"$1\" = --version ] && echo v1.15.1 && exit 0\necho nine\n", "could not parse a snapshot format"},
		{"a log line on stderr is not the format", "#!/bin/sh\n[ \"$1\" = --version ] && echo v1.15.1 && exit 0\necho 'Running Firecracker v1.15.1' >&2\n", "could not parse a snapshot format"},
		{"binary changed while probed", "#!/bin/sh\n[ \"$1\" = --version ] && echo v1.15.1 && exit 0\n/usr/bin/touch -t 200001010000 \"$0\"\necho v9.0.0\n", "changed while it was probed"},
		{"binary hangs", "#!/bin/sh\nexec /bin/sleep 5\n", "failed to exec"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.script, "sleep") {
				short(t, &firecrackerProbeTimeout, 500*time.Millisecond)
			}
			bin := filepath.Join(t.TempDir(), "firecracker")
			if tc.script != "" {
				if err := os.WriteFile(bin, []byte(tc.script), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			d := New(Config{FirecrackerBinary: bin, RunDir: t.TempDir()}, nil)
			start := time.Now()
			_, err := d.firecrackerProbeNow(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("probe = %v, want an error with %q", err, tc.want)
			}
			if d.probeReady.Load() {
				t.Fatal("a failed probe was latched")
			}
			if took := time.Since(start); took > 3*time.Second {
				t.Fatalf("the probe took %v; its timeout did not bound it", took)
			}
		})
	}
}

// A binary file that is not the one probed makes a spawn record unknown
// and starts a probe of the new file, whose answer later spawns record.
func TestSpawnSnapshotFormatSeesAChangedBinary(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, fc *fakeFirecracker)
		format firecracker.SnapshotFormat
	}{
		{"new content", func(t *testing.T, fc *fakeFirecracker) {
			fc.write(t, "v1.18.0", "v12.0.0", "")
		}, "v12.0.0"},
		{"same content, new time", func(t *testing.T, fc *fakeFirecracker) {
			later := time.Now().Add(time.Hour)
			if err := os.Chtimes(fc.bin, later, later); err != nil {
				t.Fatal(err)
			}
		}, "v9.0.0"},
		{"another file, same size and time", func(t *testing.T, fc *fakeFirecracker) {
			fi, err := os.Stat(fc.bin)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(fc.bin)
			if err != nil {
				t.Fatal(err)
			}
			next := fc.bin + ".new"
			if err := os.WriteFile(next, raw, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(next, fi.ModTime(), fi.ModTime()); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(next, fc.bin); err != nil {
				t.Fatal(err)
			}
		}, "v9.0.0"},
		// A rollback: the same file, renamed away and back. Its inode,
		// size and mtime are as probed; only its ctime moved.
		{"the same file, moved away and back", func(t *testing.T, fc *fakeFirecracker) {
			if err := os.Rename(fc.bin, fc.bin+".prev"); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(fc.bin+".prev", fc.bin); err != nil {
				t.Fatal(err)
			}
		}, "v9.0.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", "")
			d := probedDriver(t, fc)
			if got := createFormat(d); got != "v9.0.0" {
				t.Fatalf("spawn format = %q, want v9.0.0", got)
			}
			tc.change(t, fc)
			if got := createFormat(d); got != firecracker.SnapshotFormatUnknown {
				t.Fatalf("spawn format after the binary changed = %q, want unknown", got)
			}
			waitBackgroundProbe(t, d, fc, 4)
			if got := createFormat(d); got != tc.format {
				t.Fatalf("spawn format after the new probe = %q, want %q", got, tc.format)
			}
		})
	}

	// No binary configured: unknown, and no probe to start.
	d := New(Config{RunDir: t.TempDir()}, nil)
	if got := createFormat(d); got != firecracker.SnapshotFormatUnknown || d.probeTriedAt.Load() != 0 {
		t.Fatalf("no binary: format %q, kicked %d", got, d.probeTriedAt.Load())
	}
}

// The create path never waits for a probe: with the binary replaced by one
// that hangs, a VM's format is read at once, as unknown, both when it
// starts the background probe and while that probe still runs.
func TestCreateNeverWaitsForTheProbe(t *testing.T) {
	short(t, &firecrackerProbeTimeout, 2*time.Second)
	fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", "")
	d := probedDriver(t, fc)
	fc.writeHanging(t)
	for i := range 5 {
		start := time.Now()
		got := createFormat(d)
		if took := time.Since(start); took > 100*time.Millisecond {
			t.Fatalf("call %d: the format took %v; the create path waited for the probe", i, took)
		}
		if got != firecracker.SnapshotFormatUnknown {
			t.Fatalf("call %d: format %q with a changed binary, want unknown", i, got)
		}
		if i == 0 {
			// The background probe has started and hangs.
			waitFor(t, func() bool { return len(fc.runs(t)) >= 3 })
			if d.probeMu.TryLock() {
				d.probeMu.Unlock()
				t.Fatal("no probe is running")
			}
		}
	}
	waitBackgroundProbe(t, d, fc, 3)
	if runs := fc.runs(t); len(runs) != 3 {
		t.Fatalf("the binary ran %v; want one background probe", runs)
	}
}

// Start's format check never queues behind a probe. While one Start probes
// a hung binary, the others get no answer at once and try the load; within
// the interval no Start probes again; after it, one does.
func TestStartProbeDoesNotQueue(t *testing.T) {
	short(t, &firecrackerProbeTimeout, 2*time.Second)
	ctx := context.Background()
	fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", "")
	d := New(Config{FirecrackerBinary: fc.bin, RunDir: t.TempDir()}, nil)
	fc.writeHanging(t)
	m := &sandboxSnapshotManifest{SnapshotFormat: "v9.0.0"}
	assertNoAnswer := func(t *testing.T, check stopSnapshotCheck, err error, took time.Duration) {
		t.Helper()
		if err != nil || !check.loadable || check.binary != firecracker.SnapshotFormatUnknown {
			t.Errorf("check = %+v, %v; want no answer and the load tried", check, err)
		}
		if took > 200*time.Millisecond {
			t.Errorf("the check took %v; it waited for a probe", took)
		}
	}

	first := make(chan error, 1)
	go func() {
		check, err := d.checkStopSnapshot(ctx, "sb-0", m, "unused")
		if err == nil && (!check.loadable || check.binary != firecracker.SnapshotFormatUnknown) {
			err = errors.New("the probing start got an answer from a hung binary")
		}
		first <- err
	}()
	waitFor(t, func() bool { return len(fc.runs(t)) >= 1 })
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			check, err := d.checkStopSnapshot(ctx, "sb-n", m, "unused")
			assertNoAnswer(t, check, err, time.Since(start))
		}()
	}
	wg.Wait()
	select {
	case err := <-first:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the probing start never ended; the probe timeout did not bound it")
	}

	// The lock is free now, and the interval has not passed.
	start := time.Now()
	check, err := d.checkStopSnapshot(ctx, "sb-again", m, "unused")
	assertNoAnswer(t, check, err, time.Since(start))
	if runs := fc.runs(t); len(runs) != 1 {
		t.Fatalf("the binary ran %v; want the one probe", runs)
	}

	d.probeTriedAt.Store(time.Now().Add(-2 * firecrackerProbeRetryEvery).UnixNano())
	fc.write(t, "v1.15.1", "v9.0.0", "")
	if check, err := d.checkStopSnapshot(ctx, "sb-later", m, "unused"); err != nil || !check.loadable || check.binary != "v9.0.0" {
		t.Fatalf("check after the interval = %+v, %v; want the binary probed and v9.0.0", check, err)
	}
}

// The describe reads only bytes the stop hashed. No usable checksum:
// nothing to check against, so no describe. A different file is corrupt.
// A file that cannot be read is a retry, unless it is missing.
func TestCheckStateDigest(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, sandboxSnapshotStateFileName)
	if err := os.WriteFile(state, []byte("STATE"), 0o600); err != nil {
		t.Fatal(err)
	}
	stateSum := digestOf(t, state)
	for _, tc := range []struct {
		name, checksum string
		ok             bool
	}{
		{"the stop's checksum", formatSnapshotChecksum("aa", stateSum), true},
		{"no checksum", "", false},
		{"a checksum it cannot read", "md5:" + stateSum, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, ok := recordedStateDigest(tc.checksum); ok != tc.ok || (ok && got != stateSum) {
				t.Fatalf("recorded digest = %q, %v; want the state half %q, %v", got, ok, stateSum, tc.ok)
			}
		})
	}
	for _, tc := range []struct {
		name, path, want string
		wantErr          error // nil: no error
		retry            bool
	}{
		{name: "the stop's file", path: state, want: stateSum},
		{name: "another file", path: state, want: "bb", wantErr: models.ErrSnapshotCorrupt},
		{name: "missing", path: filepath.Join(dir, "missing"), want: stateSum, wantErr: os.ErrNotExist},
		{name: "cannot be read", path: dir, want: stateSum, wantErr: errSnapshotFormatUnchecked, retry: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkStateDigest(tc.path, tc.want)
			if (tc.wantErr == nil) != (err == nil) || (tc.wantErr != nil && !errors.Is(err, tc.wantErr)) {
				t.Fatalf("check = %v; want %v", err, tc.wantErr)
			}
			if retry := errors.Is(err, capacity.ErrCapacityExceeded); retry != tc.retry {
				t.Fatalf("check = %v: retryable %v, want %v", err, retry, tc.retry)
			}
		})
	}
}

// digestOf is the state half a stop records for the file at path.
func digestOf(t *testing.T, path string) string {
	t.Helper()
	sum, _, err := hashFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return sum
}

// short sets *v to d for the test.
func short(t *testing.T, v *time.Duration, d time.Duration) {
	t.Helper()
	old := *v
	*v = d
	t.Cleanup(func() { *v = old })
}

// The describe fallback's outcomes: a format, the binary's refusal (it
// cannot read the file), no answer (it hung, could not run, died, or
// printed nothing), which Start turns into a retryable error, and a file
// that is not the stop's, which the binary never sees.
func TestDescribeSnapshotFormat(t *testing.T) {
	// The describe runs with no environment: this one must not reach it.
	t.Setenv("AEROLVM_DESCRIBE_LEAK", "1")
	for _, tc := range []struct {
		name     string
		describe string
		mode     os.FileMode
		noState  bool
		notStops bool // the recorded digest is another file's
		format   firecracker.SnapshotFormat
		refused  string // the refusal's line; "" for none
		retry    bool   // errSnapshotFormatUnchecked
	}{
		{name: "not the stop's bytes", describe: `echo v9.0.0`, notStops: true},
		{name: "prints a format", describe: `[ -n "$AEROLVM_DESCRIBE_LEAK" ] && exit 7; [ "$PWD" = / ] || exit 8; read -r line < "$2"; echo "$line"`, format: "v9.0.0"},
		// The lines are Firecracker v1.18.0's, as it writes them to stderr.
		{name: "refuses the file", describe: `echo 'Error: PrintSnapshotDataFormat(SnapshotVersion(Io(Custom { kind: UnexpectedEof, error: "File too short to contain CRC" })))' >&2; echo more >&2; exit 1`,
			refused: `Error: PrintSnapshotDataFormat(SnapshotVersion(Io(Custom { kind: UnexpectedEof, error: "File too short to contain CRC" })))`},
		{name: "cannot open the file", describe: `echo 'Error: PrintSnapshotDataFormat(OpenSnapshot(Os { code: 13, kind: PermissionDenied, message: "Permission denied" }))' >&2; exit 1`, retry: true},
		{name: "prints no format", describe: `echo ok`, retry: true},
		{name: "hangs", describe: `exec /bin/sleep 5`, retry: true},
		{name: "dies", describe: `kill -9 $$`, retry: true},
		{name: "cannot run", mode: 0o644, retry: true},
		{name: "no state file", noState: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.describe, "sleep") {
				short(t, &describeSnapshotTimeout, 500*time.Millisecond)
			}
			fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", tc.describe)
			if tc.mode != 0 {
				if err := os.Chmod(fc.bin, tc.mode); err != nil {
					t.Fatal(err)
				}
			}
			d := New(Config{FirecrackerBinary: fc.bin, RunDir: t.TempDir()}, nil)
			state := filepath.Join(t.TempDir(), sandboxSnapshotStateFileName)
			want := sha256Hex([]byte("v9.0.0\n"))
			if tc.notStops {
				want = sha256Hex([]byte("another file"))
			}
			if !tc.noState {
				if err := os.WriteFile(state, []byte("v9.0.0\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			start := time.Now()
			got, err := d.describeSnapshotFormat(context.Background(), state, want)
			if took := time.Since(start); took > 3*time.Second {
				t.Fatalf("the describe took %v; its timeout did not bound it", took)
			}
			var refused *describeRefusedError
			switch {
			case tc.notStops:
				if !errors.Is(err, models.ErrSnapshotCorrupt) || errors.Is(err, errSnapshotFormatUnchecked) || got != firecracker.SnapshotFormatUnknown {
					t.Fatalf("describe of a file that is not the stop's = %q, %v; want it corrupt", got, err)
				}
				if runs := fc.runs(t); len(runs) != 0 {
					t.Fatalf("the binary read a file that is not the stop's: %v", runs)
				}
			case tc.format != "":
				if err != nil || got != tc.format {
					t.Fatalf("describe = %q, %v; want %q", got, err, tc.format)
				}
			case tc.refused != "":
				if !errors.As(err, &refused) || refused.line != tc.refused || refused.exitCode != 1 {
					t.Fatalf("describe = %v, want the refusal %q", err, tc.refused)
				}
			case tc.retry:
				if !errors.Is(err, errSnapshotFormatUnchecked) || !errors.Is(err, capacity.ErrCapacityExceeded) {
					t.Fatalf("describe = %v, want a retryable error", err)
				}
			default:
				if err == nil || errors.As(err, &refused) || errors.Is(err, errSnapshotFormatUnchecked) {
					t.Fatalf("describe of a missing file = %v, want a plain error", err)
				}
			}
		})
	}
}

// A binary that prints without end keeps only the first few KiB, of stderr
// and of stdout: a format printed after them is never read.
func TestDescribeKeepsOnlyTheFirstOutput(t *testing.T) {
	const flood = `i=0; while [ $i -lt 2000 ]; do printf 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'`
	state := filepath.Join(t.TempDir(), "s")
	if err := os.WriteFile(state, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", flood+` >&2; i=$((i+1)); done; exit 2`)
	d := New(Config{FirecrackerBinary: fc.bin, RunDir: t.TempDir()}, nil)
	_, err := d.describeSnapshotFormat(context.Background(), state, digestOf(t, state))
	var refused *describeRefusedError
	if !errors.As(err, &refused) || refused.exitCode != 2 || len(refused.line) != describeOutputLimit {
		t.Fatalf("describe = %v; want exit 2 with %d bytes kept", err, describeOutputLimit)
	}

	fc.write(t, "v1.15.1", "v9.0.0", flood+`; i=$((i+1)); done; echo ' v9.0.0'; exit 0`)
	got, err := d.describeSnapshotFormat(context.Background(), state, digestOf(t, state))
	if got != firecracker.SnapshotFormatUnknown || !errors.Is(err, errSnapshotFormatUnchecked) {
		t.Fatalf("describe = %q, %v; want the format past the limit unread, and a retry", got, err)
	}
}

// A describe that exits but leaves a child holding its output does not
// wait for the child: no answer after about a second, and a retry.
func TestDescribeDoesNotWaitForItsChildren(t *testing.T) {
	fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", `echo v9.0.0; /bin/sleep 8 & exit 0`)
	d := New(Config{FirecrackerBinary: fc.bin, RunDir: t.TempDir()}, nil)
	state := filepath.Join(t.TempDir(), "s")
	if err := os.WriteFile(state, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err := d.describeSnapshotFormat(context.Background(), state, digestOf(t, state))
	if took := time.Since(start); took > 4*time.Second {
		t.Fatalf("the describe took %v; it waited for the child holding its output", took)
	}
	if !errors.Is(err, errSnapshotFormatUnchecked) {
		t.Fatalf("describe = %v, want a retry", err)
	}
}

// A root sandboxd runs the describe as the jailer's user and group, with
// no supplementary groups, on a copy only that user can read; otherwise as
// itself on the file in place.
func TestDescribeCredential(t *testing.T) {
	for _, tc := range []struct {
		name     string
		euid     int
		jailer   bool
		uid, gid int
		want     *syscall.Credential
	}{
		{"root with the jailer", 0, true, 1500, 1501, &syscall.Credential{Uid: 1500, Gid: 1501, Groups: []uint32{}}},
		{"root without the jailer (VMs run as root)", 0, false, 1500, 1501, nil},
		{"root, jailer user root", 0, true, 0, 1501, nil},
		{"root, jailer group root", 0, true, 1500, 0, nil},
		{"not root (privilege mode split)", 1000, true, 1500, 1501, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := describeEUID
			describeEUID = func() int { return tc.euid }
			t.Cleanup(func() { describeEUID = old })
			d := New(Config{UseJailer: tc.jailer, JailerUID: tc.uid, JailerGID: tc.gid}, nil)
			got := d.describeCredential()
			if (got == nil) != (tc.want == nil) {
				t.Fatalf("credential = %+v, want %+v", got, tc.want)
			}
			if got != nil && (got.Uid != tc.want.Uid || got.Gid != tc.want.Gid || got.Groups == nil || len(got.Groups) != 0 || got.NoSetGroups) {
				t.Fatalf("credential = %+v, want %+v with groups cleared", got, tc.want)
			}
		})
	}
}

// The staged copy is the jailer user's alone and is removed after; a copy
// that cannot be made or handed over is removed at once, and is no answer.
func TestStageStateForDescribe(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	state := filepath.Join(t.TempDir(), sandboxSnapshotStateFileName)
	if err := os.WriteFile(state, []byte("STATE"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := digestOf(t, state)
	copied, cleanup, err := stageStateForDescribe(state, want, os.Getuid(), os.Getgid())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(copied)
	if err != nil || string(raw) != "STATE" {
		t.Fatalf("copy = %q, %v", raw, err)
	}
	fi, err := os.Stat(copied)
	if err != nil || fi.Mode().Perm() != 0o400 {
		t.Fatalf("copy mode = %v, %v; want 0400", fi.Mode(), err)
	}
	dir, err := os.Stat(filepath.Dir(copied))
	if err != nil || dir.Mode().Perm() != 0o700 {
		t.Fatalf("copy folder mode = %v, %v; want 0700", dir.Mode(), err)
	}
	cleanup()
	assertEmptyDir(t, os.Getenv("TMPDIR"))

	if _, _, err := stageStateForDescribe(filepath.Join(t.TempDir(), "missing"), want, os.Getuid(), os.Getgid()); !errors.Is(err, errSnapshotFormatUnchecked) {
		t.Fatalf("staging a missing state file = %v, want no answer", err)
	}
	assertEmptyDir(t, os.Getenv("TMPDIR"))
	if os.Geteuid() != 0 {
		// Only root can give a file away.
		if _, _, err := stageStateForDescribe(state, want, os.Getuid()+1, os.Getgid()); !errors.Is(err, errSnapshotFormatUnchecked) {
			t.Fatalf("a non-root sandboxd giving the copy away = %v, want no answer", err)
		}
		assertEmptyDir(t, os.Getenv("TMPDIR"))
	}
}

// The bytes the binary reads are the bytes checked: the copy is hashed,
// not the original. A copy changed after it was made is refused as not the
// stop's, whatever the original holds; an original changed after the copy
// does not reach the copy.
func TestStagedCopyIsTheFileChecked(t *testing.T) {
	for _, tc := range []struct {
		name       string
		changeCopy bool // else the original changes
	}{
		{"the copy changed after it was made", true},
		{"the original changed after it was copied", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("TMPDIR", t.TempDir())
			state := filepath.Join(t.TempDir(), sandboxSnapshotStateFileName)
			if err := os.WriteFile(state, []byte("STATE"), 0o600); err != nil {
				t.Fatal(err)
			}
			want := digestOf(t, state)
			old := describeStateCopied
			describeStateCopied = func(statePath, copied string) {
				changed := statePath
				if tc.changeCopy {
					changed = copied
				}
				if err := os.WriteFile(changed, []byte("OTHER"), 0o600); err != nil {
					t.Error(err)
				}
			}
			t.Cleanup(func() { describeStateCopied = old })

			copied, cleanup, err := stageStateForDescribe(state, want, os.Getuid(), os.Getgid())
			if tc.changeCopy {
				if !errors.Is(err, models.ErrSnapshotCorrupt) || errors.Is(err, errSnapshotFormatUnchecked) {
					t.Fatalf("staging a copy that changed = %v, want it refused as not the stop's", err)
				}
				assertEmptyDir(t, os.Getenv("TMPDIR"))
				return
			}
			if err != nil {
				t.Fatalf("staging = %v; the copy holds the stop's bytes", err)
			}
			defer cleanup()
			if raw, err := os.ReadFile(copied); err != nil || string(raw) != "STATE" {
				t.Fatalf("copy = %q, %v; want the bytes checked", raw, err)
			}
		})
	}

	// Through the describe, on the jailer path: a copy that is not the
	// stop's never reaches the binary, and is not a retry.
	t.Run("through the describe", func(t *testing.T) {
		t.Setenv("TMPDIR", t.TempDir())
		oldEUID, oldHook := describeEUID, describeStateCopied
		describeEUID = func() int { return 0 }
		describeStateCopied = func(_, copied string) {
			if err := os.WriteFile(copied, []byte("OTHER"), 0o600); err != nil {
				t.Error(err)
			}
		}
		t.Cleanup(func() { describeEUID, describeStateCopied = oldEUID, oldHook })
		uid, gid := os.Getuid(), os.Getgid()
		if uid == 0 {
			uid, gid = 65534, 65534 // the jailer user is never root
		}
		fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", "echo v9.0.0")
		d := New(Config{FirecrackerBinary: fc.bin, UseJailer: true, JailerUID: uid, JailerGID: gid}, nil)
		state := filepath.Join(t.TempDir(), sandboxSnapshotStateFileName)
		if err := os.WriteFile(state, []byte("STATE"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := d.describeSnapshotFormat(context.Background(), state, digestOf(t, state))
		if !errors.Is(err, models.ErrSnapshotCorrupt) || errors.Is(err, errSnapshotFormatUnchecked) || got != firecracker.SnapshotFormatUnknown {
			t.Fatalf("describe of a copy that changed = %q, %v; want it refused as not the stop's", got, err)
		}
		if runs := fc.runs(t); len(runs) != 0 {
			t.Fatalf("the binary read a copy that is not the stop's: %v", runs)
		}
		assertEmptyDir(t, os.Getenv("TMPDIR"))
	})
}

func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("%s holds %v (%v); the staged copy was not removed", dir, entries, err)
	}
}

// A sandboxd that should drop to the jailer user but cannot never runs the
// describe as itself: no answer, retry, and the staged copy is gone. Here
// it is not root, so it may neither give the copy away nor clear its
// groups.
func TestDescribeThatCannotDropItsUserDoesNotRun(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can drop to any user; TestDescribeRunsAsTheJailerUser covers it")
	}
	old := describeEUID
	describeEUID = func() int { return 0 }
	t.Cleanup(func() { describeEUID = old })
	for _, tc := range []struct {
		name string
		uid  int
	}{
		{"cannot give the copy away", os.Getuid() + 1},
		{"cannot clear its groups", os.Getuid()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("TMPDIR", t.TempDir())
			fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", "echo v9.0.0")
			d := New(Config{FirecrackerBinary: fc.bin, UseJailer: true, JailerUID: tc.uid, JailerGID: os.Getgid()}, nil)
			state := filepath.Join(t.TempDir(), sandboxSnapshotStateFileName)
			if err := os.WriteFile(state, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := d.describeSnapshotFormat(context.Background(), state, digestOf(t, state)); !errors.Is(err, errSnapshotFormatUnchecked) {
				t.Fatalf("describe = %v, want no answer", err)
			}
			if runs := fc.runs(t); len(runs) != 0 {
				t.Fatalf("the describe ran as sandboxd's own user: %v", runs)
			}
			assertEmptyDir(t, os.Getenv("TMPDIR"))
		})
	}
}

// DiskLayout sits at the top of the manifest's and the record's JSON, and
// a file without it reads as unknown, not as a root of the sandbox's own.
func TestDiskLayoutJSON(t *testing.T) {
	for _, tc := range []struct {
		name   string
		layout *DiskLayout
		json   string
	}{
		{"unknown", nil, `{}`},
		{"root of its own", &DiskLayout{}, `{"root_read_only":false,"root_overlay":false}`},
		{"template's root with an overlay", &DiskLayout{RootReadOnly: true, RootOverlay: true}, `{"root_read_only":true,"root_overlay":true}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(struct{ *DiskLayout }{tc.layout})
			if err != nil || string(raw) != tc.json {
				t.Fatalf("json = %s, %v; want %s", raw, err, tc.json)
			}
			for _, v := range []any{&sandboxSnapshotManifest{}, &vmmRecord{}} {
				if err := json.Unmarshal([]byte(tc.json), v); err != nil {
					t.Fatal(err)
				}
				var got *DiskLayout
				switch v := v.(type) {
				case *sandboxSnapshotManifest:
					got = v.DiskLayout
				case *vmmRecord:
					got = v.DiskLayout
				}
				if (got == nil) != (tc.layout == nil) || (got != nil && *got != *tc.layout) {
					t.Fatalf("%T read %+v, want %+v", v, got, tc.layout)
				}
			}
		})
	}
	var m sandboxSnapshotManifest
	if err := json.Unmarshal([]byte(`{"root_overlay":true}`), &m); err != nil || m.DiskLayout == nil || !m.RootOverlay || m.RootReadOnly {
		t.Fatalf("one field = %+v, %v", m.DiskLayout, err)
	}
}

func TestStopSnapshotCheckReason(t *testing.T) {
	for _, tc := range []struct {
		check stopSnapshotCheck
		want  string
	}{
		{stopSnapshotCheck{snapshot: "v9.0.0", binary: "v12.0.0"}, "snapshot format v9.0.0, binary v12.0.0"},
		{stopSnapshotCheck{binary: "v12.0.0", refused: &describeRefusedError{exitCode: 1, line: "bad"}},
			"snapshot format unknown (the binary could not read the state file (exit 1: bad)), binary v12.0.0"},
		{stopSnapshotCheck{}, "snapshot format unknown, binary unknown"},
	} {
		if got := tc.check.reason(); got != tc.want {
			t.Errorf("reason = %q, want %q", got, tc.want)
		}
	}
}
