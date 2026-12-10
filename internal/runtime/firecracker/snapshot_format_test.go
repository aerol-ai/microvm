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
		if got := d.spawnSnapshotFormat(); got != "v9.0.0" {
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
	if got := d.spawnSnapshotFormat(); got != firecracker.SnapshotFormatUnknown {
		t.Fatalf("spawn format with nothing latched = %q, want unknown", got)
	}
	waitBackgroundProbe(t, d, fc, runs+1)
	runs = len(fc.runs(t))
	for range 10 {
		if got := d.spawnSnapshotFormat(); got != firecracker.SnapshotFormatUnknown {
			t.Fatalf("spawn format = %q, want unknown", got)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if got := len(fc.runs(t)); got != runs {
		t.Fatalf("spawns within the interval started %d more probes, want none", got-runs)
	}

	fc.setFailing(t, false)
	d.probeKicked.Store(time.Now().Add(-2 * firecrackerProbeRetryEvery).UnixNano())
	if got := d.spawnSnapshotFormat(); got != firecracker.SnapshotFormatUnknown {
		t.Fatalf("spawn format = %q; the spawn must not wait for the probe", got)
	}
	waitBackgroundProbe(t, d, fc, runs+2)
	if got := d.spawnSnapshotFormat(); got != "v9.0.0" {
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
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", "")
			d := probedDriver(t, fc)
			if got := d.spawnSnapshotFormat(); got != "v9.0.0" {
				t.Fatalf("spawn format = %q, want v9.0.0", got)
			}
			tc.change(t, fc)
			if got := d.spawnSnapshotFormat(); got != firecracker.SnapshotFormatUnknown {
				t.Fatalf("spawn format after the binary changed = %q, want unknown", got)
			}
			waitBackgroundProbe(t, d, fc, 4)
			if got := d.spawnSnapshotFormat(); got != tc.format {
				t.Fatalf("spawn format after the new probe = %q, want %q", got, tc.format)
			}
		})
	}

	// No binary configured: unknown, and no probe to start.
	d := New(Config{RunDir: t.TempDir()}, nil)
	if got := d.spawnSnapshotFormat(); got != firecracker.SnapshotFormatUnknown || d.probeKicked.Load() != 0 {
		t.Fatalf("no binary: format %q, kicked %d", got, d.probeKicked.Load())
	}
}

// short sets *v to d for the test.
func short(t *testing.T, v *time.Duration, d time.Duration) {
	t.Helper()
	old := *v
	*v = d
	t.Cleanup(func() { *v = old })
}

// The describe fallback's outcomes: a format, the binary's refusal (it
// cannot read the file), and no answer (it hung, could not run, died, or
// printed nothing), which Start turns into a retryable error.
func TestDescribeSnapshotFormat(t *testing.T) {
	// The describe runs with no environment: this one must not reach it.
	t.Setenv("AEROLVM_DESCRIBE_LEAK", "1")
	for _, tc := range []struct {
		name     string
		describe string
		mode     os.FileMode
		noState  bool
		format   firecracker.SnapshotFormat
		refused  string // the refusal's line; "" for none
		retry    bool   // errSnapshotFormatUnchecked
	}{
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
			if !tc.noState {
				if err := os.WriteFile(state, []byte("v9.0.0\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			start := time.Now()
			got, err := d.describeSnapshotFormat(context.Background(), state)
			if took := time.Since(start); took > 3*time.Second {
				t.Fatalf("the describe took %v; its timeout did not bound it", took)
			}
			var refused *describeRefusedError
			switch {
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

// A binary that prints without end keeps only the first few KiB.
func TestDescribeKeepsOnlyTheFirstOutput(t *testing.T) {
	fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0",
		`i=0; while [ $i -lt 2000 ]; do printf 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx' >&2; i=$((i+1)); done; exit 2`)
	d := New(Config{FirecrackerBinary: fc.bin, RunDir: t.TempDir()}, nil)
	state := filepath.Join(t.TempDir(), "s")
	if err := os.WriteFile(state, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := d.describeSnapshotFormat(context.Background(), state)
	var refused *describeRefusedError
	if !errors.As(err, &refused) || refused.exitCode != 2 || len(refused.line) != describeOutputLimit {
		t.Fatalf("describe = %v; want exit 2 with %d bytes kept", err, describeOutputLimit)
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
// that cannot be handed over is removed at once.
func TestStageStateForDescribe(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	state := filepath.Join(t.TempDir(), sandboxSnapshotStateFileName)
	if err := os.WriteFile(state, []byte("STATE"), 0o600); err != nil {
		t.Fatal(err)
	}
	copied, cleanup, err := stageStateForDescribe(state, os.Getuid(), os.Getgid())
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

	if _, _, err := stageStateForDescribe(filepath.Join(t.TempDir(), "missing"), os.Getuid(), os.Getgid()); err == nil {
		t.Fatal("staged a missing state file")
	}
	assertEmptyDir(t, os.Getenv("TMPDIR"))
	if os.Geteuid() != 0 {
		// Only root can give a file away.
		if _, _, err := stageStateForDescribe(state, os.Getuid()+1, os.Getgid()); err == nil {
			t.Fatal("a non-root sandboxd gave the copy away")
		}
		assertEmptyDir(t, os.Getenv("TMPDIR"))
	}
}

func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("%s holds %v (%v); the staged copy was not removed", dir, entries, err)
	}
}

// A sandboxd that should drop to the jailer user but cannot (here: not
// root, so it may not clear its groups) never runs the describe as itself:
// no answer, retry, and the staged copy is gone.
func TestDescribeThatCannotDropItsUserDoesNotRun(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can drop to any user; TestDescribeRunsAsTheJailerUser covers it")
	}
	t.Setenv("TMPDIR", t.TempDir())
	old := describeEUID
	describeEUID = func() int { return 0 }
	t.Cleanup(func() { describeEUID = old })
	fc := newFakeFirecracker(t, "v1.15.1", "v9.0.0", "echo v9.0.0")
	d := New(Config{FirecrackerBinary: fc.bin, UseJailer: true, JailerUID: os.Getuid(), JailerGID: os.Getgid()}, nil)
	state := filepath.Join(t.TempDir(), sandboxSnapshotStateFileName)
	if err := os.WriteFile(state, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := d.describeSnapshotFormat(context.Background(), state); !errors.Is(err, errSnapshotFormatUnchecked) {
		t.Fatalf("describe = %v, want no answer", err)
	}
	if runs := fc.runs(t); len(runs) != 0 {
		t.Fatalf("the describe ran as sandboxd's own user: %v", runs)
	}
	assertEmptyDir(t, os.Getenv("TMPDIR"))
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
