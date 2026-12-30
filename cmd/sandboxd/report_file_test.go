package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A report over the cap keeps its whole lines that fit and ends with the
// marker, which no reader takes as a line of a report.
func TestCapReport(t *testing.T) {
	var lines []string
	for i := 0; len(strings.Join(lines, "")) <= 2*reportFileMax; i++ {
		lines = append(lines, fmt.Sprintf("state.records.Kind%04d=%d\n", i, i))
	}
	full := []byte(strings.Join(lines, ""))
	got := capReport(full)
	if len(got) > reportFileMax || !bytes.HasSuffix(got, []byte(reportTruncated)) {
		t.Fatalf("%d bytes, ends %q", len(got), got[len(got)-20:])
	}
	body := bytes.TrimSuffix(got, []byte(reportTruncated))
	if !bytes.HasPrefix(full, body) || !bytes.HasSuffix(body, []byte("\n")) {
		t.Fatal("the cut report is not whole lines of the report")
	}
	if strings.Contains(reportTruncated, "=") || strings.HasPrefix(reportTruncated, "state.") || strings.HasPrefix(reportTruncated, "sandboxd ") {
		t.Fatalf("the marker %q reads as a line of a report", reportTruncated)
	}
	exact := bytes.Repeat([]byte("x"), reportFileMax)
	if got := capReport(exact); !bytes.Equal(got, exact) {
		t.Fatal("a report at the cap was cut")
	}
	// One line longer than the cap: nothing of it, only the marker.
	if got := capReport(append(exact, '\n')); string(got) != reportTruncated {
		t.Fatalf("one long line = %q", got)
	}
}

// The copy holds no more than it needs to cut the report, however much
// the command writes.
func TestReportFileKeepsOnlyTheCap(t *testing.T) {
	rep := reportFile{path: filepath.Join(t.TempDir(), "log")}
	w := rep.tee(io.Discard)
	for range 100 {
		fmt.Fprintln(w, strings.Repeat("y", 1000))
	}
	if rep.kept().buf.Len() != reportFileMax+1 {
		t.Fatalf("kept %d bytes", rep.kept().buf.Len())
	}
	if code := rep.finish(0, "test", io.Discard); code != 0 {
		t.Fatalf("exit %d", code)
	}
	raw, _ := os.ReadFile(rep.path)
	if want := strings.Repeat(strings.Repeat("y", 1000)+"\n", 4) + reportTruncated; string(raw) != want {
		t.Fatalf("report %d bytes, ends %q", len(raw), raw[max(0, len(raw)-20):])
	}
	// No --report-file: stdout alone, and no file.
	none := reportFile{}
	var out bytes.Buffer
	fmt.Fprint(none.tee(&out), "a")
	none.line("b")
	if out.String() != "a" || none.body != nil || none.finish(3, "test", io.Discard) != 3 {
		t.Fatal("a command with no --report-file kept a report")
	}
}

func TestReportFileUnwritable(t *testing.T) {
	var stderr bytes.Buffer
	rep := reportFile{path: filepath.Join(t.TempDir(), "no", "dir", "log")}
	if code := rep.finish(0, "sandboxd x", &stderr); code != 1 || !strings.Contains(stderr.String(), "sandboxd x: --report-file:") {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	// A run that failed keeps its own exit status.
	if code := rep.finish(3, "sandboxd x", io.Discard); code != 3 {
		t.Fatalf("exit %d", code)
	}
}

func TestReportPathIn(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--bogus", "--report-file", "/dev/termination-log"}, "/dev/termination-log"},
		{[]string{"-report-file=/a", "--x"}, "/a"},
		{[]string{"--report-file=/a", "--report-file", "/b"}, "/b"},
		{[]string{"--report-file"}, ""},
		{[]string{"report-file", "/a"}, ""},
		{[]string{"--", "--report-file", "/a"}, ""},
		{[]string{"--report-files", "/a"}, ""},
		{nil, ""},
	} {
		if got := reportPathIn(tc.args); got != tc.want {
			t.Errorf("%v = %q, want %q", tc.args, got, tc.want)
		}
	}
}

// restore's report is its last line: ok, the refusal or the error, and a
// usage error's line even when --report-file comes after the bad flag.
func TestRestoreReportFile(t *testing.T) {
	archive, sum, id, tls := bootstrapBackup(t)
	root := t.TempDir()
	args := func(rep string, extra ...string) []string {
		return append([]string{"--bootstrap", "--input", archive, "--sha256", sum, "--cluster-id", id,
			"--node-id", "server-1", "--advertise", "server-1.new.svc", "--node-tls", tls, "--target-root", root, "--report-file", rep}, extra...)
	}
	report := func(t *testing.T, run []string, code int) (string, string) {
		t.Helper()
		rep := filepath.Join(t.TempDir(), "termination-log")
		var stdout, stderr bytes.Buffer
		if got := runRestoreCLI(append(run, "--report-file", rep), &stdout, &stderr); got != code {
			t.Fatalf("exit %d, want %d:\n%s\n%s", got, code, stdout.String(), stderr.String())
		}
		raw, err := os.ReadFile(rep)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw), stdout.String() + stderr.String()
	}
	rep := filepath.Join(t.TempDir(), "termination-log")
	var stdout bytes.Buffer
	if code := runRestoreCLI(args(rep), &stdout, io.Discard); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if raw, _ := os.ReadFile(rep); string(raw) != restoreOK+"\n" || !strings.HasSuffix(stdout.String(), restoreOK+"\n") {
		t.Fatalf("report %q\nstdout:\n%s", raw, stdout.String())
	}

	got, out := report(t, args(filepath.Join(t.TempDir(), "x")), exitRefused)
	if !strings.HasPrefix(got, "sandboxd restore: refused (TargetNotEmpty): ") || strings.Count(got, "\n") != 1 || !strings.Contains(out, got) {
		t.Fatalf("refused: report %q\n%s", got, out)
	}
	got, _ = report(t, []string{"--bootstrap", "--input", filepath.Join(t.TempDir(), "none"), "--sha256", sum, "--cluster-id", id, "--node-id", "server-1"}, 1)
	if !strings.HasPrefix(got, "sandboxd restore: ") || !strings.Contains(got, "backup archive") {
		t.Fatalf("failed: report %q", got)
	}
	got, _ = report(t, []string{"--input", archive, "--force", "--sha256", sum}, 2)
	if got != "sandboxd restore: --sha256, --cluster-id, --node-id, --advertise and --node-tls go with --bootstrap\n" {
		t.Fatalf("usage: report %q", got)
	}
	got, _ = report(t, append(args(rep), "--start"), 2)
	if got != "sandboxd restore: --force, --start and --health-timeout do not go with --bootstrap\n" {
		t.Fatalf("usage: report %q", got)
	}
	got, _ = report(t, []string{"--bogus"}, 2)
	if got != "sandboxd restore: flag provided but not defined: -bogus\n" {
		t.Fatalf("a bad flag: report %q", got)
	}
}
