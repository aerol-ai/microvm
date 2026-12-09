package harness

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestParseBankVitals(t *testing.T) {
	const node = "veths=4\ntaps=2\nfw=120\navail=7340032\n"
	tests := []struct {
		name    string
		out     string
		want    BankNodeVitals
		wantErr string
	}{
		{
			name: "a live main process, with a banner and a sudo warning",
			out:  "Warning: Permanently added\nsudo: unable to resolve host w1\npid=812\nrss=154320\nfds=97\nthreads=31\n" + node,
			want: BankNodeVitals{RSSKB: 154320, FDs: 97, Threads: 31, Veths: 4, Taps: 2, FWRules: 120, MemAvail: 7340032},
		},
		// The script prints the pid line alone and stops: no main process.
		{name: "MainPID 0", out: "pid=0\n", wantErr: "no main process"},
		{name: "MainPID not a number", out: "pid=abc\n", wantErr: "no main process"},
		{name: "no pid line", out: "rss=154320\nfds=97\nthreads=31\n" + node, wantErr: "no main process"},
		{name: "empty", out: "", wantErr: "no main process"},
		// MainPID named a process that ended before the reads.
		{name: "gone before every read", out: "pid=99999\nrss=\nfds=0\nthreads=\n" + node, wantErr: "pid 99999) ended before it was read"},
		{name: "no memory reading", out: "pid=812\nrss=\nfds=97\nthreads=31\n" + node, wantErr: "pid 812) ended before it was read"},
		{name: "gone after the memory read", out: "pid=812\nrss=154320\nfds=0\nthreads=\n" + node, wantErr: "pid 812) ended before it was read"},
		// Dead after the memory read and not yet reaped at the thread read:
		// a zombie shows one thread, no memory and no descriptors.
		{name: "dead after the memory read, not yet reaped", out: "pid=812\nrss=154320\nfds=0\nthreads=1\n" + node, wantErr: "pid 812) ended before it was read"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseBankVitals(tt.out)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v (sample %+v), want one containing %q", err, got, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

// BankVitalsScript itself, run offline with sudo, systemctl and the node's
// network tools as stubs (dash as sh when it is installed, as on Ubuntu):
// with no main process it prints the pid line alone, so nothing reads
// /proc/0; a pid with no process behind it gives a sample the parser
// refuses; on Linux, the test's own pid gives a real one.
func TestBankVitalsScriptReadsOnlyALiveMainProcess(t *testing.T) {
	bin := t.TempDir()
	for name, body := range map[string]string{
		"sudo":          `exec "$@"`,
		"systemctl":     `[ "$*" = "show -p MainPID --value sandboxd" ] && echo "$W_MAINPID"`,
		"ip":            ":",
		"iptables-save": ":",
		"nft":           ":",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if dash, err := exec.LookPath("dash"); err == nil {
		if err := os.Symlink(dash, filepath.Join(bin, "sh")); err != nil {
			t.Fatal(err)
		}
	}
	run := func(t *testing.T, mainPID string) string {
		t.Helper()
		cmd := exec.Command("sh", "-c", BankVitalsScript)
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "W_MAINPID="+mainPID)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("MainPID %q: %v\n%s", mainPID, err, out)
		}
		return string(out)
	}
	for mainPID, want := range map[string]string{"": "pid=0\n", "0": "pid=0\n", "abc": "pid=abc\n"} {
		out := run(t, mainPID)
		if out != want {
			t.Errorf("MainPID %q: the script printed %q, want %q and nothing more", mainPID, out, want)
		}
		if _, err := ParseBankVitals(out); err == nil || !strings.Contains(err.Error(), "no main process") {
			t.Errorf("MainPID %q: err = %v, want no main process", mainPID, err)
		}
	}
	// No process has this pid: Linux caps pids at 4194304.
	if _, err := ParseBankVitals(run(t, "2147483646")); err == nil || !strings.Contains(err.Error(), "ended before it was read") {
		t.Errorf("a pid with no process: err = %v, want ended before it was read", err)
	}
	if runtime.GOOS != "linux" {
		return
	}
	pid := strconv.Itoa(os.Getpid())
	v, err := ParseBankVitals(run(t, pid))
	if err != nil || v.RSSKB <= 0 || v.Threads <= 0 || v.FDs <= 0 {
		t.Errorf("the test's own pid %s: %+v, %v; want memory, descriptors and threads", pid, v, err)
	}
}
