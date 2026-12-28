package harness

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The jail lines UC-109 reads, as install.sh --with-isolate writes them.
const jailEnvLines = "SB_ISOLATE_JAIL_UID=61001\nSB_ISOLATE_JAIL_GID=61001\nSB_ISOLATE_JAIL_CHROOT_BASE=/srv/isolate-jail\nSB_ISOLATE_JAIL_CGROUP_ROOT=/sys/fs/cgroup/aerolvm-isolate\n"

func TestParseIsolateJailEnv(t *testing.T) {
	// One workerd block, as UC-109's script prints it before the env read.
	const workerd = "PID 812\nUid:\t61001\t61001\t61001\t61001\nNoNewPrivs:\t1\nSeccomp:\t2\nROOT /srv/isolate-jail/warm-1\nCGROUP 0::/aerolvm-isolate/aerolvm-isolate-g1\nCWD /run\n"
	tests := []struct {
		name    string
		out     string
		want    map[string]string
		wantErr bool
	}{
		{
			name: "jail lines, then the read worked",
			out:  workerd + "SB_ISOLATE_JAIL_UID=61001\nSB_ISOLATE_JAIL_CHROOT_BASE=/srv/isolate-jail\nSB_ISOLATE_JITLESS=true\nENV-READ-OK\n",
			want: map[string]string{"SB_ISOLATE_JAIL_UID": "61001", "SB_ISOLATE_JAIL_CHROOT_BASE": "/srv/isolate-jail", "SB_ISOLATE_JITLESS": "true"},
		},
		// sandboxd keeps the last line for a key, so the check must too.
		{name: "the last line wins", out: "SB_ISOLATE_JITLESS=false\nSB_ISOLATE_JITLESS= true \nENV-READ-OK\n", want: map[string]string{"SB_ISOLATE_JITLESS": "true"}},
		// The file was read and has no jail line: a real finding, and the
		// test's uid check says so.
		{name: "read, no jail line", out: workerd + "ENV-READ-OK\n", want: map[string]string{}},
		{name: "other lines with = are not the node's settings", out: "Warning: Permanently added 'x' (ED25519)\nFOO=1\nCGROUP 0::/a=b\nENV-READ-OK\n", want: map[string]string{}},
		// The paid jail row's output: grep without sudo on a 0600 file.
		// The jail was on, yet the old parser found no uid.
		{name: "permission denied, no status line", out: workerd + "grep: /etc/sandboxd/sandboxd.env: Permission denied\n", wantErr: true},
		{name: "the script said the read failed", out: workerd + "grep: /etc/sandboxd/sandboxd.env: No such file or directory\nENV-READ-FAILED rc=2\n", wantErr: true},
		// A partial read is still not a read: lines without the status
		// line mean the output was cut short.
		{name: "lines but no status line", out: "SB_ISOLATE_JAIL_UID=61001\n", wantErr: true},
		{name: "empty", out: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseIsolateJailEnv(tt.out)
			if tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), "could not read /etc/sandboxd/sandboxd.env") {
					t.Fatalf("err = %v (env %v), want could not read", err, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// IsolateJailEnvScript itself, run offline under set -e (as UC-109 runs it)
// with sudo as a stub that reads a test file in place of
// /etc/sandboxd/sandboxd.env. A script that read the file without sudo would
// read the real path, which no test host lets it read, and fail the first
// case. dash plays sh when it is installed, as on Ubuntu.
func TestIsolateJailEnvScriptReadsThroughSudo(t *testing.T) {
	bin := t.TempDir()
	sudo := `[ -n "$W_SUDO_FAILS" ] && { echo "sudo: a password is required" >&2; exit 1; }
for a in "$@"; do
  shift
  [ "$a" = /etc/sandboxd/sandboxd.env ] && a="$W_ENV_FILE"
  set -- "$@" "$a"
done
exec "$@"`
	if err := os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\n"+sudo+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if dash, err := exec.LookPath("dash"); err == nil {
		if err := os.Symlink(dash, filepath.Join(bin, "sh")); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	full := write("full.env", "SB_PAT_TOKEN=not-for-the-log\n"+jailEnvLines+"SB_ISOLATE_JITLESS=true\n")
	none := write("none.env", "SB_PAT_TOKEN=not-for-the-log\nSB_ENABLE_ISOLATE=true\n")
	// The paid row's failure: the file is there, and grep may not read it.
	// The stub sudo does not raise privilege, so mode 0 does that here.
	locked := write("locked.env", jailEnvLines)
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		envFile   string
		sudoFails bool
		want      map[string]string
		wantErr   bool
	}{
		{
			name:    "jail lines",
			envFile: full,
			want: map[string]string{
				"SB_ISOLATE_JAIL_UID": "61001", "SB_ISOLATE_JAIL_CHROOT_BASE": "/srv/isolate-jail",
				"SB_ISOLATE_JAIL_CGROUP_ROOT": "/sys/fs/cgroup/aerolvm-isolate", "SB_ISOLATE_JITLESS": "true",
			},
		},
		// grep exits 1 here; under set -e a bare grep would end the script
		// before the status line.
		{name: "no jail line", envFile: none, want: map[string]string{}},
		{name: "no file", envFile: filepath.Join(dir, "missing.env"), wantErr: true},
		{name: "a file grep may not read", envFile: locked, wantErr: true},
		// sudo's own failure is exit 1 too, the same as "no line".
		{name: "sudo fails", envFile: full, sudoFails: true, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.envFile == locked && os.Geteuid() == 0 {
				t.Skip("root reads a mode-0 file")
			}
			cmd := exec.Command("sh", "-c", "set -e\n"+IsolateJailEnvScript)
			cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "W_ENV_FILE="+tt.envFile)
			if tt.sudoFails {
				cmd.Env = append(cmd.Env, "W_SUDO_FAILS=1")
			}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("the script failed under set -e: %v\n%s", err, out)
			}
			if strings.Contains(string(out), "SB_PAT_TOKEN") {
				t.Fatalf("the script printed a line that is not a jail setting:\n%s", out)
			}
			got, err := ParseIsolateJailEnv(string(out))
			if tt.wantErr {
				if err == nil {
					t.Fatalf("a read that failed parsed as %v:\n%s", got, out)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v\n%s", err, out)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %v, want %v\n%s", got, tt.want, out)
			}
		})
	}
}
