package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/hostuser"
)

// prodIsolatePasswdPath is isolatePasswdPath as sandboxd ships it, read
// before init below points the package's tests at no passwd file: the jail
// uids the other tests use must not depend on who logs in on the machine
// running them.
var prodIsolatePasswdPath = isolatePasswdPath

func init() { isolatePasswdPath = "/nonexistent/aerolvm-config-test-passwd" }

// TestIsolateJailUser: a jailed workerd never runs as a uid a person logs
// in as, nor as the WASM workers' uid; the default is a system id of its
// own.
func TestIsolateJailUser(t *testing.T) {
	passwd := filepath.Join(t.TempDir(), "passwd")
	if err := os.WriteFile(passwd, []byte(strings.Join([]string{
		"root:x:0:0:root:/root:/bin/bash",
		"ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash",
		"sandboxd-isolate:x:998:998::/nonexistent:/usr/sbin/nologin",
		"",
	}, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	if prodIsolatePasswdPath != hostuser.PasswdPath {
		t.Fatalf("sandboxd reads %s, want %s", prodIsolatePasswdPath, hostuser.PasswdPath)
	}
	prev := isolatePasswdPath
	t.Cleanup(func() { isolatePasswdPath = prev })

	jail := map[string]string{
		"SB_PAT_TOKEN":      "operator-pat",
		"SB_ENABLE_ISOLATE": "true",
	}
	for _, tc := range []struct {
		name    string
		passwd  string
		env     map[string]string
		want    string // "" loads
		wantUID int
	}{
		{name: "the default is a system id of its own", passwd: passwd, env: jail, wantUID: DefaultIsolateJailID},
		{name: "the installer's nologin user", passwd: passwd, env: mergeEnv(jail, map[string]string{"SB_ISOLATE_JAIL_UID": "998", "SB_ISOLATE_JAIL_GID": "998"}), wantUID: 998},
		{name: "the first cloud login user", passwd: passwd, env: mergeEnv(jail, map[string]string{"SB_ISOLATE_JAIL_UID": "1000", "SB_ISOLATE_JAIL_GID": "1000"}),
			want: `SB_ISOLATE_JAIL_UID=1000 is the login user ubuntu (shell "/bin/bash"`},
		{name: "the WASM workers' uid, WASM off", passwd: passwd, env: mergeEnv(jail, map[string]string{"SB_ISOLATE_JAIL_UID": "61000"}),
			want: "SB_ISOLATE_JAIL_UID=61000 is the WASM workers' uid"},
		{name: "the WASM workers' moved uid", passwd: passwd, env: mergeEnv(jail, map[string]string{"SB_ISOLATE_JAIL_UID": "62000", "SB_WASM_WORKER_UID": "62000"}),
			want: "SB_ISOLATE_JAIL_UID=62000 is the WASM workers' uid"},
		{name: "root", passwd: passwd, env: mergeEnv(jail, map[string]string{"SB_ISOLATE_JAIL_UID": "0"}),
			want: "SB_ISOLATE_JAIL_UID/SB_ISOLATE_JAIL_GID must be non-root"},
		{name: "a passwd file it cannot read", passwd: t.TempDir(), env: jail, want: "cannot check that no one logs in as it"},
		{name: "no passwd file at all (a minimal image)", passwd: filepath.Join(t.TempDir(), "none"), env: jail, wantUID: DefaultIsolateJailID},
		{name: "no jail, no check", passwd: passwd, env: mergeEnv(jail, map[string]string{"SB_ISOLATE_USE_JAIL": "false", "SB_ISOLATE_JAIL_UID": "1000"}), wantUID: 1000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolatePasswdPath = tc.passwd
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			cfg, err := Load()
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("Load() error = %v, want %q", err, tc.want)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			if cfg.IsolateJailUID != tc.wantUID {
				t.Fatalf("jail uid %d, want %d", cfg.IsolateJailUID, tc.wantUID)
			}
		})
	}
}
