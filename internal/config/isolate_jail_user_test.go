package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/hostuser"
)

// prodIsolateUserFiles is isolateUserFiles as sandboxd ships it, read
// before init below points the package's tests at no user or group file:
// the jail ids the other tests use must not depend on the users and groups
// of the machine running them.
var prodIsolateUserFiles = isolateUserFiles

// noUserFiles are files that are not there: no users, no groups.
var noUserFiles = hostuser.Files{Users: "/nonexistent/aerolvm-config-test-passwd", Groups: "/nonexistent/aerolvm-config-test-group"}

func init() { isolateUserFiles = noUserFiles }

// TestIsolateJailUser: a jailed workerd runs only as a system user of its
// own (hostuser: not root, no login shell, in no admin group), never as
// the WASM workers' uid; the default is a system id of its own.
func TestIsolateJailUser(t *testing.T) {
	dir := t.TempDir()
	host := hostuser.Files{Users: filepath.Join(dir, "passwd"), Groups: filepath.Join(dir, "group")}
	for path, lines := range map[string][]string{
		host.Users: {
			"root:x:0:0:root:/root:/bin/bash",
			"ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash",
			"sandboxd-isolate:x:998:998::/nonexistent:/usr/sbin/nologin",
			"ci:x:997:997::/nonexistent:/usr/sbin/nologin",
		},
		host.Groups: {"root:x:0:", "sudo:x:27:ubuntu", "docker:x:999:ci", "sandboxd-isolate:x:998:", "ci:x:997:"},
	} {
		if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if prodIsolateUserFiles != hostuser.HostFiles() {
		t.Fatalf("sandboxd reads %+v, want %+v", prodIsolateUserFiles, hostuser.HostFiles())
	}
	t.Cleanup(func() { isolateUserFiles = noUserFiles })

	jail := map[string]string{
		"SB_PAT_TOKEN":      "operator-pat",
		"SB_ENABLE_ISOLATE": "true",
	}
	for _, tc := range []struct {
		name    string
		files   hostuser.Files
		env     map[string]string
		want    string // "" loads
		wantUID int
	}{
		{name: "the default is a system id of its own", files: host, env: jail, wantUID: DefaultIsolateJailID},
		{name: "the installer's nologin user", files: host, env: mergeEnv(jail, map[string]string{"SB_ISOLATE_JAIL_UID": "998", "SB_ISOLATE_JAIL_GID": "998"}), wantUID: 998},
		{name: "the first cloud login user", files: host, env: mergeEnv(jail, map[string]string{"SB_ISOLATE_JAIL_UID": "1000", "SB_ISOLATE_JAIL_GID": "1000"}),
			want: "SB_ISOLATE_JAIL_UID=1000 SB_ISOLATE_JAIL_GID=1000: uid 1000 is the user ubuntu, in the sudo group; uid 1000 is the user ubuntu, with the login shell /bin/bash"},
		{name: "a nologin user in the docker group", files: host, env: mergeEnv(jail, map[string]string{"SB_ISOLATE_JAIL_UID": "997", "SB_ISOLATE_JAIL_GID": "997"}),
			want: "uid 997 is the user ci, in the docker group"},
		{name: "the docker group's gid", files: host, env: mergeEnv(jail, map[string]string{"SB_ISOLATE_JAIL_GID": "999"}),
			want: "gid 999 is the docker group"},
		{name: "the login user's group", files: host, env: mergeEnv(jail, map[string]string{"SB_ISOLATE_JAIL_GID": "1000"}),
			want: "SB_ISOLATE_JAIL_UID=61001 SB_ISOLATE_JAIL_GID=1000: gid 1000 is the group of the user ubuntu, with the login shell /bin/bash. Every jailed workerd"},
		{name: "the WASM workers' uid, WASM off", files: host, env: mergeEnv(jail, map[string]string{"SB_ISOLATE_JAIL_UID": "61000"}),
			want: "SB_ISOLATE_JAIL_UID=61000 is the WASM workers' uid"},
		{name: "the WASM workers' moved uid", files: host, env: mergeEnv(jail, map[string]string{"SB_ISOLATE_JAIL_UID": "62000", "SB_WASM_WORKER_UID": "62000"}),
			want: "SB_ISOLATE_JAIL_UID=62000 is the WASM workers' uid"},
		{name: "root", files: host, env: mergeEnv(jail, map[string]string{"SB_ISOLATE_JAIL_UID": "0"}),
			want: "SB_ISOLATE_JAIL_UID/SB_ISOLATE_JAIL_GID must be non-root"},
		{name: "the Firecracker jailer's uid", files: host, env: mergeEnv(jail, map[string]string{"SB_ENABLE_FIRECRACKER": "true", "SB_JAILER_UID": "62000", "SB_ISOLATE_JAIL_UID": "62000"}),
			want: "SB_ISOLATE_JAIL_UID=62000 is the Firecracker jailer's uid (SB_JAILER_UID/SB_JAILER_GID)"},
		// A shared gid reaches what each side shares with its group: every
		// V8 group's run folder (0770 to the jail's gid), a VM's files
		// (0640 to the jailer's).
		{name: "the WASM workers' gid, WASM off", files: host, env: mergeEnv(jail, map[string]string{"SB_ISOLATE_JAIL_GID": "61000"}),
			want: "SB_ISOLATE_JAIL_GID=61000 is the WASM workers' gid (SB_WASM_WORKER_UID/SB_WASM_WORKER_GID)"},
		{name: "the WASM workers' moved gid", files: host, env: mergeEnv(jail, map[string]string{"SB_ISOLATE_JAIL_GID": "62000", "SB_WASM_WORKER_GID": "62000"}),
			want: "SB_ISOLATE_JAIL_GID=62000 is the WASM workers' gid"},
		{name: "the Firecracker jailer's gid", files: host, env: mergeEnv(jail, map[string]string{"SB_ENABLE_FIRECRACKER": "true", "SB_JAILER_GID": "62000", "SB_ISOLATE_JAIL_GID": "62000"}),
			want: "SB_ISOLATE_JAIL_GID=62000 is the Firecracker jailer's gid (SB_JAILER_UID/SB_JAILER_GID)"},
		{name: "the jailer's gid, jailer off", files: host, env: mergeEnv(jail, map[string]string{"SB_ENABLE_FIRECRACKER": "true", "SB_FIRECRACKER_USE_JAILER": "false", "SB_JAILER_GID": "62000", "SB_ISOLATE_JAIL_GID": "62000"}), wantUID: DefaultIsolateJailID},
		{name: "the jailer's gid, Firecracker off", files: host, env: mergeEnv(jail, map[string]string{"SB_JAILER_GID": "62000", "SB_ISOLATE_JAIL_GID": "62000"}), wantUID: DefaultIsolateJailID},
		// Each side's uid may be the other's gid: no file or process is
		// shared that way.
		{name: "the jail's gid is the WASM workers' uid", files: host, env: mergeEnv(jail, map[string]string{"SB_ISOLATE_JAIL_GID": "62000", "SB_WASM_WORKER_UID": "62000"}), wantUID: DefaultIsolateJailID},
		{name: "the jailer's uid, jailer off", files: host, env: mergeEnv(jail, map[string]string{"SB_ENABLE_FIRECRACKER": "true", "SB_FIRECRACKER_USE_JAILER": "false", "SB_JAILER_UID": "62000", "SB_ISOLATE_JAIL_UID": "62000"}), wantUID: 62000},
		{name: "the jailer's uid, Firecracker off", files: host, env: mergeEnv(jail, map[string]string{"SB_JAILER_UID": "62000", "SB_ISOLATE_JAIL_UID": "62000"}), wantUID: 62000},
		{name: "the largest id", files: host, env: mergeEnv(jail, map[string]string{"SB_ISOLATE_JAIL_UID": "4294967294", "SB_ISOLATE_JAIL_GID": "4294967294"}), wantUID: MaxUnixID},
		{name: "(uid_t)-1", files: host, env: mergeEnv(jail, map[string]string{"SB_ISOLATE_JAIL_UID": "4294967295"}),
			want: "SB_ISOLATE_JAIL_UID/SB_ISOLATE_JAIL_GID must be at most 4294967294 (got 4294967295/61001)"},
		{name: "a gid past 32 bits", files: host, env: mergeEnv(jail, map[string]string{"SB_ISOLATE_JAIL_GID": "4294967296"}),
			want: "must be at most 4294967294 (got 61001/4294967296)"},
		{name: "a user file it cannot read", files: hostuser.Files{Users: t.TempDir(), Groups: host.Groups}, env: jail, want: "cannot check that it is a system user of its own"},
		{name: "a group file it cannot read", files: hostuser.Files{Users: host.Users, Groups: t.TempDir()}, env: jail, want: "cannot check that it is a system user of its own"},
		{name: "no user or group file at all (a minimal image)", files: noUserFiles, env: jail, wantUID: DefaultIsolateJailID},
		{name: "no jail, no check", files: host, env: mergeEnv(jail, map[string]string{"SB_ISOLATE_USE_JAIL": "false", "SB_ISOLATE_JAIL_UID": "1000"}), wantUID: 1000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateUserFiles = tc.files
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

// TestCheckIsolateJailPeers: the first peer with the jail's uid or gid is
// named; 0 is no id, so a peer without a gid never matches one.
func TestCheckIsolateJailPeers(t *testing.T) {
	wasm := IsolateJailPeer{Who: "the WASM workers'", Source: "w", UID: 61000, GID: 61000}
	jailer := IsolateJailPeer{Who: "the Firecracker jailer's", Source: "j", UID: 990, GID: 991}
	for _, tc := range []struct {
		name     string
		uid, gid int
		peers    []IsolateJailPeer
		want     string // "" passes
	}{
		{"no peers", 61001, 61001, nil, ""},
		{"none shared", 61001, 61001, []IsolateJailPeer{wasm, jailer}, ""},
		{"the second peer's uid", 990, 61001, []IsolateJailPeer{wasm, jailer}, "SB_ISOLATE_JAIL_UID=990 is the Firecracker jailer's uid (j)"},
		{"the second peer's gid", 61001, 991, []IsolateJailPeer{wasm, jailer}, "SB_ISOLATE_JAIL_GID=991 is the Firecracker jailer's gid (j)"},
		{"the uid is named before the gid", 61000, 61000, []IsolateJailPeer{wasm}, "SB_ISOLATE_JAIL_UID=61000"},
		{"a peer with no ids", 61001, 61001, []IsolateJailPeer{{Who: "x", Source: "y"}}, ""},
	} {
		err := CheckIsolateJailPeers(tc.uid, tc.gid, tc.peers...)
		if tc.want == "" {
			if err != nil {
				t.Errorf("%s: %v", tc.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
}
