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
			"aerolvm-egress:x:996:996::/nonexistent:/usr/sbin/nologin",
		},
		host.Groups: {"root:x:0:", "sudo:x:27:ubuntu", "docker:x:999:ci", "sandboxd-isolate:x:998:", "ci:x:997:", "aerolvm-egress:x:996:"},
	} {
		if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The #2363 review's cases: another user in the jail's group by its
	// primary gid (X1) or by the group's list (X2), and a jail gid that
	// only a group has (C9).
	jailUser := "sandboxd-isolate:x:61001:61001::/nonexistent:/usr/sbin/nologin"
	x1 := hostuser.Files{Users: filepath.Join(dir, "x1-passwd"), Groups: filepath.Join(dir, "x1-group")}
	x2 := hostuser.Files{Users: filepath.Join(dir, "x2-passwd"), Groups: filepath.Join(dir, "x2-group")}
	c9 := hostuser.Files{Users: filepath.Join(dir, "c9-passwd"), Groups: filepath.Join(dir, "c9-group")}
	for path, lines := range map[string][]string{
		x1.Users:  {jailUser, "aerolvm-egress:x:996:61001::/nonexistent:/usr/sbin/nologin"},
		x1.Groups: {"sandboxd-isolate:x:61001:"},
		x2.Users:  {jailUser, "aerolvm-egress:x:996:996::/nonexistent:/usr/sbin/nologin"},
		x2.Groups: {"aerolvm-egress:x:996:", "sandboxd-isolate:x:61001:aerolvm-egress"},
		c9.Users:  {"root:x:0:0:root:/root:/bin/bash"},
		c9.Groups: {"root:x:0:", "other:x:61001:"},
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
		wantUID int64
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
		// Another system user's ids pass the checks above, but an escaped
		// workerd would run as that user: the egress gateway's could get
		// past the egress rules.
		{name: "another system user's ids", files: host, env: mergeEnv(jail, map[string]string{"SB_ISOLATE_JAIL_UID": "996", "SB_ISOLATE_JAIL_GID": "996"}),
			want: "SB_ISOLATE_JAIL_UID=996 SB_ISOLATE_JAIL_GID=996: uid 996 is the user aerolvm-egress; gid 996 is the aerolvm-egress group. An escaped workerd would run as that user or group"},
		{name: "another system group's gid", files: host, env: mergeEnv(jail, map[string]string{"SB_ISOLATE_JAIL_GID": "996"}),
			want: "SB_ISOLATE_JAIL_UID=61001 SB_ISOLATE_JAIL_GID=996: gid 996 is the aerolvm-egress group; gid 996 is the primary group of the user aerolvm-egress. " +
				"An escaped workerd would run in that group and could read its group's files, and that group's users could open every V8 group's run folder."},
		// Another user in the jail's group could open every V8 group's run
		// folder (0770 to it).
		{name: "another user's primary group is the jail's (X1)", files: x1, env: jail,
			want: "SB_ISOLATE_JAIL_UID=61001 SB_ISOLATE_JAIL_GID=61001: gid 61001 is the primary group of the user aerolvm-egress. An escaped workerd would run in that group"},
		{name: "the jail's group lists another user (X2)", files: x2, env: jail,
			want: "SB_ISOLATE_JAIL_UID=61001 SB_ISOLATE_JAIL_GID=61001: the sandboxd-isolate group (gid 61001) lists the user aerolvm-egress. An escaped workerd would run in that group"},
		// Only a group at the gid: no uid to signal or trace through.
		{name: "only a group at the jail's gid (C9)", files: c9, env: jail,
			want: "SB_ISOLATE_JAIL_UID=61001 SB_ISOLATE_JAIL_GID=61001: gid 61001 is the other group. An escaped workerd would run in that group and could read its group's files"},
		// A peer moved onto the jail's default: moving the jail back cannot
		// help, so the step names the peer's setting.
		{name: "the WASM workers' gid moved onto the jail's default", files: host, env: mergeEnv(jail, map[string]string{"SB_WASM_WORKER_GID": "61001"}),
			want: "SB_ISOLATE_JAIL_GID=61001 is the WASM workers' gid (SB_WASM_WORKER_UID/SB_WASM_WORKER_GID): an escape from a V8 sandbox or from them could reach what the other shares with its group, such as every V8 group's sockets or a VM's files; " +
				"SB_ISOLATE_JAIL_GID is at its default 61001, so set SB_WASM_WORKER_GID to another id"},
		{name: "the jailer's uid moved onto the jail's default", files: host, env: mergeEnv(jail, map[string]string{"SB_ENABLE_FIRECRACKER": "true", "SB_JAILER_UID": "61001"}),
			want: "SB_ISOLATE_JAIL_UID is at its default 61001, so set SB_JAILER_UID to another id"},
		{name: "the jail moved onto the jailer's gid", files: host, env: mergeEnv(jail, map[string]string{"SB_ENABLE_FIRECRACKER": "true", "SB_JAILER_GID": "62000", "SB_ISOLATE_JAIL_GID": "62000"}),
			want: "leave SB_ISOLATE_JAIL_GID unset for its default 61001, or set SB_JAILER_GID to another id"},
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
			if int64(cfg.IsolateJailUID) != tc.wantUID {
				t.Fatalf("jail uid %d, want %d", cfg.IsolateJailUID, tc.wantUID)
			}
		})
	}
}

// TestIsolateJailDefaultTakenByAnotherUser: when the default ids are
// another user's, leaving the settings unset cannot help, so the step
// names only the installer's user.
func TestIsolateJailDefaultTakenByAnotherUser(t *testing.T) {
	dir := t.TempDir()
	isolateUserFiles = hostuser.Files{Users: filepath.Join(dir, "passwd"), Groups: filepath.Join(dir, "group")}
	t.Cleanup(func() { isolateUserFiles = noUserFiles })
	if err := os.WriteFile(isolateUserFiles.Users, []byte("squatter:x:61001:61001::/nonexistent:/usr/sbin/nologin\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := checkIsolateJailUser(DefaultIsolateJailID, DefaultIsolateJailID)
	if err == nil || !strings.Contains(err.Error(), "uid 61001 is the user squatter") ||
		!strings.HasSuffix(err.Error(), "Use the sandboxd-isolate user install.sh --with-isolate makes (with ids of its own when 61001 is taken)") {
		t.Fatalf("the default taken: %v", err)
	}
}

// TestCheckIsolateJailPeers: the first peer with the jail's uid or gid is
// named; 0 is no id, so a peer without a gid never matches one.
func TestCheckIsolateJailPeers(t *testing.T) {
	wasm := IsolateJailPeer{Who: "the WASM workers'", Source: "w", UID: 61000, GID: 61000}
	jailer := IsolateJailPeer{Who: "the Firecracker jailer's", Source: "j", MoveUID: "move j's uid", MoveGID: "move j's gid", UID: 990, GID: 991}
	onDefault := IsolateJailPeer{Who: "p's", Source: "p", MoveUID: "move p's uid", MoveGID: "move p's gid", UID: 62000, GID: DefaultIsolateJailID}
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
		// The step: the jail back to its default, or, already there, the peer.
		{"the jail moved onto a peer's uid", 990, 61001, []IsolateJailPeer{jailer}, "files; leave SB_ISOLATE_JAIL_UID unset for its default 61001, or move j's uid"},
		{"the jail moved onto a peer's gid", 61001, 991, []IsolateJailPeer{jailer}, "files; leave SB_ISOLATE_JAIL_GID unset for its default 61001, or move j's gid"},
		{"a peer moved onto the jail's default", 61001, 61001, []IsolateJailPeer{onDefault}, "files; SB_ISOLATE_JAIL_GID is at its default 61001, so move p's gid"},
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
