package rootd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/hostuser"
)

// prodUserFiles is userFiles as the helper ships it, read before init
// below points the package's tests at no user or group file: the jail ids
// the other tests use must not depend on the users and groups of the
// machine running them.
var prodUserFiles = userFiles

// noUserFiles are files that are not there: no users, no groups.
var noUserFiles = hostuser.Files{Users: "/nonexistent/aerolvm-rootd-test-passwd", Groups: "/nonexistent/aerolvm-rootd-test-group"}

func init() { userFiles = noUserFiles }

// TestV8JailUserIsNoLoginUser: the helper starts no V8 group as a user that
// is not a system user of its own (hostuser), and by default runs it as a
// system id of its own.
func TestV8JailUserIsNoLoginUser(t *testing.T) {
	if prodUserFiles != hostuser.HostFiles() {
		t.Fatalf("the helper reads %+v, want %+v", prodUserFiles, hostuser.HostFiles())
	}
	dir := t.TempDir()
	host := hostuser.Files{Users: filepath.Join(dir, "passwd"), Groups: filepath.Join(dir, "group")}
	if err := os.WriteFile(host.Users, []byte("ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\nsandboxd-isolate:x:998:998::/nonexistent:/usr/sbin/nologin\nci:x:997:997::/:/usr/sbin/nologin\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(host.Groups, []byte("docker:x:999:ci\nsandboxd-isolate:x:998:\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A VM install.sh set up in privilege mode split: sandboxd with a group
	// of its own (useradd --user-group) and in the WASM group, and the
	// egress gateway's user. vmTaken has another user at the jail's default.
	vm := hostuser.Files{Users: filepath.Join(dir, "vm-passwd"), Groups: filepath.Join(dir, "vm-group")}
	vmTaken := hostuser.Files{Users: filepath.Join(dir, "taken-passwd"), Groups: filepath.Join(dir, "taken-group")}
	// The #2363 review's cases: another user in the jail's group by its
	// primary gid (X1) or by the group's list (X2), sandboxd listed in the
	// jail's group (G5), and a jail gid that only a group has (C9).
	vmUser := "sandboxd:x:65531:65531::/var/lib/sandboxd:/usr/sbin/nologin\nsandboxd-isolate:x:61001:61001::/nonexistent:/usr/sbin/nologin\n"
	x1 := hostuser.Files{Users: filepath.Join(dir, "x1-passwd"), Groups: filepath.Join(dir, "x1-group")}
	x2 := hostuser.Files{Users: filepath.Join(dir, "x2-passwd"), Groups: filepath.Join(dir, "x2-group")}
	g5 := hostuser.Files{Users: filepath.Join(dir, "g5-passwd"), Groups: filepath.Join(dir, "g5-group")}
	c9 := hostuser.Files{Users: filepath.Join(dir, "c9-passwd"), Groups: filepath.Join(dir, "c9-group")}
	for path, body := range map[string]string{
		x1.Users:  vmUser + "aerolvm-egress:x:996:61001::/nonexistent:/usr/sbin/nologin\n",
		x1.Groups: "sandboxd:x:65531:\nsandboxd-isolate:x:61001:\n",
		x2.Users:  vmUser + "aerolvm-egress:x:996:996::/nonexistent:/usr/sbin/nologin\n",
		x2.Groups: "sandboxd:x:65531:\naerolvm-egress:x:996:\nsandboxd-isolate:x:61001:aerolvm-egress\n",
		g5.Users:  vmUser,
		g5.Groups: "sandboxd:x:65531:\nsandboxd-isolate:x:61001:sandboxd\n",
		c9.Users:  "sandboxd:x:65531:65531::/var/lib/sandboxd:/usr/sbin/nologin\n",
		c9.Groups: "sandboxd:x:65531:\nother:x:61001:\n",
	} {
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for path, body := range map[string]string{
		vm.Users: "sandboxd:x:65531:65531::/var/lib/sandboxd:/usr/sbin/nologin\n" +
			"aerolvm-egress:x:996:996::/nonexistent:/usr/sbin/nologin\n" +
			"sandboxd-isolate:x:61001:61001::/nonexistent:/usr/sbin/nologin\n" +
			"orphan:x:995:4242::/nonexistent:/usr/sbin/nologin\n" +
			"big:x:3000000000:4343::/nonexistent:/usr/sbin/nologin\n",
		vm.Groups:      "sandboxd:x:65531:\naerolvm-wasm:x:61000:sandboxd\naerolvm-egress:x:996:\nsandboxd-isolate:x:61001:\nbigs:x:4344:big\n",
		vmTaken.Users:  "squatter:x:61001:61001::/nonexistent:/usr/sbin/nologin\n",
		vmTaken.Groups: "",
	} {
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { userFiles = noUserFiles })
	stubHost(t, 1024, nil)
	old := selfExecutable
	selfExecutable = func() (string, error) { return "/usr/local/bin/aerolvm-rootd", nil }
	t.Cleanup(func() { selfExecutable = old })
	// The agent's socket group: a gid no file above uses. Not this test's
	// own gid: as gid 1000 (a dev box's first user) that is the login user
	// ubuntu's group, and the helper then refuses the rows at 1000 as the
	// socket group's before it gets to the login user (#2383).
	const gid = "4100"

	for _, tc := range []struct {
		name    string
		files   hostuser.Files
		env     map[string]string
		want    string // "" loads
		wantEnd string // how the refusal ends, when it matters
		wantUID int
	}{
		{name: "the default", files: host, wantUID: defaultV8JailID},
		{name: "the installer's nologin user", files: host, env: map[string]string{"SB_ISOLATE_JAIL_UID": "998", "SB_ISOLATE_JAIL_GID": "998"}, wantUID: 998},
		{name: "a login user", files: host, env: map[string]string{"SB_ISOLATE_JAIL_UID": "1000", "SB_ISOLATE_JAIL_GID": "1000"},
			want: "SB_ISOLATE_JAIL_UID=1000 SB_ISOLATE_JAIL_GID=1000: uid 1000 is the user ubuntu, with the login shell /bin/bash"},
		{name: "a nologin user in the docker group", files: host, env: map[string]string{"SB_ISOLATE_JAIL_UID": "997", "SB_ISOLATE_JAIL_GID": "997"},
			want: "uid 997 is the user ci, in the docker group"},
		{name: "the docker group's gid", files: host, env: map[string]string{"SB_ISOLATE_JAIL_GID": "999"}, want: "gid 999 is the docker group"},
		{name: "the login user's group", files: host, env: map[string]string{"SB_ISOLATE_JAIL_GID": "1000"},
			want: "SB_ISOLATE_JAIL_UID=61001 SB_ISOLATE_JAIL_GID=1000: gid 1000 is the group of the user ubuntu, with the login shell /bin/bash. The root helper"},
		// sandboxd's own groups, not only SB_ROOTD_SOCKET_GROUP: an escaped
		// workerd could read what sandboxd keeps readable to them.
		{name: "sandboxd's own group", files: vm, env: map[string]string{"SB_ISOLATE_JAIL_GID": "65531"},
			want: "SB_ISOLATE_JAIL_GID=65531 is the sandboxd group, the primary group of the user sandboxd, sandboxd's (uid 65531): an escaped workerd could read every file sandboxd keeps readable to that group; " +
				"leave SB_ISOLATE_JAIL_GID unset for its default 61001, or give sandboxd's group another id"},
		// A group that lists sandboxd: sandboxd can leave it.
		{name: "a group sandboxd is in", files: vm, env: map[string]string{"SB_ISOLATE_JAIL_GID": "61000"},
			want:    "SB_ISOLATE_JAIL_GID=61000 is the aerolvm-wasm group, which the user sandboxd is in, sandboxd's (uid 65531)",
			wantEnd: "; remove sandboxd from the aerolvm-wasm group (gpasswd -d sandboxd aerolvm-wasm), or leave SB_ISOLATE_JAIL_GID unset for its default 61001"},
		{name: "the jail's group lists sandboxd (G5)", files: g5,
			want:    "SB_ISOLATE_JAIL_GID=61001 is the sandboxd-isolate group, which the user sandboxd is in, sandboxd's (uid 65531)",
			wantEnd: "; remove sandboxd from the sandboxd-isolate group (gpasswd -d sandboxd sandboxd-isolate)"},
		// Another user in the jail's group could open every V8 group's run
		// folder (0770 to it).
		{name: "another user's primary group is the jail's (X1)", files: x1,
			want: "SB_ISOLATE_JAIL_UID=61001 SB_ISOLATE_JAIL_GID=61001: gid 61001 is the primary group of the user aerolvm-egress. An escaped workerd would run in that group and could read its group's files, and that group's users could open every V8 group's run folder."},
		{name: "the jail's group lists another user (X2)", files: x2,
			want: "SB_ISOLATE_JAIL_UID=61001 SB_ISOLATE_JAIL_GID=61001: the sandboxd-isolate group (gid 61001) lists the user aerolvm-egress. An escaped workerd would run in that group"},
		// Only a group at the gid: no uid to signal or trace through.
		{name: "only a group at the jail's gid (C9)", files: c9,
			want: "SB_ISOLATE_JAIL_UID=61001 SB_ISOLATE_JAIL_GID=61001: gid 61001 is the other group. An escaped workerd would run in that group and could read its group's files"},
		{name: "sandboxd's primary gid, with no group entry", files: vm, env: map[string]string{"SB_ROOTD_AGENT_UID": "995", "SB_ISOLATE_JAIL_GID": "4242"},
			want: "SB_ISOLATE_JAIL_GID=4242 is gid 4242, the primary group of the user orphan, sandboxd's (uid 995)"},
		// sandboxd's uid is a uid_t: one past MaxInt32 is still its own.
		{name: "a group of a sandboxd past MaxInt32", files: vm, env: map[string]string{"SB_ROOTD_AGENT_UID": "3000000000", "SB_ISOLATE_JAIL_GID": "4344"},
			want: "SB_ISOLATE_JAIL_GID=4344 is the bigs group, which the user big is in, sandboxd's (uid 3000000000)"},
		{name: "the installer's user on a VM", files: vm, wantUID: defaultV8JailID},
		// Another system user's ids: an escaped workerd could signal the
		// egress gateway and get past the egress rules.
		{name: "the egress gateway's ids", files: vm, env: map[string]string{"SB_ISOLATE_JAIL_UID": "996", "SB_ISOLATE_JAIL_GID": "996"},
			want: "SB_ISOLATE_JAIL_UID=996 SB_ISOLATE_JAIL_GID=996: uid 996 is the user aerolvm-egress; gid 996 is the aerolvm-egress group. An escaped workerd would run as that user or group, and could signal and trace its processes and read its files. " +
				"The root helper starts V8 groups only as ids that no other user or group has, or as sandboxd-isolate's; use the sandboxd-isolate user install.sh --with-isolate makes (with ids of its own when 61001 is taken), or leave both unset for 61001"},
		{name: "the default, another user's", files: vmTaken, want: "uid 61001 is the user squatter", wantEnd: "(with ids of its own when 61001 is taken)"},
		{name: "a user file it cannot read", files: hostuser.Files{Users: t.TempDir(), Groups: host.Groups}, want: "cannot check that it is a system user of its own"},
		{name: "a group file it cannot read", files: hostuser.Files{Users: host.Users, Groups: t.TempDir()}, want: "cannot check that it is a system user of its own"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			userFiles = tc.files
			e := map[string]string{"SB_ROOTD_SOCKET_GROUP": gid, "SB_ENABLE_ISOLATE": "true"}
			for k, v := range tc.env {
				e[k] = v
			}
			cfg, err := ConfigFromEnv(env(e))
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.HasSuffix(err.Error(), tc.wantEnd) {
					t.Fatalf("ConfigFromEnv = %v, want %q ending %q", err, tc.want, tc.wantEnd)
				}
				return
			}
			if err != nil || cfg.Hosts.Workerd == nil || cfg.Hosts.Workerd.Jail.UID != tc.wantUID {
				t.Fatalf("ConfigFromEnv = %+v, %v; want jail uid %d", cfg.Hosts.Workerd, err, tc.wantUID)
			}
		})
	}
}
