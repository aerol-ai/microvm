package rootd

import (
	"os"
	"path/filepath"
	"strconv"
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
	t.Cleanup(func() { userFiles = noUserFiles })
	stubHost(t, 1024, nil)
	old := selfExecutable
	selfExecutable = func() (string, error) { return "/usr/local/bin/aerolvm-rootd", nil }
	t.Cleanup(func() { selfExecutable = old })
	gid := strconv.Itoa(os.Getgid())

	for _, tc := range []struct {
		name    string
		files   hostuser.Files
		env     map[string]string
		want    string // "" loads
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
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("ConfigFromEnv = %v, want %q", err, tc.want)
				}
				return
			}
			if err != nil || cfg.Hosts.Workerd == nil || cfg.Hosts.Workerd.Jail.UID != tc.wantUID {
				t.Fatalf("ConfigFromEnv = %+v, %v; want jail uid %d", cfg.Hosts.Workerd, err, tc.wantUID)
			}
		})
	}
}
