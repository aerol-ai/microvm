package rootd

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/hostuser"
)

// prodPasswdPath is passwdPath as the helper ships it, read before init
// below points the package's tests at no passwd file: the jail uids the
// other tests use must not depend on who logs in on the machine running
// them.
var prodPasswdPath = passwdPath

func init() { passwdPath = "/nonexistent/aerolvm-rootd-test-passwd" }

// TestV8JailUserIsNoLoginUser: the helper starts no V8 group as a user a
// person logs in as, and by default runs it as a system id of its own.
func TestV8JailUserIsNoLoginUser(t *testing.T) {
	if prodPasswdPath != hostuser.PasswdPath {
		t.Fatalf("the helper reads %s, want %s", prodPasswdPath, hostuser.PasswdPath)
	}
	passwd := filepath.Join(t.TempDir(), "passwd")
	if err := os.WriteFile(passwd, []byte("ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\nsandboxd-isolate:x:998:998::/nonexistent:/usr/sbin/nologin\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { passwdPath = "/nonexistent/aerolvm-rootd-test-passwd" })
	stubHost(t, 1024, nil)
	old := selfExecutable
	selfExecutable = func() (string, error) { return "/usr/local/bin/aerolvm-rootd", nil }
	t.Cleanup(func() { selfExecutable = old })
	gid := strconv.Itoa(os.Getgid())

	for _, tc := range []struct {
		name    string
		passwd  string
		env     map[string]string
		want    string // "" loads
		wantUID int
	}{
		{name: "the default", passwd: passwd, wantUID: defaultV8JailID},
		{name: "the installer's nologin user", passwd: passwd, env: map[string]string{"SB_ISOLATE_JAIL_UID": "998", "SB_ISOLATE_JAIL_GID": "998"}, wantUID: 998},
		{name: "a login user", passwd: passwd, env: map[string]string{"SB_ISOLATE_JAIL_UID": "1000", "SB_ISOLATE_JAIL_GID": "1000"},
			want: `SB_ISOLATE_JAIL_UID=1000 is the login user ubuntu (shell "/bin/bash"`},
		{name: "a passwd file it cannot read", passwd: t.TempDir(), want: "cannot check that no one logs in as it"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			passwdPath = tc.passwd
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
