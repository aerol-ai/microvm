package rootd

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestInstallShEnsureSplitUsersRefusesSharedUIDs runs install.sh's
// ensure_split_users on a fake passwd and group database. The root helper
// lets one uid in, sandboxd's, so sandboxd must not have a uid that other
// processes run as: root, the first login user, the WASM workers, the V8
// jail, the jailer's default, Caddy's 65532 or nobody. A uid it would make
// that another user has is refused too.
func TestInstallShEnsureSplitUsersRefusesSharedUIDs(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not found")
	}
	raw, err := os.ReadFile(installShFromRootd)
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	settings := installShSettings(src)
	for _, want := range []string{`SANDBOXD_UID="65531"`, `WASM_WORKER_GID="61000"`, `ISOLATE_JAIL_ID="61001"`, `JAILER_DEFAULT_ID="61002"`} {
		if !strings.Contains(settings, want) {
			t.Fatalf("install.sh's settings lack %s; the rows below assume it", want)
		}
	}
	// getent answers by name or by id from two files; useradd and groupadd
	// log their arguments and add the entry; id -u reads the user file.
	fake := `set -euo pipefail
getent() { awk -F: -v k="$2" '$1 == k || $3 == k { print; f = 1 } END { exit !f }' "$DB/$1"; }
groupadd() { echo "groupadd $*" >>"$DB/log"; local gid=999; [[ "$2" == --gid ]] && gid=$3; echo "${!#}:x:$gid:" >>"$DB/group"; }
useradd() { echo "useradd $*" >>"$DB/log"; local uid=998; [[ "$2" == --uid ]] && uid=$3; echo "${!#}:x:$uid:$uid::/nonexistent:/usr/sbin/nologin" >>"$DB/passwd"; }
id() { awk -F: -v k="$2" '$1 == k { print $3; f = 1 } END { exit !f }' "$DB/passwd"; }
` + settings + installShFuncs(t, src, "ensure_split_users") + `
ensure_split_users
echo "uid=$SANDBOXD_UID"
`
	sandboxdAt := func(uid string) string {
		return "sandboxd:x:" + uid + ":" + uid + "::/var/lib/sandboxd:/usr/sbin/nologin\n"
	}
	const shared = "which other processes run as; it needs a uid of its own"
	for _, tc := range []struct {
		name   string
		passwd string
		want   string // a part of the refusal; "" runs to the end
	}{
		{name: "a fresh node", want: ""},
		{name: "sandboxd there already, at a uid of its own", passwd: sandboxdAt("65531"), want: ""},
		{name: "sandboxd at the V8 jail's uid", passwd: sandboxdAt("61001"), want: "has uid 61001, " + shared},
		{name: "sandboxd at the WASM workers' uid", passwd: sandboxdAt("61000"), want: "has uid 61000, " + shared},
		{name: "sandboxd at the first login user's uid", passwd: sandboxdAt("1000"), want: "has uid 1000, " + shared},
		{name: "sandboxd at the jailer's default uid", passwd: sandboxdAt("61002"), want: "has uid 61002, " + shared},
		{name: "sandboxd at root's uid", passwd: sandboxdAt("0"), want: "has uid 0, " + shared},
		{name: "sandboxd at Caddy's uid", passwd: sandboxdAt("65532"), want: "has uid 65532, " + shared},
		{name: "sandboxd at nobody's uid", passwd: sandboxdAt("65534"), want: "has uid 65534, " + shared},
		{name: "its uid is another user's", passwd: "app:x:65531:65531::/home/app:/bin/bash\n", want: "uid 65531, which sandboxd runs as, already belongs to the user app"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := t.TempDir()
			for f, body := range map[string]string{"passwd": tc.passwd, "group": "", "log": ""} {
				if err := os.WriteFile(filepath.Join(db, f), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command(bash, "-c", fake)
			cmd.Env = append(os.Environ(), "DB="+db)
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			if tc.want == "" {
				if err != nil {
					t.Fatalf("ensure_split_users: %v: %s", err, stderr.String())
				}
				if got := strings.TrimSpace(stdout.String()); got != "uid=65531" {
					t.Fatalf("sandboxd's uid: %q, want uid=65531", got)
				}
				return
			}
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(stderr.String(), tc.want) {
				t.Fatalf("ensure_split_users: %v, stderr %q; want exit 1 saying %q", err, stderr.String(), tc.want)
			}
			if strings.Contains(stdout.String(), "uid=") {
				t.Fatalf("it went on past the refusal: %q", stdout.String())
			}
		})
	}
}
