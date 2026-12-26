package rootd

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestInstallShEnsureIsolateUser runs install.sh's ensure_isolate_user on
// a fake passwd and group database: the V8 jail's user is a system user
// with no login shell, with uid and gid 61001 (sandboxd's default) when
// they are free, and one that is there already keeps its ids.
func TestInstallShEnsureIsolateUser(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not found")
	}
	raw, err := os.ReadFile(installShFromRootd)
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	// getent answers by name or by id from two files; useradd and groupadd
	// log their arguments and add the entry.
	fake := `set -euo pipefail
getent() { awk -F: -v k="$2" '$1 == k || $3 == k { print; f = 1 } END { exit !f }' "$DB/$1"; }
groupadd() { echo "groupadd $*" >>"$DB/log"; local gid=999; [[ "$2" == --gid ]] && gid=$3; echo "${!#}:x:$gid:" >>"$DB/group"; }
useradd() { echo "useradd $*" >>"$DB/log"; local uid=998; [[ "$2" == --uid ]] && uid=$3; echo "${!#}:x:$uid:0::/nonexistent:/usr/sbin/nologin" >>"$DB/passwd"; }
` + installShSettings(src) + installShFuncs(t, src, "ensure_isolate_user") + `
ensure_isolate_user
`
	const (
		pinnedGroup = "groupadd --system --gid 61001 sandboxd-isolate"
		anyGroup    = "groupadd --system sandboxd-isolate"
		pinnedUser  = "useradd --system --uid 61001 --gid sandboxd-isolate --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin sandboxd-isolate"
		anyUser     = "useradd --system --gid sandboxd-isolate --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin sandboxd-isolate"
	)
	for _, tc := range []struct {
		name          string
		passwd, group string
		want          []string
	}{
		{name: "a fresh node", want: []string{pinnedGroup, pinnedUser}},
		{name: "the uid is taken", passwd: "app:x:61001:61001::/home/app:/bin/bash\n", want: []string{pinnedGroup, anyUser}},
		{name: "the gid is taken", group: "app:x:61001:\n", want: []string{anyGroup, pinnedUser}},
		{name: "both are taken", passwd: "app:x:61001:61001::/home/app:/bin/bash\n", group: "app:x:61001:\n", want: []string{anyGroup, anyUser}},
		{name: "its group is there", group: "sandboxd-isolate:x:990:\n", want: []string{pinnedUser}},
		{name: "a release before this one made it", passwd: "sandboxd-isolate:x:995:994::/home/sandboxd-isolate:/usr/sbin/nologin\n",
			group: "sandboxd-isolate:x:994:\n", want: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := t.TempDir()
			for f, body := range map[string]string{"passwd": tc.passwd, "group": tc.group, "log": ""} {
				if err := os.WriteFile(filepath.Join(db, f), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command(bash, "-c", fake)
			cmd.Env = append(os.Environ(), "DB="+db)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err := cmd.Run(); err != nil {
				t.Fatalf("ensure_isolate_user: %v: %s", err, stderr.String())
			}
			logged, err := os.ReadFile(filepath.Join(db, "log"))
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Fields(strings.TrimSpace(string(logged)))
			if want := strings.Fields(strings.Join(tc.want, "\n")); strings.Join(got, " ") != strings.Join(want, " ") {
				t.Fatalf("ran:\n%s\nwant:\n%s", logged, strings.Join(tc.want, "\n"))
			}
		})
	}
}
