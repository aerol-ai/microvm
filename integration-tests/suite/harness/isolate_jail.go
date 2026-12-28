package harness

import (
	"fmt"
	"strings"
)

// IsolateJailEnvScript prints UC-109's SB_ISOLATE_* lines from the node's
// sandboxd.env, then one line that says whether the read worked.
//
// install.sh makes sandboxd.env root's, mode 0600, because it holds the
// node's tokens. So the read needs sudo, like every other read of the file
// in the suite. Without sudo, grep says "Permission denied" and prints no
// line, and UC-109 then said the node had no jail uid, though every workerd
// ran as the jail uid.
//
// grep exits 1 both when it finds no line and when sudo itself fails, so the
// exit code alone cannot tell a node with no SB_ISOLATE_* line from a read
// that never happened. The script asks sudo whether the file is there, and
// only then says ENV-READ-OK. It runs under set -e (UC-109's script sets it),
// so no plain command in it may fail.
const IsolateJailEnvScript = `rc=0
sudo grep -E '^SB_ISOLATE_(JAIL_UID|JAIL_CHROOT_BASE|JAIL_CGROUP_ROOT|SECCOMP_MODE|USE_JAIL|JITLESS)=' /etc/sandboxd/sandboxd.env || rc=$?
if [ "$rc" -le 1 ] && sudo test -f /etc/sandboxd/sandboxd.env; then echo ENV-READ-OK; else echo "ENV-READ-FAILED rc=$rc"; fi`

// ParseIsolateJailEnv reads IsolateJailEnvScript's lines out of the whole
// SSH output. As in sandboxd, the last line for a key wins. It returns an
// error when the script did not say the read worked: an empty map then
// means "not read", not "not set", and UC-109 must not judge the node on it.
func ParseIsolateJailEnv(out string) (map[string]string, error) {
	env := map[string]string{}
	read := false
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == "ENV-READ-OK" {
			read = true
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok && strings.HasPrefix(k, "SB_ISOLATE_") {
			env[k] = strings.TrimSpace(v)
		}
	}
	if !read {
		return nil, fmt.Errorf("could not read /etc/sandboxd/sandboxd.env on the node (it is root's, mode 0600, so the read needs sudo)")
	}
	return env, nil
}
