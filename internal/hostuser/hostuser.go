// Package hostuser answers one question about a uid a sandbox process will
// run as: does a person log in as it?
//
// A jailed workerd runs as its jail user. Linux lets any process of the
// same uid and gid read a dumpable process's /proc/<pid>/fd and memory,
// and a process that escapes the jail runs as that user. When the jail
// user is also a login user (uid 1000 is "ubuntu" on Ubuntu cloud images
// and "ec2-user" on Amazon Linux, usually with sudo), whoever logs in as
// it gets both. So config refuses such a uid for a jail.
//
// Only the passwd file is read, not NSS: a user that only LDAP or SSSD
// knows is not seen. sandboxd runs with no rights in privilege mode split
// and must not exec getent at config load.
package hostuser

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"strconv"
	"strings"
)

// PasswdPath is the passwd file config reads.
const PasswdPath = "/etc/passwd"

// Login is a passwd entry whose shell lets a person log in.
type Login struct {
	Name, Shell string
}

// LoginAs reports the first entry of the passwd file that has uid and a
// shell a person can log in with. An empty shell counts: login(1) then
// runs /bin/sh. Only nologin and false, by base name, do not. A missing
// passwd file (a minimal container image) has no entries.
func LoginAs(passwd string, uid int) (Login, bool, error) {
	f, err := os.Open(passwd)
	if errors.Is(err, fs.ErrNotExist) {
		return Login{}, false, nil
	}
	if err != nil {
		return Login{}, false, fmt.Errorf("read %s: %w", passwd, err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == '+' || line[0] == '-' {
			// NIS compat lines name no local user.
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) != 7 {
			continue
		}
		if n, err := strconv.Atoi(fields[2]); err != nil || n != uid {
			continue
		}
		if shell := strings.TrimSpace(fields[6]); canLogIn(shell) {
			return Login{Name: fields[0], Shell: shell}, true, nil
		}
	}
	if err := sc.Err(); err != nil {
		return Login{}, false, fmt.Errorf("read %s: %w", passwd, err)
	}
	return Login{}, false, nil
}

func canLogIn(shell string) bool {
	switch path.Base(shell) {
	case "nologin", "false":
		return false
	}
	return true
}
