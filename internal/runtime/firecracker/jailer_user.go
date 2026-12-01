package firecracker

// jailer_user.go picks, once at sandboxd's start, the user the jailer runs
// every VM as (SB_JAILER_UID / SB_JAILER_GID). All VMs on a node share that
// one user, and it owns each VM's own files, so it should be a system user
// of its own that nothing else uses or logs in as: sandboxd-jailer, which
// install.sh --with-firecracker and Ansible's configure-ops.yml make.
//
// Older installs and the config default use uid 1000, which on many cloud
// images is the login user (the Terraform bootstrap still writes it in
// single, so that a module upgrade leaves every node's start script as it
// was). In privilege mode single sandboxd runs as root, so it does what
// install.sh does instead of stopping: it makes sandboxd-jailer if the host
// has none and runs new VMs as that user (EnsureJailerUser). Nothing else
// changes. VMs already running keep their user (adoption does not look at
// it), and each file a later start stages into a VM's jail is given to the
// new user then (chrootFilePath, chrootSharedFile).

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// JailerUserName is the system user the jailer runs every VM as: install.sh
// --with-firecracker and Ansible's configure-ops.yml make it, and so does
// sandboxd in single when the configured user is not one of its own.
const JailerUserName = "sandboxd-jailer"

// JailerUserCheck is what CheckJailerUser and EnsureJailerUser look at.
type JailerUserCheck struct {
	// UID and GID are SB_JAILER_UID and SB_JAILER_GID.
	UID, GID int
	// AgentUID is sandboxd's own uid: root in privilege mode single,
	// sandboxd's user in split.
	AgentUID int
	// UsersFile and GroupsFile are the host's user and group files,
	// /etc/passwd and /etc/group.
	UsersFile, GroupsFile string
}

// adminGroups are the groups whose members can become root, or do as much
// through a daemon (docker, lxd): sudo on Debian and Ubuntu, wheel on
// Amazon Linux and Fedora, admin on older Ubuntu.
var adminGroups = map[string]bool{"root": true, "sudo": true, "wheel": true, "admin": true, "docker": true, "lxd": true}

// noLoginShells are the shells that refuse a login (by base name).
var noLoginShells = map[string]bool{"nologin": true, "false": true, "true": true}

// JailerUserFix is how an operator gives the jailer a user of its own.
const JailerUserFix = "make a system user for it and point sandboxd at that user, then restart sandboxd: " +
	"`useradd --system --no-create-home --shell /usr/sbin/nologin --user-group sandboxd-jailer`, " +
	"then set SB_JAILER_UID and SB_JAILER_GID to `id -u sandboxd-jailer` and `id -g sandboxd-jailer` " +
	"in /etc/sandboxd/sandboxd.env (in /etc/sandboxd/cluster.env where that file sets them). " +
	"install.sh --with-firecracker and Ansible's configure-ops.yml do this for you"

// CheckJailerUser refuses a jailer user that is not one of its own: root or
// root's group, sandboxd's own user, a user with a login shell, or a user
// or group that is (or is in) an admin group. A uid with no entry in the
// user file is a user of its own (the Kubernetes chart's 990 is one). The
// error names the settings and how to fix them. sandboxd runs it in split,
// where it makes no user; in single it runs EnsureJailerUser.
func CheckJailerUser(c JailerUserCheck) error {
	users, groups, err := c.read()
	if err != nil {
		return err
	}
	if why := jailerUserProblems(c, users, groups); len(why) > 0 {
		return jailerUserRefusal(c, why)
	}
	return nil
}

// JailerUser is the user EnsureJailerUser picked.
type JailerUser struct {
	UID, GID int
	// Replaced is why the configured user was not used: empty when it was.
	Replaced []string
	// Made reports that this call made the system user.
	Made bool
}

// EnsureJailerUser picks the user the jailer runs every VM as: the
// configured one when CheckJailerUser passes it. In single (AgentUID 0,
// sandboxd is root) a configured user that is not one of its own, such as
// a cloud image's login user at the old default uid 1000, is replaced by
// sandboxd-jailer; add makes that user, as install.sh does, when the host
// has none (groupExists: its group is there already). Root's ids stay
// refused, and so does any such user when sandboxd is not root: it cannot
// make a user then.
func EnsureJailerUser(c JailerUserCheck, add func(groupExists bool) error) (JailerUser, error) {
	users, groups, err := c.read()
	if err != nil {
		return JailerUser{}, err
	}
	why := jailerUserProblems(c, users, groups)
	if len(why) == 0 {
		return JailerUser{UID: c.UID, GID: c.GID}, nil
	}
	if c.AgentUID != 0 || c.UID == 0 || c.GID == 0 {
		return JailerUser{}, jailerUserRefusal(c, why)
	}
	u, ok := findUser(users, JailerUserName)
	made := false
	if !ok {
		addErr := add(hasGroup(groups, JailerUserName))
		// Read again whatever add said: another process (Ansible, an
		// installer) may have made the user in between.
		if users, groups, err = c.read(); err != nil {
			return JailerUser{}, err
		}
		if u, ok = findUser(users, JailerUserName); !ok {
			if addErr == nil {
				addErr = errors.New("it is not in " + c.UsersFile + " after useradd")
			}
			return JailerUser{}, fmt.Errorf("%w (sandboxd could not make the %s user: %v)", jailerUserRefusal(c, why), JailerUserName, addErr)
		}
		made = addErr == nil
	}
	own := JailerUserCheck{UID: u.uid, GID: u.gid, AgentUID: c.AgentUID}
	if bad := jailerUserProblems(own, users, groups); len(bad) > 0 {
		return JailerUser{}, fmt.Errorf("%w (the %s user is not one of its own either: %s)", jailerUserRefusal(c, why), JailerUserName, strings.Join(bad, "; "))
	}
	return JailerUser{UID: u.uid, GID: u.gid, Replaced: why, Made: made}, nil
}

// read reads the user and group files.
func (c JailerUserCheck) read() ([]userEntry, []groupEntry, error) {
	users, err := readUsers(c.UsersFile)
	if err != nil {
		return nil, nil, fmt.Errorf("firecracker: check the jailer's user (SB_JAILER_UID=%d): %w", c.UID, err)
	}
	groups, err := readGroups(c.GroupsFile)
	if err != nil {
		return nil, nil, fmt.Errorf("firecracker: check the jailer's user (SB_JAILER_UID=%d): %w", c.UID, err)
	}
	return users, groups, nil
}

// jailerUserProblems lists why c's ids are not a user of their own; none
// when they are.
func jailerUserProblems(c JailerUserCheck, users []userEntry, groups []groupEntry) []string {
	var why []string
	if c.UID == 0 {
		why = append(why, "uid 0 is root")
	} else if c.UID == c.AgentUID {
		why = append(why, fmt.Sprintf("uid %d is sandboxd's own user", c.UID))
	}
	if c.GID == 0 {
		why = append(why, "gid 0 is root's group")
	}
	for _, g := range groups {
		if adminGroups[g.name] && g.gid == c.GID && c.GID != 0 {
			why = append(why, fmt.Sprintf("gid %d is the %s group", c.GID, g.name))
		}
	}
	for _, u := range users {
		if u.uid != c.UID || c.UID == 0 {
			continue
		}
		for _, g := range groups {
			if adminGroups[g.name] && (g.gid == u.gid || g.members[u.name]) {
				why = append(why, fmt.Sprintf("uid %d is the user %s, in the %s group", c.UID, u.name, g.name))
			}
		}
		if !noLoginShells[filepath.Base(u.shell)] {
			shell := u.shell
			if shell == "" {
				shell = "/bin/sh (no shell set)"
			}
			why = append(why, fmt.Sprintf("uid %d is the user %s, with the login shell %s", c.UID, u.name, shell))
		}
	}
	return why
}

func jailerUserRefusal(c JailerUserCheck, why []string) error {
	return fmt.Errorf("firecracker: SB_JAILER_UID=%d SB_JAILER_GID=%d: %s. The jailer runs every VM as this user, "+
		"so it must be a system user of its own: not root or sandboxd's user, no login shell, "+
		"and not in a group that gives root rights (root, sudo, wheel, admin, docker, lxd). To fix it, %s",
		c.UID, c.GID, strings.Join(why, "; "), JailerUserFix)
}

func findUser(users []userEntry, name string) (userEntry, bool) {
	for _, u := range users {
		if u.name == name {
			return u, true
		}
	}
	return userEntry{}, false
}

func hasGroup(groups []groupEntry, name string) bool {
	for _, g := range groups {
		if g.name == name {
			return true
		}
	}
	return false
}

type userEntry struct {
	name     string
	uid, gid int
	shell    string
}

type groupEntry struct {
	name    string
	gid     int
	members map[string]bool
}

// readUsers reads the user file's name:x:uid:gid:gecos:home:shell lines. A
// missing file is no users (a container image may have none), a line it
// cannot read is skipped, as getpwent does.
func readUsers(path string) ([]userEntry, error) {
	var out []userEntry
	err := eachLine(path, func(f []string) {
		if len(f) < 7 {
			return
		}
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil {
			return
		}
		out = append(out, userEntry{name: f[0], uid: uid, gid: gid, shell: f[6]})
	})
	return out, err
}

// readGroups reads name:x:gid:member,member lines, like readUsers.
func readGroups(path string) ([]groupEntry, error) {
	var out []groupEntry
	err := eachLine(path, func(f []string) {
		if len(f) < 4 {
			return
		}
		gid, err := strconv.Atoi(f[2])
		if err != nil {
			return
		}
		g := groupEntry{name: f[0], gid: gid, members: map[string]bool{}}
		for _, m := range strings.Split(f[3], ",") {
			if m = strings.TrimSpace(m); m != "" {
				g.members[m] = true
			}
		}
		out = append(out, g)
	})
	return out, err
}

// eachLine calls fn with the colon-separated fields of each line of path
// that is not empty or a comment.
func eachLine(path string, fn func([]string)) error {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fn(strings.Split(line, ":"))
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	return nil
}
