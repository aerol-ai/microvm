// Package hostuser decides whether the uid and gid a sandbox process will
// run as are a system user of their own: not root, no login shell, in no
// group that gives root rights, and no group of a user who can log in. The
// V8 jail (internal/config, internal/rootd) and the Firecracker jailer
// (internal/runtime/firecracker) use these same rules.
//
// All sandboxes of one runtime on a node share that user. Linux lets any
// process of the same uid and gid read a dumpable process's
// /proc/<pid>/fd and memory, and a process that escapes its jail runs as
// that user. So the user must be no one else's: uid 1000 is "ubuntu" on
// Ubuntu cloud images and "ec2-user" on Amazon Linux, usually with sudo,
// and a user in the docker group reaches the Docker socket, which is root.
//
// Only the user and group files are read, not NSS: a user or group that
// only LDAP or SSSD knows is not seen. sandboxd runs with no rights in
// privilege mode split and must not exec getent at config load.
package hostuser

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// The host's user and group files.
const (
	PasswdPath = "/etc/passwd"
	GroupPath  = "/etc/group"
)

// AdminGroups are the groups whose members can become root, or do as much
// through a daemon or a device: sudo on Debian and Ubuntu, wheel on Amazon
// Linux and Fedora, admin on older Ubuntu; docker, lxd, libvirt and
// incus-admin start a container or VM with the host's disks in it; disk
// writes the host's block devices, so it can change any file.
var AdminGroups = map[string]bool{
	"root": true, "sudo": true, "wheel": true, "admin": true,
	"docker": true, "lxd": true, "libvirt": true, "incus-admin": true, "disk": true,
}

// AdminGroupList names AdminGroups for an error message.
const AdminGroupList = "root, sudo, wheel, admin, docker, lxd, libvirt, incus-admin, disk"

// noLoginShells are the shells that refuse a login (by base name). sync,
// halt and shutdown are the "shells" of the system accounts that Debian
// (sync:x:4:65534:…:/bin/sync) and Red Hat (halt, shutdown) ship: a login
// as them runs the command and ends, so they are no login users, and
// their groups (65534, nogroup, for sync) are no login user's group.
var noLoginShells = map[string]bool{"nologin": true, "false": true, "true": true, "sync": true, "halt": true, "shutdown": true}

// Files names the user and group files to read.
type Files struct {
	Users, Groups string
}

// HostFiles are the host's own files.
func HostFiles() Files { return Files{Users: PasswdPath, Groups: GroupPath} }

// User is one line of the user file.
type User struct {
	Name     string
	UID, GID int
	Shell    string
}

// Group is one line of the group file.
type Group struct {
	Name    string
	GID     int
	Members map[string]bool
}

// DB is what the two files hold.
type DB struct {
	Users  []User
	Groups []Group
}

// Read reads f. A missing file has no entries (a container image may have
// none); a file that cannot be read is an error, never "no such user".
func Read(f Files) (DB, error) {
	users, err := readUsers(f.Users)
	if err != nil {
		return DB{}, err
	}
	groups, err := readGroups(f.Groups)
	if err != nil {
		return DB{}, err
	}
	return DB{Users: users, Groups: groups}, nil
}

// Problems lists why uid and gid are not a system user of their own:
// root's ids, a gid that is an admin group or a login user's group, and
// for each user with that uid, each admin group it is in (by its primary
// gid or as a member) and a login shell. An empty shell is one: login(1)
// then runs /bin/sh. None when they are a user of their own. A uid with no
// entry is one (the Kubernetes chart's ids are).
func (db DB) Problems(uid, gid int) []string {
	var why []string
	if uid == 0 {
		why = append(why, "uid 0 is root")
	}
	if gid == 0 {
		why = append(why, "gid 0 is root's group")
	}
	adminGID := false
	for _, g := range db.Groups {
		if AdminGroups[g.Name] && g.GID == gid && gid != 0 {
			why = append(why, fmt.Sprintf("gid %d is the %s group", gid, g.Name))
			adminGID = true
		}
	}
	if gid != 0 && !adminGID {
		why = append(why, db.loginUsersOfGID(uid, gid)...)
	}
	for _, u := range db.Users {
		if u.UID != uid || uid == 0 {
			continue
		}
		for _, g := range db.Groups {
			if AdminGroups[g.Name] && (g.GID == u.GID || g.Members[u.Name]) {
				why = append(why, fmt.Sprintf("uid %d is the user %s, in the %s group", uid, u.Name, g.Name))
			}
		}
		if loginShell(u.Shell) {
			why = append(why, fmt.Sprintf("uid %d is the user %s, with the login shell %s", uid, u.Name, shellName(u.Shell)))
		}
	}
	return why
}

// loginUsersOfGID lists each user with a login shell, other than uid's own
// (Problems names those), whose group gid is, by its primary gid or as a
// member. A process with that gid reads and writes the files the user
// keeps open to its group, and the user those it makes.
func (db DB) loginUsersOfGID(uid, gid int) []string {
	var why []string
	for _, u := range db.Users {
		if u.UID == uid || !loginShell(u.Shell) {
			continue
		}
		if u.GID == gid {
			why = append(why, fmt.Sprintf("gid %d is the group of the user %s, with the login shell %s", gid, u.Name, shellName(u.Shell)))
			continue
		}
		for _, g := range db.Groups {
			if g.GID == gid && g.Members[u.Name] {
				why = append(why, fmt.Sprintf("gid %d is the %s group, which the user %s is in, with the login shell %s", gid, g.Name, u.Name, shellName(u.Shell)))
				break
			}
		}
	}
	return why
}

// loginShell reports a shell that lets its user log in: anything but
// nologin, false and true, the empty shell included.
func loginShell(shell string) bool { return !noLoginShells[filepath.Base(shell)] }

// shellName is shell for a message: login(1) runs /bin/sh for no shell.
func shellName(shell string) string {
	if shell == "" {
		return "/bin/sh (no shell set)"
	}
	return shell
}

// V8JailName is the user and the group install.sh --with-isolate makes for
// the V8 jail (scripts/install.sh, ISOLATE_JAIL_USER).
const V8JailName = "sandboxd-isolate"

// OtherNames lists who else on this host has uid or gid, by a name that is
// not own: each user at uid, each group at gid, each user whose primary
// group is gid, and each user the group at gid lists (#2363). Such an id is
// something else's, such as the egress gateway's aerolvm-egress or the
// mount tools' user, even when Problems finds nothing wrong with it. A
// process that escapes as that uid could signal and trace that user's
// processes; one in that gid could read the group's files, and the group's
// users could open what is shared with gid. byUID says a user at uid is
// among them. No entry, or own's, is none.
func (db DB) OtherNames(uid, gid int, own string) (why []string, byUID bool) {
	named := map[string]bool{own: true}
	for _, u := range db.Users {
		if u.UID == uid && !named[u.Name] {
			why = append(why, fmt.Sprintf("uid %d is the user %s", uid, u.Name))
			named[u.Name], byUID = true, true
		}
	}
	for _, g := range db.Groups {
		if g.GID == gid && g.Name != own {
			why = append(why, fmt.Sprintf("gid %d is the %s group", gid, g.Name))
		}
	}
	for _, u := range db.Users {
		if u.GID == gid && !named[u.Name] {
			why = append(why, fmt.Sprintf("gid %d is the primary group of the user %s", gid, u.Name))
			named[u.Name] = true
		}
	}
	for _, g := range db.Groups {
		if g.GID != gid {
			continue
		}
		for _, m := range slices.Sorted(maps.Keys(g.Members)) {
			if !named[m] {
				why = append(why, fmt.Sprintf("the %s group (gid %d) lists the user %s", g.Name, gid, m))
				named[m] = true
			}
		}
	}
	return why, byUID
}

// OtherNamesHarm says what an escape could reach through the ids
// OtherNames found: signal and trace only through a uid (byUID).
func OtherNamesHarm(byUID bool) string {
	if byUID {
		return "An escaped workerd would run as that user or group, and could signal and trace its processes and read its files."
	}
	return "An escaped workerd would run in that group and could read its group's files, and that group's users could open every V8 group's run folder."
}

// Membership is how a user is in a group.
type Membership struct {
	// Words name the group and how, for a message: "the aerolvm group,
	// which the user sandboxd is in".
	Words string
	// User is the user's name, Group the group's ("" when the gid has no
	// group entry).
	User, Group string
	// Listed says the group lists the user by name; otherwise it is the
	// user's primary group.
	Listed bool
}

// GroupsOf maps each gid that a user at uid is in, by its primary gid or as
// a member, to how (Membership). A process with one of these gids reads
// what that user keeps readable to the group. A primary group is named
// before a listing of the same gid. uid is a uid_t, as the root helper
// reads sandboxd's: compared as int64, a uid past MaxInt32 never wraps
// onto another user on a 32-bit build.
func (db DB) GroupsOf(uid uint32) map[int]Membership {
	in := map[int]Membership{}
	for _, u := range db.Users {
		if int64(u.UID) != int64(uid) {
			continue
		}
		if _, ok := in[u.GID]; !ok {
			m := Membership{Words: fmt.Sprintf("gid %d, the primary group of the user %s", u.GID, u.Name), User: u.Name}
			for _, g := range db.Groups {
				if g.GID == u.GID {
					m.Words, m.Group = fmt.Sprintf("the %s group, the primary group of the user %s", g.Name, u.Name), g.Name
					break
				}
			}
			in[u.GID] = m
		}
		for _, g := range db.Groups {
			if _, ok := in[g.GID]; !ok && g.Members[u.Name] {
				in[g.GID] = Membership{Words: fmt.Sprintf("the %s group, which the user %s is in", g.Name, u.Name), User: u.Name, Group: g.Name, Listed: true}
			}
		}
	}
	return in
}

// FindUser is the user named name.
func (db DB) FindUser(name string) (User, bool) {
	for _, u := range db.Users {
		if u.Name == name {
			return u, true
		}
	}
	return User{}, false
}

// HasGroup reports a group named name.
func (db DB) HasGroup(name string) bool {
	for _, g := range db.Groups {
		if g.Name == name {
			return true
		}
	}
	return false
}

// readUsers reads the user file's name:x:uid:gid:gecos:home:shell lines as
// glibc's files backend does (nss/fgetpwent_r.c): the fields after the gid
// may be missing, and then the shell is "", which login runs as /bin/sh;
// an id may have spaces before it (strtoul skips them). The shell is the
// rest of the line, colons and all (pw_shell = line), so a line with more
// than 7 fields is still a user, with a shell such as "/bin/bash:x"; it is
// read that way, never skipped, or a user glibc sees would pass the check.
// A line whose ids are not numbers is skipped.
func readUsers(path string) ([]User, error) {
	var out []User
	err := eachLine(path, func(f []string) {
		if len(f) < 4 {
			return
		}
		uid, ok1 := parseID(f[2])
		gid, ok2 := parseID(f[3])
		if !ok1 || !ok2 {
			return
		}
		shell := ""
		if len(f) >= 7 {
			shell = strings.Join(f[6:], ":")
		}
		out = append(out, User{Name: f[0], UID: uid, GID: gid, Shell: shell})
	})
	return out, err
}

// readGroups reads name:x:gid:member,member lines with the same rules: the
// member list may be missing, and the gid may have spaces before it.
func readGroups(path string) ([]Group, error) {
	var out []Group
	err := eachLine(path, func(f []string) {
		if len(f) < 3 {
			return
		}
		gid, ok := parseID(f[2])
		if !ok {
			return
		}
		g := Group{Name: f[0], GID: gid, Members: map[string]bool{}}
		if len(f) > 3 {
			for _, m := range strings.Split(f[3], ",") {
				if m = strings.TrimSpace(m); m != "" {
					g.Members[m] = true
				}
			}
		}
		out = append(out, g)
	})
	return out, err
}

// parseID reads an id field as strtoul does: white space before it is
// skipped, a + sign is taken.
func parseID(field string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimLeft(field, " \t\n\v\f\r"))
	return n, err == nil && n >= 0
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
