package main

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
)

// The image's User (its config's "User"), found as Docker finds it
// (runc's user.GetExecUser): "name", "uid", "name:group", "uid:gid" or a
// mix. A name must be in the image's /etc/passwd or /etc/group; a number
// needs no entry. With no group named, the program gets the user's own
// group and, as extra groups, every group that lists the user by name.
// The user's home (from /etc/passwd) is the program's HOME when the
// image's Env sets none, as runc sets it. The files are the sandbox's
// own, read through its root (os.Root), so a link there cannot send the
// read off its disk.
//
// The init only finds the ids. The agent stays root and starts the
// program as that user (mainUserEnv), as Docker starts a container's
// program; the agent needs root for /dev/nsm and its other work.

const (
	passwdPath = "/etc/passwd"
	groupPath  = "/etc/group"
	// maxIDFile bounds what the init reads of /etc/passwd or /etc/group.
	maxIDFile = 4 << 20
	// maxID is runc's highest user or group id.
	maxID = 1<<31 - 1
	// maxUserGroups bounds the extra groups (the kernel takes 65536; a
	// real user is in a few).
	maxUserGroups = 1024
)

// execUser is who the program runs as.
type execUser struct {
	uid, gid uint32
	groups   []uint32
	home     string
	// named: the image names a User, so the agent switches to it. With
	// none the program runs as root, as the agent does.
	named bool
}

// env is mainUserEnv's value: "uid:gid", then ":g1,g2,..." when the user
// has extra groups. Numbers only: the agent looks nothing up.
func (u execUser) env() string {
	s := strconv.FormatUint(uint64(u.uid), 10) + ":" + strconv.FormatUint(uint64(u.gid), 10)
	if len(u.groups) == 0 {
		return s
	}
	ids := make([]string, len(u.groups))
	for i, g := range u.groups {
		ids[i] = strconv.FormatUint(uint64(g), 10)
	}
	return s + ":" + strings.Join(ids, ",")
}

// lookupUser finds spec (an image's User; "" is root) in the image's
// files under root. With no User the program runs as root, as on Docker,
// whatever the files hold: /etc/passwd only gives root's HOME when it can
// be read, and a file that cannot be read (too big, a link out of the
// root) matters only when the image names a User.
func lookupUser(root *os.Root, spec string) (execUser, error) {
	if spec == "" {
		u := execUser{home: "/"}
		users, _ := readIDFile(root, passwdPath)
		for _, f := range users {
			if len(f) < 6 {
				continue
			}
			if uid, err := parseID(f[2]); err == nil && uid == 0 {
				u.home = cmp.Or(f[5], "/")
				break
			}
		}
		return u, nil
	}
	u := execUser{home: "/", named: true}
	userArg, groupArg, _ := strings.Cut(spec, ":")
	uidArg, uidErr := parseID(userArg)
	gidArg, gidErr := parseID(groupArg)

	users, err := readIDFile(root, passwdPath)
	if err != nil {
		return execUser{}, err
	}
	matched, found := "", false
	for _, f := range users {
		if len(f) < 4 {
			continue
		}
		uid, err1 := parseID(f[2])
		gid, err2 := parseID(f[3])
		if err1 != nil || err2 != nil {
			continue
		}
		switch {
		case userArg == "":
			found = uid == 0
		case uidErr == nil:
			found = uid == uidArg
		default:
			found = f[0] == userArg
		}
		if found {
			matched, u.uid, u.gid = f[0], uid, gid
			if len(f) > 5 && f[5] != "" {
				u.home = f[5]
			}
			break
		}
	}
	if !found && userArg != "" {
		if uidErr != nil {
			return execUser{}, fmt.Errorf("no user %q in the image's %s", userArg, passwdPath)
		}
		u.uid = uidArg
	}

	if groupArg == "" && matched == "" {
		return u, nil
	}
	groups, err := readIDFile(root, groupPath)
	if err != nil {
		return execUser{}, err
	}
	for _, f := range groups {
		if len(f) < 3 {
			continue
		}
		gid, err := parseID(f[2])
		if err != nil {
			continue
		}
		if groupArg != "" {
			if (gidErr == nil && gid == gidArg) || (gidErr != nil && f[0] == groupArg) {
				u.gid = gid
				return u, nil
			}
			continue
		}
		if len(f) > 3 && slices.Contains(strings.Split(f[3], ","), matched) && !slices.Contains(u.groups, gid) {
			if len(u.groups) == maxUserGroups {
				return execUser{}, fmt.Errorf("user %q is in more than %d groups", matched, maxUserGroups)
			}
			u.groups = append(u.groups, gid)
		}
	}
	if groupArg != "" {
		if gidErr != nil {
			return execUser{}, fmt.Errorf("no group %q in the image's %s", groupArg, groupPath)
		}
		u.gid = gidArg
	}
	return u, nil
}

// parseID reads a user or group id: a decimal number up to maxID.
func parseID(s string) (uint32, error) {
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n > maxID {
		return 0, errors.New("not an id")
	}
	return uint32(n), nil
}

// readIDFile reads /etc/passwd or /etc/group under root as lines of
// colon-separated fields. A file that is not there has no entries.
func readIDFile(root *os.Root, name string) ([][]string, error) {
	f, err := root.Open(name[1:])
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("the image's %s: %w", name, err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxIDFile+1))
	if err == nil && len(raw) > maxIDFile {
		err = fmt.Errorf("over %d bytes", maxIDFile)
	}
	if err != nil {
		return nil, fmt.Errorf("the image's %s: %w", name, err)
	}
	var lines [][]string
	for line := range strings.SplitSeq(string(raw), "\n") {
		line = strings.TrimSpace(line)
		// A NUL byte makes the entry invalid: a home that holds one would
		// put it in the agent's HOME, and no exec takes such a variable.
		if line == "" || line[0] == '#' || strings.IndexByte(line, 0) >= 0 {
			continue
		}
		lines = append(lines, strings.Split(line, ":"))
	}
	return lines, nil
}
