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
	"errors"
	"fmt"
	"strings"

	"github.com/aerol-ai/microvm/internal/hostuser"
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

// JailerUserFix is how an operator gives the jailer a user of its own.
const JailerUserFix = "make a system user for it and point sandboxd at that user, then restart sandboxd: " +
	"`useradd --system --no-create-home --shell /usr/sbin/nologin --user-group sandboxd-jailer`, " +
	"then set SB_JAILER_UID and SB_JAILER_GID to `id -u sandboxd-jailer` and `id -g sandboxd-jailer` " +
	"in /etc/sandboxd/sandboxd.env (in /etc/sandboxd/cluster.env where that file sets them). " +
	"install.sh --with-firecracker and Ansible's configure-ops.yml do this for you"

// CheckJailerUser refuses a jailer user that is not one of its own: root or
// root's group, sandboxd's own user, a user with a login shell, a user or
// group that is (or is in) an admin group, or a login user's group. A uid with no entry in the
// user file is a user of its own (the Kubernetes chart's 990 is one). The
// error names the settings and how to fix them. sandboxd runs it in split,
// where it makes no user; in single it runs EnsureJailerUser.
func CheckJailerUser(c JailerUserCheck) error {
	db, err := c.read()
	if err != nil {
		return err
	}
	if why := jailerUserProblems(c, db); len(why) > 0 {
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
	db, err := c.read()
	if err != nil {
		return JailerUser{}, err
	}
	why := jailerUserProblems(c, db)
	if len(why) == 0 {
		return JailerUser{UID: c.UID, GID: c.GID}, nil
	}
	if c.AgentUID != 0 || c.UID == 0 || c.GID == 0 {
		return JailerUser{}, jailerUserRefusal(c, why)
	}
	u, ok := db.FindUser(JailerUserName)
	made := false
	if !ok {
		addErr := add(db.HasGroup(JailerUserName))
		// Read again whatever add said: another process (Ansible, an
		// installer) may have made the user in between.
		if db, err = c.read(); err != nil {
			return JailerUser{}, err
		}
		if u, ok = db.FindUser(JailerUserName); !ok {
			if addErr == nil {
				addErr = errors.New("it is not in " + c.UsersFile + " after useradd")
			}
			return JailerUser{}, fmt.Errorf("%w (sandboxd could not make the %s user: %v)", jailerUserRefusal(c, why), JailerUserName, addErr)
		}
		made = addErr == nil
	}
	own := JailerUserCheck{UID: u.UID, GID: u.GID, AgentUID: c.AgentUID}
	if bad := jailerUserProblems(own, db); len(bad) > 0 {
		return JailerUser{}, fmt.Errorf("%w (the %s user is not one of its own either: %s)", jailerUserRefusal(c, why), JailerUserName, strings.Join(bad, "; "))
	}
	return JailerUser{UID: u.UID, GID: u.GID, Replaced: why, Made: made}, nil
}

// read reads the user and group files.
func (c JailerUserCheck) read() (hostuser.DB, error) {
	db, err := hostuser.Read(hostuser.Files{Users: c.UsersFile, Groups: c.GroupsFile})
	if err != nil {
		return hostuser.DB{}, fmt.Errorf("firecracker: check the jailer's user (SB_JAILER_UID=%d): %w", c.UID, err)
	}
	return db, nil
}

// jailerUserProblems lists why c's ids are not a user of their own; none
// when they are. The rules are hostuser's, shared with the V8 jail, plus
// one of the jailer's own: not sandboxd's user.
func jailerUserProblems(c JailerUserCheck, db hostuser.DB) []string {
	why := db.Problems(c.UID, c.GID)
	if c.UID != 0 && c.UID == c.AgentUID {
		why = append([]string{fmt.Sprintf("uid %d is sandboxd's own user", c.UID)}, why...)
	}
	return why
}

func jailerUserRefusal(c JailerUserCheck, why []string) error {
	return fmt.Errorf("firecracker: SB_JAILER_UID=%d SB_JAILER_GID=%d: %s. The jailer runs every VM as this user, "+
		"so it must be a system user of its own: not root or sandboxd's user, no login shell, "+
		"not in a group that gives root rights (%s), and no group of a user who can log in. To fix it, %s",
		c.UID, c.GID, strings.Join(why, "; "), hostuser.AdminGroupList, JailerUserFix)
}
