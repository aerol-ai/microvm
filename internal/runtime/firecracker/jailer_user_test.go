package firecracker

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/aerol-ai/microvm/pkg/firecracker"
)

// A host's user and group files, as a common cloud image ships them plus
// the users the installers make.
const (
	testUsers = `root:x:0:0:root:/root:/bin/bash
# a comment line
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
broken line with no fields
alsobroken:x:notanumber:1::/:/bin/sh
ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash
ec2-user:x:1001:1001:EC2 Default User:/home/ec2-user:/bin/bash
sandboxd:x:997:997::/var/lib/sandboxd:/usr/sbin/nologin
sandboxd-jailer:x:996:996::/home/sandboxd-jailer:/usr/sbin/nologin
plainlogin:x:2000:2000::/home/plainlogin:/bin/bash
emptyshell:x:2001:2001::/home/emptyshell:
falseshell:x:2002:2002::/:/bin/false
dockeruser:x:2003:2003::/:/usr/sbin/nologin
wheelprimary:x:2004:10::/:/sbin/nologin
quiet1000:x:3000:3000::/:/usr/sbin/nologin
eightfields:x:2005:2005::/h:/bin/bash:x
`
	testGroups = `root:x:0:
wheel:x:10:ec2-user
sudo:x:27:ubuntu,eightfields
adm:x:4:syslog,ubuntu
lxd:x:110:ubuntu
docker:x:999:dockeruser
admin:x:115:
disk:x:6:
ubuntu:x:1000:
ec2-user:x:1001:
sandboxd:x:997:
sandboxd-jailer:x:996:
plainlogin:x:2000:
dockeruser:x:2003:
bad:x:nope:
short:x
`
)

func writeUserFiles(t *testing.T) (users, groups string) {
	t.Helper()
	dir := t.TempDir()
	users, groups = filepath.Join(dir, "passwd"), filepath.Join(dir, "group")
	if err := os.WriteFile(users, []byte(testUsers), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(groups, []byte(testGroups), 0o644); err != nil {
		t.Fatal(err)
	}
	return users, groups
}

func TestCheckJailerUser(t *testing.T) {
	users, groups := writeUserFiles(t)
	for _, tc := range []struct {
		name     string
		uid, gid int
		agent    int      // sandboxd's uid: 0 (root) in single mode
		want     []string // each must be in the error; nil is no error
	}{
		{name: "installers' sandboxd-jailer", uid: 996, gid: 996},
		{name: "a uid with no user, as the Kubernetes chart's", uid: 990, gid: 990},
		{name: "a quiet user of its own keeps working", uid: 3000, gid: 3000},
		{name: "a false shell is no login", uid: 2002, gid: 2002},
		{name: "split: a user other than sandboxd's", uid: 996, gid: 996, agent: 997},

		{name: "root", uid: 0, gid: 996, want: []string{"uid 0 is root"}},
		{name: "root's group", uid: 996, gid: 0, want: []string{"gid 0 is root's group"}},
		{name: "split: sandboxd's own user", uid: 997, gid: 997, agent: 997, want: []string{"uid 997 is sandboxd's own user"}},
		{name: "Ubuntu's login user", uid: 1000, gid: 1000, want: []string{
			"SB_JAILER_UID=1000 SB_JAILER_GID=1000", "the user ubuntu, in the sudo group", "the user ubuntu, in the lxd group",
			"the user ubuntu, with the login shell /bin/bash", "useradd --system", "SB_JAILER_UID and SB_JAILER_GID"}},
		{name: "Amazon Linux's login user", uid: 1001, gid: 1001, want: []string{"the user ec2-user, in the wheel group", "login shell /bin/bash"}},
		{name: "a login shell alone", uid: 2000, gid: 2000, want: []string{"the user plainlogin, with the login shell /bin/bash"}},
		{name: "an empty shell is /bin/sh", uid: 2001, gid: 2001, want: []string{"the user emptyshell, with the login shell /bin/sh (no shell set)"}},
		{name: "the docker group", uid: 2003, gid: 2003, want: []string{"the user dockeruser, in the docker group"}},
		{name: "wheel as the primary group", uid: 2004, gid: 2004, want: []string{"the user wheelprimary, in the wheel group"}},
		{name: "the sudo group as the jailer's group", uid: 990, gid: 27, want: []string{"gid 27 is the sudo group"}},
		// glibc reads a line of more than 7 fields as a user whose shell is
		// the rest of the line; the reader before the shared rules refused
		// it, and so does this one.
		{name: "8 fields in sudo", uid: 2005, gid: 2005, want: []string{"the user eightfields, in the sudo group", "the user eightfields, with the login shell /bin/bash:x"}},
		{name: "the admin group as the jailer's group", uid: 990, gid: 115, want: []string{"gid 115 is the admin group"}},
		{name: "the disk group as the jailer's group", uid: 990, gid: 6, want: []string{"gid 6 is the disk group"}},
		// A group a login user has: the VMs' files would be the user's to
		// read, and the user's group files the jailer's.
		{name: "the login user's own group as the jailer's group", uid: 990, gid: 1000, want: []string{"gid 1000 is the group of the user ubuntu, with the login shell /bin/bash"}},
		{name: "a group the login user is in as the jailer's group", uid: 990, gid: 4, want: []string{"gid 4 is the adm group, which the user ubuntu is in"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckJailerUser(JailerUserCheck{UID: tc.uid, GID: tc.gid, AgentUID: tc.agent, UsersFile: users, GroupsFile: groups})
			if tc.want == nil {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("passed, want an error naming %q", tc.want)
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q\ndoes not say %q", err, w)
				}
			}
		})
	}
}

// A host with no uid 1000 (the old default) still starts: an upgrade does
// not stop a node whose uid 1000 is nobody.
func TestCheckJailerUserOldDefaultWithNoUser(t *testing.T) {
	dir := t.TempDir()
	users, groups := filepath.Join(dir, "passwd"), filepath.Join(dir, "group")
	if err := os.WriteFile(users, []byte("root:x:0:0:root:/root:/bin/bash\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(groups, []byte("root:x:0:\nsudo:x:27:\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := CheckJailerUser(JailerUserCheck{UID: 1000, GID: 1000, UsersFile: users, GroupsFile: groups}); err != nil {
		t.Fatalf("refused uid 1000 with no user: %v", err)
	}
}

// No user or group file (a bare container image) is no users and no groups.
// A file that cannot be read stops the start with the setting named.
func TestCheckJailerUserFiles(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	if err := CheckJailerUser(JailerUserCheck{UID: 990, GID: 990, UsersFile: missing, GroupsFile: missing}); err != nil {
		t.Fatalf("missing files: %v", err)
	}
	users, groups := writeUserFiles(t)
	for name, c := range map[string]JailerUserCheck{
		"user":  {UID: 990, GID: 990, UsersFile: dir, GroupsFile: groups},
		"group": {UID: 990, GID: 990, UsersFile: users, GroupsFile: dir},
	} {
		err := CheckJailerUser(c)
		if err == nil || !strings.Contains(err.Error(), "check the jailer's user (SB_JAILER_UID=990)") {
			t.Errorf("%s file is a folder: %v", name, err)
		}
	}
	// The files are read by hostuser (its tests cover the reader); the
	// error comes through with the setting named.
	if os.Geteuid() != 0 {
		closed := filepath.Join(dir, "closed")
		if err := os.WriteFile(closed, []byte(testUsers), 0o000); err != nil {
			t.Fatal(err)
		}
		err := CheckJailerUser(JailerUserCheck{UID: 990, GID: 990, UsersFile: closed, GroupsFile: groups})
		if err == nil || !strings.Contains(err.Error(), "check the jailer's user (SB_JAILER_UID=990)") {
			t.Fatalf("a user file sandboxd cannot open: %v", err)
		}
	}
}

// userFiles writes a host's user and group files, as a Terraform node an
// older bootstrap set up has them: uid 1000 is the image's login user.
func userFiles(t *testing.T, users, groups string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	u, g := filepath.Join(dir, "passwd"), filepath.Join(dir, "group")
	if err := os.WriteFile(u, []byte(users), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(g, []byte(groups), 0o644); err != nil {
		t.Fatal(err)
	}
	return u, g
}

const (
	nodeUsers  = "root:x:0:0:root:/root:/bin/bash\nubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n"
	nodeGroups = "root:x:0:\nsudo:x:27:ubuntu\nubuntu:x:1000:\n"
	jailerLine = "sandboxd-jailer:x:998:998::/nonexistent:/usr/sbin/nologin\n"
)

// appendTo returns an add that appends lines to the user and group files,
// as useradd would, and records each call's groupExists.
func appendTo(t *testing.T, users, groups, userLine, groupLine string, calls *[]bool) func(bool) error {
	return func(groupExists bool) error {
		*calls = append(*calls, groupExists)
		for path, line := range map[string]string{users: userLine, groups: groupLine} {
			if line == "" {
				continue
			}
			f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.WriteString(line); err != nil {
				t.Fatal(err)
			}
			f.Close()
		}
		return nil
	}
}

// In single, sandboxd (root) gives the jailer a system user of its own
// instead of stopping: an upgraded node whose cluster.env still says 1000
// (the image's login user) makes sandboxd-jailer and runs new VMs as it.
func TestEnsureJailerUserSwitchesAnOldNode(t *testing.T) {
	t.Run("user missing: made, then used", func(t *testing.T) {
		users, groups := userFiles(t, nodeUsers, nodeGroups)
		var calls []bool
		got, err := EnsureJailerUser(JailerUserCheck{UID: 1000, GID: 1000, UsersFile: users, GroupsFile: groups},
			appendTo(t, users, groups, jailerLine, "sandboxd-jailer:x:998:\n", &calls))
		if err != nil {
			t.Fatal(err)
		}
		if got.UID != 998 || got.GID != 998 || !got.Made || len(calls) != 1 || calls[0] {
			t.Fatalf("got %+v after adds %v; want 998:998 made once with a group of its own", got, calls)
		}
		why := strings.Join(got.Replaced, "; ")
		for _, w := range []string{"uid 1000 is the user ubuntu, in the sudo group", "with the login shell /bin/bash"} {
			if !strings.Contains(why, w) {
				t.Errorf("why %q does not say %q", why, w)
			}
		}
		// Next start: the user is there, nothing is made, same ids.
		again, err := EnsureJailerUser(JailerUserCheck{UID: 1000, GID: 1000, UsersFile: users, GroupsFile: groups},
			func(bool) error { t.Fatal("made the user twice"); return nil })
		if err != nil || again.UID != 998 || again.GID != 998 || again.Made || len(again.Replaced) == 0 {
			t.Fatalf("second start: %+v, %v", again, err)
		}
	})
	t.Run("its group is there already", func(t *testing.T) {
		users, groups := userFiles(t, nodeUsers, nodeGroups+"sandboxd-jailer:x:997:\n")
		var calls []bool
		got, err := EnsureJailerUser(JailerUserCheck{UID: 1000, GID: 1000, UsersFile: users, GroupsFile: groups},
			appendTo(t, users, groups, "sandboxd-jailer:x:998:997::/nonexistent:/usr/sbin/nologin\n", "", &calls))
		if err != nil || got.UID != 998 || got.GID != 997 || len(calls) != 1 || !calls[0] {
			t.Fatalf("got %+v, %v after adds %v; want 998:997, made into the existing group", got, err, calls)
		}
	})
	t.Run("another process made it in between", func(t *testing.T) {
		users, groups := userFiles(t, nodeUsers, nodeGroups)
		var calls []bool
		add := appendTo(t, users, groups, jailerLine, "sandboxd-jailer:x:998:\n", &calls)
		got, err := EnsureJailerUser(JailerUserCheck{UID: 1000, GID: 1000, UsersFile: users, GroupsFile: groups},
			func(g bool) error { _ = add(g); return errors.New("useradd: user 'sandboxd-jailer' already exists") })
		if err != nil || got.UID != 998 || got.Made {
			t.Fatalf("got %+v, %v; want 998 used, not counted as made here", got, err)
		}
	})
}

// A user of its own is left as it is, root stays refused, and split (where
// sandboxd is not root and the root helper runs the VMs) refuses as before.
func TestEnsureJailerUserLeavesOrRefuses(t *testing.T) {
	users, groups := writeUserFiles(t)
	never := func(bool) error { t.Fatal("made a user"); return nil }
	for _, tc := range []struct {
		name     string
		c        JailerUserCheck
		want     string // "" is the configured ids, untouched
		wantUser int
	}{
		{name: "sandboxd-jailer as configured", c: JailerUserCheck{UID: 996, GID: 996}, wantUser: 996},
		{name: "a uid with no user", c: JailerUserCheck{UID: 990, GID: 990}, wantUser: 990},
		{name: "a quiet user of its own", c: JailerUserCheck{UID: 3000, GID: 3000}, wantUser: 3000},
		{name: "root", c: JailerUserCheck{UID: 0, GID: 996}, want: "uid 0 is root"},
		{name: "root's group", c: JailerUserCheck{UID: 1000, GID: 0}, want: "gid 0 is root's group"},
		{name: "split: the login user", c: JailerUserCheck{UID: 1000, GID: 1000, AgentUID: 997}, want: "the user ubuntu, in the sudo group"},
		{name: "split: sandboxd's own user", c: JailerUserCheck{UID: 997, GID: 997, AgentUID: 997}, want: "uid 997 is sandboxd's own user"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.c.UsersFile, tc.c.GroupsFile = users, groups
			got, err := EnsureJailerUser(tc.c, never)
			if tc.want == "" {
				if err != nil || got.UID != tc.wantUser || got.GID != tc.c.GID || len(got.Replaced) != 0 || got.Made {
					t.Fatalf("got %+v, %v; want %d:%d untouched", got, err, tc.c.UID, tc.c.GID)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "useradd --system") {
				t.Fatalf("got %+v, %v; want a refusal saying %q and the fix", got, err, tc.want)
			}
		})
	}
	// The login user is replaced by the sandboxd-jailer already on this host.
	got, err := EnsureJailerUser(JailerUserCheck{UID: 1000, GID: 1000, UsersFile: users, GroupsFile: groups}, never)
	if err != nil || got.UID != 996 || got.GID != 996 || got.Made {
		t.Fatalf("login user with sandboxd-jailer present: %+v, %v", got, err)
	}
	// So is a uid of no one's with the login user's group, in single; split
	// refuses it.
	got, err = EnsureJailerUser(JailerUserCheck{UID: 990, GID: 1000, UsersFile: users, GroupsFile: groups}, never)
	if err != nil || got.UID != 996 || got.GID != 996 || len(got.Replaced) != 1 || !strings.Contains(got.Replaced[0], "gid 1000 is the group of the user ubuntu") {
		t.Fatalf("the login user's group with sandboxd-jailer present: %+v, %v", got, err)
	}
	if _, err := EnsureJailerUser(JailerUserCheck{UID: 990, GID: 1000, AgentUID: 997, UsersFile: users, GroupsFile: groups}, never); err == nil || !strings.Contains(err.Error(), "gid 1000 is the group of the user ubuntu") {
		t.Fatalf("split, the login user's group: %v", err)
	}
}

// When sandboxd cannot get a user of its own, it stops with the reason and
// the fix, as before: useradd failed, said nothing yet made nothing, or the
// sandboxd-jailer on this host is a login user itself.
func TestEnsureJailerUserCannotSwitch(t *testing.T) {
	c := func(t *testing.T, users, groups string) JailerUserCheck {
		u, g := userFiles(t, users, groups)
		return JailerUserCheck{UID: 1000, GID: 1000, UsersFile: u, GroupsFile: g}
	}
	for _, tc := range []struct {
		name          string
		users, groups string
		add           error
		want          string
	}{
		{name: "useradd fails", users: nodeUsers, groups: nodeGroups, add: errors.New("useradd: cannot lock /etc/passwd"),
			want: "could not make the sandboxd-jailer user: useradd: cannot lock /etc/passwd"},
		{name: "useradd makes nothing", users: nodeUsers, groups: nodeGroups, want: "is not in"},
		{name: "sandboxd-jailer can log in", users: nodeUsers + "sandboxd-jailer:x:998:998::/home/j:/bin/bash\n", groups: nodeGroups,
			want: "the sandboxd-jailer user is not one of its own either: uid 998 is the user sandboxd-jailer, with the login shell /bin/bash"},
		{name: "sandboxd-jailer is in sudo", users: nodeUsers + jailerLine, groups: "sudo:x:27:sandboxd-jailer\n",
			want: "the user sandboxd-jailer, in the sudo group"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := EnsureJailerUser(c(t, tc.users, tc.groups), func(bool) error { return tc.add })
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "SB_JAILER_UID=1000") {
				t.Fatalf("got %+v, %v; want a refusal saying %q", got, err, tc.want)
			}
		})
	}
	// A user or group file sandboxd cannot read stops it, before and after
	// the useradd.
	dir := t.TempDir()
	if _, err := EnsureJailerUser(JailerUserCheck{UID: 1000, GID: 1000, UsersFile: dir, GroupsFile: dir}, nil); err == nil ||
		!strings.Contains(err.Error(), "check the jailer's user") {
		t.Fatalf("unreadable files: %v", err)
	}
	cc := c(t, nodeUsers, nodeGroups)
	_, err := EnsureJailerUser(cc, func(bool) error {
		if err := os.Remove(cc.GroupsFile); err != nil {
			t.Fatal(err)
		}
		return os.Mkdir(cc.GroupsFile, 0o700)
	})
	if err == nil || !strings.Contains(err.Error(), "check the jailer's user") {
		t.Fatalf("group file unreadable after useradd: %v", err)
	}
}

// After an upgrade moves the jailer from uid 1000 to sandboxd-jailer, the
// VMs the old sandboxd started as 1000 are taken over as they run (the
// record names no user), and a stopped sandbox's disk staged for its next
// start goes to the new user; a shared file stays root's with the new
// group.
func TestUpgradedJailerUserAdoptsAndReowns(t *testing.T) {
	host := stubVMMHost(t)
	base := t.TempDir()
	old := New(Config{RunDir: t.TempDir(), UseJailer: true, JailerChrootBase: base, JailerUID: 1000, JailerGID: 1000}, slog.New(slog.DiscardHandler))
	runDir := filepath.Join(base, "firecracker", "sb-running", "root")
	old.register("sb-running", newFakeClient(), &fakeVMM{pid: 4242, apiSocket: filepath.Join(runDir, "api.socket"), runDir: runDir}, 9, true, vmFacts{NestedVirt: firecracker.NestedVirtOff})

	cfg := old.cfg
	cfg.JailerUID, cfg.JailerGID = 998, 998
	upgraded := New(cfg, slog.New(slog.DiscardHandler))
	upgraded.SetClientFactory(func(string) VMMClient { return newFakeClient() })
	host.procs[4242] = newFakeProcess(syscall.SIGKILL)
	host.cgroup = []int{4242}
	if n := upgraded.AdoptRunningVMs(context.Background(), func(context.Context, string) (bool, error) { return true, nil }); n != 1 {
		t.Fatalf("adopted %d VMs, want the one the old jailer user runs", n)
	}
	if upgraded.vmms["sb-running"] == nil || len(host.killed) != 0 || len(host.procs[4242].sent()) != 0 {
		t.Fatalf("the running VM was not taken over as it runs (killed %v, signals %v)", host.killed, host.procs[4242].sent())
	}

	chowns := recordChowns(t)
	stage := t.TempDir()
	for _, name := range []string{"rootfs.ext4", "vmlinux"} {
		if err := os.WriteFile(filepath.Join(stage, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	jail := t.TempDir()
	if _, err := upgraded.chrootFilePath(jail, filepath.Join(stage, "rootfs.ext4"), "rootfs.ext4"); err != nil {
		t.Fatal(err)
	}
	if _, err := upgraded.chrootSharedFile(jail, filepath.Join(stage, "vmlinux"), "vmlinux"); err != nil {
		t.Fatal(err)
	}
	if got, _ := chowns.get("rootfs.ext4"); got != [2]int{998, 998} {
		t.Errorf("a stopped sandbox's disk went to %v, want the new user 998:998", got)
	}
	if got, _ := chowns.get("vmlinux"); got != [2]int{0, 998} {
		t.Errorf("a shared file went to %v, want root with the new group, 0:998", got)
	}
}
