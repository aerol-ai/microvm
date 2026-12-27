package hostuser

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// writeFiles writes a user file and a group file.
func writeFiles(t *testing.T, users, groups []string) Files {
	t.Helper()
	dir := t.TempDir()
	f := Files{Users: filepath.Join(dir, "passwd"), Groups: filepath.Join(dir, "group")}
	for path, lines := range map[string][]string{f.Users: users, f.Groups: groups} {
		if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// hostGroups is an Ubuntu host's group file, with the admin groups at
// their usual ids and a 2000 group that gives nothing.
var hostGroups = []string{
	"root:x:0:",
	"# a comment with :27: in it",
	"",
	"sudo:x:27:ubuntu",
	"admin:x:115:",
	"wheel:x:10:",
	"docker:x:999:",
	"lxd:x:110:",
	"libvirt:x:120:",
	"incus-admin:x:121:",
	"disk:x:6:",
	"plain:x:2000:",
	"sandboxd-isolate:x:61001:",
}

// TestProblems: uid and gid are a system user of their own only when they
// are not root's, no user at that uid can log in or is in an admin group
// (as a member or by its primary gid), and the gid is no admin group and no
// group of a user who can log in.
func TestProblems(t *testing.T) {
	for _, tc := range []struct {
		name     string
		users    []string
		groups   []string
		uid, gid int
		want     []string // each a part of one problem, in order; none: no problem
	}{
		{name: "the installer's user", users: []string{"sandboxd-isolate:x:61001:61001::/nonexistent:/usr/sbin/nologin"}, uid: 61001, gid: 61001},
		{name: "a uid with no entry", uid: 61001, gid: 61001},
		{name: "root", uid: 0, gid: 0, want: []string{"uid 0 is root", "gid 0 is root's group"}},
		{name: "root's gid alone", users: []string{"svc:x:900:0::/:/usr/sbin/nologin"}, uid: 900, gid: 0, want: []string{"gid 0 is root's group", "svc, in the root group"}},
		{name: "the first cloud login user (every row has it)", uid: 1000, gid: 1000,
			want: []string{"uid 1000 is the user ubuntu, in the sudo group", "uid 1000 is the user ubuntu, with the login shell /bin/bash"}},
		{name: "nologin in /sbin", users: []string{"a:x:900:2000::/:/sbin/nologin"}, uid: 900, gid: 2000},
		{name: "false", users: []string{"a:x:900:2000::/:/bin/false"}, uid: 900, gid: 2000},
		// Debian's sync user has nogroup as its group: 65534 is not a
		// login user's group, and the jail may share it.
		{name: "Debian's sync user", users: []string{"sync:x:4:65534:sync:/bin:/bin/sync"}, uid: 61001, gid: 65534},
		{name: "sync in /usr/bin", users: []string{"a:x:900:2000::/:/usr/bin/sync"}, uid: 61001, gid: 2000},
		{name: "halt", users: []string{"halt:x:7:2000:halt:/sbin:/sbin/halt"}, uid: 61001, gid: 2000},
		{name: "halt in /usr/sbin", users: []string{"a:x:900:2000::/:/usr/sbin/halt"}, uid: 61001, gid: 2000},
		{name: "shutdown", users: []string{"shutdown:x:6:2000:shutdown:/sbin:/sbin/shutdown"}, uid: 61001, gid: 2000},
		{name: "shutdown in /usr/sbin", users: []string{"a:x:900:2000::/:/usr/sbin/shutdown"}, uid: 61001, gid: 2000},
		{name: "true", users: []string{"a:x:900:2000::/:/usr/bin/true"}, uid: 900, gid: 2000},
		{name: "an empty shell is /bin/sh", users: []string{"a:x:900:2000::/:"}, uid: 900, gid: 2000, want: []string{"a, with the login shell /bin/sh (no shell set)"}},
		{name: "a shell that is not nologin", users: []string{"a:x:900:2000::/:/usr/bin/nologin-wrapper"}, uid: 900, gid: 2000, want: []string{"login shell /usr/bin/nologin-wrapper"}},
		{name: "any entry of the uid counts", users: []string{"a:x:900:2000::/:/usr/sbin/nologin", "b:x:900:2000::/:/bin/zsh"}, uid: 900, gid: 2000, want: []string{"b, with the login shell /bin/zsh"}},
		{name: "a member of root", users: []string{"r:x:900:2000::/:/usr/sbin/nologin"}, groups: []string{"root:x:0:r"}, uid: 900, gid: 2000, want: []string{"r, in the root group"}},
		{name: "a member of sudo", users: []string{"s:x:900:2000::/:/usr/sbin/nologin"}, groups: []string{"sudo:x:27:s"}, uid: 900, gid: 2000, want: []string{"s, in the sudo group"}},
		{name: "a member of wheel", users: []string{"w:x:900:2000::/:/usr/sbin/nologin"}, groups: []string{"wheel:x:10:x,w"}, uid: 900, gid: 2000, want: []string{"w, in the wheel group"}},
		{name: "a member of admin", users: []string{"a:x:900:2000::/:/usr/sbin/nologin"}, groups: []string{"admin:x:115: a"}, uid: 900, gid: 2000, want: []string{"a, in the admin group"}},
		{name: "a member of docker", users: []string{"d:x:900:2000::/:/usr/sbin/nologin"}, groups: []string{"docker:x:999:d"}, uid: 900, gid: 2000, want: []string{"d, in the docker group"}},
		{name: "a member of lxd", users: []string{"l:x:900:2000::/:/usr/sbin/nologin"}, groups: []string{"lxd:x:110:l"}, uid: 900, gid: 2000, want: []string{"l, in the lxd group"}},
		{name: "a member of libvirt", users: []string{"v:x:900:2000::/:/usr/sbin/nologin"}, groups: []string{"libvirt:x:120:v"}, uid: 900, gid: 2000, want: []string{"v, in the libvirt group"}},
		{name: "a member of incus-admin", users: []string{"c:x:900:2000::/:/usr/sbin/nologin"}, groups: []string{"incus-admin:x:121:c"}, uid: 900, gid: 2000, want: []string{"c, in the incus-admin group"}},
		{name: "a member of disk", users: []string{"k:x:900:2000::/:/usr/sbin/nologin"}, groups: []string{"disk:x:6:k"}, uid: 900, gid: 2000, want: []string{"k, in the disk group"}},
		{name: "the gid is disk's", uid: 61001, gid: 6, want: []string{"gid 6 is the disk group"}},
		{name: "in docker only through its primary gid", users: []string{"d:x:900:999::/:/usr/sbin/nologin"}, groups: []string{"docker:x:999:"}, uid: 900, gid: 2000, want: []string{"d, in the docker group"}},
		{name: "the gid is docker's", uid: 61001, gid: 999, want: []string{"gid 999 is the docker group"}},
		{name: "group lines it cannot read are skipped", users: []string{"q:x:900:2000::/:/usr/sbin/nologin"}, groups: []string{"docker:x", "docker:x:nine:q", "plain:x:2000:q"}, uid: 900, gid: 2000},
		{name: "a member of a plain group", users: []string{"p:x:900:2000::/:/usr/sbin/nologin"}, groups: []string{"plain:x:2000:p"}, uid: 900, gid: 2000},
		// The gid of a user who can log in: workerd would share the
		// user's group files, and the user workerd's.
		{name: "the gid is the login user's own group", uid: 61001, gid: 1000, want: []string{"gid 1000 is the group of the user ubuntu, with the login shell /bin/bash"}},
		{name: "the gid is a group a login user is in", groups: []string{"devs:x:3000:x,ubuntu"}, uid: 61001, gid: 3000, want: []string{"gid 3000 is the devs group, which the user ubuntu is in, with the login shell /bin/bash"}},
		{name: "every login user of the gid is named", users: []string{"dev:x:1001:3000::/home/dev:"}, groups: []string{"devs:x:3000:ubuntu"}, uid: 61001, gid: 3000,
			want: []string{"the devs group, which the user ubuntu is in", "gid 3000 is the group of the user dev, with the login shell /bin/sh (no shell set)"}},
		{name: "the gid of a user who cannot log in", users: []string{"svc:x:950:3001::/:/usr/sbin/nologin"}, groups: []string{"svc:x:3001:"}, uid: 61001, gid: 3001},
		{name: "a group whose members cannot log in", users: []string{"svc:x:950:950::/:/usr/sbin/nologin"}, groups: []string{"jobs:x:3002:svc"}, uid: 61001, gid: 3002},
		{name: "the jail user's own login entry is named once", users: []string{"j:x:900:3003::/:/bin/bash"}, groups: []string{"j:x:3003:j"}, uid: 900, gid: 3003,
			want: []string{"uid 900 is the user j, with the login shell /bin/bash"}},
		{name: "an admin gid is named once", uid: 61001, gid: 27, want: []string{"gid 27 is the sudo group"}},
		// Lines glibc's files backend reads as a login user (nss/fgetpwent_r.c).
		{name: "6 fields, no shell field", users: []string{"b:x:900:2000::/home/b"}, uid: 900, gid: 2000, want: []string{"b, with the login shell /bin/sh"}},
		{name: "4 fields, nothing after the gid", users: []string{"c:x:900:2000"}, uid: 900, gid: 2000, want: []string{"c, with the login shell /bin/sh"}},
		{name: "a space before the uid", users: []string{"d:x: 900:2000::/home/d:/bin/bash"}, uid: 900, gid: 2000, want: []string{"d, with the login shell /bin/bash"}},
		{name: "a + before the uid", users: []string{"i:x:+900:2000::/home/i:/bin/bash"}, uid: 900, gid: 2000, want: []string{"i, with the login shell /bin/bash"}},
		{name: "a space before the gid puts it in docker", users: []string{"e:x:900: 999::/:/usr/sbin/nologin"}, groups: []string{"docker:x:999:"}, uid: 900, gid: 2000, want: []string{"e, in the docker group"}},
		{name: "a group line with no member field", users: []string{"f:x:900:999::/:/usr/sbin/nologin"}, groups: []string{"docker:x: 999"}, uid: 900, gid: 2000, want: []string{"f, in the docker group"}},
		{name: "nologin with a space after it", users: []string{"e:x:900:2000::/:/usr/sbin/nologin "}, uid: 900, gid: 2000},
		// glibc's shell is the rest of the line, colons and all: a line with
		// more than 7 fields is a user, never skipped.
		{name: "8 fields: the shell is the rest of the line", users: []string{"h:x:900:2000::/h:/bin/bash:x"}, uid: 900, gid: 2000, want: []string{"h, with the login shell /bin/bash:x"}},
		{name: "8 fields in sudo: the user is there", users: []string{"h:x:1000:1000::/h:/bin/bash:x"}, groups: []string{"sudo:x:27:h"}, uid: 1000, gid: 1000,
			want: []string{"the user ubuntu, with the login shell /bin/bash", "uid 1000 is the user h, in the sudo group", "uid 1000 is the user h, with the login shell /bin/bash:x"}},
		{name: "9 fields with nologin first is still a login shell", users: []string{"k:x:900:2000::/:/usr/sbin/nologin:a:b"}, uid: 900, gid: 2000, want: []string{"k, with the login shell /usr/sbin/nologin:a:b"}},
		{name: "3 fields is no user", users: []string{"g:x:900"}, uid: 900, gid: 2000},
		{name: "ids that are not numbers", users: []string{"n:x:nine:2000::/:/bin/sh", "m:x:900:-1::/:/bin/sh"}, uid: 900, gid: 2000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			groups := tc.groups
			if groups == nil {
				groups = hostGroups
			}
			db, err := Read(writeFiles(t, append([]string{"root:x:0:0:root:/root:/bin/bash", "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash"}, tc.users...), groups))
			if err != nil {
				t.Fatal(err)
			}
			got := db.Problems(tc.uid, tc.gid)
			if len(got) != len(tc.want) {
				t.Fatalf("Problems(%d, %d) = %q, want %d like %q", tc.uid, tc.gid, got, len(tc.want), tc.want)
			}
			for i, w := range tc.want {
				if !strings.Contains(got[i], w) {
					t.Errorf("problem %d = %q, want it to say %q", i, got[i], w)
				}
			}
		})
	}
}

func TestAdminGroupListNamesEveryAdminGroup(t *testing.T) {
	var names []string
	for g := range AdminGroups {
		names = append(names, g)
	}
	listed := strings.Split(AdminGroupList, ", ")
	slices.Sort(names)
	slices.Sort(listed)
	if !slices.Equal(names, listed) {
		t.Fatalf("AdminGroupList names %v, AdminGroups are %v", listed, names)
	}
}

func TestFindUserAndHasGroup(t *testing.T) {
	db, err := Read(writeFiles(t, []string{"sandboxd-jailer:x:990:990::/:/usr/sbin/nologin"}, []string{"sandboxd-jailer:x:990:"}))
	if err != nil {
		t.Fatal(err)
	}
	if u, ok := db.FindUser("sandboxd-jailer"); !ok || u.UID != 990 || u.GID != 990 {
		t.Fatalf("FindUser = %+v, %v", u, ok)
	}
	if _, ok := db.FindUser("nobody-here"); ok {
		t.Fatal("found a user that is not there")
	}
	if !db.HasGroup("sandboxd-jailer") || db.HasGroup("nobody-here") {
		t.Fatal("HasGroup is wrong")
	}
	if HostFiles() != (Files{Users: "/etc/passwd", Groups: "/etc/group"}) {
		t.Fatalf("HostFiles = %+v", HostFiles())
	}
}

// vmUsers and vmGroups are a VM install.sh set up in privilege mode split:
// sandboxd with a group of its own and the socket and WASM groups, the
// egress gateway's user, and the V8 jail's.
var (
	vmUsers = []string{
		"sandboxd:x:65531:65531::/var/lib/sandboxd:/usr/sbin/nologin",
		"aerolvm-egress:x:996:996::/nonexistent:/usr/sbin/nologin",
		"sandboxd-isolate:x:61001:61001::/nonexistent:/usr/sbin/nologin",
		"lost:x:997:4242::/nonexistent:/usr/sbin/nologin",
		"big:x:3000000000:4343::/nonexistent:/usr/sbin/nologin",
	}
	vmGroups = []string{
		"sandboxd:x:65531:",
		"aerolvm:x:988:sandboxd",
		"aerolvm-wasm:x:61000:sandboxd,other",
		"aerolvm-egress:x:996:",
		"sandboxd-isolate:x:61001:",
		"also-sandboxd:x:65531:",
		"bigs:x:4344:big",
	}
)

// TestOtherNames: a uid or gid that another named user or group has is
// named, and so is each other user in the group at gid, by its primary gid
// or the group's list (#2363 review); no entry, or the jail's own name, is
// none. byUID only when a user is at the uid.
func TestOtherNames(t *testing.T) {
	vm, err := Read(writeFiles(t, vmUsers, vmGroups))
	if err != nil {
		t.Fatal(err)
	}
	jail := "sandboxd-isolate:x:61001:61001::/nonexistent:/usr/sbin/nologin"
	// X1: another user's primary group is the jail's.
	primary, err := Read(writeFiles(t, []string{jail, "aerolvm-egress:x:996:61001::/nonexistent:/usr/sbin/nologin"},
		[]string{"sandboxd-isolate:x:61001:aerolvm-egress,sandboxd-isolate"}))
	if err != nil {
		t.Fatal(err)
	}
	// X2: the jail's group lists another user.
	listed, err := Read(writeFiles(t, []string{jail, "aerolvm-egress:x:996:996::/nonexistent:/usr/sbin/nologin"},
		[]string{"aerolvm-egress:x:996:", "sandboxd-isolate:x:61001:aerolvm-egress"}))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		db        DB
		uid, gid  int
		want      []string
		wantByUID bool
	}{
		{"the jail's own", vm, 61001, 61001, nil, false},
		{"no entry", vm, 61500, 61500, nil, false},
		{"the egress gateway's", vm, 996, 996, []string{"uid 996 is the user aerolvm-egress", "gid 996 is the aerolvm-egress group"}, true},
		{"its own uid, another's gid", vm, 61001, 61000, []string{"gid 61000 is the aerolvm-wasm group",
			"the aerolvm-wasm group (gid 61000) lists the user other", "the aerolvm-wasm group (gid 61000) lists the user sandboxd"}, false},
		{"a gid with two names", vm, 61001, 65531, []string{"gid 65531 is the sandboxd group", "gid 65531 is the also-sandboxd group",
			"gid 65531 is the primary group of the user sandboxd"}, false},
		{"another user's primary group", primary, 61001, 61001, []string{"gid 61001 is the primary group of the user aerolvm-egress"}, false},
		{"another user in the jail's group", listed, 61001, 61001, []string{"the sandboxd-isolate group (gid 61001) lists the user aerolvm-egress"}, false},
		{"another user's uid: its group is not named twice", primary, 996, 61001, []string{"uid 996 is the user aerolvm-egress"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, byUID := tc.db.OtherNames(tc.uid, tc.gid, V8JailName)
			if !slices.Equal(got, tc.want) || byUID != tc.wantByUID {
				t.Fatalf("OtherNames(%d, %d) = %q, %v; want %q, %v", tc.uid, tc.gid, got, byUID, tc.want, tc.wantByUID)
			}
		})
	}
}

// TestOtherNamesHarm: signal and trace need a uid; a gid alone reaches the
// group's files and the V8 run folders open to it.
func TestOtherNamesHarm(t *testing.T) {
	if h := OtherNamesHarm(true); !strings.Contains(h, "signal and trace") {
		t.Fatalf("by uid: %q", h)
	}
	if h := OtherNamesHarm(false); strings.Contains(h, "signal") || !strings.Contains(h, "read its group's files") {
		t.Fatalf("by gid only: %q", h)
	}
}

// TestGroupsOf: a user's groups are its primary group, named when the
// group file has it, and each group that lists it; other users' are not.
func TestGroupsOf(t *testing.T) {
	db, err := Read(writeFiles(t, vmUsers, vmGroups))
	if err != nil {
		t.Fatal(err)
	}
	want := map[int]Membership{
		65531: {Words: "the sandboxd group, the primary group of the user sandboxd", User: "sandboxd", Group: "sandboxd"},
		988:   {Words: "the aerolvm group, which the user sandboxd is in", User: "sandboxd", Group: "aerolvm", Listed: true},
		61000: {Words: "the aerolvm-wasm group, which the user sandboxd is in", User: "sandboxd", Group: "aerolvm-wasm", Listed: true},
	}
	if got := db.GroupsOf(65531); !maps.Equal(got, want) {
		t.Fatalf("GroupsOf(65531) = %+v, want %+v", got, want)
	}
	if got := db.GroupsOf(997); !maps.Equal(got, map[int]Membership{4242: {Words: "gid 4242, the primary group of the user lost", User: "lost"}}) {
		t.Fatalf("GroupsOf(997) = %+v", got)
	}
	if got := db.GroupsOf(12345); len(got) != 0 {
		t.Fatalf("GroupsOf of a uid with no entry = %+v", got)
	}
	// A uid past MaxInt32 is still that user's, never a wrapped one.
	if got := db.GroupsOf(3000000000); !maps.Equal(got, map[int]Membership{
		4343: {Words: "gid 4343, the primary group of the user big", User: "big"},
		4344: {Words: "the bigs group, which the user big is in", User: "big", Group: "bigs", Listed: true},
	}) {
		t.Fatalf("GroupsOf(3000000000) = %+v", got)
	}
	// A group that is both the primary one and lists the user is its
	// primary group: it cannot be left with gpasswd.
	both, err := Read(writeFiles(t, []string{"sandboxd:x:65531:65531::/:/usr/sbin/nologin"}, []string{"sandboxd:x:65531:sandboxd"}))
	if err != nil {
		t.Fatal(err)
	}
	if got := both.GroupsOf(65531)[65531]; got.Listed || got.Group != "sandboxd" {
		t.Fatalf("a primary group that also lists the user: %+v", got)
	}
}

// TestV8JailNameIsTheInstallers: the name the jail checks allow is the one
// install.sh gives the jail's user and group.
func TestV8JailNameIsTheInstallers(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "scripts", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "\nISOLATE_JAIL_USER=\""+V8JailName+"\"\n") {
		t.Fatalf("scripts/install.sh does not set ISOLATE_JAIL_USER=%q", V8JailName)
	}
}

// TestRead: a missing file has no entries; one it cannot open or read is an
// error, never "no such user", for either file.
func TestRead(t *testing.T) {
	good := writeFiles(t, []string{"a:x:1:1::/:/bin/sh"}, []string{"g:x:1:"})
	none := filepath.Join(t.TempDir(), "none")
	if db, err := Read(Files{Users: none, Groups: none}); err != nil || len(db.Users)+len(db.Groups) != 0 {
		t.Fatalf("missing files: %+v, %v", db, err)
	}
	// A path through a regular file fails to open (ENOTDIR), as root too.
	through := filepath.Join(good.Users, "passwd")
	long := filepath.Join(t.TempDir(), "long")
	if err := os.WriteFile(long, []byte(strings.Repeat("x", 70*1024)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]Files{
		"a user file it cannot open":    {Users: through, Groups: good.Groups},
		"a group file it cannot open":   {Users: good.Users, Groups: through},
		"a user file that is a folder":  {Users: t.TempDir(), Groups: good.Groups},
		"a group line past the scanner": {Users: good.Users, Groups: long},
	} {
		if _, err := Read(f); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
