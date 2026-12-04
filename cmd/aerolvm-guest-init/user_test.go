package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	testPasswd = "# a comment\n" +
		"root:x:0:0:root:/root:/bin/sh\n" +
		"\n" +
		"bad:x:notanumber:0::/bad:/bin/sh\n" +
		"short:x\n" +
		"app:x:1000:1000::/home/app:/bin/sh\n" +
		"nohome:x:1001:1001:::/bin/sh\n" +
		"app:x:2000:2000::/second:/bin/sh\n"
	testGroup = "root:x:0:\n" +
		"bad:x:nan:app\n" +
		"x\n" +
		"app:x:1000:\n" +
		"wheel:x:27:other,app\n" +
		"wheel2:x:27:app\n" +
		"staff:x:50:app\n" +
		"dev:x:60:\n"
)

func idRoot(t *testing.T, passwd, group string) *os.Root {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"passwd": passwd, "group": group} {
		if body == "" {
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, "etc", name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root
}

// Docker's rules (runc's GetExecUser), one case each.
func TestLookupUser(t *testing.T) {
	root := idRoot(t, testPasswd, testGroup)
	for _, tc := range []struct {
		spec, want, err string
	}{
		{"", "uid 0 gid 0 groups [] home /root named false", ""},
		{"app", "uid 1000 gid 1000 groups [27 50] home /home/app named true", ""}, // the first app line; 27 once
		{"1000", "uid 1000 gid 1000 groups [27 50] home /home/app named true", ""},
		{"app:dev", "uid 1000 gid 60 groups [] home /home/app named true", ""}, // a group named: no extra groups
		{"app:60", "uid 1000 gid 60 groups [] home /home/app named true", ""},
		{"app:4242", "uid 1000 gid 4242 groups [] home /home/app named true", ""}, // a number needs no entry
		{"4242", "uid 4242 gid 0 groups [] home / named true", ""},
		{"4242:4243", "uid 4242 gid 4243 groups [] home / named true", ""},
		{"nohome", "uid 1001 gid 1001 groups [] home / named true", ""},
		{"0", "uid 0 gid 0 groups [] home /root named true", ""},
		{"ghost", "", `no user "ghost" in the image's /etc/passwd`},
		{"app:ghosts", "", `no group "ghosts" in the image's /etc/group`},
		{"-1", "", `no user "-1"`},
		{"2147483648", "", `no user "2147483648"`}, // over runc's highest id
		{"notanumber", "", `no user "notanumber"`},
	} {
		u, err := lookupUser(root, tc.spec)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("lookupUser(%q) = %+v, %v; want %q", tc.spec, u, err, tc.err)
			}
			continue
		}
		got := fmt.Sprintf("uid %d gid %d groups %v home %s named %v", u.uid, u.gid, u.groups, u.home, u.named)
		if err != nil || got != tc.want {
			t.Errorf("lookupUser(%q) = %s, %v; want %s", tc.spec, got, err, tc.want)
		}
	}
}

// An image with no /etc/passwd or /etc/group (scratch): numbers work,
// names do not.
func TestLookupUserWithNoFiles(t *testing.T) {
	root := idRoot(t, "", "")
	if u, err := lookupUser(root, "1000:1000"); err != nil || u.uid != 1000 || u.gid != 1000 || u.home != "/" {
		t.Fatalf("lookupUser = %+v, %v", u, err)
	}
	if u, err := lookupUser(root, ""); err != nil || u.uid != 0 || u.home != "/" || u.named {
		t.Fatalf("lookupUser of no User = %+v, %v", u, err)
	}
	if _, err := lookupUser(root, "app"); err == nil {
		t.Fatal("a name with no /etc/passwd")
	}
	root = idRoot(t, testPasswd, "")
	if _, err := lookupUser(root, "1000:staff"); err == nil || !strings.Contains(err.Error(), `no group "staff"`) {
		t.Fatalf("a group name with no /etc/group: %v", err)
	}
}

func TestLookupUserBounds(t *testing.T) {
	// Files too big to be real.
	root := idRoot(t, strings.Repeat("#", maxIDFile+1), "")
	if _, err := lookupUser(root, "app"); err == nil || !strings.Contains(err.Error(), "the image's /etc/passwd: over") {
		t.Fatalf("a huge /etc/passwd: %v", err)
	}
	root = idRoot(t, testPasswd, strings.Repeat("#", maxIDFile+1))
	if _, err := lookupUser(root, "app"); err == nil || !strings.Contains(err.Error(), "the image's /etc/group: over") {
		t.Fatalf("a huge /etc/group: %v", err)
	}
	// A user in too many groups.
	var g strings.Builder
	for i := range maxUserGroups + 1 {
		fmt.Fprintf(&g, "g%d:x:%d:app\n", i, 5000+i)
	}
	root = idRoot(t, testPasswd, g.String())
	if _, err := lookupUser(root, "app"); err == nil || !strings.Contains(err.Error(), "more than 1024 groups") {
		t.Fatalf("too many groups: %v", err)
	}
	// /etc/passwd as a folder cannot be read.
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "etc", "passwd"), 0o755); err != nil {
		t.Fatal(err)
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := lookupUser(r, "app"); err == nil || !strings.Contains(err.Error(), "the image's /etc/passwd") {
		t.Fatalf("a folder: %v", err)
	}
	// A link out of the root is not followed.
	outside := filepath.Join(t.TempDir(), "passwd")
	if err := os.WriteFile(outside, []byte("app:x:1:1::/:/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dir = t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "etc", "passwd")); err != nil {
		t.Fatal(err)
	}
	if r, err = os.OpenRoot(dir); err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if u, err := lookupUser(r, "app"); err == nil {
		t.Fatalf("read /etc/passwd through a link out of the root: %+v", u)
	}
}

func TestExecUserEnv(t *testing.T) {
	for u, want := range map[*execUser]string{
		{uid: 1000, gid: 1000}:                            "1000:1000",
		{uid: 0, gid: 0, groups: []uint32{0, 10}}:         "0:0:0,10",
		{uid: maxID, gid: maxID, groups: []uint32{maxID}}: "2147483647:2147483647:2147483647",
	} {
		if got := u.env(); got != want {
			t.Errorf("env(%+v) = %s, want %s", *u, got, want)
		}
	}
}
