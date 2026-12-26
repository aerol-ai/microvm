package hostuser

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoginAs(t *testing.T) {
	passwd := strings.Join([]string{
		"root:x:0:0:root:/root:/bin/bash",
		"# a comment with :0:0: in it",
		"",
		"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
		"sync:x:4:65534:sync:/bin:/bin/false",
		"ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash",
		"sandboxd-isolate:x:998:998::/nonexistent:/sbin/nologin",
		"blank:x:1001:1001::/home/blank:",
		"short:x:1002:1002",
		"bad:x:notanumber:1:::/bin/sh",
		"+nis:x:1003:1003:::/bin/sh",
		"twice:x:1004:1004::/:/usr/sbin/nologin",
		"twice-login:x:1004:1004::/:/bin/zsh",
	}, "\n")
	f := filepath.Join(t.TempDir(), "passwd")
	if err := os.WriteFile(f, []byte(passwd), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		uid   int
		want  Login
		login bool
	}{
		{"root logs in", 0, Login{"root", "/bin/bash"}, true},
		{"the first cloud user", 1000, Login{"ubuntu", "/bin/bash"}, true},
		{"a nologin system user", 998, Login{}, false},
		{"a false shell", 4, Login{}, false},
		{"nologin in /usr/sbin", 1, Login{}, false},
		{"an empty shell is /bin/sh", 1001, Login{"blank", ""}, true},
		{"a short line is no entry", 1002, Login{}, false},
		{"a NIS line is no entry", 1003, Login{}, false},
		{"any login entry of the uid counts", 1004, Login{"twice-login", "/bin/zsh"}, true},
		{"a uid with no entry", 61001, Login{}, false},
	} {
		got, login, err := LoginAs(f, tc.uid)
		if err != nil || login != tc.login || got != tc.want {
			t.Errorf("%s: LoginAs(%d) = %+v, %v, %v; want %+v, %v", tc.name, tc.uid, got, login, err, tc.want, tc.login)
		}
	}
}

func TestLoginAsFile(t *testing.T) {
	// A minimal image has no passwd file: no user logs in.
	if _, login, err := LoginAs(filepath.Join(t.TempDir(), "none"), 0); login || err != nil {
		t.Fatalf("missing file: login %v, err %v", login, err)
	}
	// A file that cannot be read is an error, never "no login user".
	dir := t.TempDir()
	if _, login, err := LoginAs(dir, 0); login || err == nil {
		t.Fatalf("a folder: login %v, err %v; want an error", login, err)
	}
	// One it cannot open, though it may exist: a path through a file
	// (ENOTDIR, which fails as root too, unlike a mode of 0).
	if _, login, err := LoginAs(filepath.Join(aFile(t), "passwd"), 0); login || err == nil {
		t.Fatalf("a path it cannot open: login %v, err %v; want an error", login, err)
	}
	long := filepath.Join(t.TempDir(), "passwd")
	if err := os.WriteFile(long, []byte(strings.Repeat("x", 70*1024)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, login, err := LoginAs(long, 0); login || err == nil {
		t.Fatalf("a line past the scanner's limit: login %v, err %v; want an error", login, err)
	}
}

// aFile is a regular file, for a path that runs through it.
func aFile(t *testing.T) string {
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	return f
}
