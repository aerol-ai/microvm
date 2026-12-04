package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestParseMainUser(t *testing.T) {
	many := strings.TrimSuffix(strings.Repeat("7,", maxMainUserGroups+1), ",")
	for _, tc := range []struct {
		in   string
		want *syscall.Credential
		err  string
	}{
		{"1000:1000", &syscall.Credential{Uid: 1000, Gid: 1000}, ""},
		{"0:0", &syscall.Credential{}, ""},
		{"1000:100:27,50", &syscall.Credential{Uid: 1000, Gid: 100, Groups: []uint32{27, 50}}, ""},
		{"2147483647:2147483647", &syscall.Credential{Uid: 1<<31 - 1, Gid: 1<<31 - 1}, ""},
		{"app", nil, "not uid:gid"},
		{"1:2:3:4", nil, "not uid:gid"},
		{"app:app", nil, `"app" is not a user or group id`},
		{"1000:app", nil, `"app" is not a user or group id`},
		{"1000:1000:", nil, `"" is not a user or group id`},
		{"1000:1000:27,x", nil, `"x" is not a user or group id`},
		{"2147483648:0", nil, "is not a user or group id"},
		{"-1:0", nil, "is not a user or group id"},
		{"1:1:" + many, nil, "groups, at most 1024"},
	} {
		got, err := parseMainUser(tc.in)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("parseMainUser(%.40q) = %+v, %v; want %q", tc.in, got, err, tc.err)
			}
			continue
		}
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("parseMainUser(%q) = %+v, %v; want %+v", tc.in, got, err, tc.want)
		}
	}
}

// The setting leaves the agent's environment, so no child of the agent
// sees it, set or not.
func TestTakeMainUser(t *testing.T) {
	for _, tc := range []struct {
		val, err string
		cred     *syscall.Credential
	}{
		{"", "", nil},
		{"1000:1000", "", &syscall.Credential{Uid: 1000, Gid: 1000}},
		{"root", "SB_TOOLBOX_MAIN_USER: not uid:gid", nil},
	} {
		var unset []string
		got := takeMainUser(func(k string) string {
			switch k {
			case mainUserEnv:
				return tc.val
			case toolboxProfileEnv:
				return profileSealed
			}
			return ""
		}, func(k string) error { unset = append(unset, k); return nil })
		if len(unset) != 1 || unset[0] != mainUserEnv {
			t.Errorf("%q: unset %v", tc.val, unset)
		}
		if !reflect.DeepEqual(got.cred, tc.cred) || (tc.err == "") != (got.err == nil) || (got.err != nil && !strings.Contains(got.err.Error(), tc.err)) {
			t.Errorf("takeMainUser(%q) = %+v", tc.val, got)
		}
	}
}

// Off a confidential guest the name is not the measured init's, so the
// agent neither reads nor removes it: every other runtime runs its program
// as before, whatever an image's or a create's env says.
func TestTakeMainUserOnlyFromTheMeasuredInit(t *testing.T) {
	for _, val := range []string{"1000:1000", "root"} {
		var unset []string
		got := takeMainUser(func(k string) string {
			if k == mainUserEnv {
				return val
			}
			return ""
		}, func(k string) error { unset = append(unset, k); return nil })
		if got.cred != nil || got.err != nil || len(unset) != 0 {
			t.Errorf("%q: takeMainUser = %+v, unset %v", val, got, unset)
		}
	}
}

func TestMainUserApply(t *testing.T) {
	attr := &syscall.SysProcAttr{Setpgid: true}
	cred := &syscall.Credential{Uid: 1000, Gid: 1000, Groups: []uint32{27}}
	if err := (mainUserSetting{cred: cred}).apply(attr); err != nil || attr.Credential != cred || !attr.Setpgid {
		t.Fatalf("apply = %v, %+v", err, attr)
	}
	attr = &syscall.SysProcAttr{}
	if err := (mainUserSetting{}).apply(attr); err != nil || attr.Credential != nil {
		t.Fatalf("apply of no user = %v, %+v", err, attr)
	}
	bad := errors.New("SB_TOOLBOX_MAIN_USER: bad")
	if err := (mainUserSetting{err: bad}).apply(attr); err != bad || attr.Credential != nil {
		t.Fatalf("apply of a bad setting = %v, %+v", err, attr)
	}
}

// withMainUser sets the main user for one test.
func withMainUser(t *testing.T, m mainUserSetting) {
	t.Helper()
	prev, prevProgram := mainUser, mainProgram
	mainUser, mainProgram = m, &mainProgramState{state: mainProgramNone}
	t.Cleanup(func() { mainUser, mainProgram = prev, prevProgram; userCommandPID.Store(0) })
}

// waitFile waits for the program to write path (no reaper runs in a test,
// so its end is not seen) and returns what it wrote.
func waitFile(t *testing.T, path string) []byte {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if b, err := os.ReadFile(path); err == nil && len(b) > 0 {
			return b
		}
		if time.Now().After(deadline) {
			t.Fatalf("the program never wrote %s: %v", path, mainProgram.snapshot())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A bad setting keeps the program from starting at all: it never runs as
// the agent's user (root) in place of the one the image names.
func TestStartUserCommandRefusesABadMainUser(t *testing.T) {
	withMainUser(t, mainUserSetting{err: errors.New("SB_TOOLBOX_MAIN_USER: not uid:gid")})
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	out := filepath.Join(t.TempDir(), "ran")
	startUserCommand(logger, []string{"/bin/sh", "-c", "printf ran > " + out})
	if snap := mainProgram.snapshot(); snap["state"] != mainProgramExited || snap["exit_code"] != 127 {
		t.Fatalf("main program = %v, want never started (127)", snap)
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the program ran: %v", err)
	}
	if !strings.Contains(logs.String(), "SB_TOOLBOX_MAIN_USER: not uid:gid") {
		t.Errorf("log: %s", logs.String())
	}
}

// The program runs as the user named, with only the groups named; the
// agent keeps its own. Needs root (CI's Linux job as root, or the Linux
// container runs); elsewhere a start as another user is refused by the
// kernel, which the program's 127 shows.
func TestStartUserCommandRunsAsTheMainUser(t *testing.T) {
	if os.Geteuid() != 0 {
		withMainUser(t, mainUserSetting{cred: &syscall.Credential{Uid: 65534, Gid: 65534}})
		startUserCommand(slog.New(slog.NewTextHandler(io.Discard, nil)), []string{"/bin/sh", "-c", "exit 0"})
		if snap := mainProgram.snapshot(); snap["state"] != mainProgramExited || snap["exit_code"] != 127 {
			t.Fatalf("a start as another user without root = %v, want refused (127)", snap)
		}
		t.Skip("running as another user needs root")
	}
	withMainUser(t, mainUserSetting{cred: &syscall.Credential{Uid: 65534, Gid: 65533, Groups: []uint32{65532}}})
	// The program writes here as uid 65534. t.TempDir's parent is root's
	// and 0700, so it must open for the program to reach its folder.
	dir := t.TempDir()
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{{filepath.Dir(dir), 0o755}, {dir, 0o777}} {
		if err := os.Chmod(d.path, d.mode); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(dir, "id")
	startUserCommand(slog.New(slog.NewTextHandler(io.Discard, nil)), []string{"/bin/sh", "-c", `printf '%s %s %s' "$(id -u)" "$(id -g)" "$(id -G)" > "$0"`, out})
	if pid := int(userCommandPID.Load()); pid > 0 {
		t.Cleanup(func() { _ = syscall.Kill(-pid, syscall.SIGKILL) })
	}
	got := waitFile(t, out)
	if want := fmt.Sprintf("%d %d %d %d", 65534, 65533, 65533, 65532); string(got) != want {
		t.Fatalf("the program ran as %q, want %q", got, want)
	}
	if os.Geteuid() != 0 {
		t.Fatal("the agent changed its own user")
	}
}

func TestParkedRequested(t *testing.T) {
	env := func(kv ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	for _, tc := range []struct {
		name string
		env  func(string) string
		pod  *podModeConfig
		want bool
	}{
		{"nothing", env(), nil, false},
		{"a warm-pool container", env("SB_POOL_PARKED", "1"), nil, true},
		{"a pod", env(), &podModeConfig{}, true},
		{"a confidential guest told to park", env("SB_POOL_PARKED", "1", toolboxProfileEnv, "sealed"), nil, false},
		{"an open confidential guest told to park", env("SB_POOL_PARKED", " 1 ", toolboxProfileEnv, "open"), nil, false},
	} {
		if got := parkedRequested(tc.env, tc.pod); got != tc.want {
			t.Errorf("%s: parkedRequested = %v, want %v", tc.name, got, tc.want)
		}
	}
}
