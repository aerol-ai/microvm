package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/aerol-ai/microvm/cmd/toolboxd/sandboxenv"
)

// sealedEnvFile is a file holding body, at a number the agent can be told
// (a dup, so the agent's close is its own).
func sealedEnvFile(t *testing.T, body string) int {
	t.Helper()
	path := filepath.Join(t.TempDir(), "memfd")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fd, err := syscall.Dup(int(f.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	return fd
}

// initEnv is a confidential guest's environment as its init sets it.
func initEnv(fd string) func(string) string {
	return func(k string) string {
		switch k {
		case toolboxProfileEnv:
			return profileSealed
		case sealedEnvFDEnv:
			return fd
		}
		return ""
	}
}

// The agent loads the env its init handed it into the store the program
// and every child start from, closes the file and drops the name.
func TestTakeSealedEnv(t *testing.T) {
	const canary = "canary-toolboxd-sealed-env"
	fd := sealedEnvFile(t, `{"API_TOKEN":"`+canary+`","PATH":"/opt/bin"}`)
	var unset []string
	store := &sandboxenv.Store{}
	if err := takeSealedEnv(initEnv(strconv.Itoa(fd)), func(k string) error { unset = append(unset, k); return nil }, store); err != nil {
		t.Fatal(err)
	}
	if len(unset) != 1 || unset[0] != sealedEnvFDEnv {
		t.Fatalf("unset %v", unset)
	}
	env := strings.Join(store.Environ([]string{"HOME=/"}), " ")
	if !strings.Contains(env, "API_TOKEN="+canary) || !strings.Contains(env, "PATH=/opt/bin") {
		t.Fatalf("the program's env: %s", env)
	}
	if _, err := syscall.Write(fd, nil); !errors.Is(err, syscall.EBADF) {
		t.Fatalf("the memfd stayed open: %v", err)
	}
}

// Every way the env cannot load is an error that keeps the program from
// starting, and names no name or value of the env.
func TestTakeSealedEnvRefuses(t *testing.T) {
	const canary = "canary-toolboxd-refused"
	for _, tc := range []struct {
		name, fd, want string
	}{
		{"not a number", "x", "not the number of an inherited file"},
		{"stdin", "0", "not the number of an inherited file"},
		{"not JSON", "", "not one JSON object"},
		{"a reserved name", `{"SB_TOOLBOX_PROFILE":"` + canary + `"}`, "AerolVM's own"},
		{"one name twice", `{"K":"` + canary + `","K":"b"}`, "one name twice"},
		{"empty", `{}`, "an empty env"},
		{"too big", `{"K":"` + strings.Repeat("x", 70<<10) + `"}`, "over 65536 bytes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fd := tc.fd
			if tc.name != "not a number" && tc.name != "stdin" {
				body := tc.fd
				if body == "" {
					body = canary + "=x"
				}
				fd = strconv.Itoa(sealedEnvFile(t, body))
			}
			store := &sandboxenv.Store{}
			err := takeSealedEnv(initEnv(fd), func(string) error { return nil }, store)
			if err == nil || !strings.Contains(err.Error(), tc.want) || store.Len() != 0 {
				t.Fatalf("takeSealedEnv = %v (%d keys); want %q", err, store.Len(), tc.want)
			}
			if strings.Contains(err.Error(), canary) {
				t.Fatalf("the error shows the env: %v", err)
			}
		})
	}
	prev := openSealedEnvFD
	t.Cleanup(func() { openSealedEnvFD = prev })
	// The real opener refuses a number that names no file at all.
	if f, err := openSealedEnvFD(-1); f != nil || err == nil || !strings.Contains(err.Error(), "not an open file") {
		t.Fatalf("openSealedEnvFD(-1) = %v, %v", f, err)
	}
	openSealedEnvFD = func(int) (*os.File, error) { return nil, errors.New("not an open file") }
	if err := takeSealedEnv(initEnv("9"), func(string) error { return nil }, &sandboxenv.Store{}); err == nil || !strings.Contains(err.Error(), "not an open file") {
		t.Fatalf("takeSealedEnv = %v", err)
	}
	r, w, _ := os.Pipe()
	_ = w.Close()
	_ = r.Close()
	openSealedEnvFD = func(int) (*os.File, error) { return r, nil }
	if err := takeSealedEnv(initEnv("9"), func(string) error { return nil }, &sandboxenv.Store{}); err == nil || !strings.Contains(err.Error(), "the sealed env: ") {
		t.Fatalf("a file that cannot be read: %v", err)
	}
}

// Off a confidential guest the name is not the measured init's: the agent
// neither reads nor removes it, whatever an image's or a create's env
// says. On one without a sealed env there is nothing to load.
func TestTakeSealedEnvOnlyFromTheMeasuredInit(t *testing.T) {
	var unset []string
	getenv := func(k string) string {
		if k == sealedEnvFDEnv {
			return "0"
		}
		return ""
	}
	store := &sandboxenv.Store{}
	if err := takeSealedEnv(getenv, func(k string) error { unset = append(unset, k); return nil }, store); err != nil || unset != nil || store.Len() != 0 {
		t.Fatalf("takeSealedEnv off a confidential guest = %v, unset %v", err, unset)
	}
	if err := takeSealedEnv(initEnv(""), func(k string) error { unset = append(unset, k); return nil }, store); err != nil || store.Len() != 0 {
		t.Fatalf("takeSealedEnv with none = %v", err)
	}
}

// A sealed env that did not load keeps the program from starting.
func TestMainProgramNeedsItsSealedEnv(t *testing.T) {
	withMainUser(t, mainUserSetting{})
	prev := sealedEnvErr
	sealedEnvErr = errors.New("the sealed env is not one JSON object of names to strings")
	t.Cleanup(func() { sealedEnvErr = prev })
	var logs bytes.Buffer
	startMainProgram(slog.New(slog.NewTextHandler(&logs, nil)), []string{"sh", "-c", "exit 0"}, os.Environ(), false)
	if pid := int(userCommandPID.Load()); pid > 0 {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		t.Fatal("the program started without its sealed env")
	}
	if !strings.Contains(logs.String(), "failed to start user command") || !strings.Contains(logs.String(), "sealed env") {
		t.Fatalf("log %q", logs.String())
	}
}

// The host cannot change a confidential guest's env: a push with names is
// refused, and an empty one leaves the sealed env in place.
func TestConfidentialAgentKeepsItsSealedEnv(t *testing.T) {
	withProfile(t, profileSealed)
	h := newQuiesceHandler(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil)
	h.env = &sandboxenv.Store{}
	if _, err := h.env.Replace(map[string]string{"API_TOKEN": "sealed"}); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{`{"env":{}}`, `{"env":null}`, `{}`} {
		if err := h.OnSetEnv(context.Background(), json.RawMessage(raw)); err != nil {
			t.Fatalf("OnSetEnv(%s) = %v", raw, err)
		}
		if h.env.Len() != 1 {
			t.Fatalf("OnSetEnv(%s) dropped the sealed env", raw)
		}
	}
	if err := h.OnSetEnv(context.Background(), json.RawMessage(`{"env":{"API_TOKEN":"host"}}`)); err == nil {
		t.Fatal("the host replaced the sealed env")
	}
	if got := strings.Join(h.env.Environ(nil), " "); got != "API_TOKEN=sealed" {
		t.Fatalf("env %q", got)
	}
}
