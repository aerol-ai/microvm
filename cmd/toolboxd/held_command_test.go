package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/cmd/toolboxd/loginshell"
	"github.com/aerol-ai/microvm/cmd/toolboxd/sessions"
)

// heldArgv holds what a shell would act on; it must come out of the boot
// word exactly as the host put it in.
var heldArgv = []string{"sh", "-c", "echo \"$HOME\" > /tmp/x && cat <<'E'\na=b\nE", "two  words", "", "k=v", "ünï"}

// encodeHeld is the host's encoding (internal/runtime/firecracker
// encodeGuestCommand): base64url, no padding, of the argv as JSON.
func encodeHeld(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func TestDecodeHeldCommand(t *testing.T) {
	for _, tc := range []struct {
		name    string
		in      string
		want    []string
		wantErr string
	}{
		{name: "awkward bytes", in: encodeHeld(t, heldArgv), want: heldArgv},
		{name: "surrounding space", in: " " + encodeHeld(t, []string{"sleep", "1"}) + "\n", want: []string{"sleep", "1"}},
		{name: "not base64url", in: "a+b/c==", wantErr: "not base64url"},
		{name: "not an array", in: encodeHeld(t, map[string]string{"a": "b"}), wantErr: "not a JSON array"},
		{name: "empty", in: encodeHeld(t, []string{}), wantErr: "no program"},
		{name: "empty program", in: encodeHeld(t, []string{"", "x"}), wantErr: "no program"},
		{name: "NUL byte", in: encodeHeld(t, []string{"sh", "a\x00"}), wantErr: "NUL byte"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeHeldCommand(tc.in)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || !slices.Equal(got, tc.want) {
				t.Fatalf("decode = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

// The variable leaves toolboxd's env as it is read, so no child inherits it.
func TestTakeHeldCommand(t *testing.T) {
	t.Setenv(toolboxProfileEnv, "")
	t.Setenv(heldCommandEnv, encodeHeld(t, heldArgv))
	got, err := takeHeldCommand()
	if err != nil || !slices.Equal(got, heldArgv) {
		t.Fatalf("take = %q, %v", got, err)
	}
	if _, ok := os.LookupEnv(heldCommandEnv); ok {
		t.Fatalf("%s is still in the env", heldCommandEnv)
	}
	// None set: no command, no error (every container and every VM booted
	// without one).
	got, err = takeHeldCommand()
	if got != nil || err != nil {
		t.Fatalf("no variable: %q, %v", got, err)
	}
}

// A confidential guest runs only the program its init measured, which
// reaches the agent as its arguments: a held command is refused, whichever
// profile, and still leaves the env.
func TestTakeHeldCommandRefusedOnAConfidentialGuest(t *testing.T) {
	for _, profile := range []string{profileOpen, profileSealed} {
		t.Run(profile, func(t *testing.T) {
			t.Setenv(toolboxProfileEnv, profile)
			t.Setenv(heldCommandEnv, encodeHeld(t, heldArgv))
			got, err := takeHeldCommand()
			if got != nil || err == nil || err.Error() != "held command: a confidential guest runs only the program its init measured" {
				t.Fatalf("take = %q, %v", got, err)
			}
			if _, ok := os.LookupEnv(heldCommandEnv); ok {
				t.Fatalf("%s is still in the env", heldCommandEnv)
			}
		})
	}
}

// startHeldCommand runs the command once, only after the agent has its
// token, and answers an agent with no command so the host can tell.
func TestStartHeldCommand(t *testing.T) {
	old := startHeldCommandFn
	t.Cleanup(func() { startHeldCommandFn = old })
	var mu sync.Mutex
	var starts [][]string
	startHeldCommandFn = func(_ *slog.Logger, argv []string) {
		mu.Lock()
		starts = append(starts, argv)
		mu.Unlock()
	}
	for _, tc := range []struct {
		name        string
		srv         *server
		wantStarted []bool
		wantErr     string
		wantStarts  int
	}{
		{name: "starts once; a repeat is acked and does nothing", srv: &server{authToken: "t", heldCmd: heldArgv}, wantStarted: []bool{true, false}, wantStarts: 1},
		{name: "no identity yet", srv: &server{heldCmd: heldArgv}, wantErr: "no identity yet"},
		{name: "no command held", srv: &server{authToken: "t"}, wantErr: "no command was passed"},
		{name: "the boot word was bad", srv: &server{authToken: "t", heldErr: errors.New("held command: not base64url")}, wantErr: "not base64url"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			starts = nil
			mu.Unlock()
			tc.srv.logger = slog.New(slog.NewTextHandler(io.Discard, nil))
			for i := 0; i < max(len(tc.wantStarted), 1); i++ {
				started, err := tc.srv.startHeldCommand(nil)
				if tc.wantErr != "" {
					if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
						t.Fatalf("err = %v, want %q", err, tc.wantErr)
					}
					continue
				}
				if err != nil || started != tc.wantStarted[i] {
					t.Fatalf("call %d: started=%v err=%v; want %v", i+1, started, err, tc.wantStarted[i])
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if len(starts) != tc.wantStarts {
				t.Fatalf("started %d times, want %d", len(starts), tc.wantStarts)
			}
			if tc.wantStarts > 0 && !slices.Equal(starts[0], heldArgv) {
				t.Fatalf("started %q, want %q", starts[0], heldArgv)
			}
		})
	}
}

// The op over the wire: the agent's own handler starts the command; a
// handler without a starter refuses; an agent without the capability says
// "unknown op", which the host turns into a re-create hint.
func TestVsockStartCommand(t *testing.T) {
	old := startHeldCommandFn
	t.Cleanup(func() { startHeldCommandFn = old })
	started := 0
	startHeldCommandFn = func(*slog.Logger, []string) { started++ }
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	h := newQuiesceHandler(logger, nil, nil)
	h.command = &server{authToken: "t", heldCmd: []string{"sleep", "1"}, logger: logger}
	bare := newQuiesceHandler(logger, nil, nil)
	for _, tc := range []struct {
		name    string
		handler VsockHandler
		wantErr string
	}{
		{name: "starts", handler: h},
		{name: "repeat is acked", handler: h},
		{name: "no starter", handler: bare, wantErr: "cannot start a command"},
		{name: "older agent", handler: &recordingHandler{}, wantErr: `unknown op "start_command"`},
		{name: "no command held", handler: func() VsockHandler {
			x := newQuiesceHandler(logger, nil, nil)
			x.command = &server{authToken: "t"}
			return x
		}(), wantErr: "no command was passed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host, guest := newPipePair()
			done := runHandlerInBackground(t, guest, tc.handler)
			resp := sendVsock(t, host, json.NewDecoder(host), OpStartCommand, nil)
			closePipeWriter(host)
			<-done
			if tc.wantErr == "" {
				if !resp.Ok {
					t.Fatalf("ack = %+v", resp)
				}
				return
			}
			if resp.Ok || !strings.Contains(resp.Error, tc.wantErr) {
				t.Fatalf("ack = %+v, want %q", resp, tc.wantErr)
			}
		})
	}
	if started != 1 {
		t.Fatalf("started %d times, want 1", started)
	}
}

// waitForFile returns path's contents once a child has written them.
func waitForFile(t *testing.T, path string) string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(path); err == nil && len(b) > 0 {
			return string(b)
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s was never written", path)
	return ""
}

// The held command runs with the sandbox env, as in a container, and finds
// a bare program name on a container's default PATH when that env and
// toolboxd (a VM's, started by the kernel with no PATH) set none.
// The main program's log lines say how many arguments it has, never what
// they are: a command can carry a secret, and in a VM toolboxd's log goes
// to the console, which the host keeps (vmm.out).
func TestMainProgramLogNamesNoArgument(t *testing.T) {
	const canary = "s3cr3t-canary-value"
	oldMain := mainProgram
	t.Cleanup(func() {
		mainProgram = oldMain
		userCommandPID.Store(0)
	})
	for _, tc := range []struct {
		name, program, wantLine string
	}{
		{name: "started", program: "sh", wantLine: "user command started"},
		{name: "failed to start", program: filepath.Join(t.TempDir(), "no-such-program"), wantLine: "failed to start user command"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			mainProgram = &mainProgramState{state: mainProgramNone}
			startMainProgram(slog.New(slog.NewTextHandler(&logs, nil)), []string{tc.program, "-c", "exit 0 # " + canary}, os.Environ(), false)
			if pid := int(userCommandPID.Load()); pid > 0 {
				t.Cleanup(func() { _ = syscall.Kill(-pid, syscall.SIGKILL) })
			}
			text := logs.String()
			if !strings.Contains(text, tc.wantLine) || !strings.Contains(text, "args=3") {
				t.Fatalf("log %q lacks %q with args=3", text, tc.wantLine)
			}
			if strings.Contains(text, canary) {
				t.Fatalf("the log carries an argument: %q", text)
			}
		})
	}
}

func TestStartHeldProgramEnv(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	oldMain := mainProgram
	t.Cleanup(func() {
		mainProgram = oldMain
		userCommandPID.Store(0)
		_, _ = sandboxEnv.Replace(nil)
	})
	for _, tc := range []struct {
		name     string
		sandbox  map[string]string
		wantPATH string
		wantVar  string
	}{
		{name: "no PATH anywhere: the default", wantPATH: defaultCommandPath},
		{name: "the sandbox env's PATH and values", sandbox: map[string]string{"PATH": "/usr/bin:/bin", "GREETING": "hi there"}, wantPATH: "/usr/bin:/bin", wantVar: "hi there"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PATH", "")
			t.Setenv(loginshell.Env, "")
			if _, err := sandboxEnv.Replace(tc.sandbox); err != nil {
				t.Fatal(err)
			}
			mainProgram = &mainProgramState{state: mainProgramNone}
			out := filepath.Join(t.TempDir(), "out")
			startHeldProgram(logger, []string{"sh", "-c", `printf '%s|%s' "$PATH" "$GREETING" > ` + out})
			pid := int(userCommandPID.Load())
			t.Cleanup(func() {
				if pid > 0 {
					_ = syscall.Kill(-pid, syscall.SIGKILL)
				}
			})
			if snap := mainProgram.snapshot(); pid <= 0 || snap["state"] == "exited" {
				t.Fatalf("not started: pid %d, %v", pid, snap)
			}
			if got, want := waitForFile(t, out), tc.wantPATH+"|"+tc.wantVar; got != want {
				t.Fatalf("child saw %q, want %q", got, want)
			}
		})
	}
}

type idleVsock struct{}

func (idleVsock) Serve(context.Context) error { return nil }
func (idleVsock) Close() error                { return nil }

// TestMainHoldsTheBootCommand: a VM's toolboxd takes the command toolboxd-init
// passed, starts nothing at boot, and starts it once on start_command. The
// variable is gone from its env by then.
func TestMainHoldsTheBootCommand(t *testing.T) {
	oldArgs := os.Args
	oldSessionsNewFn := sessionsNewFn
	oldStartReaperFn := startReaperFn
	oldStartUserCommandFn := startUserCommandFn
	oldStartHeldCommandFn := startHeldCommandFn
	oldForwardShutdownSignalsFn := forwardShutdownSignalsFn
	oldServeHTTPFn := serveHTTPFn
	oldNetListenFn := netListenFn
	oldNewVsockServerFn := newVsockServerFn
	t.Cleanup(func() {
		os.Args = oldArgs
		sessionsNewFn = oldSessionsNewFn
		startReaperFn = oldStartReaperFn
		startUserCommandFn = oldStartUserCommandFn
		startHeldCommandFn = oldStartHeldCommandFn
		forwardShutdownSignalsFn = oldForwardShutdownSignalsFn
		serveHTTPFn = oldServeHTTPFn
		netListenFn = oldNetListenFn
		newVsockServerFn = oldNewVsockServerFn
	})
	t.Setenv(heldCommandEnv, encodeHeld(t, heldArgv))
	t.Setenv("SB_TOOLBOX_TOKEN", "boot-token")

	var bootStarts int
	var held [][]string
	startReaperFn = func(*slog.Logger) {}
	forwardShutdownSignalsFn = func(*slog.Logger, *http.Server) {}
	startUserCommandFn = func(*slog.Logger, []string) { bootStarts++ }
	startHeldCommandFn = func(_ *slog.Logger, argv []string) { held = append(held, argv) }
	netListenFn = func(string, string) (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }
	sessionsNewFn = func(logger *slog.Logger, _ sessions.Config) (*sessions.Manager, error) {
		return sessions.New(logger, sessions.Config{SandboxID: "sb", RecordingDir: t.TempDir(), BufferBytes: 1 << 12})
	}
	var handler VsockHandler
	newVsockServerFn = func(_ uint32, h VsockHandler, _ *slog.Logger) (vsockServerAPI, error) {
		handler = h
		return idleVsock{}, nil
	}
	var heldAtServe, envLeft bool
	var startErrs []error
	serveHTTPFn = func(_ *http.Server, ln net.Listener) error {
		heldAtServe = len(held) > 0 || bootStarts > 0
		_, envLeft = os.LookupEnv(heldCommandEnv)
		for range 2 {
			startErrs = append(startErrs, handler.(vsockCommandHandler).OnStartCommand(context.Background(), nil))
		}
		_ = ln.Close()
		return http.ErrServerClosed
	}
	os.Args = []string{"toolboxd"}
	main()

	if heldAtServe || envLeft {
		t.Fatalf("started before start_command=%v, variable left in env=%v", heldAtServe, envLeft)
	}
	if bootStarts != 0 || len(held) != 1 || !slices.Equal(held[0], heldArgv) {
		t.Fatalf("boot starts %d, held starts %q; want 0 and the command once", bootStarts, held)
	}
	for i, err := range startErrs {
		if err != nil {
			t.Fatalf("start_command %d: %v", i+1, err)
		}
	}
}
