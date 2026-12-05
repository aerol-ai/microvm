package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestQuiesceHandlerOnPing(t *testing.T) {
	h := newQuiesceHandler(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil)
	if err := h.OnPing(t.Context()); err != nil {
		t.Fatalf("OnPing: %v", err)
	}
}

func TestStartUserCommand_StartAndFailure(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	userCommandPID.Store(0)
	startUserCommand(logger, []string{"/bin/sh", "-c", "sleep 30"})
	if userCommandPID.Load() <= 0 {
		t.Fatal("userCommandPID was not set")
	}
	_ = syscall.Kill(-int(userCommandPID.Load()), syscall.SIGKILL)
	userCommandPID.Store(0)

	startUserCommand(logger, []string{"/definitely/missing-command"})
	if userCommandPID.Load() != 0 {
		t.Fatalf("userCommandPID after failed start = %d, want 0", userCommandPID.Load())
	}
}

func TestMainVersionSubprocess(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=TestHelperProcessMainVersion", "--", "--version")
	cmd.Env = append(os.Environ(), "GO_WANT_HELPER_PROCESS_MAIN_VERSION=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("version helper failed: %v: %s", err, out)
	}
	if strings.TrimSpace(string(out)) == "" {
		t.Fatal("version output was empty")
	}
}

func TestHelperProcessMainVersion(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS_MAIN_VERSION") != "1" {
		return
	}
	os.Args = []string{"toolboxd", "--version"}
	main()
	os.Exit(0)
}

func TestForwardShutdownSignalsSubprocess(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=TestHelperProcessForwardShutdownSignals")
	cmd.Env = append(os.Environ(), "GO_WANT_HELPER_PROCESS_FORWARD_SHUTDOWN=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("forwardShutdownSignals helper failed: %v: %s", err, out)
	}
}

func TestHelperProcessForwardShutdownSignals(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS_FORWARD_SHUTDOWN") != "1" {
		return
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := &http.Server{Addr: "127.0.0.1:0", Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})}
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		os.Exit(2)
	}
	shutDown := make(chan struct{})
	srv.RegisterOnShutdown(func() { close(shutDown) })
	go srv.Serve(ln)
	// Registered once it returns, so the SIGTERM below is caught.
	forwardShutdownSignals(logger, srv)
	_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
	select {
	case <-shutDown:
		os.Exit(0)
	case <-time.After(30 * time.Second):
		os.Exit(3)
	}
}

// helperOutput collects a helper process's output and closes ready once
// the output holds the line the test waits for.
type helperOutput struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	want  string
	ready chan struct{}
	once  sync.Once
}

func newHelperOutput(want string) *helperOutput {
	return &helperOutput{want: want, ready: make(chan struct{})}
}

func (o *helperOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.buf.Write(p)
	if strings.Contains(o.buf.String(), o.want) {
		o.once.Do(func() { close(o.ready) })
	}
	return len(p), nil
}

func (o *helperOutput) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.String()
}

// userCommandEndWait is how long a stopped helper's user command may
// outlive it. The command writes to the helper's output, so the output
// stays open while the command runs, and cmd.Wait waits this long for it
// (exec.Cmd.WaitDelay).
const userCommandEndWait = 10 * time.Second

// stopHelperWhenListening starts cmd, waits until it logs "toolboxd
// listening", sends it SIGTERM, and returns its output once it has exited
// (waitHelperStopped). A SIGTERM sent on a timer instead could come before
// main set up its stop handler.
func stopHelperWhenListening(t *testing.T, cmd *exec.Cmd) string {
	t.Helper()
	out := newHelperOutput("toolboxd listening")
	cmd.Stdout = out
	cmd.Stderr = out
	cmd.WaitDelay = userCommandEndWait
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	select {
	case <-out.ready:
	case err := <-exited:
		t.Fatalf("helper exited before it was listening: %v output=%s", err, out.String())
	case <-time.After(60 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("helper not listening after 60s: output=%s", out.String())
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("signal helper: %v", err)
	}
	waitHelperStopped(t, cmd, exited, out)
	return out.String()
}

// waitHelperStopped waits for a helper that was sent SIGTERM. It fails with
// the helper's output if the helper does not exit 0 within 30 s, or if the
// helper's user command still runs userCommandEndWait after the helper
// exited: toolboxd did not pass the stop on to it.
func waitHelperStopped(t *testing.T, cmd *exec.Cmd, exited <-chan error, out *helperOutput) {
	t.Helper()
	select {
	case err := <-exited:
		switch {
		case errors.Is(err, exec.ErrWaitDelay):
			t.Fatalf("toolboxd exited, but its user command still ran %s later: the SIGTERM did not reach it. output=%s",
				userCommandEndWait, out.String())
		case err != nil:
			t.Fatalf("wait helper: %v output=%s", err, out.String())
		}
	case <-time.After(30 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("helper still running 30s after SIGTERM: output=%s", out.String())
	}
}

func TestMainServeSubprocess(t *testing.T) {
	recordingDir := filepath.Join(t.TempDir(), "recordings")
	cmd := exec.Command(os.Args[0], "-test.run=TestHelperProcessMainServe")
	cmd.Env = append(os.Environ(),
		"GO_WANT_HELPER_PROCESS_MAIN_SERVE=1",
		"SB_TOOLBOX_PORT=0",
		"SB_RECORDING_DIR="+recordingDir,
		"SB_RECORDING_RETENTION=1h",
	)
	text := stopHelperWhenListening(t, cmd)
	if !strings.Contains(text, "toolboxd listening") {
		t.Fatalf("helper output missing startup log: %s", text)
	}
}

func TestHelperProcessMainServe(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS_MAIN_SERVE") != "1" {
		return
	}
	os.Args = []string{"toolboxd"}
	main()
	os.Exit(0)
}

// The stop reaches the user command: toolboxd sends it on to the command's
// process group, so the command ends with toolboxd (waitHelperStopped).
func TestMainServeWithUserCommandSubprocess(t *testing.T) {
	recordingDir := filepath.Join(t.TempDir(), "recordings")
	cmd := exec.Command(os.Args[0], "-test.run=TestHelperProcessMainServeWithUserCommand")
	cmd.Env = append(os.Environ(),
		"GO_WANT_HELPER_PROCESS_MAIN_SERVE_WITH_USER_COMMAND=1",
		"SB_TOOLBOX_PORT=0",
		"SB_RECORDING_DIR="+recordingDir,
	)
	text := stopHelperWhenListening(t, cmd)
	if !strings.Contains(text, "user command started") {
		t.Fatalf("helper output missing user command startup log: %s", text)
	}
}

func TestHelperProcessMainServeWithUserCommand(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS_MAIN_SERVE_WITH_USER_COMMAND") != "1" {
		return
	}
	os.Args = []string{"toolboxd", "/bin/sh", "-c", "sleep 30"}
	main()
	os.Exit(0)
}

func TestStartReaperSubprocess(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=TestHelperProcessStartReaper")
	cmd.Env = append(os.Environ(), "GO_WANT_HELPER_PROCESS_START_REAPER=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("startReaper helper failed: %v: %s", err, out)
	}
}

func TestHelperProcessStartReaper(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS_START_REAPER") != "1" {
		return
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	startReaper(logger)

	waitPIDCleared := func() {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && userCommandPID.Load() != 0 {
			time.Sleep(5 * time.Millisecond)
		}
		if userCommandPID.Load() != 0 {
			os.Exit(3)
		}
	}

	// Registered exec child: the reaper must hand the status back (tracked
	// branch) instead of logging it as an orphan.
	tracked, err := startTracked(exec.Command("/bin/sh", "-c", "exit 0"))
	if err != nil {
		os.Exit(2)
	}

	// User command that exits on its own. Hold it until the pid is published,
	// or a fast exit can be reaped before userCommandPID is set.
	cmdExit := exec.Command("/bin/sh", "-c", "read line; exit 0")
	stdin, err := cmdExit.StdinPipe()
	if err != nil {
		os.Exit(2)
	}
	// As startUserCommand does: the main program's pid is recorded under
	// its lock, which is what the reaper matches on (main_program.go).
	mainProgram.lockForStart()
	if err := cmdExit.Start(); err != nil {
		os.Exit(2)
	}
	userCommandPID.Store(int64(cmdExit.Process.Pid))
	mainProgram.started(cmdExit.Process.Pid)
	_, _ = stdin.Write([]byte("\n"))
	_ = stdin.Close()
	waitPIDCleared()
	if snap := mainProgram.snapshot(); snap["state"] != mainProgramExited || snap["exit_code"] != 0 {
		os.Exit(4)
	}

	// User command killed by a signal.
	cmdKill := exec.Command("/bin/sh", "-c", "sleep 30")
	mainProgram.lockForStart()
	if err := cmdKill.Start(); err != nil {
		os.Exit(2)
	}
	userCommandPID.Store(int64(cmdKill.Process.Pid))
	mainProgram.started(cmdKill.Process.Pid)
	_ = syscall.Kill(cmdKill.Process.Pid, syscall.SIGKILL)
	waitPIDCleared()
	if snap := mainProgram.snapshot(); snap["state"] != mainProgramKilled || snap["exit_code"] != 137 || snap["signal"] != "SIGKILL" {
		os.Exit(5)
	}

	// A main program that exits before its pid is recorded: the reaper
	// reaps it while startUserCommand still holds the lock, waits, and
	// then knows it as the main program, not an orphan.
	mainProgram.lockForStart()
	fast := exec.Command("/bin/sh", "-c", "exit 7")
	if err := fast.Start(); err != nil {
		os.Exit(2)
	}
	time.Sleep(100 * time.Millisecond)
	userCommandPID.Store(int64(fast.Process.Pid))
	mainProgram.started(fast.Process.Pid)
	waitPIDCleared()
	if snap := mainProgram.snapshot(); snap["state"] != mainProgramExited || snap["exit_code"] != 7 {
		os.Exit(6)
	}

	// Untracked orphan.
	cmd2 := exec.Command("/bin/sh", "-c", "exit 0")
	if err := cmd2.Start(); err != nil {
		os.Exit(2)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		execChildren.mu.Lock()
		_, stillTracked := execChildren.byPID[tracked.pid]
		execChildren.mu.Unlock()
		if !stillTracked {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	execChildren.mu.Lock()
	_, stillTracked := execChildren.byPID[tracked.pid]
	execChildren.mu.Unlock()
	if stillTracked {
		os.Exit(3)
	}
	_ = tracked.wait()
	// Let the orphan's SIGCHLD land before the process exits.
	time.Sleep(50 * time.Millisecond)
	os.Exit(0)
}

func TestEnvdProcessStartConflictAndPtyInputBranches(t *testing.T) {
	srv := newEnvdTestServer(t)
	h := authedRoutes(srv)

	startPTYBody, _ := json.Marshal(map[string]any{
		"process": map[string]any{"cmd": "/bin/sh", "args": []string{"-c", "cat"}},
		"tag":     "pty-proc",
		"pty":     map[string]any{"size": map[string]any{"cols": 80, "rows": 24}},
	})
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, envdPrefix+"/process.Process/Start", bytes.NewReader(encodeConnectEnvelopeForTest(startPTYBody)))
	req.Header.Set("Authorization", "Bearer toolbox-token")
	req.Header.Set("Content-Type", "application/connect+json")
	go h.ServeHTTP(rr, req)
	waitForEnvdStateTag(t, srv, "pty-proc")

	t.Run("start_conflict", func(t *testing.T) {
		conflictBody, _ := json.Marshal(map[string]any{
			"process": map[string]any{"cmd": "/bin/sh", "args": []string{"-c", "sleep 1"}},
			"tag":     "pty-proc",
		})
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, envdPrefix+"/process.Process/Start", bytes.NewReader(encodeConnectEnvelopeForTest(conflictBody)))
		req.Header.Set("Authorization", "Bearer toolbox-token")
		req.Header.Set("Content-Type", "application/connect+json")
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusConflict {
			t.Fatalf("conflict start status = %d body=%s", rr.Code, rr.Body.String())
		}
	})

	t.Run("pty_process_rejects_stdin_payload", func(t *testing.T) {
		body := `{"process":{"tag":"pty-proc"},"input":{"stdin":"` + base64.StdEncoding.EncodeToString([]byte("abc")) + `"}}`
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, envdPrefix+"/process.Process/SendInput", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer toolbox-token")
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("stdin-to-pty status = %d body=%s", rr.Code, rr.Body.String())
		}
	})

	t.Run("pty_resize_invalid", func(t *testing.T) {
		body := `{"process":{"tag":"pty-proc"},"pty":{"size":{"cols":0,"rows":0}}}`
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, envdPrefix+"/process.Process/Update", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer toolbox-token")
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("invalid PTY resize status = %d body=%s", rr.Code, rr.Body.String())
		}
	})

	t.Run("invalid_signal_payload", func(t *testing.T) {
		body := `{"process":{"tag":"pty-proc"},"signal":"NOPE"}`
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, envdPrefix+"/process.Process/SendSignal", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer toolbox-token")
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("invalid signal status = %d body=%s", rr.Code, rr.Body.String())
		}
	})
}

func TestEnvdConnectKeepaliveAndCloseStdinNoop(t *testing.T) {
	srv := newEnvdTestServer(t)
	h := authedRoutes(srv)

	root := t.TempDir()
	startBody, _ := json.Marshal(map[string]any{
		"process": map[string]any{"cmd": "/bin/sh", "args": []string{"-c", "sleep 2"}, "cwd": root},
		"tag":     "keepalive-proc",
	})
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, envdPrefix+"/process.Process/Start", bytes.NewReader(encodeConnectEnvelopeForTest(startBody)))
	req.Header.Set("Authorization", "Bearer toolbox-token")
	req.Header.Set("Content-Type", "application/connect+json")
	go h.ServeHTTP(rr, req)
	waitForEnvdStateTag(t, srv, "keepalive-proc")

	connectReqBody, _ := json.Marshal(map[string]any{"process": map[string]any{"tag": "keepalive-proc"}})
	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, envdPrefix+"/process.Process/Connect", bytes.NewReader(encodeConnectEnvelopeForTest(connectReqBody)))
	req.Header.Set("Authorization", "Bearer toolbox-token")
	req.Header.Set("Content-Type", "application/connect+json")
	req.Header.Set("Keepalive-Ping-Interval", "1")
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("connect status = %d body=%s", rr.Code, rr.Body.String())
	}
	envelopes := decodeConnectEnvelopesForTest(t, rr.Body.Bytes())
	sawKeepalive := false
	for _, envelope := range envelopes {
		var event envdProcessStreamResponse
		if len(envelope.Payload) == 0 {
			continue
		}
		if err := json.Unmarshal(envelope.Payload, &event); err == nil && event.Event.Keepalive != nil {
			sawKeepalive = true
			break
		}
	}
	if !sawKeepalive {
		t.Fatalf("expected keepalive event in envelopes: %+v", envelopes)
	}
}

func TestEnvdCloseStdinNoopWhileRunning(t *testing.T) {
	srv := newEnvdTestServer(t)
	h := authedRoutes(srv)

	startBody, _ := json.Marshal(map[string]any{
		"process": map[string]any{"cmd": "/bin/sh", "args": []string{"-c", "sleep 30"}},
		"tag":     "close-stdin-noop",
	})
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, envdPrefix+"/process.Process/Start", bytes.NewReader(encodeConnectEnvelopeForTest(startBody)))
	req.Header.Set("Authorization", "Bearer toolbox-token")
	req.Header.Set("Content-Type", "application/connect+json")
	go h.ServeHTTP(rr, req)
	waitForEnvdStateTag(t, srv, "close-stdin-noop")

	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, envdPrefix+"/process.Process/CloseStdin", strings.NewReader(`{"process":{"tag":"close-stdin-noop"}}`))
	req.Header.Set("Authorization", "Bearer toolbox-token")
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("close stdin noop status = %d", rr.Code)
	}
}

func TestExecStreamAdditionalBranches(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := &server{logger: logger}
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.handleExecStream(w, r)
	}))
	defer httpSrv.Close()

	t.Run("missing_command", func(t *testing.T) {
		wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http")
		conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if err := conn.WriteJSON(map[string]any{"tty": false}); err != nil {
			t.Fatalf("write start: %v", err)
		}
		msgType, payload, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if msgType != websocket.TextMessage || !strings.Contains(string(payload), "command is required") {
			t.Fatalf("unexpected payload: %s", payload)
		}
	})

	t.Run("bad_workdir_pipe", func(t *testing.T) {
		wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http")
		conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if err := conn.WriteJSON(map[string]any{"command": "echo hi", "tty": false, "workdir": "/definitely/missing/workdir"}); err != nil {
			t.Fatalf("write start: %v", err)
		}
		_, payload, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if !strings.Contains(string(payload), "start:") {
			t.Fatalf("unexpected payload: %s", payload)
		}
	})

	t.Run("bad_workdir_pty", func(t *testing.T) {
		wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http")
		conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if err := conn.WriteJSON(map[string]any{"command": "echo hi", "tty": true, "workdir": "/definitely/missing/workdir"}); err != nil {
			t.Fatalf("write start: %v", err)
		}
		_, payload, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if !strings.Contains(string(payload), "start pty:") {
			t.Fatalf("unexpected payload: %s", payload)
		}
	})
}
