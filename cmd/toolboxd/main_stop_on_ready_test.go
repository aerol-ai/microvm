//go:build linux

package main

import (
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/cmd/toolboxd/sessions"
	"github.com/aerol-ai/microvm/pkg/readyproto"
)

// The create returns once toolboxd pushes readiness, so a stop can come
// right after the push, before main has started the user command. toolboxd
// must handle that stop: exit 0, not start the user command (it would never
// get the signal), and leave nothing running. The helper holds main in the
// session setup, which comes after the push and before the user command,
// until the stop has been handled. So the stop lands in that gap every run.
func TestMainHandlesAStopSentOnReadiness(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "ready.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcessMainStopOnReady$")
	cmd.Env = append(os.Environ(),
		"GO_WANT_HELPER_PROCESS_STOP_ON_READY=1",
		"SB_TOOLBOX_PORT=0",
		"SB_RECORDING_DIR="+filepath.Join(dir, "recordings"),
		"SB_READY_SOCKET="+sock,
		"SB_READY_NONCE=nonce-1",
		"SB_TOOLBOX_TOKEN=token-1",
		"SB_SANDBOX_ID=sb-stop-on-ready",
	)
	out := newHelperOutput("toolboxd received shutdown signal")
	cmd.Stdout, cmd.Stderr = out, out
	cmd.WaitDelay = userCommandEndWait
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	pushed := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			pushed <- err
			return
		}
		defer conn.Close()
		_, err = readyproto.Decode(conn)
		pushed <- err
	}()
	select {
	case err := <-pushed:
		if err != nil {
			_ = cmd.Process.Kill()
			t.Fatalf("readiness push: %v output=%s", err, out.String())
		}
	case err := <-exited:
		t.Fatalf("helper exited before it pushed readiness: %v output=%s", err, out.String())
	case <-time.After(60 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("no readiness push after 60s: output=%s", out.String())
	}

	// The create has returned; the user stops the sandbox at once.
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("signal helper: %v", err)
	}
	waitHelperStopped(t, cmd, exited, out)

	text := out.String()
	if !strings.Contains(text, "toolboxd received shutdown signal") {
		t.Fatalf("toolboxd exited without handling the stop: output=%s", text)
	}
	if strings.Contains(text, "user command started") || !strings.Contains(text, "user command not started") {
		t.Fatalf("toolboxd started its user command after it handled the stop: output=%s", text)
	}
}

func TestHelperProcessMainStopOnReady(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS_STOP_ON_READY") != "1" {
		return
	}
	setUpSessions := sessionsNewFn
	sessionsNewFn = func(logger *slog.Logger, cfg sessions.Config) (*sessions.Manager, error) {
		// The 30 s cap only keeps a broken build from waiting forever;
		// the test fails on its own clock first.
		for deadline := time.Now().Add(30 * time.Second); !stopHandled() && time.Now().Before(deadline); {
			time.Sleep(5 * time.Millisecond)
		}
		return setUpSessions(logger, cfg)
	}
	os.Args = []string{"toolboxd", "/bin/sh", "-c", "sleep 30"}
	main()
	os.Exit(0)
}

// stopHandled reports whether toolboxd's stop handler has run
// (forwardShutdownSignals).
func stopHandled() bool {
	mainProgram.mu.Lock()
	defer mainProgram.mu.Unlock()
	return mainProgram.stopping
}
