//go:build !windows

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/agenttools/agenttoolstest"
)

// The real notifyInterrupts: the first SIGINT cancels the context, and a
// second goes to the withSecondInterrupt handler. Without one, a second
// signal ends the process (TestNotifyInterruptsSecondSignalEnds).
func TestNotifyInterruptsSecondSignal(t *testing.T) {
	got := make(chan os.Signal, 1)
	ctx, received, stop := notifyInterrupts(withSecondInterrupt(context.Background(), func(sig os.Signal) { got <- sig }))
	defer stop()
	if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the first SIGINT did not cancel the context")
	}
	if received() != os.Interrupt {
		t.Fatalf("received %v", received())
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	select {
	case sig := <-got:
		if sig != os.Interrupt {
			t.Fatalf("second signal %v", sig)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the second SIGINT did not reach the handler")
	}
}

// verifyTwiceChild marks the child process of
// TestK8sVerifySecondSignalExits.
const verifyTwiceChild = "AEROLVM_TEST_VERIFY_TWICE_CHILD"

// k8s verify's second Ctrl-C, in a real process with real signals: the
// first stops the run, and the second, while the probe sandbox is still
// held, goes to verify's handler, which names what may be left and ends
// the process with 130 at once. Without the handler the second SIGINT
// would end the child by the signal, with no note; a handler that did not
// exit would let verify run on and return (the child then exits 3).
func TestK8sVerifySecondSignalExits(t *testing.T) {
	if os.Getenv(verifyTwiceChild) == "1" {
		h := newHarness(t)
		h.app.notifySignals = notifyInterrupts
		h.app.stderr = os.Stderr
		k8sRealProbes(t, nil)
		h.fake.Observe(func(s *agenttoolstest.Server) {
			s.ExecFunc = func(_ string, _ io.Reader, _ func(byte, []byte), killed <-chan struct{}) (int, string) {
				fmt.Println("held")
				<-killed
				fmt.Println("killed")
				// The probe sandbox stays held: only a second Ctrl-C that
				// exits at once ends the child before this does.
				time.Sleep(30 * time.Second)
				return 137, "KILL"
			}
		})
		code := h.run("k8s", "verify")
		fmt.Println("verify returned", code)
		os.Exit(3)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestK8sVerifySecondSignalExits$", "-test.count=1")
	cmd.Env = append(os.Environ(), verifyTwiceChild+"=1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// A child stuck anywhere is killed, which ends its stdout and so any
	// wait below.
	stuck := time.AfterFunc(60*time.Second, func() { _ = cmd.Process.Kill() })
	defer stuck.Stop()
	lines := bufio.NewScanner(stdout)
	waitFor := func(line string) {
		t.Helper()
		for lines.Scan() {
			if lines.Text() == line {
				return
			}
		}
		_ = cmd.Wait()
		t.Fatalf("the child never said %q\n%s", line, stderr.String())
	}
	waitFor("held")
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	waitFor("killed")
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() {
		_, _ = io.Copy(io.Discard, stdout)
		ended <- cmd.Wait()
	}()
	select {
	case err = <-ended:
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		<-ended
		t.Fatalf("verify did not stop at once on the second SIGINT\n%s", stderr.String())
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != signalExit(os.Interrupt) {
		t.Fatalf("the child ended with %v, want exit %d\n%s", err, signalExit(os.Interrupt), stderr.String())
	}
	if want := "aerolvm: k8s verify stopped at once (interrupt); these probe sandboxes may be left: agent-"; !strings.Contains(stderr.String(), want) {
		t.Fatalf("stderr %q, want %q", stderr.String(), want)
	}
}
