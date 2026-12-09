//go:build !windows

package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// The real notifyInterrupts: the first SIGINT cancels the context, and a
// second goes to the withSecondInterrupt handler; without one, a second
// signal is ignored as before.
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

// noHandlerChild marks the child process of
// TestNotifyInterruptsNoHandlerIgnoresSecond.
const noHandlerChild = "AEROLVM_TEST_NO_HANDLER_CHILD"

// Every verb but `k8s verify` sets no handler: the real notifyInterrupts
// then ignores a second SIGINT, and the process lives on to finish its
// clean-up (`aerolvm shell` puts the terminal back from raw mode). The
// test runs in a child process with nothing else listening for SIGINT, so
// the only thing that keeps the child alive is notifyInterrupts itself: if
// it stopped listening after the first signal, the second would end the
// child ("signal: interrupt"), and if it called a nil handler, the child
// would panic.
func TestNotifyInterruptsNoHandlerIgnoresSecond(t *testing.T) {
	if os.Getenv(noHandlerChild) == "1" {
		ctx, received, stop := notifyInterrupts(context.Background())
		defer stop()
		fmt.Println("listening")
		<-ctx.Done()
		if received() != os.Interrupt {
			t.Fatalf("received %v", received())
		}
		fmt.Println("cancelled")
		// The parent sends the second SIGINT, then closes stdin.
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestNotifyInterruptsNoHandlerIgnoresSecond$", "-test.count=1")
	cmd.Env = append(os.Environ(), noHandlerChild+"=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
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
	stuck := time.AfterFunc(30*time.Second, func() { _ = cmd.Process.Kill() })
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
	waitFor("listening")
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	waitFor("cancelled")
	// Let the signal goroutine settle after the first signal, as a person
	// pressing Ctrl-C twice would.
	time.Sleep(100 * time.Millisecond)
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	// A signal the child no longer catches ends it at once; give it time.
	time.Sleep(200 * time.Millisecond)
	_ = stdin.Close()
	_, _ = io.Copy(io.Discard, stdout)
	if err := cmd.Wait(); err != nil {
		t.Fatalf("the child did not live through a second SIGINT: %v\n%s", err, stderr.String())
	}
}
