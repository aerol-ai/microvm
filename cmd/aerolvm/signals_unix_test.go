//go:build !windows

package main

import (
	"context"
	"os"
	"syscall"
	"testing"
	"time"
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
