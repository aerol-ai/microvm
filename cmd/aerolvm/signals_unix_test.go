//go:build !windows

package main

import (
	"context"
	"os"
	"os/signal"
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

// Every verb but `k8s verify` sets no handler: the real notifyInterrupts
// then ignores a second SIGINT, and the process lives on to finish its
// clean-up (`aerolvm shell` puts the terminal back from raw mode). Calling
// a nil handler would panic in the signal goroutine and end the process,
// this test binary with it.
func TestNotifyInterruptsNoHandlerIgnoresSecond(t *testing.T) {
	ctx, received, stop := notifyInterrupts(context.Background())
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
	// seen hears the second SIGINT too: once it has, notifyInterrupts'
	// channel holds it, and a goroutine that read it would act on it now.
	seen := make(chan os.Signal, 1)
	signal.Notify(seen, os.Interrupt)
	defer signal.Stop(seen)
	if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	select {
	case <-seen:
	case <-time.After(10 * time.Second):
		t.Fatal("the second SIGINT was not delivered")
	}
	time.Sleep(200 * time.Millisecond)
	if received() != os.Interrupt {
		t.Fatalf("after the second SIGINT, received %v", received())
	}
}
