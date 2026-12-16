package testport

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
)

// stopTB records Fatal and stops that goroutine. ephemeralTestPort fails
// the test on purpose once every pick has been handed out; the real T
// would end the test before the assertion.
type stopTB struct {
	testing.TB
	msg string
}

func (s *stopTB) Helper() {}

func (s *stopTB) Fatal(args ...any) {
	s.msg = fmt.Sprint(args...)
	runtime.Goexit()
}

// Every ephemeral port is already in the fallback set, so the picker
// cannot return one and has to give up. A listen error is not forced:
// exhausting the process file-descriptor limit would fail the test
// harness's own sockets.
func TestEphemeralTestPortGivesUpWhenEveryPortWasUsed(t *testing.T) {
	testPorts.mu.Lock()
	saved := testPorts.fallback
	filled := make(map[int]bool, 65535)
	for port := 1; port <= 65535; port++ {
		filled[port] = true
	}
	testPorts.fallback = filled
	tb := &stopTB{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		ephemeralTestPort(tb, false)
	}()
	<-done
	testPorts.fallback = saved
	testPorts.mu.Unlock()
	if !strings.Contains(tb.msg, "no free loopback port") {
		t.Fatalf("fatal = %q", tb.msg)
	}
}
