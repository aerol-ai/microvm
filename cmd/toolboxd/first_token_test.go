package main

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// heldStarts gives a test a fresh first-token latch and main program, and
// counts the program starts startProgram makes.
func heldStarts(t *testing.T) *atomic.Int32 {
	t.Helper()
	prevLatch, prevMain, prevStart, prevWait := firstToken, mainProgram, startUserCommandFn, firstTokenWait
	firstToken = newTokenLatch()
	mainProgram = &mainProgramState{state: mainProgramNone}
	var starts atomic.Int32
	startUserCommandFn = func(*slog.Logger, []string) { starts.Add(1) }
	t.Cleanup(func() {
		firstToken, mainProgram, startUserCommandFn, firstTokenWait = prevLatch, prevMain, prevStart, prevWait
	})
	return &starts
}

// identityEnv sets the env a sandbox with a cloud identity carries: on a
// confidential guest only its measured init can set the AEROLVM_ name.
func identityEnv(t *testing.T, aerolvm, aws string) {
	t.Helper()
	t.Setenv("AEROLVM_IDENTITY_TOKEN_FILE", aerolvm)
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", aws)
}

func waitStarts(t *testing.T, starts *atomic.Int32, want int32) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); starts.Load() != want; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d program starts, want %d", starts.Load(), want)
		}
	}
}

const tokenPath = "/run/aerolvm/identity/token"

// Only a confidential guest whose measured init gave it a cloud identity
// holds its program for the first token. Every other agent starts its
// program at once, before startProgram returns, identity or not: a Docker
// or gVisor container, a KVM Firecracker guest, a warm pool's container.
func TestOnlyAConfidentialGuestWithAnIdentityHoldsItsProgram(t *testing.T) {
	for _, tc := range []struct {
		name         string
		profile      string
		aerolvm, aws string
		parked       bool
		holds        bool
	}{
		{name: "docker container with an identity", aerolvm: tokenPath, aws: tokenPath},
		{name: "KVM Firecracker guest with an identity", aerolvm: tokenPath, aws: tokenPath},
		{name: "warm pool container with an identity", aerolvm: tokenPath, aws: tokenPath, parked: true},
		{name: "KVM Firecracker guest with no identity"},
		{name: "confidential guest with no identity", profile: profileSealed},
		{name: "confidential guest whose image set the AWS name only", profile: profileSealed, aws: "/tmp/token"},
		{name: "sealed confidential guest with an identity", profile: profileSealed, aerolvm: tokenPath, aws: tokenPath, holds: true},
		{name: "open confidential guest with an identity", profile: profileOpen, aerolvm: tokenPath, aws: tokenPath, holds: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withProfile(t, tc.profile)
			identityEnv(t, tc.aerolvm, tc.aws)
			if tc.parked {
				t.Setenv("SB_POOL_PARKED", "1")
			}
			starts := heldStarts(t)
			if got := holdsForFirstToken(toolboxProfile, os.Getenv); got != tc.holds {
				t.Fatalf("holdsForFirstToken = %v, want %v", got, tc.holds)
			}
			startProgram(slog.New(slog.DiscardHandler), []string{"prog"})
			if !tc.holds {
				if n := starts.Load(); n != 1 {
					t.Fatalf("%d program starts as startProgram returned, want 1 at once", n)
				}
				return
			}
			time.Sleep(50 * time.Millisecond)
			if n := starts.Load(); n != 0 {
				t.Fatalf("the program started before its first token (%d starts)", n)
			}
			firstToken.written()
			waitStarts(t, starts, 1)
		})
	}
}

// The wait itself: a token, the limit or a stop ends it, and a stop wins.
// Each end but a stop starts the program, with one log line saying why.
func TestWaitForFirstToken(t *testing.T) {
	closed := func() chan struct{} { c := make(chan struct{}); close(c); return c }
	later := func(d time.Duration) chan struct{} {
		c := make(chan struct{})
		time.AfterFunc(d, func() { close(c) })
		return c
	}
	for _, tc := range []struct {
		name          string
		written, stop chan struct{}
		wait          time.Duration
		start         bool
		log           string
	}{
		{"the token arrives", later(20 * time.Millisecond), make(chan struct{}), 10 * time.Second, true, "identity token in place"},
		{"no token within the limit", make(chan struct{}), make(chan struct{}), 30 * time.Millisecond, true, "no identity token yet"},
		{"a stop during the wait", make(chan struct{}), later(20 * time.Millisecond), 10 * time.Second, false, "toolboxd is stopping"},
		{"a stop and a token at once", closed(), closed(), 10 * time.Second, false, "toolboxd is stopping"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&buf, nil))
			began := time.Now()
			if got := waitForFirstToken(logger, tc.written, tc.stop, tc.wait); got != tc.start {
				t.Fatalf("start = %v, want %v", got, tc.start)
			}
			if took := time.Since(began); took > 5*time.Second {
				t.Fatalf("the wait took %s", took)
			}
			if lines := strings.Count(strings.TrimSpace(buf.String()), "\n") + 1; lines != 1 || !strings.Contains(buf.String(), tc.log) {
				t.Fatalf("log = %q, want one line with %q", buf.String(), tc.log)
			}
		})
	}
}

// The program waits for this agent's own write of this boot's token, not
// for the file: after a start the file still holds the old token. A
// sealed token that is refused does not release it; one that is written
// does.
func TestHeldProgramStartsOnThisAgentsOwnToken(t *testing.T) {
	withProfile(t, profileSealed)
	dir := withIdentityTokenDir(t)
	identityEnv(t, tokenPath, tokenPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, identityTokenName), []byte("the token from before the stop"), 0o644); err != nil {
		t.Fatal(err)
	}
	starts := heldStarts(t)
	f := withFakeNSM(t)
	h := authedRoutes(newDaytonaTestServer(t))

	startProgram(slog.New(slog.DiscardHandler), []string{"prog"})
	time.Sleep(100 * time.Millisecond)
	if n := starts.Load(); n != 0 {
		t.Fatalf("the old token file started the program (%d starts)", n)
	}
	kid, _ := attest(t, h, f, "n")
	if rr := post(h, sealedTokenPath, `{"key_id":"`+kid+`","sealed":"QUIwMQ=="}`); rr.Code == 204 {
		t.Fatal("a broken box was taken")
	}
	time.Sleep(50 * time.Millisecond)
	if n := starts.Load(); n != 0 {
		t.Fatalf("a refused token started the program (%d starts)", n)
	}
	kid, _ = attest(t, h, f, "n")
	if rr := post(h, sealedTokenPath, `{"key_id":"`+kid+`","sealed":"`+sealFor(t, f, testJWT)+`"}`); rr.Code != 204 {
		t.Fatalf("sealed token = %d %s", rr.Code, rr.Body)
	}
	waitStarts(t, starts, 1)
}

// A stop (SIGTERM through forwardShutdownSignals) during the wait ends it
// and starts nothing, then or later: not when the token comes after, and
// not when the limit passes.
func TestStopDuringTheWaitStartsNothing(t *testing.T) {
	withProfile(t, profileSealed)
	identityEnv(t, tokenPath, tokenPath)
	starts := heldStarts(t)
	firstTokenWait = 100 * time.Millisecond
	startProgram(slog.New(slog.DiscardHandler), []string{"prog"})
	mainProgram.markStopping()
	firstToken.written()
	time.Sleep(300 * time.Millisecond)
	if n := starts.Load(); n != 0 {
		t.Fatalf("the program started after the stop (%d starts)", n)
	}
}

// The stop channel works on a zero value, closes once on the first stop,
// and is closed for a caller that asks after the stop.
func TestMainProgramStoppingChannel(t *testing.T) {
	m := &mainProgramState{state: mainProgramNone}
	ch := m.stoppingCh()
	select {
	case <-ch:
		t.Fatal("closed before any stop")
	default:
	}
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() { defer wg.Done(); m.markStopping() }()
	}
	wg.Wait()
	<-ch
	<-(&mainProgramState{state: mainProgramNone, stopping: true}).stoppingCh()
}
