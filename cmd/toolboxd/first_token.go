package main

import (
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"
)

// The program waits for its first token on a confidential guest with a
// cloud identity (plans/security-gaps-m1-m4.md §5.2 point 4). sandboxd
// delivers a token only after the create (or the start) has answered, and
// only sealed to a key this agent makes (confidential.go), so a program
// started at once found the token file missing on a first start, or
// holding the previous boot's token, perhaps expired, after a start, and
// its first AWS call failed. So the agent starts the program only once it
// has written this boot's first token, or after firstTokenWait, whichever
// comes first.
//
// The wait runs on its own goroutine: the token arrives through this
// agent's HTTP routes, which main serves only after it has started the
// program. It wakes on this agent's own write (handleSealedToken), never
// on the file being there, which after a start it already is. A stop
// during the wait ends it, and the program is not started.

// firstTokenPushWindow is sandboxd's first-push window and firstTokenMargin
// the time this agent waits past it (internal/service identity_push.go
// identityPushWindow and firstTokenMargin; integration-tests/safety keeps
// each pair equal). sandboxd uses the same sum for how long a wake waits
// for a port.
const (
	firstTokenPushWindow = 60 * time.Second
	firstTokenMargin     = 5 * time.Second
)

// firstTokenWait bounds the wait. This agent's clock starts when it does,
// sandboxd's window only once the create or the start has answered, a
// little later; the margin keeps the agent waiting until sandboxd has
// stopped pushing. Past that, sandboxd's refresher owns delivery, every
// five minutes, so a longer wait would hold the program for minutes. A var
// so tests can shorten it.
var firstTokenWait = firstTokenPushWindow + firstTokenMargin

// tokenLatch is closed once this agent has written a token.
type tokenLatch struct {
	once sync.Once
	ch   chan struct{}
}

func newTokenLatch() *tokenLatch { return &tokenLatch{ch: make(chan struct{})} }

func (l *tokenLatch) written() { l.once.Do(func() { close(l.ch) }) }

// firstToken is this boot's latch; handleSealedToken releases it.
var firstToken = newTokenLatch()

// holdsForFirstToken reports whether the program waits for its first
// token: a confidential guest (profile, its measured profile, is set) whose
// measured init gave the program a cloud identity. AEROLVM_IDENTITY_TOKEN_FILE
// is the proof of the second: a confidential guest takes no AEROLVM_ name
// from its image (cmd/aerolvm-guest-init reservedEnv), and the init sets
// it, with AWS_WEB_IDENTITY_TOKEN_FILE, only for a guest with a KMS key
// and role. Every other agent (Docker, gVisor, a KVM Firecracker guest, a
// warm pool's) is started with no profile and starts its program at once,
// with an identity or without one. On Docker and containerd a create's own
// env reaches the agent's env too, so a tenant could set these names on its
// own sandbox; that only makes its own program wait, for firstTokenWait at
// most (TODOS.md: refuse SB_ and AEROLVM_ names in a plain create's env).
func holdsForFirstToken(profile string, getenv func(string) string) bool {
	return profile != "" &&
		strings.TrimSpace(getenv("AEROLVM_IDENTITY_TOKEN_FILE")) != "" &&
		strings.TrimSpace(getenv("AWS_WEB_IDENTITY_TOKEN_FILE")) != ""
}

// startProgram starts the sandbox's program with args: at once, or, on a
// guest that holds it for its first token, from a goroutine once the wait
// ends, and not at all if toolboxd is stopping by then.
func startProgram(logger *slog.Logger, args []string) {
	if !holdsForFirstToken(toolboxProfile, os.Getenv) {
		startUserCommandFn(logger, args)
		return
	}
	written, stop := firstToken.ch, mainProgram.stoppingCh()
	wait, start := firstTokenWait, startUserCommandFn
	go func() {
		if waitForFirstToken(logger, written, stop, wait) {
			start(logger, args)
		}
	}()
}

// waitForFirstToken waits until written is closed, wait has passed or stop
// is closed, and reports whether the program should start: not when
// toolboxd is stopping, even if a token came at the same moment
// (startMainProgram's lockForStart refuses that start too).
func waitForFirstToken(logger *slog.Logger, written, stop <-chan struct{}, wait time.Duration) bool {
	began := time.Now()
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-written:
	case <-timer.C:
	case <-stop:
	}
	select {
	case <-stop:
		logger.Info("program not started: toolboxd is stopping", "waited_ms", time.Since(began).Milliseconds())
		return false
	default:
	}
	select {
	case <-written:
		logger.Info("identity token in place; starting the program", "waited_ms", time.Since(began).Milliseconds())
	default:
		logger.Warn("no identity token yet; starting the program without one, and its cloud calls fail until the token arrives",
			"waited", wait.String())
	}
	return true
}
