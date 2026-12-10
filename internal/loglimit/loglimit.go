// Package loglimit spaces out log lines that a caller can make as fast as it
// likes. It is shared by the API (pkg/api/apihttp.LogLimiter) and the
// cluster (internal/cluster), which cannot import the API.
package loglimit

import (
	"log/slog"
	"strings"
	"sync"
	"time"
)

// Every spaces out the lines of one Limiter. It is the spacing of the
// cluster's own peer-failure lines (peerTLSLogEverySeconds in
// internal/cluster): a node that is down while clients keep calling leaves
// one line per gap, not one per request.
const Every = 15 * time.Second

// MaxHeldKeys bounds how many held-back keys the next line names. The count
// of held-back lines covers all of them.
const MaxHeldKeys = 10

// Limiter lets one log line through per Every, and remembers the lines it
// held back: the next line that goes out reports how many there were
// ("suppressed") and names up to MaxHeldKeys of their keys ("held_back"),
// so a burst about one node does not hide that another node failed too.
// Use one per kind of line, so one kind never holds back another. The zero
// value is ready to use.
//
// It is for lines that carry what an answer leaves out. Tenants never see
// node names, so a refusal that would name a node, an internal address or a
// cluster error answers in fixed words and logs the detail. A caller can
// repeat such a call as fast as it likes, so the line is spaced out.
//
// The gap is measured on the monotonic clock (time.Now keeps that reading),
// so a step of the wall clock does not move it. A reading earlier than the
// last line's (a clock without a monotonic reading, stepped back) lets the
// line through rather than holding every line until the clock catches up.
// The mutex is only taken on refusal paths, never on a call that succeeds.
type Limiter struct {
	mu         sync.Mutex
	last       time.Time // when the last line went out; zero before the first
	suppressed int64
	held       []string
	now        func() time.Time // tests only; nil means time.Now
}

// Allow reports whether a line about keys may go out now. When it may, it
// returns how many lines were held back since the last one, and the
// distinct keys of those lines in the order they were first held (at most
// MaxHeldKeys). When it may not, it counts the line and keeps its keys.
// Empty keys are ignored.
func (l *Limiter) Allow(keys ...string) (ok bool, suppressed int64, held []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.now != nil {
		now = l.now()
	}
	if !l.last.IsZero() {
		if gap := now.Sub(l.last); gap >= 0 && gap < Every {
			l.suppressed++
			for _, k := range keys {
				l.hold(k)
			}
			return false, 0, nil
		}
	}
	l.last = now
	suppressed, held = l.suppressed, l.held
	l.suppressed, l.held = 0, nil
	return true, suppressed, held
}

// hold keeps k for the next line, once, while there is room. l.mu is held.
func (l *Limiter) hold(k string) {
	if k == "" || len(l.held) >= MaxHeldKeys {
		return
	}
	for _, h := range l.held {
		if h == k {
			return
		}
	}
	l.held = append(l.held, k)
}

// Warn logs msg and args at Warn when Allow lets a line about key through
// (key is what the line is about: a node, a sandbox, a snapshot). The line
// adds "suppressed" and "held_back" when lines were held back. A nil logger
// logs nothing and counts nothing.
func (l *Limiter) Warn(logger *slog.Logger, key, msg string, args ...any) {
	if logger == nil {
		return
	}
	ok, n, held := l.Allow(key)
	if !ok {
		return
	}
	if n > 0 {
		args = append(args, "suppressed", n)
	}
	if len(held) > 0 {
		args = append(args, "held_back", strings.Join(held, ","))
	}
	logger.Warn(msg, args...)
}

// Reset ends the current gap: the next line goes out at once, and reports
// the lines held back so far. Tests use it, so one test's line does not
// hold back the next test's.
func (l *Limiter) Reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.last = time.Time{}
}
