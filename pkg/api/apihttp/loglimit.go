package apihttp

import (
	"log/slog"
	"sync/atomic"
	"time"
)

// LogLimitEvery spaces out the lines of one LogLimiter. It is the spacing of
// the cluster's own peer-failure lines (peerTLSLogEverySeconds in
// internal/cluster): a node that is down while clients keep calling leaves
// one line per gap, not one per request.
const LogLimitEvery = 15 * time.Second

// LogLimiter lets one log line through per LogLimitEvery, and counts the
// lines it held back: the next line that goes out reports them as
// "suppressed". Use one per kind of line, so one kind never holds back
// another. The zero value is ready to use.
//
// It is for lines that carry what an answer leaves out. Tenants never see
// node names, so a refusal that would name a node, an internal address or a
// cluster error answers in fixed words and logs the detail. A caller can
// repeat such a call as fast as it likes, so the line is spaced out.
type LogLimiter struct {
	last       atomic.Int64 // unix nanoseconds of the last line let through
	suppressed atomic.Int64
}

// Allow reports whether a line may go out now and, when it may, how many
// lines were held back since the last one.
func (l *LogLimiter) Allow() (ok bool, suppressed int64) {
	now := time.Now().UnixNano()
	prev := l.last.Load()
	if (prev != 0 && now-prev < int64(LogLimitEvery)) || !l.last.CompareAndSwap(prev, now) {
		l.suppressed.Add(1)
		return false, 0
	}
	return true, l.suppressed.Swap(0)
}

// Warn logs msg and args at Warn when Allow lets the line through. A nil
// logger logs nothing and counts nothing.
func (l *LogLimiter) Warn(logger *slog.Logger, msg string, args ...any) {
	if logger == nil {
		return
	}
	ok, held := l.Allow()
	if !ok {
		return
	}
	if held > 0 {
		args = append(args, "suppressed", held)
	}
	logger.Warn(msg, args...)
}

// Reset ends the current gap: the next line goes out at once, and reports
// the lines held back so far. Tests use it, so one test's line does not
// hold back the next test's.
func (l *LogLimiter) Reset() { l.last.Store(0) }
