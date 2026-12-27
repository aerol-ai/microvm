package worker

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// A grant sandboxd does not send leaves the worker to open the path
// itself, with its own lower rights. That used to leave no trace: when the
// worker's open then failed, nothing pointed back at sandboxd's refusal,
// and a mount that refused every grant (one whose access-ACL reads all
// fail, since #2327) did not show at all (#2328). Each refusal is now
// counted by reason, and logged with its sandbox, path and errno, at most
// once a minute for each sandbox and reason.

// Why a grant was not sent: the keys of aerolvm_wasm_grant_refused_total.
const (
	// reasonMissing: the path is not there (ENOENT, or ENOTDIR for a name
	// on the way that is a file). Routine: logged at DEBUG only, which
	// SB_LOG_LEVEL=debug turns on in sandboxd (pkg/daemon log_level.go).
	reasonMissing = "missing"
	// reasonLink: a name on the path is a link (ELOOP from O_NOFOLLOW for
	// the last name; walkOpenError for one on the way).
	reasonLink = "link"
	// reasonWritable: a folder on the way, or the file, is one the worker
	// may change; or the file has a second name, or a snapshot file is not
	// root's.
	reasonWritable = "writable"
	// reasonACLUnread: an access ACL on the way could not be read.
	reasonACLUnread = "acl_unread"
	// reasonType: neither a folder nor a regular file.
	reasonType = "type"
	// reasonBadPath: not absolute, or a name that climbs.
	reasonBadPath = "bad_path"
	// reasonInterrupted: a stat, an ACL read or an open was interrupted
	// maxEINTR times in a row (errInterrupted). A signal does that now and
	// then, once; every time is a file system, most often a FUSE server,
	// that answers EINTR to every request.
	reasonInterrupted = "interrupted"
	// reasonTimeout, reasonStuck, reasonBusy: openGrant's bounds.
	reasonTimeout = "timeout"
	reasonStuck   = "stuck"
	reasonBusy    = "busy"
	// reasonOther: any other error from an open or a stat (EACCES, EIO).
	reasonOther = "other"
)

var grantRefusalReasons = []string{
	reasonMissing, reasonLink, reasonWritable, reasonACLUnread, reasonType,
	reasonBadPath, reasonInterrupted, reasonTimeout, reasonStuck, reasonBusy,
	reasonOther,
}

// grantRefusals counts refused grants by reason. Every key starts at 0, so
// a dashboard sees the series before the first refusal. The sandbox and
// the path are never a key: with 100k sandboxes a cell, that would be
// unbounded. They go in the log line.
var grantRefusals = expvar.NewMap("aerolvm_wasm_grant_refused_total")

func init() {
	for _, r := range grantRefusalReasons {
		grantRefusals.Add(r, 0)
	}
}

// refusal is a refused grant that names its reason. Its message is the one
// the walk always gave, and errors.Is still finds errGrantRefused and any
// errno inside.
type refusal struct {
	reason string
	err    error
}

func (r *refusal) Error() string { return r.err.Error() }
func (r *refusal) Unwrap() error { return r.err }

// refuse is fmt.Errorf with reason attached.
func refuse(reason, format string, args ...any) error {
	return &refusal{reason: reason, err: fmt.Errorf(format, args...)}
}

// grantRefusalReason is the key err counts under. A refusal names its own
// reason; an open or stat error goes by its errno. errInterrupted comes
// first, before a refusal's own reason: an ACL read interrupted every time
// is refused as acl_unread, but the operator needs to see the file system
// that keeps answering EINTR, not an access list.
func grantRefusalReason(err error) string {
	var r *refusal
	switch {
	case errors.Is(err, errInterrupted):
		return reasonInterrupted
	case errors.As(err, &r):
		return r.reason
	case errors.Is(err, errGrantTimeout):
		return reasonTimeout
	case errors.Is(err, errGrantStuck):
		return reasonStuck
	case errors.Is(err, errGrantBusy):
		return reasonBusy
	case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENOTDIR):
		return reasonMissing
	case errors.Is(err, unix.ELOOP):
		return reasonLink
	}
	return reasonOther
}

// walkOpenError is the error for a name the walk could not open in dirfd.
// O_DIRECTORY|O_NOFOLLOW answers ENOTDIR, not ELOOP, for a link on the
// way (Linux and macOS both), which would count as a missing path and log
// at DEBUG only. A link there is a setup the grant never works through,
// so one more stat, on this failure only, tells it apart. A failed stat
// leaves the error as it was.
func walkOpenError(dirfd int, part, name string, last bool, err error) error {
	pe := &os.PathError{Op: "open", Path: name, Err: err}
	if last || err != unix.ENOTDIR {
		return pe
	}
	var st unix.Stat_t
	if unix.Fstatat(dirfd, part, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return &refusal{reason: reasonLink, err: pe}
	}
	return pe
}

// grantRefusalWindow and grantRefusalKeys bound the refusal log: one line
// per sandbox and reason per window, for at most grantRefusalKeys pairs a
// window (refusalLimiter).
const (
	grantRefusalWindow = time.Minute
	grantRefusalKeys   = 4096
)

var grantRefusalLog = newRefusalLimiter(grantRefusalWindow, grantRefusalKeys)

// grantRefusalNow is the clock grantRefused reads (tests move it).
var grantRefusalNow = time.Now

// grantRefused counts a grant openGrantsStrict did not send, and logs it:
// at DEBUG when the path is not there (routine: a mount not made yet), at
// WARN otherwise. The limiter is asked only when the line's level is on,
// so DEBUG lines take no slot while DEBUG is off.
func grantRefused(sandboxID, path string, err error) {
	reason := grantRefusalReason(err)
	grantRefusals.Add(reason, 1)
	level := slog.LevelWarn
	if reason == reasonMissing {
		level = slog.LevelDebug
	}
	ctx := context.Background()
	if !slog.Default().Enabled(ctx, level) {
		return
	}
	ok, held, full := grantRefusalLog.allow(sandboxID+"\x00"+reason, grantRefusalNow())
	if !ok {
		return
	}
	attrs := []any{"sandbox", sandboxID, "path", path, "reason", reason, "err", err}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		attrs = append(attrs, "errno", unix.ErrnoName(errno))
	}
	if held > 0 {
		attrs = append(attrs, "held_back", held)
	}
	if full > 0 {
		attrs = append(attrs, "unlogged_limiter_full", full)
	}
	slog.Log(ctx, level, "wasm grant refused: the worker gets no descriptor for the path and opens it itself", attrs...)
}

// refusalLimiter lets one line through per key per window, and says how
// many it held back.
//
// Bound: cur holds the keys that logged this window and prev those of the
// window before, each at most max, so 2*max keys in all: 8192 keys of a
// sandbox id and a reason for grantRefusalKeys, well under 1 MiB. A key
// new to a full window gets no line, on each try; the next line logged
// says how many lines were lost that way (lines, not keys: one key that
// tries twice counts two). Counts held back further back than the window
// before are only in the counter.
type refusalLimiter struct {
	mu     sync.Mutex
	window time.Duration
	max    int
	start  time.Time
	// cur maps each key that logged this window to the lines it held back
	// since; prev is the window before, read by a key's next line.
	cur, prev map[string]int
	// full counts the lines lost because cur was full: every try of a key
	// cur had no room for, so a key that tries twice counts two.
	full int
}

func newRefusalLimiter(window time.Duration, max int) *refusalLimiter {
	return &refusalLimiter{window: window, max: max, cur: map[string]int{}, prev: map[string]int{}}
}

// allow reports whether key logs a line at now, and with it how many of
// key's lines were held back before it and how many lines, of any key,
// were lost because the limiter was full.
func (l *refusalLimiter) allow(key string, now time.Time) (ok bool, held, full int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.start) >= l.window {
		l.prev, l.cur, l.start = l.cur, map[string]int{}, now
	}
	if n, seen := l.cur[key]; seen {
		l.cur[key] = n + 1
		return false, 0, 0
	}
	if len(l.cur) >= l.max {
		l.full++
		return false, 0, 0
	}
	held = l.prev[key]
	delete(l.prev, key)
	l.cur[key] = 0
	full, l.full = l.full, 0
	return true, held, full
}
