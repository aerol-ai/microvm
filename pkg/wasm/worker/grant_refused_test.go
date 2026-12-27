package worker

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// logLine is one slog record a logRecorder kept.
type logLine struct {
	level slog.Level
	msg   string
	attrs map[string]string
}

// logRecorder is a slog handler that keeps the records at or above level.
type logRecorder struct {
	mu    sync.Mutex
	level slog.Level
	lines []logLine
}

func (h *logRecorder) Enabled(_ context.Context, l slog.Level) bool { return l >= h.level }

func (h *logRecorder) Handle(_ context.Context, r slog.Record) error {
	line := logLine{level: r.Level, msg: r.Message, attrs: map[string]string{}}
	r.Attrs(func(a slog.Attr) bool {
		line.attrs[a.Key] = a.Value.String()
		return true
	})
	h.mu.Lock()
	h.lines = append(h.lines, line)
	h.mu.Unlock()
	return nil
}

func (h *logRecorder) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *logRecorder) WithGroup(string) slog.Handler      { return h }

// take returns the lines kept so far, and forgets them.
func (h *logRecorder) take() []logLine {
	h.mu.Lock()
	defer h.mu.Unlock()
	lines := h.lines
	h.lines = nil
	return lines
}

// recordLogs sends slog's default logger to a recorder at level until the
// test ends. The log package's output and flags are put back as well:
// slog.SetDefault points them at the handler, and putting the default
// handler back does not undo that.
func recordLogs(t *testing.T, level slog.Level) *logRecorder {
	t.Helper()
	h := &logRecorder{level: level}
	prev, prevOut, prevFlags := slog.Default(), log.Writer(), log.Flags()
	t.Cleanup(func() {
		slog.SetDefault(prev)
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	})
	slog.SetDefault(slog.New(h))
	return h
}

// freshRefusalLog gives the test a limiter of its own and a clock it moves
// through the returned pointer.
func freshRefusalLog(t *testing.T) *time.Time {
	t.Helper()
	prevLog, prevNow := grantRefusalLog, grantRefusalNow
	t.Cleanup(func() { grantRefusalLog, grantRefusalNow = prevLog, prevNow })
	grantRefusalLog = newRefusalLimiter(grantRefusalWindow, grantRefusalKeys)
	now := time.Unix(1_800_000_000, 0)
	grantRefusalNow = func() time.Time { return now }
	return &now
}

// refusalCounts is every key of aerolvm_wasm_grant_refused_total now.
func refusalCounts() map[string]int64 {
	counts := map[string]int64{}
	grantRefusals.Do(func(kv expvar.KeyValue) {
		counts[kv.Key] = kv.Value.(*expvar.Int).Value()
	})
	return counts
}

// refusalDelta is what changed between two refusalCounts.
func refusalDelta(before, after map[string]int64) map[string]int64 {
	d := map[string]int64{}
	for k, v := range after {
		if v != before[k] {
			d[k] = v - before[k]
		}
	}
	return d
}

// #2328: every grant openGrantsStrict leaves out is counted under its
// reason, once and under no other key, and logged with its sandbox, path,
// reason and errno: at DEBUG when the path is not there, at WARN otherwise.
func TestGrantRefusedReasons(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	mk := func(rel string, mode os.FileMode) string {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(rel), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	plain := mk("modules/m.wasm", 0o600)
	secret := filepath.Join(outside, "secret")
	if err := os.WriteFile(secret, []byte("host"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "modules", "link.wasm")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "run", "dirlink")); err != nil {
		t.Fatal(err)
	}
	open := mk("open/inner/f", 0o600)
	if err := os.Chmod(filepath.Dir(open), 0o777); err != nil {
		t.Fatal(err)
	}
	everyone := mk("modules/everyone.wasm", 0o666)
	hard := filepath.Join(root, "modules", "hard.wasm")
	if err := os.Link(secret, hard); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(root, "modules", "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	withGrantPolicy(t, GrantPolicy{Roots: []string{root}, Worker: grantWorker})

	for _, tc := range []struct {
		name   string
		path   string
		stub   func(t *testing.T)
		reason string
		level  slog.Level
		errno  string // "" when the refusal has none
	}{
		{name: "missing", path: filepath.Join(root, "modules", "none"), reason: reasonMissing, level: slog.LevelDebug, errno: "ENOENT"},
		{name: "a file where a folder should be", path: filepath.Join(plain, "x"), reason: reasonMissing, level: slog.LevelDebug, errno: "ENOTDIR"},
		{name: "link as the last name", path: link, reason: reasonLink, level: slog.LevelWarn, errno: "ELOOP"},
		{name: "link on the way", path: filepath.Join(root, "run", "dirlink", "secret"), reason: reasonLink, level: slog.LevelWarn, errno: "ENOTDIR"},
		{name: "through a folder open to everyone", path: open, reason: reasonWritable, level: slog.LevelWarn},
		{name: "file the worker may write", path: everyone, reason: reasonWritable, level: slog.LevelWarn},
		{name: "file with a second name", path: hard, reason: reasonWritable, level: slog.LevelWarn},
		{name: "not a file or folder", path: fifo, reason: reasonType, level: slog.LevelWarn},
		{name: "relative", path: "modules/m.wasm", reason: reasonBadPath, level: slog.LevelWarn},
		{name: "ACL unreadable", path: plain, reason: reasonACLUnread, level: slog.LevelWarn, errno: "EIO",
			stub: func(t *testing.T) {
				stubFgetxattr(t, func(int, string, []byte) (int, error) { return -1, unix.EIO })
			}},
		{name: "stat fails", path: plain, reason: reasonOther, level: slog.LevelWarn, errno: "EACCES",
			stub: func(t *testing.T) {
				stubFstat(t, func(int, *unix.Stat_t) error { return unix.EACCES })
			}},
		{name: "ACL read interrupted every time", path: plain, reason: reasonInterrupted, level: slog.LevelWarn, errno: "EINTR",
			stub: func(t *testing.T) {
				stubFgetxattr(t, func(int, string, []byte) (int, error) { return -1, unix.EINTR })
			}},
		{name: "stat interrupted every time", path: plain, reason: reasonInterrupted, level: slog.LevelWarn, errno: "EINTR",
			stub: func(t *testing.T) {
				stubFstat(t, func(int, *unix.Stat_t) error { return unix.EINTR })
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := recordLogs(t, slog.LevelDebug)
			freshRefusalLog(t)
			if tc.stub != nil {
				tc.stub(t)
			}
			before := refusalCounts()
			files, names := openGrantsStrict("sb-reasons", []string{tc.path}, nil)
			closeFiles(files)
			if len(names) != 0 {
				t.Fatalf("granted %v", names)
			}
			if d := refusalDelta(before, refusalCounts()); len(d) != 1 || d[tc.reason] != 1 {
				t.Fatalf("counter change %v, want %s +1 only", d, tc.reason)
			}
			lines := logs.take()
			if len(lines) != 1 {
				t.Fatalf("%d log lines, want 1: %v", len(lines), lines)
			}
			l := lines[0]
			want := map[string]string{"sandbox": "sb-reasons", "path": filepath.Clean(tc.path), "reason": tc.reason}
			if tc.errno != "" {
				want["errno"] = tc.errno
			}
			for k, v := range want {
				if l.attrs[k] != v {
					t.Errorf("%s = %q, want %q (line %v)", k, l.attrs[k], v, l)
				}
			}
			if _, has := l.attrs["errno"]; tc.errno == "" && has {
				t.Errorf("errno %q on a refusal with none", l.attrs["errno"])
			}
			if l.level != tc.level {
				t.Errorf("level %v, want %v", l.level, tc.level)
			}
		})
	}
}

// openGrant's own bounds, and errors with no reason of their own.
func TestGrantRefusalReasonOfBoundsAndOthers(t *testing.T) {
	for _, tc := range []struct {
		err    error
		reason string
	}{
		{errGrantTimeout, reasonTimeout},
		{errGrantStuck, reasonStuck},
		{errGrantBusy, reasonBusy},
		{&os.PathError{Op: "open", Path: "/x", Err: unix.EIO}, reasonOther},
		{&os.PathError{Op: "open", Path: "/x", Err: interrupted("openat")}, reasonInterrupted},
		{aclUnread("/x", interrupted("fgetxattr")), reasonInterrupted},
		{&os.PathError{Op: "open", Path: "/x", Err: unix.EINTR}, reasonOther},
		{errors.New("something else"), reasonOther},
		{fmt.Errorf("wrapped: %w", refuse(reasonType, "inner")), reasonType},
	} {
		if got := grantRefusalReason(tc.err); got != tc.reason {
			t.Errorf("%v: reason %q, want %q", tc.err, got, tc.reason)
		}
	}
	// Every reason is a key from the start, so dashboards see it at 0.
	counts := refusalCounts()
	for _, r := range grantRefusalReasons {
		if _, ok := counts[r]; !ok {
			t.Errorf("no %q key before any refusal", r)
		}
	}
}

// With DEBUG off, a missing path is counted, logs nothing, and takes no
// limiter slot: routine misses must not crowd out WARN lines.
func TestGrantRefusedDebugOffTakesNoSlot(t *testing.T) {
	logs := recordLogs(t, slog.LevelInfo)
	freshRefusalLog(t)
	before := refusalCounts()
	files, _ := openGrantsStrict("sb-quiet", []string{filepath.Join(t.TempDir(), "none")}, nil)
	closeFiles(files)
	if d := refusalDelta(before, refusalCounts()); d[reasonMissing] != 1 {
		t.Fatalf("counter change %v, want missing +1", d)
	}
	if lines := logs.take(); len(lines) != 0 {
		t.Fatalf("logged %v with DEBUG off", lines)
	}
	if n := len(grantRefusalLog.cur); n != 0 {
		t.Fatalf("the limiter holds %d keys, want 0", n)
	}
}

// One sandbox refusing the same grant over and over logs one line a
// minute, and the next line says how many it held back. Another sandbox
// still gets its own line. The counter counts them all.
func TestGrantRefusedRateLimited(t *testing.T) {
	logs := recordLogs(t, slog.LevelDebug)
	now := freshRefusalLog(t)
	root := t.TempDir()
	fifo := filepath.Join(root, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	withGrantPolicy(t, GrantPolicy{Roots: []string{root}, Worker: grantWorker})
	before := refusalCounts()
	for range 10 {
		closeFiles(must(openGrantsStrict("sb-a", []string{fifo}, nil)))
		*now = now.Add(time.Second)
	}
	closeFiles(must(openGrantsStrict("sb-b", []string{fifo}, nil)))
	if d := refusalDelta(before, refusalCounts()); d[reasonType] != 11 {
		t.Fatalf("counter change %v, want type +11", d)
	}
	lines := logs.take()
	if len(lines) != 2 || lines[0].attrs["sandbox"] != "sb-a" || lines[1].attrs["sandbox"] != "sb-b" {
		t.Fatalf("lines %v, want one for sb-a and one for sb-b", lines)
	}
	if _, has := lines[0].attrs["held_back"]; has {
		t.Fatalf("the first line says %s held back", lines[0].attrs["held_back"])
	}
	*now = now.Add(grantRefusalWindow)
	closeFiles(must(openGrantsStrict("sb-a", []string{fifo}, nil)))
	lines = logs.take()
	if len(lines) != 1 || lines[0].attrs["held_back"] != "9" {
		t.Fatalf("lines a window later %v, want one with held_back 9", lines)
	}
}

// must drops openGrantsStrict's names.
func must(files []*os.File, _ []string) []*os.File { return files }

// The limiter's bound: a window holds at most max keys, a key new to a
// full window gets no line, and the next window's first line says how
// many went that way. Filled past the real bound, grantRefusalKeys.
func TestRefusalLimiterBound(t *testing.T) {
	l := newRefusalLimiter(grantRefusalWindow, grantRefusalKeys)
	t0 := time.Unix(1_800_000_000, 0)
	logged := 0
	for i := range grantRefusalKeys + 10 {
		if ok, _, _ := l.allow(fmt.Sprintf("sb-%d\x00type", i), t0); ok {
			logged++
		}
	}
	// The ten that found it full, again: still no line, no growth.
	for i := grantRefusalKeys; i < grantRefusalKeys+10; i++ {
		if ok, _, _ := l.allow(fmt.Sprintf("sb-%d\x00type", i), t0.Add(time.Second)); ok {
			t.Fatalf("key %d logged in a full window", i)
		}
	}
	if logged != grantRefusalKeys || len(l.cur) != grantRefusalKeys {
		t.Fatalf("logged %d, holding %d keys; want %d and %d", logged, len(l.cur), grantRefusalKeys, grantRefusalKeys)
	}
	ok, held, full := l.allow("sb-late\x00type", t0.Add(grantRefusalWindow))
	if !ok || held != 0 || full != 20 {
		t.Fatalf("first line of the next window: ok %v, held %d, full %d; want true, 0, 20", ok, held, full)
	}
	if _, _, full := l.allow("sb-later\x00type", t0.Add(grantRefusalWindow)); full != 0 {
		t.Fatalf("the full count was reported twice (%d)", full)
	}
	if len(l.prev) > grantRefusalKeys || len(l.cur) > grantRefusalKeys {
		t.Fatalf("holding %d + %d keys, past the bound %d each", len(l.prev), len(l.cur), grantRefusalKeys)
	}
	if grantRefusalLog.max != grantRefusalKeys || grantRefusalLog.window != grantRefusalWindow {
		t.Fatalf("the package limiter is %d keys a %v, want %d a %v", grantRefusalLog.max, grantRefusalLog.window, grantRefusalKeys, grantRefusalWindow)
	}
}

// The limiter, step by step: one line per key per window, the held-back
// count on the key's next line, and nothing reported twice.
func TestRefusalLimiterSteps(t *testing.T) {
	l := newRefusalLimiter(time.Minute, 8)
	t0 := time.Unix(1_800_000_000, 0)
	for i, s := range []struct {
		key  string
		at   time.Duration
		ok   bool
		held int
	}{
		{"a", 0, true, 0},
		{"a", time.Second, false, 0},
		{"a", 2 * time.Second, false, 0},
		{"b", 3 * time.Second, true, 0},
		{"a", 59 * time.Second, false, 0},
		{"a", 60 * time.Second, true, 3}, // a new window: a held back 3
		{"a", 61 * time.Second, false, 0},
		{"b", 62 * time.Second, true, 0}, // b held back none
		{"a", 125 * time.Second, true, 1},
		{"a", 190 * time.Second, true, 0}, // its count was reported once
	} {
		ok, held, _ := l.allow(s.key, t0.Add(s.at))
		if ok != s.ok || held != s.held {
			t.Fatalf("step %d (%s at %v): ok %v held %d, want %v %d", i, s.key, s.at, ok, held, s.ok, s.held)
		}
	}
}

// writeGrantedFiles logs a refusal under the message's sandbox.
func TestWriteGrantedLogsTheSandbox(t *testing.T) {
	logs := recordLogs(t, slog.LevelDebug)
	freshRefusalLog(t)
	client, server := unixPair(t)
	go func() {
		buf := make([]byte, 64<<10)
		for {
			if _, err := server.Read(buf); err != nil {
				return
			}
		}
	}()
	missing := filepath.Join(t.TempDir(), "none")
	if err := writeGrantedFiles(client, Envelope{Type: MsgLoadModule, SandboxID: "sb-msg"}, []string{missing}, nil); err != nil {
		t.Fatal(err)
	}
	lines := logs.take()
	if len(lines) != 1 || lines[0].attrs["sandbox"] != "sb-msg" || lines[0].attrs["path"] != missing {
		t.Fatalf("lines %v, want one for sb-msg and %s", lines, missing)
	}
}

// A key that finds the limiter full gets no line, and the next line logged
// says how many keys went that way.
func TestGrantRefusedReportsAFullLimiter(t *testing.T) {
	logs := recordLogs(t, slog.LevelDebug)
	now := freshRefusalLog(t)
	grantRefusalLog = newRefusalLimiter(grantRefusalWindow, 1)
	missing := filepath.Join(t.TempDir(), "none")
	for _, sb := range []string{"sb-1", "sb-2", "sb-3"} {
		closeFiles(must(openGrantsStrict(sb, []string{missing}, nil)))
	}
	*now = now.Add(grantRefusalWindow)
	closeFiles(must(openGrantsStrict("sb-4", []string{missing}, nil)))
	lines := logs.take()
	if len(lines) != 2 || lines[0].attrs["sandbox"] != "sb-1" || lines[1].attrs["sandbox"] != "sb-4" ||
		lines[1].attrs["unlogged_limiter_full"] != "2" {
		t.Fatalf("lines %v, want sb-1's, then sb-4's saying 2 went unlogged", lines)
	}
	if _, has := lines[0].attrs["unlogged_limiter_full"]; has {
		t.Fatal("the first line reports a full limiter")
	}
}
