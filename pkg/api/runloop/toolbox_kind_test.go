package runloop

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// lockedBuffer is a log sink that a watcher goroutine can write while the
// test reads it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// The guest writes the toolbox's answers, so its text must never reach a
// log line: each failure is logged as a kind from a fixed list.
func TestToolboxErrorKind(t *testing.T) {
	const guest = "guest text\nlevel=ERROR msg=forged"
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED}}
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"no error", nil, ""},
		{"a 503", &toolboxError{status: http.StatusServiceUnavailable, message: guest}, "status 503"},
		{"a wrapped 500", fmt.Errorf("read: %w", &toolboxError{status: http.StatusInternalServerError, message: guest}), "status 500"},
		{"a 404", &toolboxError{status: http.StatusNotFound, message: guest}, "status 404"},
		{"a 400", &toolboxError{status: http.StatusBadRequest, message: guest}, "status 400"},
		{"a 401", &toolboxError{status: http.StatusUnauthorized, message: guest}, "status 401"},
		{"a 403", &toolboxError{status: http.StatusForbidden, message: guest}, "status 403"},
		{"a 408", &toolboxError{status: http.StatusRequestTimeout, message: guest}, "status 408"},
		{"a 409", &toolboxError{status: http.StatusConflict, message: guest}, "status 409"},
		{"a 429", &toolboxError{status: http.StatusTooManyRequests, message: guest}, "status 429"},
		{"a 502", &toolboxError{status: http.StatusBadGateway, message: guest}, "status 502"},
		{"a 504", &toolboxError{status: http.StatusGatewayTimeout, message: guest}, "status 504"},
		{"an odd 5xx", &toolboxError{status: 599, message: guest}, "status 5xx"},
		{"an odd 4xx", &toolboxError{status: 418, message: guest}, "status 4xx"},
		{"a redirect", &toolboxError{status: http.StatusFound, message: guest}, "status 3xx"},
		{"too large", errToolboxResponseTooLarge, "body too large"},
		{"not JSON", fmt.Errorf("%w: %w", errToolboxUndecodable, &json.SyntaxError{}), "undecodable body"},
		{"cut-off JSON", fmt.Errorf("%w: %w", errToolboxUndecodable, io.ErrUnexpectedEOF), "undecodable body"},
		{"a deadline", fmt.Errorf("round trip: %w", context.DeadlineExceeded), "timeout"},
		{"a net timeout", &url.Error{Op: "Get", URL: "http://toolbox/" + guest, Err: os.ErrDeadlineExceeded}, "timeout"},
		{"canceled", fmt.Errorf("round trip: %w", context.Canceled), "canceled"},
		{"refused", &url.Error{Op: "Get", URL: "http://toolbox/" + guest, Err: refused}, "connection refused"},
		{"reset", &url.Error{Op: "Get", URL: "http://toolbox/", Err: syscall.ECONNRESET}, "connection reset"},
		{"cut off", fmt.Errorf("read: %w", io.ErrUnexpectedEOF), "connection reset"},
		{"anything else", errors.New(guest), "other"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := toolboxErrorKind(tc.err)
			if got != tc.want {
				t.Fatalf("toolboxErrorKind(%v) = %q, want %q", tc.err, got, tc.want)
			}
			if strings.Contains(got, "guest") || strings.Contains(got, "\n") {
				t.Fatalf("the kind %q carries the error's text", got)
			}
		})
	}
}

// toolboxCall marks each way a call fails, so the kind is right for real
// answers, not only for errors built by hand.
func TestToolboxCallFailureKinds(t *testing.T) {
	env := newTestEnv(t)
	devbox := env.mustCreate(t, "")
	ctx := context.Background()
	call := func() string {
		t.Helper()
		var out map[string]any
		_, err := env.h.toolboxCall(ctx, devbox.ID, http.MethodPost, "/process/execute", nil, map[string]string{"command": "true"}, &out)
		return toolboxErrorKind(err)
	}
	if got := call(); got != "" {
		t.Fatalf("a good answer: kind %q, want none", got)
	}

	env.toolbox.mu.Lock()
	env.toolbox.badJSON["/process/execute"] = true
	env.toolbox.mu.Unlock()
	if got := call(); got != "undecodable body" {
		t.Fatalf("a body that is not JSON: kind %q, want undecodable body", got)
	}

	env.toolbox.clearFaults()
	env.toolbox.failAlways("/process/execute", http.StatusServiceUnavailable)
	if got := call(); got != "status 503" {
		t.Fatalf("a 503: kind %q, want status 503", got)
	}

	env.toolbox.clearFaults()
	old := maxToolboxResponse
	maxToolboxResponse = 4
	t.Cleanup(func() { maxToolboxResponse = old })
	if got := call(); got != "body too large" {
		t.Fatalf("an answer over the read limit: kind %q, want body too large", got)
	}
}

// A finished command whose session the toolbox will not delete is retried,
// and each retry's log line names the kind of failure, not the error.
func TestSessionCleanupLogsTheKind(t *testing.T) {
	env := newTestEnv(t)
	shorten(t, &watchMinBackoff, time.Millisecond)
	shorten(t, &watchMaxBackoff, 5*time.Millisecond)
	logs := &lockedBuffer{}
	env.h.deps.Logger = slog.New(slog.NewTextHandler(logs, nil))
	devbox := env.mustCreate(t, "")

	var running executionView
	expectStatus(t, env.do(t, http.MethodPost, "/"+devbox.ID+"/execute_async", `{"command":"block-cleanup"}`, &running, "X-Request-Id", "cleanup-kind"), http.StatusOK)
	ref := mustRef(t, running.ExecutionID)
	env.toolbox.failAlways("DELETE /process/session/"+ref.session, http.StatusServiceUnavailable)
	env.toolbox.unblock("block-cleanup")
	waitFor(t, "a failed cleanup to be logged", func() bool { return strings.Contains(logs.String(), "session cleanup failed") })
	env.toolbox.clearFaults()
	waitFor(t, "the watcher to end", func() bool { return !watcherAlive(env.h.execs, resultKey(devbox.ID, ref.id())) })

	text := logs.String()
	if !strings.Contains(text, ` error="status 503"`) {
		t.Fatalf("the cleanup log line does not name the kind:\n%s", text)
	}
	if strings.Contains(text, "toolbox returned") {
		t.Fatalf("the toolbox's error text reached the log:\n%s", text)
	}
}
