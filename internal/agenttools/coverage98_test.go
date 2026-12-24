package agenttools

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/agenttools/agenttoolstest"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/sdk/go/pkg/microvm"
)

func TestHeadTailFillsAndTrimsInvalidRunes(t *testing.T) {
	// A write bigger than the room left in the tail, and smaller than the
	// tail, is the path that fills the tail and keeps the rest.
	h := newHeadTail(16)
	if _, err := h.Write([]byte("0123456789")); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Write([]byte("abcdefghij")); err != nil {
		t.Fatal(err)
	}
	if !h.tailFul || h.tailPos == 0 {
		t.Fatalf("tail full=%v pos=%d", h.tailFul, h.tailPos)
	}

	// Invalid bytes at both cuts, and fewer of them than a UTF-8 sequence
	// can be, so both trims walk off the window.
	h = newHeadTail(8)
	if _, err := h.Write(bytes.Repeat([]byte{0x80}, 20)); err != nil {
		t.Fatal(err)
	}
	// The head is shorter than a UTF-8 sequence, so the trim walks off it.
	// The tail keeps what is left after four invalid bytes.
	got := h.String()
	if !h.Truncated() || !strings.HasPrefix(got, "\n[... ") {
		t.Fatalf("trimmed = %q", got)
	}
}

func TestExecWriteAfterDroppedStream(t *testing.T) {
	ctx := context.Background()
	tools, fake, _ := newTestTools(t, SourceCLI)
	fake.AddSandbox(models.Sandbox{Name: "box", Runtime: models.RuntimeDocker})
	started := make(chan struct{})
	fake.ExecFunc = func(string, io.Reader, func(byte, []byte), <-chan struct{}) (int, string) {
		close(started)
		return 0, agenttoolstest.DropStream
	}
	sb := resolveTarget(t, tools, "box")
	pr, pw := io.Pipe()
	wrote := make(chan struct{})
	go func() {
		<-started
		time.Sleep(30 * time.Millisecond)
		_, _ = pw.Write([]byte("more"))
		close(wrote)
	}()
	_, _ = tools.Exec(ctx, sb, ExecRequest{Command: "echo", Stdin: pr})
	<-wrote
	time.Sleep(30 * time.Millisecond)
	_ = pw.Close()
}

func TestExecBufferedToolboxFailures(t *testing.T) {
	ctx := context.Background()
	tools, fake, _ := newTestTools(t, SourceCLI)
	fake.AddSandbox(models.Sandbox{Name: "box", Runtime: models.RuntimeDocker})
	fake.FailToolbox = true
	sb := resolveTarget(t, tools, "box")
	if _, err := tools.Exec(ctx, sb, ExecRequest{Command: "echo", Buffered: true}); err == nil {
		t.Fatal("buffered exec against a failing toolbox succeeded")
	}
}

func TestStubbedToolboxEdges(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		mode string
		run  func(*testing.T, *Tools, *microvm.Sandbox)
	}{
		{"read skips a cut line", "read-skip", func(t *testing.T, tools *Tools, sb *microvm.Sandbox) {
			if _, err := tools.ReadFile(ctx, sb, "/a", 5, 1); err == nil {
				t.Fatal("read of a cut download succeeded")
			}
		}},
		{"read of an empty cut body", "read-empty", func(t *testing.T, tools *Tools, sb *microvm.Sandbox) {
			if _, err := tools.ReadFile(ctx, sb, "/a", 1, 1); err == nil {
				t.Fatal("read of an empty cut body succeeded")
			}
		}},
		{"read of a cut over-long line", "read-long", func(t *testing.T, tools *Tools, sb *microvm.Sandbox) {
			// A line with no newline that ends when the connection drops.
			// Some transports report that as EOF, which the reader keeps;
			// an unexpected EOF is an error. Either way the cut was read.
			got, err := tools.ReadFile(ctx, sb, "/a", 1, 1)
			if err == nil && got.Content == "" {
				t.Fatal("cut long line produced nothing")
			}
		}},
		{"edit of a cut download", "edit-cut", func(t *testing.T, tools *Tools, sb *microvm.Sandbox) {
			if err := tools.EditFile(ctx, sb, "/a", "old", "new"); err == nil {
				t.Fatal("edit of a cut download succeeded")
			}
		}},
		{"list entry that is not a file", "list-bad", func(t *testing.T, tools *Tools, sb *microvm.Sandbox) {
			got, err := tools.ListFiles(ctx, sb, "/")
			if err != nil || len(got.Entries) != 0 {
				t.Fatalf("list = %+v %v", got, err)
			}
		}},
		{"search with no files field", "search-nil", func(t *testing.T, tools *Tools, sb *microvm.Sandbox) {
			got, err := tools.SearchFiles(ctx, sb, "/", "*.go")
			if err != nil || len(got.Files) != 0 {
				t.Fatalf("search = %+v %v", got, err)
			}
		}},
		{"grep with a null body", "grep-null", func(t *testing.T, tools *Tools, sb *microvm.Sandbox) {
			got, err := tools.GrepFiles(ctx, sb, "/", "x")
			if err != nil || len(got.Matches) != 0 {
				t.Fatalf("grep = %+v %v", got, err)
			}
		}},
		{"toolbox body cut", "json-cut", func(t *testing.T, tools *Tools, sb *microvm.Sandbox) {
			if _, err := tools.SearchFiles(ctx, sb, "/", "*.go"); err == nil {
				t.Fatal("cut toolbox body succeeded")
			}
		}},
		{"toolbox body over the cap", "json-big", func(t *testing.T, tools *Tools, sb *microvm.Sandbox) {
			if _, err := tools.SearchFiles(ctx, sb, "/", "*.go"); err == nil {
				t.Fatal("oversized toolbox body succeeded")
			}
		}},
		{"toolbox body is not json", "json-bad", func(t *testing.T, tools *Tools, sb *microvm.Sandbox) {
			if _, err := tools.SearchFiles(ctx, sb, "/", "*.go"); err == nil {
				t.Fatal("invalid toolbox json succeeded")
			}
		}},
		{"buffered exec body cut", "exec-cut", func(t *testing.T, tools *Tools, sb *microvm.Sandbox) {
			if _, err := tools.Exec(ctx, sb, ExecRequest{Command: "echo", Buffered: true}); err == nil {
				t.Fatal("cut exec body succeeded")
			}
		}},
		{"buffered exec is not json", "exec-bad", func(t *testing.T, tools *Tools, sb *microvm.Sandbox) {
			if _, err := tools.Exec(ctx, sb, ExecRequest{Command: "echo", Buffered: true}); err == nil {
				t.Fatal("invalid exec json succeeded")
			}
		}},
		{"buffered exec reports no duration", "exec-zero", func(t *testing.T, tools *Tools, sb *microvm.Sandbox) {
			// The toolbox gives no duration, so exec reports the time it
			// measured around the call: at least the stub's delay, and at
			// most what the test measured around Exec. Neither bound
			// depends on how fast the box is (#1991).
			start := time.Now()
			got, err := tools.Exec(ctx, sb, ExecRequest{Command: "echo", Buffered: true})
			took := time.Since(start).Milliseconds()
			if least := execZeroDelay.Milliseconds(); err != nil || got.Stdout != "hi" || got.DurationMS < least || got.DurationMS > took {
				t.Fatalf("exec = %+v %v, want a duration from %d to %d ms", got, err, least, took)
			}
		}},
		{"stream refused", "stream-500", func(t *testing.T, tools *Tools, sb *microvm.Sandbox) {
			if _, err := tools.Exec(ctx, sb, ExecRequest{Command: "echo"}); err == nil {
				t.Fatal("refused stream succeeded")
			}
		}},
		{"session log fails", "log-500", func(t *testing.T, tools *Tools, sb *microvm.Sandbox) {
			if _, err := tools.ProcessLogs(ctx, sb, "ses-1", 100); err == nil {
				t.Fatal("failed session log succeeded")
			}
		}},
		{"creating a shell fails", "shell-500", func(t *testing.T, tools *Tools, sb *microvm.Sandbox) {
			if _, err := tools.OpenShell(ctx, sb, ShellRequest{}); err == nil {
				t.Fatal("failed shell create succeeded")
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tools, sb := toolsAgainst(t, tc.mode)
			tc.run(t, tools, sb)
		})
	}
}

func toolsAgainst(t *testing.T, mode string) (*Tools, *microvm.Sandbox) {
	t.Helper()
	srv := httptest.NewServer(stubToolbox{mode: mode})
	t.Cleanup(srv.Close)
	tools, err := New(Config{APIURL: srv.URL, Token: "pat"})
	if err != nil {
		t.Fatal(err)
	}
	sb, err := tools.Client().Get(context.Background(), "sb1")
	if err != nil {
		t.Fatal(err)
	}
	return tools, sb
}

// execZeroDelay is how long the exec-zero stub waits before it answers, so
// the time exec measures itself has a floor the test can check.
const execZeroDelay = 5 * time.Millisecond

type stubToolbox struct{ mode string }

func (s stubToolbox) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/v1/sandboxes/sb1" {
		_ = json.NewEncoder(w).Encode(models.Sandbox{ID: "sb1", Status: models.SandboxStatusStarted, Runtime: models.RuntimeDocker})
		return
	}
	switch s.mode {
	case "read-skip":
		cut(w, []byte("a\n"), 1000)
	case "read-empty":
		cut(w, nil, 100)
	case "read-long":
		cut(w, bytes.Repeat([]byte("a"), 300<<10), 400<<10)
	case "edit-cut":
		cut(w, []byte("old"), 1000)
	case "list-bad":
		fmt.Fprint(w, `[1]`)
	case "search-nil":
		fmt.Fprint(w, `{}`)
	case "grep-null":
		fmt.Fprint(w, `null`)
	case "json-cut":
		cut(w, []byte(`{"files":[]}`), 1000)
	case "json-big":
		_, _ = w.Write(bytes.Repeat([]byte("x"), maxToolboxJSONBody+2))
	case "json-bad":
		fmt.Fprint(w, `nope`)
	case "exec-cut":
		cut(w, []byte(`{"exit_code":0}`), 1000)
	case "exec-bad":
		fmt.Fprint(w, `nope`)
	case "exec-zero":
		time.Sleep(execZeroDelay)
		fmt.Fprint(w, `{"exit_code":0,"stdout":"hi","duration_ms":0}`)
	case "stream-500":
		http.Error(w, "no", http.StatusInternalServerError)
	case "log-500":
		if strings.HasSuffix(r.URL.Path, "/log") {
			http.Error(w, "no", http.StatusInternalServerError)
			return
		}
		fmt.Fprint(w, `{"id":"ses-1","status":"running"}`)
	case "shell-500":
		if r.Method == http.MethodPost {
			http.Error(w, "no", http.StatusInternalServerError)
			return
		}
		fmt.Fprint(w, `{"sessions":[]}`)
	default:
		http.NotFound(w, r)
	}
}

// cut replies with a Content-Length longer than the bytes it writes, then
// drops the connection, so the client sees an unexpected EOF.
func cut(w http.ResponseWriter, body []byte, total int) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "no hijack", http.StatusInternalServerError)
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", total)
	_, _ = buf.Write(body)
	_ = buf.Flush()
	_ = conn.Close()
}
