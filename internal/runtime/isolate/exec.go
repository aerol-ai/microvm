package isolate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
)

// ToolboxHost is the in-process toolbox surface for isolate sandboxes. Isolates
// have no POSIX process, so only invoke-handler is supported; everything else
// is 501 (plans/isolate-runtime.md §3 / Phase 3).
type ToolboxHost interface {
	ServeToolbox(ctx context.Context, sandboxID, token string, w http.ResponseWriter, r *http.Request)
}

// AsToolboxHost returns the toolbox surface when rt implements it.
func AsToolboxHost(rt any) (ToolboxHost, bool) {
	th, ok := rt.(ToolboxHost)
	return th, ok
}

// ServeToolbox implements ToolboxHost for the isolate driver.
func (d *Driver) ServeToolbox(ctx context.Context, sandboxID, token string, w http.ResponseWriter, r *http.Request) {
	_ = token
	path := trimSandboxPrefix(r.URL.Path, sandboxID)
	switch {
	case path == "/files/watch" || strings.HasSuffix(path, "/files/watch"):
		// Same answer toolboxd gives on a shared kernel: watching is offered
		// on gVisor and Firecracker only (plans/agent-sandbox-feature-parity.md
		// F5, Q8).
		http.Error(w, "file watching needs a gVisor or Firecracker sandbox", http.StatusNotImplemented)
	case strings.Contains(path, "/process/pty") || strings.Contains(path, "/process/session") || strings.Contains(path, "/sessions"):
		// Terminals and shell sessions need a shell. Without this case the
		// "/process" match below would run them as a fetch-handler invoke and
		// answer 200 with the handler's output, which a Daytona terminal
		// client cannot tell from a working terminal.
		http.Error(w, "isolate runtime has no shell: terminals and sessions are not supported", http.StatusNotImplemented)
	// The next three would also match the "/process" or "/exec" case below,
	// which runs the tenant's fetch handler and answers 200. A code
	// interpreter client (Daytona's codeInterpreter, E2B's) or a code-run
	// caller would take that handler's output for its program's output.
	case isInterpreterPath(path):
		writeToolboxError(w, http.StatusNotImplemented, "code interpreter is not supported on V8 isolate sandboxes")
	case strings.Contains(path, "/process/code-run"):
		writeToolboxError(w, http.StatusNotImplemented, "code-run needs a shell; not supported on V8 isolate sandboxes")
	case strings.Contains(path, "/exec/stream"):
		writeToolboxError(w, http.StatusNotImplemented, "streaming exec needs a process; not supported on V8 isolate sandboxes (use /process/execute)")
	case strings.Contains(path, "/exec") || strings.Contains(path, "/process"):
		d.serveExec(ctx, sandboxID, w, r)
	case path == "/files" || strings.HasPrefix(path, "/files/"):
		// The file API (upload, download, list and the verbs the SDKs added
		// in plan F1): an isolate has no filesystem. JSON like every other
		// toolbox error, so the SDKs show this message, not just "501".
		writeToolboxError(w, http.StatusNotImplemented, "file operations are not supported on V8 isolate sandboxes: an isolate has no filesystem")
	default:
		writeToolboxError(w, http.StatusNotImplemented, "isolate runtime does not support this toolbox endpoint (no shell/filesystem; use exec as invoke-handler)")
	}
}

// trimSandboxPrefix drops a leading "/<sandboxID>" from path, as toolboxd
// and the WASM toolbox host do before they route: a client may address the
// toolbox as /<id>/process/..., and toolboxd serves that path.
func trimSandboxPrefix(path, sandboxID string) string {
	if sandboxID == "" {
		return path
	}
	prefix := "/" + sandboxID
	if path == prefix {
		return "/"
	}
	if rest, ok := strings.CutPrefix(path, prefix+"/"); ok {
		return "/" + rest
	}
	return path
}

// isInterpreterPath reports a code interpreter route: Daytona's
// /process/interpreter/... and E2B's /interpreter/e2b/.... Like the other
// refusals it matches the route under any prefix (the /v1 toolbox route
// may still be in front): a path that slipped past it would reach the
// "/exec" match below, since "/execute" contains it, and run the tenant's
// fetch handler.
func isInterpreterPath(path string) bool {
	return strings.Contains(path, "/interpreter/") || strings.HasSuffix(path, "/interpreter")
}

// writeToolboxError answers in toolboxd's error shape ({"error": ...}).
func writeToolboxError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(models.ErrorResponse{Error: message})
}

// serveExec treats exec as "invoke the sandbox's fetch handler". The command
// string is the URL path (default "/"); optional method via env METHOD=.
func (d *Driver) serveExec(ctx context.Context, sandboxID string, w http.ResponseWriter, r *http.Request) {
	var req models.ExecRequest
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&req)
	}
	urlPath := strings.TrimSpace(req.Command)
	if urlPath == "" {
		urlPath = "/"
	}
	method := http.MethodGet
	if req.Env != nil {
		if m := strings.ToUpper(strings.TrimSpace(req.Env["METHOD"])); m != "" {
			method = m
		}
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, "http://isolate"+urlPath, nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	start := time.Now()
	resp, err := d.InvokeHTTP(ctx, sandboxID, httpReq)
	if errors.Is(err, ErrSandboxNotRunning) {
		// The 409 any stopped sandbox's toolbox gives. The service refuses
		// first (toolbox_proxy.go); this is a stop that lands after its read.
		writeToolboxError(w, http.StatusConflict, ErrSandboxNotRunning.Error())
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	result := models.ExecResult{
		ExitCode:   0,
		Stdout:     string(out),
		DurationMS: time.Since(start).Milliseconds(),
	}
	if resp.StatusCode >= 400 {
		result.ExitCode = 1
		result.Stderr = fmt.Sprintf("fetch handler returned %d", resp.StatusCode)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

// InvokeHTTP calls the sandbox's fetch handler directly (exec, tests, P0
// gate). A stopped sandbox is refused with ErrSandboxNotRunning.
func (d *Driver) InvokeHTTP(ctx context.Context, sandboxID string, r *http.Request) (*http.Response, error) {
	host, err := d.loadedHost(ctx, sandboxID)
	if err != nil {
		return nil, err
	}
	return host.Invoke(ctx, sandboxID, r)
}
