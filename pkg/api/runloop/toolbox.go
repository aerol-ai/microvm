package runloop

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"

	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// maxToolboxResponse caps a decoded toolbox JSON answer. Command logs are
// the large ones; output past this fails the read rather than sandboxd. A
// variable only so tests can lower it.
var maxToolboxResponse int64 = 64 << 20

// errToolboxResponseTooLarge reports an answer past maxToolboxResponse.
var errToolboxResponseTooLarge = errors.New("toolbox response exceeds the facade's read limit")

// errToolboxUndecodable wraps a toolbox answer that is not the JSON asked for.
var errToolboxUndecodable = errors.New("decode toolbox response")

// toolboxError is a non-2xx answer from the in-sandbox toolbox.
type toolboxError struct {
	status  int
	message string
}

func (e *toolboxError) Error() string {
	return fmt.Sprintf("toolbox returned %d: %s", e.status, e.message)
}

// toolboxErrorKind is what a log line says of a toolbox call that failed: a
// kind such as "status 503", "timeout" or "undecodable body", never the
// error's text. The toolbox runs in the guest, so an error made of its
// answer is the tenant's text, and a transport error is built from the
// daemon's own request. Neither belongs in the node's log. Every kind is
// one of this function's own strings, so nothing of err reaches the log.
func toolboxErrorKind(err error) string {
	var tbErr *toolboxError
	var netErr net.Error
	switch {
	case err == nil:
		return ""
	case errors.As(err, &tbErr):
		return toolboxStatusKind(tbErr.status)
	case errors.Is(err, errToolboxResponseTooLarge):
		return "body too large"
	case errors.Is(err, errToolboxUndecodable):
		return "undecodable body"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, io.ErrUnexpectedEOF):
		return "connection reset"
	}
	return "other"
}

// toolboxStatusKind names a toolbox status with a switch, not strconv, so
// the kind stays a constant string. The common ones get their number; the
// rest get their class.
func toolboxStatusKind(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "status 400"
	case http.StatusUnauthorized:
		return "status 401"
	case http.StatusForbidden:
		return "status 403"
	case http.StatusNotFound:
		return "status 404"
	case http.StatusRequestTimeout:
		return "status 408"
	case http.StatusConflict:
		return "status 409"
	case http.StatusTooManyRequests:
		return "status 429"
	case http.StatusInternalServerError:
		return "status 500"
	case http.StatusBadGateway:
		return "status 502"
	case http.StatusServiceUnavailable:
		return "status 503"
	case http.StatusGatewayTimeout:
		return "status 504"
	}
	switch {
	case status >= 500:
		return "status 5xx"
	case status >= 400:
		return "status 4xx"
	}
	return "status 3xx"
}

func isToolboxNotFound(err error) bool {
	var tbErr *toolboxError
	return errors.As(err, &tbErr) && tbErr.status == http.StatusNotFound
}

// Wire shapes of toolboxd's session API (cmd/toolboxd/daytona_process.go).
type toolboxCommand struct {
	Command  string `json:"command"`
	ExitCode *int32 `json:"exitCode,omitempty"`
	ID       string `json:"id"`
}

type toolboxSession struct {
	SessionID string           `json:"sessionId"`
	Commands  []toolboxCommand `json:"commands"`
}

type toolboxCommandLogs struct {
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`
	// The full stream lengths so far, and the offsets just past the text
	// returned, both in the stream's own bytes. A toolbox that predates live
	// output sends none of them, and ignores the offset parameters.
	StdoutLength *int64 `json:"stdoutLength"`
	StderrLength *int64 `json:"stderrLength"`
	StdoutEnd    *int64 `json:"stdoutEnd"`
	StderrEnd    *int64 `json:"stderrEnd"`
}

func (h *handlers) toolboxCall(ctx context.Context, devboxID, method, path string, query url.Values, body any, out any) (int, error) {
	headers := http.Header{}
	headers.Set("Accept", "application/json")
	var reader io.Reader
	if body != nil {
		// Every body here is plain strings, bools and string maps, which
		// json.Marshal cannot fail on.
		payload, _ := json.Marshal(body)
		reader = bytes.NewReader(payload)
		headers.Set("Content-Type", "application/json")
	}
	resp, err := h.deps.Service.RoundTripToolbox(service.WithToolboxSurface(ctx, service.ToolboxSurfaceRunloop), devboxID, method, path, query, reader, headers)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= http.StatusMultipleChoices {
		return resp.StatusCode, readToolboxError(resp)
	}
	if out != nil {
		// The toolbox runs inside the sandbox, so its answers are guest
		// controlled: bound what sandboxd will decode into memory.
		limited := &io.LimitedReader{R: resp.Body, N: maxToolboxResponse + 1}
		if err := json.NewDecoder(limited).Decode(out); err != nil {
			if limited.N <= 0 {
				return resp.StatusCode, errToolboxResponseTooLarge
			}
			return resp.StatusCode, fmt.Errorf("%w: %w", errToolboxUndecodable, err)
		}
	} else {
		_, _ = io.Copy(io.Discard, resp.Body)
	}
	return resp.StatusCode, nil
}

func readToolboxError(resp *http.Response) error {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	message := strings.TrimSpace(string(raw))
	var body models.ErrorResponse
	if json.Unmarshal(raw, &body) == nil && body.Error != "" {
		message = body.Error
	}
	if message == "" {
		message = http.StatusText(resp.StatusCode)
	}
	return &toolboxError{status: resp.StatusCode, message: message}
}

// createSession opens toolbox session sid, reporting whether this call
// created it. It is not what decides who runs a command — the execution
// ledger claim does, because toolboxd images older than the atomic
// GetOrCreate can report created=true to two racing callers. created only
// tells the claim holder whether the session predates its claim.
func (h *handlers) createSession(ctx context.Context, devboxID, sid string) (bool, error) {
	status, err := h.toolboxCall(ctx, devboxID, http.MethodPost, "/process/session", nil, map[string]string{"sessionId": sid}, nil)
	if err != nil {
		return false, err
	}
	return status == http.StatusCreated, nil
}

func (h *handlers) sessionExec(ctx context.Context, devboxID, sid, command string) (string, error) {
	var out struct {
		CmdID string `json:"cmdId"`
	}
	if _, err := h.toolboxCall(ctx, devboxID, http.MethodPost, "/process/session/"+sid+"/exec", nil, map[string]any{"command": command, "runAsync": true}, &out); err != nil {
		return "", err
	}
	if out.CmdID == "" {
		return "", errors.New("toolbox did not return a command id")
	}
	return out.CmdID, nil
}

func (h *handlers) getSession(ctx context.Context, devboxID, sid string) (*toolboxSession, error) {
	var out toolboxSession
	if _, err := h.toolboxCall(ctx, devboxID, http.MethodGet, "/process/session/"+sid, nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (h *handlers) getCommand(ctx context.Context, devboxID, sid, cid string) (*toolboxCommand, error) {
	var out toolboxCommand
	if _, err := h.toolboxCall(ctx, devboxID, http.MethodGet, "/process/session/"+sid+"/command/"+cid, nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (h *handlers) commandLogs(ctx context.Context, devboxID, sid, cid string) (*toolboxCommandLogs, error) {
	var out toolboxCommandLogs
	if _, err := h.toolboxCall(ctx, devboxID, http.MethodGet, "/process/session/"+sid+"/command/"+cid+"/logs", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// liveOutput reads one stream of a command, running or not, from offset: at
// most limit bytes of it, the offset just past them (end), and the stream's
// full length so far, all in the stream's bytes. The toolbox never splits a
// character across two reads. end is where the next read starts.
// supported is false when the toolbox predates live output; it then serves
// a running command's output only once the command ends.
func (h *handlers) liveOutput(ctx context.Context, devboxID, sid, cid string, stderr bool, offset, limit int64) (text string, end, total int64, supported bool, err error) {
	// The other stream is read from past any end, so it comes back empty.
	const skip = "9223372036854775807"
	query := url.Values{"stdoutOffset": {strconv.FormatInt(offset, 10)}, "stderrOffset": {skip}, "limit": {strconv.FormatInt(limit, 10)}}
	if stderr {
		query.Set("stdoutOffset", skip)
		query.Set("stderrOffset", strconv.FormatInt(offset, 10))
	}
	var out toolboxCommandLogs
	if _, err := h.toolboxCall(ctx, devboxID, http.MethodGet, "/process/session/"+sid+"/command/"+cid+"/logs", query, nil, &out); err != nil {
		return "", 0, 0, false, err
	}
	text, until, length := out.Stdout, out.StdoutEnd, out.StdoutLength
	if stderr {
		text, until, length = out.Stderr, out.StderrEnd, out.StderrLength
	}
	if until == nil || length == nil {
		return "", 0, 0, false, nil
	}
	return text, *until, *length, true, nil
}

func (h *handlers) deleteSession(ctx context.Context, devboxID, sid string) error {
	_, err := h.toolboxCall(ctx, devboxID, http.MethodDelete, "/process/session/"+sid, nil, nil, nil)
	if isToolboxNotFound(err) {
		return nil
	}
	return err
}

func (h *handlers) sendSessionInput(ctx context.Context, devboxID, sid, cid, data string) error {
	_, err := h.toolboxCall(ctx, devboxID, http.MethodPost, "/process/session/"+sid+"/command/"+cid+"/input", nil, map[string]string{"data": data}, nil)
	return err
}

// runOneShot runs a short command through /process/execute.
func (h *handlers) runOneShot(ctx context.Context, devboxID, command string) (*models.ExecResult, error) {
	var out models.ExecResult
	if _, err := h.toolboxCall(ctx, devboxID, http.MethodPost, "/process/execute", nil, models.ExecRequest{Command: command, TimeoutSeconds: 10}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// writeToolboxError maps a toolbox failure onto the response. A toolbox
// 4xx is the caller's problem and passes through. Service sentinels (an
// unknown or stopped devbox) keep their usual mapping. Anything else means
// the toolbox could not be reached or failed: 502, which the SDK retries.
func (h *handlers) writeToolboxError(w http.ResponseWriter, err error) {
	var tbErr *toolboxError
	if errors.As(err, &tbErr) && tbErr.status >= 400 && tbErr.status < 500 {
		WriteError(w, tbErr.status, tbErr.message)
		return
	}
	if !toolboxUnavailable(err) {
		writeStoreAwareError(h.deps.Logger, w, err)
		return
	}
	if h.deps.Logger != nil {
		h.deps.Logger.Warn("runloop toolbox request failed", "error", err)
	}
	WriteError(w, http.StatusBadGateway, "devbox toolbox unavailable")
}

// toolboxUnavailable reports whether writeToolboxError answers err with its
// 502: the toolbox could not be reached or failed, rather than refusing the
// request (a toolbox 4xx) or the devbox being unknown, stopped or behind an
// open wake circuit.
func toolboxUnavailable(err error) bool {
	var tbErr *toolboxError
	switch {
	case errors.As(err, &tbErr) && tbErr.status >= 400 && tbErr.status < 500,
		errors.As(err, new(requestError)),
		errors.Is(err, store.ErrNotFound),
		errors.Is(err, service.ErrSandboxManuallyStopped),
		errors.Is(err, service.ErrWakeCircuitOpen):
		return false
	}
	return true
}
