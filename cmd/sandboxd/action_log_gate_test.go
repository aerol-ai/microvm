package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
)

// gateDaemon is the node's sandboxd as `sandboxd action-log-gate` sees it:
// it answers show with view, takes only the node's token, keeps each
// lowering it was sent, and closes the connection with no answer for the
// first drop lowerings; refuse answers every lowering with that status.
type gateDaemon struct {
	mu      sync.Mutex
	view    models.ActionLogCommandGatesView
	lowered []models.ActionLogCommandGateLowerRequest
	drop    int
	refuse  int
}

func (d *gateDaemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer node-token" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch r.Method + " " + r.URL.Path {
	case "GET " + actionLogGatesPath:
		_ = json.NewEncoder(w).Encode(d.view)
	case "POST " + actionLogGateLowerPath:
		var req models.ActionLogCommandGateLowerRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		d.lowered = append(d.lowered, req)
		if d.refuse != 0 {
			http.Error(w, "only this node's operator reads or lowers its command-call gates", d.refuse)
			return
		}
		if d.drop > 0 {
			d.drop--
			conn, _, _ := w.(http.Hijacker).Hijack()
			_ = conn.Close()
			return
		}
		_ = json.NewEncoder(w).Encode(models.ActionLogCommandGateLowerResult{Gate: req.Gate, Lowered: len(d.lowered) == 1, Message: "the latch is gone"})
	default:
		http.NotFound(w, r)
	}
}

func (d *gateDaemon) sent() []models.ActionLogCommandGateLowerRequest {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]models.ActionLogCommandGateLowerRequest(nil), d.lowered...)
}

// show prints the node's cells and each gate; lower needs --gate,
// --ticket and --yes, sends the same lowering again only when no answer
// comes, and is not sent again after a refusal (#2691).
func TestActionLogGateCLI(t *testing.T) {
	at := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	d := &gateDaemon{view: models.ActionLogCommandGatesView{NodeID: "w-1", Cells: []string{"sha256:aa"}, CellVersionsFrom: 52, Gates: []models.ActionLogCommandGate{
		{Name: "CommandCallsStamped", Version: 53, Latched: true, LatchedAt: &at, Held: true},
		{Name: "CommandCallsTimed", Version: 55, Reported: true},
	}}}
	srv := httptest.NewServer(d)
	defer srv.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	envFile := filepath.Join(t.TempDir(), "sandboxd.env")
	if err := os.WriteFile(envFile, []byte("SB_API_PORT="+port+"\nSB_PAT_TOKEN=node-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gatewaySignerGetenv = func(string) string { return "" }
	defer func() { gatewaySignerGetenv = os.Getenv }()
	run := func(args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		code := runActionLogGateCLI(append(args, "--env-file", envFile), &out, &errOut)
		return code, out.String(), errOut.String()
	}
	for _, tc := range []struct {
		name string
		args []string
		code int
	}{
		{"no command", nil, 2},
		{"help", []string{"--help"}, 0},
	} {
		var out bytes.Buffer
		if code := runActionLogGateCLI(tc.args, &out, &out); code != tc.code || !strings.Contains(out.String(), "usage:") {
			t.Errorf("%s: %d %q", tc.name, code, out.String())
		}
	}
	lower := []string{"lower", "--gate", "CommandCallsStamped", "--ticket", "CHG-7"}
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"an unknown command", []string{"drop"}, "unknown command"},
		{"an unknown flag", []string{"show", "--force"}, "not defined"},
		{"an extra argument", []string{"show", "now"}, "unexpected argument"},
		{"a lowering with no ticket", []string{"lower", "--gate", "CommandCallsStamped", "--yes"}, "--ticket are required"},
		{"a lowering not confirmed", lower, "--yes"},
	} {
		if code, _, errOut := run(tc.args...); code != 2 || !strings.Contains(errOut, tc.want) {
			t.Errorf("%s: %d %q", tc.name, code, errOut)
		}
	}
	if len(d.sent()) != 0 {
		t.Fatalf("a lowering was sent without --yes: %+v", d.sent())
	}
	code, out, errOut := run("show")
	for _, want := range []string{"node: w-1\n", "cells: sha256:aa\n", "report version 52 and up\n",
		"gate CommandCallsStamped (version 53): the cell reports it off; latched since 2026-12-31T09:00:00Z; HELD",
		"gate CommandCallsTimed (version 55): the cell reports it on; not latched\n"} {
		if code != 0 || !strings.Contains(out, want) {
			t.Fatalf("show: %d %q %q; want %q", code, out, errOut, want)
		}
	}
	// Two sends with no answer, then one: all three are the same lowering.
	d.mu.Lock()
	d.drop = 2
	d.mu.Unlock()
	code, out, errOut = run(append(lower, "--yes")...)
	sent := d.sent()
	if code != 0 || !strings.HasPrefix(out, "lowering CommandCallsStamped (ticket CHG-7)\n") || !strings.Contains(out, "nothing to lower: the latch is gone") || len(sent) != 3 {
		t.Fatalf("a lowering: %d %q %q, sent %+v", code, out, errOut, sent)
	}
	for _, r := range sent {
		if r != (models.ActionLogCommandGateLowerRequest{Gate: "CommandCallsStamped", Ticket: "CHG-7"}) {
			t.Fatalf("sent %+v", r)
		}
	}
	d.mu.Lock()
	d.lowered = nil
	d.mu.Unlock()
	if code, out, _ := run(append(lower, "--yes")...); code != 0 || !strings.Contains(out, "lowered: the latch is gone") {
		t.Fatalf("a lowering answered at once: %d %q", code, out)
	}
	// A refusal is not sent again; a daemon that never answers is.
	d.mu.Lock()
	d.lowered, d.refuse = nil, http.StatusForbidden
	d.mu.Unlock()
	if code, _, errOut := run(append(lower, "--yes")...); code != 1 || !strings.Contains(errOut, "operator") || len(d.sent()) != 1 {
		t.Fatalf("a refusal: %d %q, sent %d", code, errOut, len(d.sent()))
	}
	srv.Close()
	if code, _, errOut := run("show"); code != 1 || errOut == "" {
		t.Fatalf("show with no daemon: %d %q", code, errOut)
	}
	if code, _, errOut := run(append(lower, "--yes")...); code != 1 || !strings.Contains(errOut, "may have been lowered") {
		t.Fatalf("a lowering with no daemon: %d %q", code, errOut)
	}
}
