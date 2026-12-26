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

// floorDaemon is the node's sandboxd as `sandboxd identity-floor` sees it:
// it answers show with view, takes only the node's token, keeps each
// reset it was sent, and closes the connection with no answer for the
// first drop resets; refuse answers every reset with that status.
type floorDaemon struct {
	mu     sync.Mutex
	view   models.IdentityFloorView
	resets []models.IdentityFloorResetRequest
	drop   int
	refuse int
	done   bool
}

func (d *floorDaemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer node-token" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch r.Method + " " + r.URL.Path {
	case "GET " + identityFloorPath:
		_ = json.NewEncoder(w).Encode(d.view)
	case "POST " + identityFloorResetPath:
		var req models.IdentityFloorResetRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		d.resets = append(d.resets, req)
		if d.refuse != 0 {
			http.Error(w, "identity floor reset refused (rate limit): a reset ran", d.refuse)
			return
		}
		again := d.done
		d.done = true
		if d.drop > 0 {
			d.drop--
			conn, _, _ := w.(http.Hijacker).Hijack()
			_ = conn.Close()
			return
		}
		_ = json.NewEncoder(w).Encode(models.IdentityFloorResetResult{From: req.From, To: req.To, Again: again, Message: "the floor moved", NotAnswered: []string{"gw-9"}})
	default:
		http.NotFound(w, r)
	}
}

func (d *floorDaemon) sent() []models.IdentityFloorResetRequest {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]models.IdentityFloorResetRequest(nil), d.resets...)
}

// show prints the node's floor, its sources, and the reset it may run;
// reset needs --from, --to, --ticket and --yes, sends the same reset
// again only when no answer comes, and reports a reset made by an
// earlier try as already done. A refusal is not sent again.
func TestIdentityFloorCLI(t *testing.T) {
	next := time.Date(2026, 12, 26, 11, 0, 0, 0, time.UTC)
	last := next.Add(-time.Hour)
	d := &floorDaemon{view: models.IdentityFloorView{
		Node: "gateway", NodeID: "gw-2", Floor: "1:aa", Waiting: true, ApprovalKeyID: "1073741825", LastResetAt: &last, NextResetAt: &next,
		Sources:      []models.IdentityFloorSource{{Name: "cell", Serves: "2:bb", Refusal: "unknown_key"}, {Name: "gw-9", Error: "timeout"}, {Name: "gw-1", Serves: "0"}},
		ResetAllowed: true, Command: "sandboxd identity-floor reset --from 1:aa --to 2:bb --ticket <ticket> --yes --rotate-approval-key 1073741825",
	}}
	srv := httptest.NewServer(d)
	defer srv.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	dir := t.TempDir()
	envFile := filepath.Join(dir, "sandboxd.env")
	if err := os.WriteFile(envFile, []byte("SB_API_PORT="+port+"\nSB_PAT_TOKEN=node-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gatewaySignerGetenv = func(string) string { return "" }
	defer func() { gatewaySignerGetenv = os.Getenv }()
	run := func(args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		code := runIdentityFloorCLI(append(args, "--env-file", envFile), &out, &errOut)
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
		if code := runIdentityFloorCLI(tc.args, &out, &out); code != tc.code || !strings.Contains(out.String(), "usage:") {
			t.Errorf("%s: %d %q", tc.name, code, out.String())
		}
	}
	reset := []string{"reset", "--from", "1:aa", "--to", "2:bb", "--ticket", "INC-1", "--rotate-approval-key", "1073741825"}
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"an unknown command", []string{"drop"}, "unknown command"},
		{"an unknown flag", []string{"show", "--force"}, "not defined"},
		{"an extra argument", []string{"show", "now"}, "unexpected argument"},
		{"a reset with no ticket", []string{"reset", "--from", "1:aa", "--to", "2:bb", "--yes"}, "--ticket are required"},
		{"a reset not confirmed", reset, "--yes"},
	} {
		if code, _, errOut := run(tc.args...); code != 2 || !strings.Contains(errOut, tc.want) {
			t.Errorf("%s: %d %q", tc.name, code, errOut)
		}
	}
	if len(d.sent()) != 0 {
		t.Fatalf("a reset was sent without --yes: %+v", d.sent())
	}
	code, out, errOut := run("show")
	for _, want := range []string{"node: gateway gw-2\n", "floor: 1:aa\n", "waiting: true; in use: none\n", "source cell: serves 2:bb, refused (unknown_key)\n",
		"source gw-9: no answer (timeout)\n", "source gw-1: serves 0\n", "approval key: 1073741825\n", "last reset: 2026-12-26T10:00:00Z\n", "next reset allowed from: 2026-12-26T11:00:00Z\n",
		"reset: allowed now", d.view.Command} {
		if code != 0 || !strings.Contains(out, want) {
			t.Fatalf("show: %d %q %q; want %q", code, out, errOut, want)
		}
	}
	d.mu.Lock()
	d.view.ResetAllowed, d.view.Reason, d.view.InUse = false, "identity floor reset refused (not stuck): this node uses approved version 3", 3
	d.mu.Unlock()
	if _, out, _ := run("show"); !strings.Contains(out, "in use: version 3") || !strings.Contains(out, "reset: not allowed now: identity floor reset refused (not stuck)") {
		t.Fatalf("show, not allowed: %q", out)
	}
	// Two sends with no answer, then one: all three are the same reset,
	// and the last finds it done.
	d.mu.Lock()
	d.drop = 2
	d.mu.Unlock()
	code, out, errOut = run(append(reset, "--yes")...)
	sent := d.sent()
	if code != 0 || !strings.HasPrefix(out, "resetting the identity floor from 1:aa to 2:bb (ticket INC-1)\n") || !strings.Contains(out, "already done: the floor moved") || len(sent) != 3 {
		t.Fatalf("a reset: %d %q %q, sent %+v", code, out, errOut, sent)
	}
	for _, r := range sent {
		if r != (models.IdentityFloorResetRequest{From: "1:aa", To: "2:bb", Ticket: "INC-1", RotateApprovalKey: "1073741825"}) {
			t.Fatalf("sent %+v", r)
		}
	}
	d.mu.Lock()
	d.resets, d.done = nil, false
	d.mu.Unlock()
	if code, out, _ := run(append(reset, "--yes")...); code != 0 || !strings.Contains(out, "reset: the floor moved") || !strings.Contains(out, "did not answer: gw-9") {
		t.Fatalf("a reset answered at once: %d %q", code, out)
	}
	// A refusal is not sent again.
	d.mu.Lock()
	d.resets, d.refuse = nil, http.StatusConflict
	d.mu.Unlock()
	if code, _, errOut := run(append(reset, "--yes")...); code != 1 || !strings.Contains(errOut, "rate limit") || len(d.sent()) != 1 {
		t.Fatalf("a refusal: %d %q, sent %d", code, errOut, len(d.sent()))
	}
	// No answer at all: it says how to see whether it was reset.
	d.mu.Lock()
	d.resets, d.refuse, d.drop = nil, 0, gatewaySignerTries
	d.mu.Unlock()
	if code, _, errOut := run(append(reset, "--yes")...); code != 1 || !strings.Contains(errOut, "run sandboxd identity-floor show") || len(d.sent()) != gatewaySignerTries {
		t.Fatalf("no answer: %d %q", code, errOut)
	}
	srv.Close()
	if code, _, errOut := run("show"); code != 1 || errOut == "" {
		t.Fatalf("the daemon down: %d %q", code, errOut)
	}
}
