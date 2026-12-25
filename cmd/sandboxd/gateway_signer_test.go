package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/pkg/models"
)

// gatewayDaemon is the gateway's sandboxd as the CLI sees it: it answers
// the approval key routes, takes only the node's token, and keeps what
// each rotate named. drop closes the connection, with no answer, for that
// many rotates first; lose does the same after the rotate; refuse answers
// every rotate with that status.
type gatewayDaemon struct {
	mu      sync.Mutex
	key     string
	rotates []string
	drop    int
	lose    int
	refuse  int
	// pending is the reset that waits; acks is what each ack named;
	// ackLose closes the connection after that many acks took effect.
	pending uint64
	acks    []uint64
	ackLose int
}

func (d *gatewayDaemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer node-token" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch r.Method + " " + r.URL.Path {
	case "GET " + gatewaySignerKeyPath:
		_ = json.NewEncoder(w).Encode(models.GatewayApprovalKey{KeyID: d.key, Generation: 7, ResetPending: d.pending})
	case "POST " + gatewaySignerAckPath:
		var req models.AckGatewaySignerResetRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		d.acks = append(d.acks, req.Generation)
		if d.pending != 0 && req.Generation != d.pending {
			http.Error(w, "another reset is pending", http.StatusConflict)
			return
		}
		acked := d.pending != 0
		d.pending = 0
		if d.ackLose > 0 {
			d.ackLose--
			conn, _, _ := w.(http.Hijacker).Hijack()
			_ = conn.Close()
			return
		}
		_ = json.NewEncoder(w).Encode(models.GatewaySignerResetAck{Acked: acked, Generation: 9})
	case "POST " + gatewaySignerRotatePath:
		var req models.RotateGatewayApprovalKeyRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		d.rotates = append(d.rotates, req.IfCurrent)
		if d.drop > 0 {
			d.drop--
			conn, _, _ := w.(http.Hijacker).Hijack()
			_ = conn.Close()
			return
		}
		if d.refuse != 0 {
			http.Error(w, "refused", d.refuse)
			return
		}
		if req.IfCurrent != d.key {
			_ = json.NewEncoder(w).Encode(models.GatewayApprovalKey{KeyID: d.key, Generation: 8})
			return
		}
		prev := d.key
		d.key = "1073741832"
		if d.lose > 0 {
			d.lose--
			conn, _, _ := w.(http.Hijacker).Hijack()
			_ = conn.Close()
			return
		}
		_ = json.NewEncoder(w).Encode(models.GatewayApprovalKey{KeyID: d.key, Generation: 8, Rotated: true, PreviousKeyID: prev, IdentityVersion: 4})
	default:
		http.NotFound(w, r)
	}
}

// set changes d between runs, and sent is what the rotates named, both
// under d.mu: a handler that closed its connection may still be running.
func (d *gatewayDaemon) set(f func(*gatewayDaemon)) { d.mu.Lock(); defer d.mu.Unlock(); f(d) }

func (d *gatewayDaemon) sent() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.rotates)
}

// The CLI finds the gateway's sandboxd and its token in the env files, the
// process's env over them; reads the key; and rotates only with --yes,
// naming the key it read (or --if-current), so a send with no answer is
// sent again safely and a refusal is not. Usage errors exit 2.
func TestGatewaySignerCLI(t *testing.T) {
	d := &gatewayDaemon{key: "1073741825"}
	srv := httptest.NewServer(d)
	defer srv.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	dir := t.TempDir()
	envFile := filepath.Join(dir, "sandboxd.env")
	if err := os.WriteFile(envFile, []byte("SB_API_PORT=1\nSB_PAT_TOKEN=node-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cluster.env"), []byte("SB_API_PORT="+port+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{}
	gatewaySignerGetenv = func(k string) string { return env[k] }
	defer func() { gatewaySignerGetenv = os.Getenv }()
	run := func(args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		code := runGatewaySignerCLI(append(args, "--env-file", envFile), &out, &errOut)
		return code, out.String(), errOut.String()
	}
	for _, tc := range []struct {
		name string
		args []string
		code int
		out  string
	}{
		{"no command", nil, 2, "usage:"},
		{"help", []string{"help"}, 0, "usage:"},
	} {
		var out bytes.Buffer
		if code := runGatewaySignerCLI(tc.args, &out, &out); code != tc.code || !strings.Contains(out.String(), tc.out) {
			t.Errorf("%s: %d %q", tc.name, code, out.String())
		}
	}
	for _, tc := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"an unknown command", []string{"rotate"}, 2, "unknown command"},
		{"an unknown flag", []string{"approval-key", "--force"}, 2, "not defined"},
		{"an extra argument", []string{"approval-key", "now"}, 2, "unexpected argument"},
		{"a rotate not confirmed", []string{"rotate-approval-key"}, 2, "--yes"},
	} {
		if code, _, errOut := run(tc.args...); code != tc.code || !strings.Contains(errOut, tc.want) {
			t.Errorf("%s: %d %q", tc.name, code, errOut)
		}
	}
	if code, out, errOut := run("approval-key"); code != 0 || !strings.Contains(out, "approval key 1073741825 (signing state generation 7)") {
		t.Fatalf("the read, from the env files: %d %q %q", code, out, errOut)
	}
	if len(d.sent()) != 0 {
		t.Fatalf("a rotate was sent without --yes: %v", d.sent())
	}
	// The process's env beats the files.
	env["SB_PAT_TOKEN"] = "another-token"
	if code, _, errOut := run("approval-key"); code != 1 || !strings.Contains(errOut, "401") {
		t.Fatalf("the process's token: %d %q", code, errOut)
	}
	delete(env, "SB_PAT_TOKEN")
	// Two sends with no answer, then one that lands: all three name the
	// key read first.
	d.set(func(d *gatewayDaemon) { d.drop = 2 })
	code, out, errOut := run("rotate-approval-key", "--yes")
	if code != 0 || !strings.HasPrefix(out, "rotating approval key 1073741825 (generation 7)\n") || !strings.Contains(out, "approval key rotated: 1073741832 replaced 1073741825 (generation 8)") ||
		!strings.Contains(out, "approved again under the new key as version 4") ||
		strings.Join(d.sent(), ",") != "1073741825,1073741825,1073741825" {
		t.Fatalf("a rotate: %d %q %q, sent %v", code, out, errOut, d.sent())
	}
	// Run again with the old key named: nothing to do.
	d.set(func(d *gatewayDaemon) { d.rotates = nil })
	if code, out, _ := run("rotate-approval-key", "--yes", "--if-current", "1073741825"); code != 0 ||
		!strings.HasPrefix(out, "rotating approval key 1073741825\n") ||
		!strings.Contains(out, "is no longer current: key 1073741832 is") || len(d.sent()) != 1 {
		t.Fatalf("a rotate again: %d %q, sent %v", code, out, d.sent())
	}
	// A rotate whose answer is lost: the try after it finds the new key,
	// writes nothing, and says an earlier try may have rotated it.
	d.set(func(d *gatewayDaemon) { d.key, d.rotates, d.lose = "1073741825", nil, 1 })
	if code, out, _ := run("rotate-approval-key", "--yes"); code != 0 ||
		!strings.Contains(out, "key 1073741832 is (generation 8). This call wrote nothing: an earlier try") || len(d.sent()) != 2 {
		t.Fatalf("a lost answer: %d %q, sent %v", code, out, d.sent())
	}
	// A refusal is not sent again.
	d.set(func(d *gatewayDaemon) { d.rotates, d.refuse = nil, http.StatusConflict })
	if code, _, errOut := run("rotate-approval-key", "--yes"); code != 1 || !strings.Contains(errOut, "409") || len(d.sent()) != 1 {
		t.Fatalf("a refusal: %d %q, sent %v", code, errOut, d.sent())
	}
	// No answer at all: it says how to see whether it rotated.
	d.set(func(d *gatewayDaemon) { d.rotates, d.refuse, d.drop = nil, 0, gatewaySignerTries })
	if code, out, errOut := run("rotate-approval-key", "--yes"); code != 1 || out != "rotating approval key 1073741832 (generation 7)\n" ||
		!strings.Contains(errOut, "approval key 1073741832 may have been rotated: run sandboxd gateway-signer approval-key; if it still shows 1073741832, run this again with --if-current 1073741832") || len(d.sent()) != gatewaySignerTries {
		t.Fatalf("no answer: %d %q, sent %v", code, errOut, d.sent())
	}
	// The daemon down.
	srv.Close()
	if code, _, errOut := run("rotate-approval-key", "--yes"); code != 1 || errOut == "" {
		t.Fatalf("the daemon down: %d %q", code, errOut)
	}
}

// ackSent is what the acks named, under d.mu.
func (d *gatewayDaemon) ackSent() []uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.acks)
}

// ack-reset names the pending reset it reads (or --generation), prints it
// before it sends, sends again only when no answer comes, and needs --yes.
// approval-key shows a pending reset.
func TestGatewaySignerCLIAckReset(t *testing.T) {
	d := &gatewayDaemon{key: "1073741825", pending: 12}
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
		code := runGatewaySignerCLI(append(args, "--env-file", envFile), &out, &errOut)
		return code, out.String(), errOut.String()
	}
	if code, out, _ := run("approval-key"); code != 0 || !strings.Contains(out, "reset pending at generation 12:") {
		t.Fatalf("the read with a reset pending: %d %q", code, out)
	}
	if code, _, errOut := run("ack-reset"); code != 2 || !strings.Contains(errOut, "--yes") || len(d.ackSent()) != 0 {
		t.Fatalf("an ack not confirmed: %d %q, sent %v", code, errOut, d.ackSent())
	}
	for _, tc := range []struct {
		name    string
		set     func(*gatewayDaemon)
		args    []string
		code    int
		out     string
		errOut  string
		sent    []uint64
		pending uint64
	}{
		{name: "the pending reset", args: []string{"--yes"}, out: "acknowledging the reset of generation 12\nreset of generation 12 acknowledged (generation 9)",
			sent: []uint64{12}},
		{name: "none pending: nothing sent", args: []string{"--yes"}, out: "no reset is pending: API token creates"},
		{name: "named, none pending", args: []string{"--yes", "--generation", "12"}, out: "This call wrote nothing: an earlier try, or an approval-key rotation, cleared it",
			sent: []uint64{12}},
		{name: "another reset pending: not sent again", set: func(d *gatewayDaemon) { d.pending = 13 }, args: []string{"--yes", "--generation", "12"},
			code: 1, errOut: "409", sent: []uint64{12}, pending: 13},
		{name: "a lost answer", set: func(d *gatewayDaemon) { d.pending, d.ackLose = 14, 1 }, args: []string{"--yes"},
			out: "acknowledging the reset of generation 14\nno reset is pending (generation 9). This call wrote nothing: an earlier try", sent: []uint64{14, 14}},
		{name: "no answer at all", set: func(d *gatewayDaemon) { d.pending, d.ackLose = 15, gatewaySignerTries }, args: []string{"--yes"},
			code: 1, out: "acknowledging the reset of generation 15\n",
			errOut: "the reset of generation 15 may have been acknowledged: run sandboxd gateway-signer approval-key; if it still shows it pending, run this again with --generation 15",
			sent:   []uint64{15, 15, 15}},
	} {
		d.set(func(d *gatewayDaemon) {
			d.acks, d.ackLose = nil, 0
			if tc.set != nil {
				tc.set(d)
			}
		})
		code, out, errOut := run(append([]string{"ack-reset"}, tc.args...)...)
		d.mu.Lock()
		pending := d.pending
		d.mu.Unlock()
		if code != tc.code || !strings.Contains(out, tc.out) || !strings.Contains(errOut, tc.errOut) || !slices.Equal(d.ackSent(), tc.sent) || pending != tc.pending {
			t.Errorf("%s: %d %q %q, sent %v, pending %d", tc.name, code, out, errOut, d.ackSent(), pending)
		}
		d.set(func(d *gatewayDaemon) { d.pending = 0 })
	}
}
