package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/agenttools/agenttoolstest"
	"github.com/aerol-ai/microvm/pkg/backupwire"
)

// fakeBackupServer is server-0's backup route. mode picks a bad answer.
type fakeBackupServer struct {
	mu    sync.Mutex
	mode  string
	calls int
	// appear is a file the server writes just before it answers: another
	// writer that takes --output while the backup runs.
	appear string
	// encrypted, when set, is sent instead of fakeArchive, as a server with
	// SB_BACKUP_RECIPIENTS sends it, for recipients.
	encrypted  []byte
	recipients string
}

var fakeArchive = []byte("a gzipped tar, as far as this test cares")

func (f *fakeBackupServer) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path == "/health" {
		writeFakeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": "v9.9.9"})
		return
	}
	if r.Method != http.MethodPost || r.URL.Path != backupwire.Path("server-0") {
		writeFakeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	f.calls++
	if r.Header.Get("Authorization") != "Bearer "+agenttoolstest.Token {
		writeFakeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	sum := sha256.Sum256(fakeArchive)
	sha, node, body, length := hex.EncodeToString(sum[:]), "server-0", fakeArchive, len(fakeArchive)
	if f.encrypted != nil {
		sum = sha256.Sum256(f.encrypted)
		sha, body, length = hex.EncodeToString(sum[:]), f.encrypted, len(f.encrypted)
	}
	switch f.mode {
	case "busy":
		w.Header().Set("Retry-After", "30")
		writeFakeJSON(w, http.StatusConflict, map[string]string{"error": "cluster: a backup of node server-0 is running; try again when it ends"})
		return
	case "bad sha":
		sha = strings.Repeat("0", 64)
	case "no sha":
		sha = ""
	case "other node":
		node = "server-1"
	case "cut short":
		length += 10
	}
	w.Header().Set("Content-Type", backupwire.ContentType)
	w.Header().Set("Content-Length", strconv.Itoa(length))
	w.Header().Set(backupwire.HeaderSHA256, sha)
	w.Header().Set(backupwire.HeaderNode, node)
	w.Header().Set(backupwire.HeaderRaftIndex, "90")
	w.Header().Set(backupwire.HeaderRaftTerm, "4")
	if f.encrypted != nil {
		w.Header().Set(backupwire.HeaderFormat, backupwire.FormatEncrypted)
		w.Header().Set(backupwire.HeaderRecipients, f.recipients)
	}
	if f.appear != "" {
		_ = os.WriteFile(f.appear, []byte("someone else's"), 0o600)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func backupHarness(t *testing.T) (*harness, *fakeBackupServer, string) {
	t.Helper()
	f := &fakeBackupServer{}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	h := newHarness(t)
	h.env["SB_API_URL"] = srv.URL
	return h, f, t.TempDir()
}

func TestBackupVerb(t *testing.T) {
	h, f, dir := backupHarness(t)
	out := filepath.Join(dir, "server-0.tar.gz")
	if code := h.run("backup", "--node", "server-0", "--output", out); code != exitOK {
		t.Fatal(h.transcript(code))
	}
	got, err := os.ReadFile(out)
	if err != nil || string(got) != string(fakeArchive) {
		t.Fatalf("wrote %q, %v", got, err)
	}
	if info, _ := os.Stat(out); info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", info.Mode().Perm())
	}
	sum := sha256.Sum256(fakeArchive)
	for _, want := range []string{
		"wrote " + out + ": " + strconv.Itoa(len(fakeArchive)) + " bytes, sha256 " + hex.EncodeToString(sum[:]),
		"node server-0, Raft snapshot at index 90, term 4",
		"holds the server's keys",
	} {
		if !strings.Contains(h.stdout.String(), want) {
			t.Errorf("no %q in\n%s", want, h.stdout.String())
		}
	}

	// It never writes over a backup, and asks nothing to say so.
	if code := h.run("backup", "--node", "server-0", "--output", out); code != exitUsage || f.calls != 1 {
		t.Fatalf("over an existing file: %s", h.transcript(code))
	}

	out2 := filepath.Join(dir, "again.tar.gz")
	if code := h.run("backup", "--node", "server-0", "--output", out2, "--json"); code != exitOK {
		t.Fatal(h.transcript(code))
	}
	var res backupResult
	h.jsonOut(&res)
	if res.Output != out2 || res.Node != "server-0" || res.Bytes != int64(len(fakeArchive)) || res.SHA256 != hex.EncodeToString(sum[:]) || res.RaftIndex != "90" || res.RaftTerm != "4" {
		t.Fatalf("--json = %+v", res)
	}

	// Usage errors cost no round trip.
	calls := f.calls
	for _, args := range [][]string{
		{"backup", "--output", filepath.Join(dir, "x")},
		{"backup", "--node", " ", "--output", filepath.Join(dir, "x")},
		{"backup", "--node", "server-0"},
		{"backup", "--node", "server-0", "--output", filepath.Join(dir, "x"), "extra"},
		{"backup", "--bad"},
	} {
		if code := h.run(args...); code != exitUsage {
			t.Fatalf("%v: %s", args, h.transcript(code))
		}
	}
	if f.calls != calls {
		t.Fatalf("a usage error made %d calls", f.calls-calls)
	}
}

// A backup that is not the bytes the server vouched for is not kept, and
// leaves nothing behind.
func TestBackupVerbKeepsOnlyAGoodFile(t *testing.T) {
	for _, tc := range []struct{ mode, want string }{
		{"busy", "is running; try again"},
		{"bad sha", "nothing was kept"},
		{"no sha", "sent no SHA-256"},
		{"other node", `node "server-1" answered`},
		{"cut short", "stopped after"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			h, f, dir := backupHarness(t)
			f.mode = tc.mode
			out := filepath.Join(dir, "b.tar.gz")
			if code := h.run("backup", "--node", "server-0", "--output", out); code != exitError || !strings.Contains(h.stderr.String(), tc.want) {
				t.Fatalf("want %q: %s", tc.want, h.transcript(code))
			}
			if left, _ := os.ReadDir(dir); len(left) != 0 {
				t.Fatalf("left %v", left)
			}
			if f.calls != 1 {
				t.Fatalf("%d calls: a backup is not retried", f.calls)
			}
		})
	}
}

func TestBackupVerbConnectionErrors(t *testing.T) {
	h, _, dir := backupHarness(t)
	// A server that is down.
	h.env["SB_API_URL"] = "http://127.0.0.1:1"
	if code := h.run("backup", "--node", "server-0", "--output", filepath.Join(dir, "b.tar.gz")); code != exitError {
		t.Fatal(h.transcript(code))
	}
	// An output folder that does not exist.
	h2, _, _ := backupHarness(t)
	if code := h2.run("backup", "--node", "server-0", "--output", filepath.Join(dir, "no", "such", "b.tar.gz")); code != exitError {
		t.Fatal(h2.transcript(code))
	}
}

// A file that appears at --output while the backup runs is kept as it is,
// and the backup is not.
func TestBackupVerbNeverReplacesAFile(t *testing.T) {
	h, f, dir := backupHarness(t)
	out := filepath.Join(dir, "b.tar.gz")
	f.appear = out
	if code := h.run("backup", "--node", "server-0", "--output", out); code != exitError || !strings.Contains(h.stderr.String(), "appeared while the backup ran; nothing was kept") {
		t.Fatal(h.transcript(code))
	}
	if got, err := os.ReadFile(out); err != nil || string(got) != "someone else's" {
		t.Fatalf("the file that appeared now holds %q, %v", got, err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 1 {
		t.Fatalf("left %v", left)
	}
	// Not logged in: no call is made.
	h2, f2, dir2 := backupHarness(t)
	delete(h2.env, "SB_PAT_TOKEN")
	delete(h2.env, "SB_API_URL")
	h2.env["XDG_CONFIG_HOME"] = t.TempDir()
	if code := h2.run("backup", "--node", "server-0", "--output", filepath.Join(dir2, "b.tar.gz")); code != exitError || !strings.Contains(h2.stderr.String(), "not logged in") || f2.calls != 0 {
		t.Fatal(h2.transcript(code))
	}
}
