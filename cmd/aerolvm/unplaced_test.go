package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/agenttools/agenttoolstest"
)

// fakeUnplaced is a server's list route, in pages of two.
type fakeUnplaced struct {
	mu       sync.Mutex
	rows     []map[string]any
	restored bool
	unlisted map[string]int
	garbled  bool
	queries  []string
}

func (f *fakeUnplaced) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path == "/health" {
		writeFakeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": "v9.9.9"})
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+agenttoolstest.Token {
		writeFakeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if r.Method+" "+r.URL.Path != "GET /v1/cluster/unplaced" {
		writeFakeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	f.queries = append(f.queries, r.URL.RawQuery)
	if f.garbled {
		writeFakeJSON(w, http.StatusOK, map[string]any{"rows": []int{1}})
		return
	}
	start := 0
	if after := r.URL.Query().Get("after"); after != "" {
		start = len(after) // the cursor is the count of rows already sent, as dots
	}
	end := min(start+2, len(f.rows))
	page := map[string]any{"generation": "gen-b", "restored": f.restored, "rows": f.rows[start:end]}
	if end < len(f.rows) {
		page["next"] = strings.Repeat(".", end)
	}
	if f.unlisted != nil {
		page["unlisted"] = f.unlisted
	}
	writeFakeJSON(w, http.StatusOK, page)
}

func TestUnplacedVerb(t *testing.T) {
	held := time.Now().Add(-3 * time.Hour).Unix()
	f := &fakeUnplaced{restored: true, unlisted: map[string]int{"wkr-1": 7}, rows: []map[string]any{
		{"sandbox_id": "sb-1", "node_id": "wkr-1", "reason": "unplaced", "source": "node", "team": "ml", "held_unix": held, "running": true},
		{"sandbox_id": "sb-2", "node_id": "wkr-1", "reason": "placed_elsewhere", "source": "node", "placed_on": "wkr-2", "held_unix": held},
		{"sandbox_id": "sb-3", "node_id": "wkr-dead", "reason": "owner_gone", "source": "cell", "placed_on": "wkr-dead"},
	}}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	h := newHarness(t)
	h.env["SB_API_URL"] = srv.URL

	if code := h.run("unplaced", "--node", "wkr-1", "--reason", "unplaced"); code != exitOK {
		t.Fatal(h.transcript(code))
	}
	out := h.stdout.String()
	for _, want := range []string{
		"SANDBOX", "sb-1", "sb-2", "sb-3",
		"placed_elsewhere", "owner_gone", "wkr-2", "ml", "yes", "3h",
		"wkr-1 holds 7 more; they show once you act on the ones above.",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("no %q in\n%s", want, out)
		}
	}
	// Every page is read, and the filter rides each.
	if len(f.queries) != 2 || !strings.Contains(f.queries[0], "node=wkr-1") || !strings.Contains(f.queries[0], "reason=unplaced") ||
		!strings.Contains(f.queries[1], "after=..") {
		t.Fatalf("queries %v", f.queries)
	}

	if code := h.run("unplaced", "list", "--json"); code != exitOK {
		t.Fatal(h.transcript(code))
	}
	var got map[string]any
	h.jsonOut(&got)
	if rows, _ := got["rows"].([]any); len(rows) != 3 || got["generation"] != "gen-b" || got["unlisted"] == nil {
		t.Fatalf("--json = %+v", got)
	}

	// Nothing to decide.
	f.rows, f.unlisted = nil, nil
	if code := h.run("unplaced"); code != exitOK || !strings.Contains(h.stdout.String(), "No sandbox waits for a decision after the restore.") {
		t.Fatal(h.transcript(code))
	}
	f.restored = false
	if code := h.run("unplaced"); code != exitOK || !strings.Contains(h.stdout.String(), "this cell was not restored") {
		t.Fatal(h.transcript(code))
	}

	// A list of the wrong shape fails.
	f.garbled = true
	if code := h.run("unplaced"); code != exitError || !strings.Contains(h.stderr.String(), "could not read the list") {
		t.Fatal(h.transcript(code))
	}
	f.garbled = false

	// Usage errors cost no round trip.
	before := len(f.queries)
	for _, args := range [][]string{{"unplaced", "keep"}, {"unplaced", "list", "extra"}, {"unplaced", "--bad"}} {
		if code := h.run(args...); code != exitUsage {
			t.Fatalf("%v = %s", args, h.transcript(code))
		}
	}
	if len(f.queries) != before {
		t.Fatal("a usage error reached the server")
	}

	// A server error is the command's.
	srv.Close()
	if code := h.run("unplaced"); code != exitError {
		t.Fatal(h.transcript(code))
	}
}
