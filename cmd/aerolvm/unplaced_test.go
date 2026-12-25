package main

import (
	"encoding/json"
	"fmt"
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
	// decided is each keep or delete call: the path, the cell id and the
	// rows as sent. outcome answers a row ("destroyed" when unset).
	decided  []decideCall
	outcome  map[string]string
	decideOK bool
}

type decideCall struct {
	path       string
	generation string
	rows       []map[string]any
}

func (f *fakeUnplaced) decide(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Generation string           `json:"generation"`
		Rows       []map[string]any `json:"rows"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || !f.decideOK {
		writeFakeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "no leader"})
		return
	}
	f.decided = append(f.decided, decideCall{path: r.URL.Path, generation: body.Generation, rows: body.Rows})
	out := []map[string]any{}
	for _, row := range body.Rows {
		id, _ := row["sandbox_id"].(string)
		outcome := f.outcome[id]
		if outcome == "" {
			outcome = "destroyed"
		}
		res := map[string]any{"sandbox_id": id, "node_id": row["node_id"], "outcome": outcome}
		if outcome == "row_changed" {
			res["error"] = "list again"
		}
		out = append(out, res)
	}
	writeFakeJSON(w, http.StatusOK, map[string]any{"rows": out})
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
	if r.Method == http.MethodPost && (r.URL.Path == "/v1/cluster/unplaced/keep" || r.URL.Path == "/v1/cluster/unplaced/delete") {
		f.decide(w, r)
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
	for _, args := range [][]string{{"unplaced", "keep"}, {"unplaced", "move"}, {"unplaced", "list", "extra"}, {"unplaced", "--bad"}} {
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

// TestUnplacedKeepAndDelete: keep and delete read the list, pick the
// named rows (or every row the filter matches), ask first, send each row
// as the list showed it in calls of 100, and print each row's outcome.
func TestUnplacedKeepAndDelete(t *testing.T) {
	f := &fakeUnplaced{restored: true, decideOK: true}
	for i := range 205 {
		f.rows = append(f.rows, map[string]any{"sandbox_id": fmt.Sprintf("sb-%03d", i), "node_id": "wkr-1", "reason": "unplaced",
			"source": "node", "incarnation_id": fmt.Sprintf("inc-%d", i)})
	}
	f.rows = append(f.rows, map[string]any{"sandbox_id": "sb-cell", "node_id": "wkr-dead", "reason": "owner_gone", "source": "cell",
		"placement_version": 7, "placement_incarnation_id": "inc-cell"})
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	h := newHarness(t)
	h.env["SB_API_URL"] = srv.URL

	// Named rows: only those go, with every field the list showed.
	if code := h.run("unplaced", "delete", "sb-cell", "sb-001", "--yes"); code != exitOK {
		t.Fatal(h.transcript(code))
	}
	if len(f.decided) != 1 || f.decided[0].path != "/v1/cluster/unplaced/delete" || f.decided[0].generation != "gen-b" || len(f.decided[0].rows) != 2 {
		t.Fatalf("calls %+v", f.decided)
	}
	if r := f.decided[0].rows[1]; r["sandbox_id"] != "sb-cell" || r["placement_version"] != float64(7) || r["placement_incarnation_id"] != "inc-cell" {
		t.Fatalf("a cell row went as %+v", r)
	}
	if out := h.stdout.String(); !strings.Contains(out, "OUTCOME") || !strings.Contains(out, "sb-cell") || !strings.Contains(out, "destroyed") {
		t.Fatalf("out:\n%s", out)
	}

	// Every row of a filter, in calls of 100; a row not done exits 1.
	f.decided = nil
	f.outcome = map[string]string{"sb-004": "row_changed"}
	if code := h.run("unplaced", "keep", "--node", "wkr-1", "--reason", "unplaced", "--yes"); code != exitError {
		t.Fatal(h.transcript(code))
	}
	if len(f.decided) != 3 || len(f.decided[0].rows) != 100 || len(f.decided[2].rows) != 6 || f.decided[0].path != "/v1/cluster/unplaced/keep" {
		t.Fatalf("%d calls", len(f.decided))
	}
	if out := h.stdout.String(); !strings.Contains(out, "row_changed") || !strings.Contains(out, "list again") || !strings.Contains(out, "Some rows are not done") {
		t.Fatalf("out:\n%s", out)
	}
	f.outcome = nil

	// --json prints the answers.
	if code := h.run("unplaced", "keep", "sb-002", "--yes", "--json"); code != exitOK {
		t.Fatal(h.transcript(code))
	}
	var got map[string]any
	h.jsonOut(&got)
	if rows, _ := got["rows"].([]any); len(rows) != 1 || got["generation"] != "gen-b" {
		t.Fatalf("--json = %+v", got)
	}

	// At a terminal it asks; no is nothing.
	f.decided = nil
	h.app.stdin = strings.NewReader("n\n")
	if code := h.run("unplaced", "delete", "sb-003"); code != exitError || len(f.decided) != 0 || !strings.Contains(h.stderr.String(), "Delete these 1 rows") {
		t.Fatal(h.transcript(code))
	}
	h.app.stdin = strings.NewReader("yes\n")
	if code := h.run("unplaced", "keep", "sb-003"); code != exitOK || len(f.decided) != 1 || !strings.Contains(h.stderr.String(), "Keep these 1 rows") {
		t.Fatal(h.transcript(code))
	}
	// Off a terminal it needs --yes.
	h.app.stdinIsTTY = false
	if code := h.run("unplaced", "delete", "sb-003"); code != exitUsage || len(f.decided) != 1 {
		t.Fatal(h.transcript(code))
	}
	h.app.stdinIsTTY = true

	// A name not in the list changes nothing; a filter that matches
	// nothing says so.
	if code := h.run("unplaced", "delete", "sb-003", "sb-nope", "--yes"); code != exitError || len(f.decided) != 1 || !strings.Contains(h.stderr.String(), "sb-nope is not in the list") {
		t.Fatal(h.transcript(code))
	}
	saved := f.rows
	f.rows = nil
	if code := h.run("unplaced", "keep", "--reason", "pending", "--yes"); code != exitOK || !strings.Contains(h.stdout.String(), "No row matches") {
		t.Fatal(h.transcript(code))
	}
	f.rows = saved

	// The leader refuses: the rows done so far print, and the call fails.
	f.decideOK = false
	if code := h.run("unplaced", "keep", "sb-003", "--yes"); code != exitError {
		t.Fatal(h.transcript(code))
	}
	f.decideOK = true

	// A list of the wrong shape, a bad flag, and a list that fails.
	f.garbled = true
	if code := h.run("unplaced", "keep", "sb-003", "--yes"); code != exitError || !strings.Contains(h.stderr.String(), "could not read the list") {
		t.Fatal(h.transcript(code))
	}
	f.garbled = false
	if code := h.run("unplaced", "delete", "--bad"); code != exitUsage {
		t.Fatal(h.transcript(code))
	}
	srv.Close()
	if code := h.run("unplaced", "delete", "sb-003", "--yes"); code != exitError {
		t.Fatal(h.transcript(code))
	}
}
