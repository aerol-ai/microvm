package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/agenttools/agenttoolstest"
)

// fakeCreateControl is the leader's create-control routes, with the
// server's compare-and-set: a PUT at an old version is a 409 with the
// conflict code, the same state is a no-op.
type fakeCreateControl struct {
	mu      sync.Mutex
	version uint64
	paused  bool
	reason  string
	grant   json.RawMessage
	link    bool
	garbled bool           // answer the GET with JSON of the wrong shape
	bump    bool           // change the record between the CLI's GET and its PUT
	failGet int            // answer the GET with this status
	ledger  map[string]any // the cut-off share fields to add to the answer
	puts    []string
	bodies  []map[string]any
}

func (f *fakeCreateControl) status() map[string]any {
	st := map[string]any{"version": f.version, "paused": f.paused, "link": f.link, "leader": "orch-1"}
	if f.reason != "" {
		st["pause_reason"] = f.reason
	}
	if len(f.grant) > 0 {
		st["grant"] = f.grant
	}
	for k, v := range f.ledger {
		st[k] = v
	}
	if f.version > 0 {
		st["by"], st["at"] = "Ana Admin (tok_1)", "2026-12-25T08:00:00Z"
	}
	return st
}

func (f *fakeCreateControl) serve(w http.ResponseWriter, r *http.Request) {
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
	switch r.Method + " " + r.URL.Path {
	case "GET /v1/cluster/create-control":
		if f.failGet != 0 {
			writeFakeJSON(w, f.failGet, map[string]string{"error": "cluster: not enabled on this node"})
			return
		}
		if f.garbled {
			writeFakeJSON(w, http.StatusOK, []int{1})
			return
		}
		st := f.status()
		if f.bump {
			f.version++
		}
		writeFakeJSON(w, http.StatusOK, st)
	case "PUT /v1/cluster/create-control":
		var req struct {
			Version     uint64          `json:"version"`
			Grant       json.RawMessage `json:"grant"`
			Paused      bool            `json:"paused"`
			PauseReason string          `json:"pause_reason"`
		}
		var body map[string]any
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &req)
		_ = json.Unmarshal(raw, &body)
		f.bodies = append(f.bodies, body)
		if req.Paused == f.paused && req.PauseReason == f.reason && string(req.Grant) == string(f.grant) {
			writeFakeJSON(w, http.StatusOK, f.status())
			return
		}
		if req.Version != f.version {
			writeFakeJSON(w, http.StatusConflict, map[string]any{"error": "cluster: the create control changed since it was read",
				"code": "create_control_version_conflict", "current": f.status()})
			return
		}
		f.version += 10
		f.paused, f.reason = req.Paused, req.PauseReason
		f.puts = append(f.puts, req.PauseReason)
		writeFakeJSON(w, http.StatusOK, f.status())
	default:
		writeFakeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	}
}

func TestCreateControlVerb(t *testing.T) {
	f := &fakeCreateControl{link: true, version: 7,
		grant: json.RawMessage(`{"data_plane":"dp-eu","sandboxes":20,"vcpu":40,"memory_mb":81920,"life_seconds":3600}`)}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	h := newHarness(t)
	h.env["SB_API_URL"] = srv.URL

	for _, args := range [][]string{{"create-control"}, {"create-control", "show"}} {
		if code := h.run(args...); code != exitOK {
			t.Fatal(h.transcript(code))
		}
		out := h.stdout.String()
		for _, want := range []string{
			"new creates: allowed",
			"cut-off grant: dp-eu: 20 sandboxes, 40 vCPU, 81920 MB, each share lives 1h0m0s",
			"last change: by Ana Admin (tok_1) at 2026-12-25T08:00:00Z (version 7)",
			"leader: orch-1",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("%v: no %q in\n%s", args, want, out)
			}
		}
	}

	// A pause reads the version, then writes the whole state back with the
	// grant exactly as it read it.
	if code := h.run("create-control", "pause", "--reason", " db migration "); code != exitOK {
		t.Fatal(h.transcript(code))
	}
	if len(f.puts) != 1 || f.puts[0] != "db migration" || !strings.Contains(h.stdout.String(), "new creates: paused: db migration") {
		t.Fatalf("pause: %v\n%s", f.puts, h.stdout.String())
	}
	if b := f.bodies[0]; b["version"] != float64(7) || b["paused"] != true || b["grant"].(map[string]any)["data_plane"] != "dp-eu" {
		t.Fatalf("pause body = %+v", b)
	}
	// The same pause again changes nothing.
	if code := h.run("create-control", "pause", "--reason", "db migration"); code != exitOK || len(f.puts) != 1 {
		t.Fatalf("repeat pause: %v %s", f.puts, h.transcript(code))
	}
	if code := h.run("create-control", "resume"); code != exitOK || !strings.Contains(h.stdout.String(), "new creates: allowed") {
		t.Fatal(h.transcript(code))
	}
	if b := f.bodies[len(f.bodies)-1]; b["paused"] != false || b["pause_reason"] != nil {
		t.Fatalf("resume body = %+v", b)
	}
	if code := h.run("create-control", "--json"); code != exitOK {
		t.Fatal(h.transcript(code))
	}
	var st map[string]any
	h.jsonOut(&st)
	if st["paused"] != false || st["leader"] != "orch-1" {
		t.Fatalf("--json = %+v", st)
	}

	// A change between the read and the write: the command says so and
	// does not retry.
	f.bump = true
	puts := len(f.puts)
	if code := h.run("create-control", "pause", "--reason", "x"); code != exitError ||
		!strings.Contains(h.stderr.String(), "changed meanwhile") || len(f.puts) != puts {
		t.Fatalf("conflict: %v %s", f.puts, h.transcript(code))
	}
	f.bump = false

	// Usage errors cost no round trip.
	bodies := len(f.bodies)
	for _, args := range [][]string{
		{"create-control", "pause"},
		{"create-control", "pause", "--reason", "  "},
		{"create-control", "pause", "why"},
		{"create-control", "resume", "--reason", "x"},
		{"create-control", "show", "extra"},
		{"create-control", "show", "--bad"},
		{"create-control", "stop"},
	} {
		if code := h.run(args...); code != exitUsage {
			t.Fatalf("%v = %s", args, h.transcript(code))
		}
	}
	if len(f.bodies) != bodies {
		t.Fatalf("a usage error reached the server: %v", f.bodies)
	}

	// A record of the wrong shape fails; it is never printed as "allowed".
	f.garbled = true
	if code := h.run("create-control"); code != exitError || !strings.Contains(h.stderr.String(), "could not read the create control") {
		t.Fatal(h.transcript(code))
	}
	if code := h.run("create-control", "resume"); code != exitError {
		t.Fatal(h.transcript(code))
	}
	f.garbled = false

	// A grant of the wrong shape fails too.
	f.grant = json.RawMessage(`[1]`)
	if code := h.run("create-control"); code != exitError || !strings.Contains(h.stderr.String(), "could not read the cut-off grant") {
		t.Fatal(h.transcript(code))
	}

	// No grant on a cell with no link says why.
	f.grant, f.link = nil, false
	if code := h.run("create-control"); code != exitOK || !strings.Contains(h.stdout.String(), "cut-off grant: none (this cell has no link)") {
		t.Fatal(h.transcript(code))
	}

	// A refused read fails both commands.
	f.failGet = http.StatusForbidden
	for _, args := range [][]string{{"create-control"}, {"create-control", "resume"}} {
		if code := h.run(args...); code != exitError {
			t.Fatalf("%v = %s", args, h.transcript(code))
		}
	}
}

// A server that lists only the oldest shares (#2112) sends the counts of
// all of them, and the CLI prints those, not the length of the list. The
// server leaves out a count of 0, so either count may come alone.
func TestCreateControlShowsCutoffShareCounts(t *testing.T) {
	for _, tc := range []struct {
		name   string
		counts map[string]any
		want   string
	}{
		{"only the unknown count", map[string]any{"shares_unknown": 1500},
			"cut-off shares: 0 out, 1500 expired with spend unknown;"},
		{"only the issued count", map[string]any{"shares_issued": 2400},
			"cut-off shares: 2400 out, 0 expired with spend unknown;"},
		{"both counts", map[string]any{"shares_issued": 2400, "shares_unknown": 1500},
			"cut-off shares: 2400 out, 1500 expired with spend unknown;"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ledger := map[string]any{
				"shares":           []map[string]any{{"state": "issued"}, {"state": "unknown"}},
				"shares_truncated": true,
				"outstanding":      map[string]any{"sandboxes": 1500, "vcpu": 15, "memory_mb": 15000, "unsettled_records": 0},
			}
			for k, v := range tc.counts {
				ledger[k] = v
			}
			f := &fakeCreateControl{link: true, version: 9,
				grant:  json.RawMessage(`{"data_plane":"dp-eu","sandboxes":20,"vcpu":40,"memory_mb":81920,"life_seconds":3600}`),
				ledger: ledger}
			srv := httptest.NewServer(http.HandlerFunc(f.serve))
			t.Cleanup(srv.Close)
			h := newHarness(t)
			h.env["SB_API_URL"] = srv.URL
			if code := h.run("create-control"); code != exitOK {
				t.Fatal(h.transcript(code))
			}
			if !strings.Contains(h.stdout.String(), tc.want) {
				t.Fatalf("no %q in\n%s", tc.want, h.stdout.String())
			}
		})
	}
}

// The cut-off shares, U and the open window are printed when the server
// has them, and a pause never sends them back.
func TestCreateControlShowsCutoffShares(t *testing.T) {
	f := &fakeCreateControl{link: true, version: 9,
		grant: json.RawMessage(`{"data_plane":"dp-eu","sandboxes":20,"vcpu":40,"memory_mb":81920,"life_seconds":3600}`),
		ledger: map[string]any{
			"shares":        []map[string]any{{"state": "issued"}, {"state": "issued"}, {"state": "unknown"}},
			"outstanding":   map[string]any{"sandboxes": 12, "vcpu": 6.5, "memory_mb": 12288, "unsettled_records": 4},
			"cutoff_window": map[string]any{"open": true, "saw_cut": true, "opened_index": 41, "tombstones": 37, "filter_tombstones": 5},
		}}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	h := newHarness(t)
	h.env["SB_API_URL"] = srv.URL
	if code := h.run("create-control"); code != exitOK {
		t.Fatal(h.transcript(code))
	}
	for _, want := range []string{
		"cut-off shares: 2 out, 1 expired with spend unknown; counted against the grant: 12 sandboxes, 6.5 vCPU, 12288 MB; 4 cut-off creates not yet settled",
		"cut-off window: open since version 41, a cut was seen; 37 tombstones, 5 more in the filter",
	} {
		if !strings.Contains(h.stdout.String(), want) {
			t.Fatalf("no %q in\n%s", want, h.stdout.String())
		}
	}
	f.ledger["cutoff_window"] = map[string]any{"open": true, "opened_index": 41, "tombstones": 0}
	if code := h.run("create-control", "pause", "--reason", "db migration"); code != exitOK {
		t.Fatal(h.transcript(code))
	}
	if !strings.Contains(h.stdout.String(), "cut-off window: open since version 41, no cut seen yet; 0 tombstones\n") {
		t.Fatalf("pause output:\n%s", h.stdout.String())
	}
	for _, key := range []string{"shares", "outstanding", "cutoff_window"} {
		if _, ok := f.bodies[0][key]; ok {
			t.Fatalf("the pause sent %q back: %+v", key, f.bodies[0])
		}
	}
}
