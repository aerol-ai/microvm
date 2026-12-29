package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/agenttools/agenttoolstest"
)

// fakeBrake is the leader's two brake routes.
type fakeBrake struct {
	mu       sync.Mutex
	held     bool
	garbled  bool // answer the status with JSON of the wrong shape
	releases []string
	expects  []string // each release's expect, comma-joined
}

func (f *fakeBrake) serve(w http.ResponseWriter, r *http.Request) {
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
	status := map[string]any{
		"enabled": true, "link": true, "held": f.held, "share": 0.5, "window_seconds": 300,
		"workers": 4, "dead": 2, "recent_dead": 2, "unheard": 2, "gateways_reporting": 1, "leader": "orch-1", "grace_seconds": 120,
	}
	if f.held {
		status["reason"] = "unheard"
		status["since"] = "2026-12-24T10:00:00Z"
		status["held_nodes"] = []map[string]any{{"node_id": "w-1", "reason": "unheard", "since": "2026-12-24T09:58:00Z", "grace_seconds": 120},
			{"node_id": "w-2", "reason": "unheard", "grace_seconds": 600}}
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /v1/cluster/brake":
		if f.garbled {
			writeFakeJSON(w, http.StatusOK, []int{1})
			return
		}
	case "POST /v1/cluster/brake/release":
		var req struct {
			Reason string
			Expect []string
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if !f.held {
			writeFakeJSON(w, http.StatusConflict, map[string]string{"error": "cluster: the mass-death brake is not held"})
			return
		}
		f.expects = append(f.expects, strings.Join(req.Expect, ","))
		if strings.Join(req.Expect, ",") != "w-1,w-2" {
			writeFakeJSON(w, http.StatusConflict, map[string]string{"error": "cluster: the brake holds other nodes than the release names: held now: w-1, w-2"})
			return
		}
		f.releases = append(f.releases, req.Reason)
		status["last_release"] = map[string]any{"by": "Ana Admin (tok_1)", "reason": req.Reason, "until": "2026-12-24T10:05:00Z", "nodes": []string{"w-1", "w-2"}}
	default:
		writeFakeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	writeFakeJSON(w, http.StatusOK, status)
}

func TestBrakeVerb(t *testing.T) {
	f := &fakeBrake{held: true}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	h := newHarness(t)
	h.env["SB_API_URL"] = srv.URL

	for _, args := range [][]string{{"brake"}, {"brake", "status"}} {
		if code := h.run(args...); code != exitOK {
			t.Fatal(h.transcript(code))
		}
		out := h.stdout.String()
		for _, want := range []string{
			"brake: held (unheard) since 2026-12-24T10:00:00Z",
			"share rule: more than 50% of workers dead within 5m0s",
			"workers: 4, dead: 2 (2 in the window), unheard: 2",
			"gateways reporting: 1",
			// w-2's own grace is longer than the cell's (#2012).
			"held: w-1 (unheard since 2026-12-24T09:58:00Z), w-2 (unheard, grace 10m0s)",
			"dead-owner grace: 2m0s",
			"leader: orch-1",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("%v: no %q in\n%s", args, want, out)
			}
		}
	}

	if code := h.run("brake", "release", "--reason", "zone eu-1a is gone"); code != exitOK {
		t.Fatal(h.transcript(code))
	}
	if len(f.releases) != 1 || f.releases[0] != "zone eu-1a is gone" ||
		!strings.Contains(h.stdout.String(), "last release: by Ana Admin (tok_1) until 2026-12-24T10:05:00Z: zone eu-1a is gone\nreleased nodes: w-1, w-2") {
		t.Fatalf("release: %v\n%s", f.releases, h.stdout.String())
	}
	// It released what it read and showed (#2012).
	if len(f.expects) != 1 || f.expects[0] != "w-1,w-2" || !strings.Contains(h.stderr.String(), "releasing the nodes held now: w-1, w-2") {
		t.Fatalf("expect %v, stderr %s", f.expects, h.stderr.String())
	}
	// --nodes names what the person saw; the leader holds more now, so
	// nothing is released and the error says what is held.
	if code := h.run("brake", "release", "--reason", "zone eu-1a is gone", "--nodes", " w-1 ,"); code != exitError ||
		!strings.Contains(h.stderr.String(), "held now: w-1, w-2") {
		t.Fatal(h.transcript(code))
	}
	if len(f.releases) != 1 || len(f.expects) != 2 || f.expects[1] != "w-1" {
		t.Fatalf("a stale --nodes released: %v %v", f.releases, f.expects)
	}
	if code := h.run("brake", "--json"); code != exitOK {
		t.Fatal(h.transcript(code))
	}
	var st map[string]any
	h.jsonOut(&st)
	if st["held"] != true || st["leader"] != "orch-1" {
		t.Fatalf("--json = %+v", st)
	}

	// Usage errors cost no round trip.
	for _, args := range [][]string{
		{"brake", "release"},
		{"brake", "release", "--reason", "  "},
		{"brake", "release", "why"},
		{"brake", "status", "extra"},
		{"brake", "status", "--bad"},
		{"brake", "release", "--bad"},
		{"brake", "release", "--reason", "x", "--nodes", " , "},
		{"brake", "stop"},
	} {
		if code := h.run(args...); code != exitUsage {
			t.Fatalf("%v = %s", args, h.transcript(code))
		}
	}
	if len(f.releases) != 1 || len(f.expects) != 2 {
		t.Fatalf("a usage error reached the server: %v %v", f.releases, f.expects)
	}

	// A status of the wrong shape fails; it is never printed as "free".
	f.garbled = true
	if code := h.run("brake"); code != exitError || !strings.Contains(h.stderr.String(), "could not read the brake status") {
		t.Fatal(h.transcript(code))
	}
	// A release reads the held nodes first: when it cannot, it sends
	// nothing, so it never frees nodes it did not name.
	if code := h.run("brake", "release", "--reason", "x"); code != exitError || len(f.releases) != 1 || len(f.expects) != 2 {
		t.Fatalf("a release with no readable status: %v %v\n%s", f.releases, f.expects, h.transcript(code))
	}
	f.garbled = false

	// Nothing held: the release is refused, exit 1; the status says free.
	f.held = false
	if code := h.run("brake", "release", "--reason", "x"); code != exitError || !strings.Contains(h.stderr.String(), "not held") {
		t.Fatal(h.transcript(code))
	}
	if code := h.run("brake"); code != exitOK || !strings.Contains(h.stdout.String(), "brake: free") {
		t.Fatal(h.transcript(code))
	}
	// The server is gone: the read is retried, then fails.
	old := clusterReadRetryDelays
	clusterReadRetryDelays = []time.Duration{time.Millisecond}
	t.Cleanup(func() { clusterReadRetryDelays = old })
	srv.Close()
	if code := h.run("brake"); code != exitError {
		t.Fatal(h.transcript(code))
	}
}
