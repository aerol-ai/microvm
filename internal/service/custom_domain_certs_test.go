package service

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/caddy"
	"github.com/aerol-ai/microvm/pkg/models"
)

// certEdge is an edge Caddy with AerolVM's certificate route
// (caddymod/certs.go): what its storage holds per name, the last failed
// attempt per name, and the events app EnsureCertEvents writes to.
type certEdge struct {
	mu       sync.Mutex
	plugin   bool
	status   int // non-zero: every certificate-route answer
	stored   map[string]bool
	failures map[string]caddy.CustomDomainCertFailure
	events   json.RawMessage
	writes   int      // writes to the events app
	asked    []string // "GET a.example", "DELETE a.example"
	// onAsk, when set, runs as each certificate-route call arrives, before
	// it is answered.
	onAsk func(method, host string)
}

func newCertEdge(t *testing.T) (*certEdge, *caddy.Client) {
	t.Helper()
	e := &certEdge{plugin: true, stored: map[string]bool{}, failures: map[string]caddy.CustomDomainCertFailure{}}
	server := httptest.NewServer(http.HandlerFunc(e.serve))
	t.Cleanup(server.Close)
	return e, caddy.New(config.Config{EnableCaddy: true, CaddyAdminURL: server.URL, HTTPClientTimeout: 5 * time.Second})
}

func (e *certEdge) serve(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	defer e.mu.Unlock()
	switch r.URL.Path {
	case "/config/apps/events":
		if r.Method == http.MethodGet {
			if e.events == nil {
				_, _ = w.Write([]byte("null"))
				return
			}
			_, _ = w.Write(e.events)
			return
		}
		if !e.plugin {
			http.Error(w, `{"error":"unknown module"}`, http.StatusBadRequest)
			return
		}
		var body json.RawMessage
		_ = json.NewDecoder(r.Body).Decode(&body)
		e.events = body
		e.writes++
		return
	case "/aerolvm/certs":
	default:
		http.NotFound(w, r)
		return
	}
	host := r.URL.Query().Get("host")
	if !e.plugin {
		http.NotFound(w, r)
		return
	}
	if host == "" {
		http.Error(w, `{"error":"host is required"}`, http.StatusBadRequest)
		return
	}
	e.asked = append(e.asked, r.Method+" "+host)
	if e.onAsk != nil {
		e.onAsk(r.Method, host)
	}
	if e.status != 0 {
		http.Error(w, `{"error":"storage: timeout"}`, e.status)
		return
	}
	out := caddy.CustomDomainCert{Stored: e.stored[host]}
	if f, ok := e.failures[host]; ok {
		out.Failure = &f
	}
	if r.Method == http.MethodDelete {
		out = caddy.CustomDomainCert{}
		if e.stored[host] {
			out.Deleted = 3
		}
		delete(e.stored, host)
	}
	_ = json.NewEncoder(w).Encode(out)
}

func (e *certEdge) set(fn func(*certEdge)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	fn(e)
}

func (e *certEdge) takeAsked() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := e.asked
	e.asked = nil
	return out
}

// certSweepHarness is the custom-domains harness with the sweep's queue
// open (as StartCustomDomainCertSweep leaves it) and its edge on certEdge.
// Detach and destroy run with the disabled Caddy, so the route writes are
// no-ops; each pass then talks to the edge.
type certSweepHarness struct {
	svc     *Service
	st      *store.Store
	edge    *certEdge
	off     *caddy.Client
	on      *caddy.Client
	mu      sync.Mutex
	drained []string
}

func newCertSweepHarness(t *testing.T) *certSweepHarness {
	t.Helper()
	svc, st := newCustomDomainsHarness(t, nil)
	edge, on := newCertEdge(t)
	h := &certSweepHarness{svc: svc, st: st, edge: edge, off: svc.caddy, on: on}
	svc.customDomainCerts.running.Store(true)
	svc.AttachCustomDomainIssuanceDone(func(host string) {
		h.mu.Lock()
		h.drained = append(h.drained, host)
		h.mu.Unlock()
	})
	return h
}

func (h *certSweepHarness) pass(t *testing.T) {
	t.Helper()
	h.svc.caddy = h.on
	defer func() { h.svc.caddy = h.off }()
	h.svc.sweepCustomDomainCerts(context.Background())
}

func (h *certSweepHarness) status(t *testing.T, host string) (models.CustomDomainStatus, string) {
	t.Helper()
	rows, err := h.st.ListAllCustomDomains(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Hostname == host {
			return r.Status, r.LastError
		}
	}
	return "", ""
}

func (h *certSweepHarness) drainedHosts() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.drained...)
}

func (h *certSweepHarness) attach(t *testing.T, id, host string) {
	t.Helper()
	mustCreateSandboxRow(t, h.st, id)
	if err := h.st.AddCustomDomain(context.Background(), id, host, 0); err != nil {
		t.Fatal(err)
	}
}

// Each pass moves an issuing domain as Caddy's storage and its events say
// (#132): stored is ready, a failure of this attempt is failed with
// Caddy's reason, anything else stays issuing. Before the fix nothing
// moved a domain past pending_dns.
func TestCustomDomainCertSweepMovesStatus(t *testing.T) {
	const host = "api.acme.com"
	for _, tc := range []struct {
		name string
		// edge is the edge after the ask: its storage and its events.
		edge      func(e *certEdge, ask time.Time)
		want      models.CustomDomainStatus
		wantError string
		wantDone  bool
	}{
		{"issued: ready", func(e *certEdge, _ time.Time) { e.stored[host] = true }, models.CustomDomainReady, "", true},
		{"this attempt failed: failed", func(e *certEdge, ask time.Time) {
			e.failures[host] = caddy.CustomDomainCertFailure{Error: "acme: no such host", At: ask.Add(time.Second)}
		}, models.CustomDomainFailed, "acme: no such host", true},
		{"only the last attempt failed: still issuing", func(e *certEdge, ask time.Time) {
			e.failures[host] = caddy.CustomDomainCertFailure{Error: "old", At: ask.Add(-time.Second)}
		}, models.CustomDomainIssuing, "", false},
		{"nothing yet: still issuing", func(*certEdge, time.Time) {}, models.CustomDomainIssuing, "", false},
		{"edge without the plugin: still issuing", func(e *certEdge, _ time.Time) { e.plugin = false }, models.CustomDomainIssuing, "", false},
		{"edge storage failing: still issuing", func(e *certEdge, _ time.Time) { e.status = http.StatusBadGateway }, models.CustomDomainIssuing, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newCertSweepHarness(t)
			h.attach(t, "sb-a", host)
			ask := time.Now()
			h.svc.CustomDomainIssuanceObserver().Started("API.acme.com")
			h.edge.set(func(e *certEdge) { tc.edge(e, ask) })
			h.pass(t)
			got, lastError := h.status(t, host)
			if got != tc.want || lastError != tc.wantError {
				t.Fatalf("status %q (%q), want %q (%q)", got, lastError, tc.want, tc.wantError)
			}
			if done := h.drainedHosts(); (len(done) == 1 && done[0] == host) != tc.wantDone {
				t.Fatalf("issuance gauge drained for %v, want %v", done, tc.wantDone)
			}
			// A later pass leaves a settled domain alone and asks Caddy
			// nothing about it.
			if tc.want != models.CustomDomainIssuing {
				h.edge.takeAsked()
				h.pass(t)
				if asked := h.edge.takeAsked(); len(asked) != 0 {
					t.Fatalf("a settled domain was asked again: %v", asked)
				}
			}
		})
	}
}

// The steps around one attempt: an ask moves pending_dns and failed (a new
// attempt) to issuing, never ready; a domain never asked costs no call to
// Caddy; the events subscription goes in once, before the first read.
func TestCustomDomainCertSweepSteps(t *testing.T) {
	h := newCertSweepHarness(t)
	h.attach(t, "sb-a", "a.acme.com")
	h.attach(t, "sb-b", "b.acme.com")

	h.pass(t)
	if asked := h.edge.takeAsked(); len(asked) != 0 || h.edge.events != nil {
		t.Fatalf("a pass with nothing issuing asked %v, events %s", asked, h.edge.events)
	}
	if st, _ := h.status(t, "a.acme.com"); st != models.CustomDomainPendingDNS {
		t.Fatalf("not asked: %q", st)
	}

	obs := h.svc.CustomDomainIssuanceObserver()
	obs.Started("a.acme.com")
	// Caddy stamps the failure when the attempt ends, after the ask.
	h.edge.set(func(e *certEdge) {
		e.failures["a.acme.com"] = caddy.CustomDomainCertFailure{Error: "rate limited", At: time.Now()}
	})
	h.pass(t)
	if st, msg := h.status(t, "a.acme.com"); st != models.CustomDomainFailed || msg != "rate limited" {
		t.Fatalf("after a failed attempt: %q %q", st, msg)
	}
	if !strings.Contains(string(h.edge.events), "aerolvm_cert_events") {
		t.Fatalf("events app %s", h.edge.events)
	}

	// A new attempt: issuing again, and the old failure is not its outcome.
	obs.Started("a.acme.com")
	h.pass(t)
	if st, msg := h.status(t, "a.acme.com"); st != models.CustomDomainIssuing || msg != "" {
		t.Fatalf("a new attempt: %q %q", st, msg)
	}
	h.edge.set(func(e *certEdge) { e.stored["a.acme.com"] = true })
	h.pass(t)
	if st, _ := h.status(t, "a.acme.com"); st != models.CustomDomainReady {
		t.Fatalf("issued: %q", st)
	}
	// An ask for a ready domain (a restarted edge loads it from storage)
	// does not move it back, and drains the gauge entry the ask made:
	// no attempt follows that would drain it.
	before := len(h.drainedHosts())
	obs.Started("a.acme.com")
	h.pass(t)
	if st, _ := h.status(t, "a.acme.com"); st != models.CustomDomainReady {
		t.Fatalf("ready asked again: %q", st)
	}
	if d := h.drainedHosts(); len(d) != before+1 || d[len(d)-1] != "a.acme.com" {
		t.Fatalf("drained %v after an ask for a ready domain", d)
	}
	// An ask for a name not attached here writes nothing, and drains too.
	obs.Started("nobody.acme.com")
	h.pass(t)
	if st, _ := h.status(t, "b.acme.com"); st != models.CustomDomainPendingDNS {
		t.Fatalf("b moved: %q", st)
	}
	if d := h.drainedHosts(); d[len(d)-1] != "nobody.acme.com" {
		t.Fatalf("drained %v", d)
	}
	// An ask for an issuing domain is its attempt in flight: not drained
	// until the attempt ends.
	obs.Started("b.acme.com")
	h.pass(t)
	before = len(h.drainedHosts())
	obs.Started("b.acme.com")
	h.pass(t)
	if st, _ := h.status(t, "b.acme.com"); st != models.CustomDomainIssuing || len(h.drainedHosts()) != before {
		t.Fatalf("issuing asked again: %q, drained %v", st, h.drainedHosts())
	}
}

// With the issuing list cut at its limit, a domain missing from it may
// still be issuing: no ask is drained that pass.
func TestDrainSettledAsksAtTheLimit(t *testing.T) {
	h := newCertSweepHarness(t)
	full := make([]store.CustomDomainRow, customDomainCertSweepLimit)
	h.svc.drainSettledAsks([]string{"a.acme.com"}, full)
	h.svc.drainSettledAsks(nil, nil)
	if d := h.drainedHosts(); len(d) != 0 {
		t.Fatalf("drained %v", d)
	}
	h.svc.drainSettledAsks([]string{"a.acme.com"}, full[:1])
	if d := h.drainedHosts(); len(d) != 1 {
		t.Fatalf("drained %v", d)
	}
}

// A detached domain's certificate goes from the edge's storage on the next
// pass (#127), unless it is attached again by then; a Caddy that cannot
// delete is retried, then given up and counted.
func TestCustomDomainCertSweepDeletesDetached(t *testing.T) {
	for _, tc := range []struct {
		name      string
		setup     func(h *certSweepHarness)
		passes    int
		want      string // the cleanups result counted
		wantAsked []string
		stored    bool // still in storage at the end
	}{
		{"detached: deleted", func(h *certSweepHarness) {
			h.edge.stored["api.acme.com"] = true
		}, 1, "deleted", []string{"DELETE api.acme.com"}, false},
		{"nothing stored", func(*certSweepHarness) {}, 1, "none", []string{"DELETE api.acme.com"}, false},
		{"attached again here: kept", func(h *certSweepHarness) {
			h.edge.stored["api.acme.com"] = true
			if err := h.st.AddCustomDomain(context.Background(), "sb-b", "api.acme.com", 0); err != nil {
				panic(err)
			}
		}, 1, "kept", nil, true},
		{"bound in the cluster: kept", func(h *certSweepHarness) {
			h.edge.stored["api.acme.com"] = true
			h.svc.cluster = hostnameCluster{Noop: cluster.NewNoop("srv-1", "http://srv-1", ""), host: "api.acme.com"}
		}, 1, "kept", nil, true},
		{"edge without the plugin: orphaned", func(h *certSweepHarness) {
			h.edge.stored["api.acme.com"] = true
			h.edge.plugin = false
		}, 1, "orphaned", nil, true},
		{"edge failing: retried, then orphaned", func(h *certSweepHarness) {
			h.edge.stored["api.acme.com"] = true
			h.edge.status = http.StatusBadGateway
		}, customDomainCertDeleteAttempts + 2, "orphaned", strings.Split(strings.Repeat("DELETE api.acme.com,", customDomainCertDeleteAttempts-1)+"DELETE api.acme.com", ","), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newCertSweepHarness(t)
			h.attach(t, "sb-a", "api.acme.com")
			mustCreateSandboxRow(t, h.st, "sb-b")
			if err := h.svc.RemoveCustomDomain(context.Background(), "sb-a", "api.acme.com"); err != nil {
				t.Fatal(err)
			}
			h.edge.set(func(*certEdge) { tc.setup(h) })
			before := expvarMapInt(t, "aerolvm_custom_domain_cert_cleanups_total", tc.want)
			for range tc.passes {
				h.pass(t)
			}
			if got := expvarMapInt(t, "aerolvm_custom_domain_cert_cleanups_total", tc.want) - before; got != 1 {
				t.Fatalf("%s counted %d times, want 1", tc.want, got)
			}
			if asked := h.edge.takeAsked(); strings.Join(asked, ",") != strings.Join(tc.wantAsked, ",") {
				t.Fatalf("asked %v, want %v", asked, tc.wantAsked)
			}
			if h.edge.stored["api.acme.com"] != tc.stored {
				t.Fatalf("stored = %v, want %v", h.edge.stored["api.acme.com"], tc.stored)
			}
		})
	}
}

// hostnameCluster binds one hostname in the cluster's index.
type hostnameCluster struct {
	*cluster.Noop
	host string
}

func (c hostnameCluster) ResolveCustomDomain(h string) (string, bool) { return "sb-x", h == c.host }

// A detach and a destroy queue the delete of each domain's certificate; a
// stale copy's teardown does not (the sandbox lives on elsewhere, with its
// domains); and nothing is queued, or noted from an ask, on a node where
// the sweep does not run.
func TestCustomDomainCertDeletesQueued(t *testing.T) {
	ctx := context.Background()
	h := newCertSweepHarness(t)
	h.attach(t, "sb-a", "a.acme.com")
	if err := h.svc.RemoveCustomDomain(ctx, "sb-a", "a.acme.com"); err != nil {
		t.Fatal(err)
	}
	if _, deletes := h.svc.customDomainCerts.take(); len(deletes) != 1 || deletes["a.acme.com"] != 0 {
		t.Fatalf("detach queued %v, want a.acme.com", deletes)
	}

	svc, _, st := newCapacityHarness(t, nil, nil)
	svc.customDomainCerts.running.Store(true)
	for _, id := range []string{"sb-d", "sb-s"} {
		seedSandbox(t, st, id, models.SandboxStatusStarted, 1, 512)
		for _, host := range []string{id + "-1.acme.com", id + "-2.acme.com"} {
			if err := st.AddCustomDomain(ctx, id, host, 0); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := svc.DestroySandbox(ctx, "sb-d"); err != nil {
		t.Fatal(err)
	}
	if _, deletes := svc.customDomainCerts.take(); len(deletes) != 2 || deletes["sb-d-1.acme.com"] != 0 || deletes["sb-d-2.acme.com"] != 0 {
		t.Fatalf("destroy queued %v, want both of its domains", deletes)
	}
	stale, err := st.Get(ctx, "sb-s")
	if err != nil {
		t.Fatal(err)
	}
	if removed, _, err := svc.deleteSandboxRowAndFenceAudit(ctx, stale); err != nil || !removed {
		t.Fatalf("row delete: %v, %v", removed, err)
	}
	if _, deletes := svc.customDomainCerts.take(); len(deletes) != 0 {
		t.Fatalf("a stale copy's teardown queued %v", deletes)
	}

	h.svc.customDomainCerts.running.Store(false)
	h.attach(t, "sb-c", "c.acme.com")
	if err := h.svc.RemoveCustomDomain(ctx, "sb-c", "c.acme.com"); err != nil {
		t.Fatal(err)
	}
	h.svc.CustomDomainIssuanceObserver().Started("c.acme.com")
	if asked, deletes := h.svc.customDomainCerts.take(); len(asked) != 0 || len(deletes) != 0 {
		t.Fatalf("no sweep, yet queued %v %v", asked, deletes)
	}
}

// The sweep runs only with custom domains, a domain and an edge; once per
// process; an ask wakes it at once; it stops with its context.
func TestStartCustomDomainCertSweep(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  func(*config.Config)
		edge bool
	}{
		{"custom domains off", func(c *config.Config) { c.EnableCustomDomains = false }, true},
		{"no domain", func(c *config.Config) { c.Domain = "" }, true},
		{"no edge", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, _ := newCustomDomainsHarness(t, tc.cfg)
			if tc.edge {
				_, svc.caddy = newCertEdge(t)
			}
			svc.StartCustomDomainCertSweep(context.Background())
			if svc.customDomainCerts.running.Load() {
				t.Fatal("the sweep started")
			}
		})
	}

	svc, st := newCustomDomainsHarness(t, nil)
	edge, on := newCertEdge(t)
	svc.caddy = on
	mustCreateSandboxRow(t, st, "sb-a")
	if err := st.AddCustomDomain(context.Background(), "sb-a", "a.acme.com", 0); err != nil {
		t.Fatal(err)
	}
	edge.set(func(e *certEdge) { e.stored["a.acme.com"] = true })
	ctx, cancel := context.WithCancel(context.Background())
	svc.StartCustomDomainCertSweep(ctx)
	svc.StartCustomDomainCertSweep(ctx) // a second start is a no-op
	svc.CustomDomainIssuanceObserver().Started("a.acme.com")
	// The interval is 10s: ready well before it means the ask woke a pass,
	// and a second pass (the kick or the ask) read it.
	deadline := time.Now().Add(5 * time.Second)
	for {
		rows, _ := st.ListCustomDomains(context.Background(), "sb-a")
		if rows[0].Status == models.CustomDomainIssuing {
			svc.customDomainCerts.wake()
		}
		if rows[0].Status == models.CustomDomainReady {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("status %q after 5s", rows[0].Status)
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	deadline = time.Now().Add(5 * time.Second)
	for svc.customDomainCerts.running.Load() {
		if time.Now().After(deadline) {
			t.Fatal("the sweep did not stop with its context")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// With no ask and no detach, a pass still runs every
// customDomainCertSweepInterval, so an attempt that ended with no ask
// after it still settles.
func TestCustomDomainCertSweepTicks(t *testing.T) {
	old := customDomainCertSweepInterval
	customDomainCertSweepInterval = 20 * time.Millisecond
	t.Cleanup(func() { customDomainCertSweepInterval = old })

	ctx := context.Background()
	svc, st := newCustomDomainsHarness(t, nil)
	edge, on := newCertEdge(t)
	svc.caddy = on
	mustCreateSandboxRow(t, st, "sb-a")
	if err := st.AddCustomDomain(ctx, "sb-a", "a.acme.com", 0); err != nil {
		t.Fatal(err)
	}
	// Issuing with no ask: nothing wakes the sweep, only its ticker.
	if _, err := st.AdvanceCustomDomainStatus(ctx, "a.acme.com", []models.CustomDomainStatus{models.CustomDomainPendingDNS}, models.CustomDomainIssuing, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	edge.set(func(e *certEdge) { e.stored["a.acme.com"] = true })
	sweepCtx, cancel := context.WithCancel(ctx)
	svc.StartCustomDomainCertSweep(sweepCtx)
	deadline := time.Now().Add(5 * time.Second)
	for {
		rows, err := st.ListCustomDomains(ctx, "sb-a")
		if err != nil {
			t.Fatal(err)
		}
		if rows[0].Status == models.CustomDomainReady {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("status %q after 5s of 20ms ticks", rows[0].Status)
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	// Wait for the loop to end before the interval is put back.
	deadline = time.Now().Add(5 * time.Second)
	for svc.customDomainCerts.running.Load() {
		if time.Now().After(deadline) {
			t.Fatal("the sweep did not stop with its context")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// When the store cannot take a pass's write, the domain keeps its status,
// nothing is drained, and the error is logged; the next pass after the
// store recovers finishes the step. A domain detached while the edge was
// asked about it is skipped: no write, no drain, no warning.
func TestCustomDomainCertSweepStoreFailures(t *testing.T) {
	const host = "a.acme.com"
	failWrites := `CREATE TRIGGER sweep_fail BEFORE UPDATE ON sandbox_custom_domains BEGIN SELECT RAISE(ABORT, 'planted store failure'); END`
	for _, tc := range []struct {
		name string
		// issuing: the domain is issuing and its certificate stored
		// before the failing pass.
		issuing bool
		// spoil breaks the failing pass; it gets the database path.
		spoil func(t *testing.T, h *certSweepHarness, path string)
		// want is the status after the failing pass, and wantLog what the
		// pass logs ("" for nothing at warn level).
		want    models.CustomDomainStatus
		wantLog string
		// recovered is the status one pass after the store recovers.
		recovered models.CustomDomainStatus
	}{
		{"the ask cannot mark issuing", false, func(t *testing.T, _ *certSweepHarness, path string) {
			cb96SQL(t, path, failWrites)
		}, models.CustomDomainPendingDNS, "custom domain: cannot mark issuing", models.CustomDomainIssuing},
		{"the outcome cannot be written", true, func(t *testing.T, _ *certSweepHarness, path string) {
			cb96SQL(t, path, failWrites)
		}, models.CustomDomainIssuing, "planted store failure", models.CustomDomainReady},
		{"detached while the edge was asked", true, func(t *testing.T, h *certSweepHarness, _ string) {
			h.edge.set(func(e *certEdge) {
				e.onAsk = func(method, asked string) {
					if method == http.MethodGet && asked == host {
						if err := h.st.RemoveCustomDomain(context.Background(), "sb-a", host); err != nil {
							t.Error(err)
						}
					}
				}
			})
		}, "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newCertSweepHarness(t)
			// The same harness on a store whose file the test can reach.
			path := filepath.Join(t.TempDir(), "state.db")
			st, err := store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			h.svc.store, h.st = st, st
			var logs bytes.Buffer
			h.svc.logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
			h.attach(t, "sb-a", host)
			obs := h.svc.CustomDomainIssuanceObserver()
			if tc.issuing {
				obs.Started(host)
				h.pass(t)
				h.edge.set(func(e *certEdge) { e.stored[host] = true })
			}

			tc.spoil(t, h, path)
			obs.Started(host)
			h.pass(t)
			if got, _ := h.status(t, host); got != tc.want {
				t.Fatalf("status after the failing pass = %q, want %q", got, tc.want)
			}
			if d := h.drainedHosts(); len(d) != 0 {
				t.Fatalf("drained %v after the failing pass", d)
			}
			if got := logs.String(); (tc.wantLog == "") != (got == "") || !strings.Contains(got, tc.wantLog) {
				t.Fatalf("logged %q, want %q", got, tc.wantLog)
			}
			if tc.recovered == "" {
				return
			}

			cb96SQL(t, path, `DROP TRIGGER sweep_fail`)
			obs.Started(host)
			h.pass(t)
			if got, _ := h.status(t, host); got != tc.recovered {
				t.Fatalf("status once the store recovers = %q, want %q", got, tc.recovered)
			}
		})
	}
}

// Boot installs the event subscription before the on-demand policy, so the
// first attempt's failure is recorded (#132). Nothing is written where the
// sweep does not run, or to a Caddy without the plugin, which is noted as
// the sweep notes it.
func TestEnsureCustomDomainCertEvents(t *testing.T) {
	for _, tc := range []struct {
		name     string
		cfg      func(*config.Config)
		edge     bool
		plugin   bool
		status   int // the events app's answer; 0: as the plugin edge
		want     bool
		noPlugin bool
		failing  bool
	}{
		{name: "installed", edge: true, plugin: true, want: true},
		{name: "custom domains off", cfg: func(c *config.Config) { c.EnableCustomDomains = false }, edge: true, plugin: true},
		{name: "no domain", cfg: func(c *config.Config) { c.Domain = "" }, edge: true, plugin: true},
		{name: "no edge", plugin: true},
		{name: "no plugin", edge: true, noPlugin: true},
		{name: "the edge failing", edge: true, plugin: true, status: http.StatusBadGateway, failing: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, _ := newCustomDomainsHarness(t, tc.cfg)
			edge, on := newCertEdge(t)
			edge.set(func(e *certEdge) { e.plugin = tc.plugin })
			if tc.edge {
				svc.caddy = on
			}
			if tc.status != 0 {
				failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					http.Error(w, "bad gateway", tc.status)
				}))
				t.Cleanup(failing.Close)
				svc.caddy = caddy.New(config.Config{EnableCaddy: true, CaddyAdminURL: failing.URL, HTTPClientTimeout: 5 * time.Second})
			}
			svc.EnsureCustomDomainCertEvents(context.Background())
			edge.mu.Lock()
			got := strings.Contains(string(edge.events), "aerolvm_cert_events")
			edge.mu.Unlock()
			if got != tc.want {
				t.Fatalf("subscription installed = %v, want %v", got, tc.want)
			}
			if n, f := svc.customDomainCerts.noPlugin.Load(), svc.customDomainCerts.failing.Load(); n != tc.noPlugin || f != tc.failing {
				t.Fatalf("noted no plugin %v, failing %v; want %v, %v", n, f, tc.noPlugin, tc.failing)
			}
			// Once in, a second boot writes nothing.
			if tc.want {
				svc.EnsureCustomDomainCertEvents(context.Background())
				edge.mu.Lock()
				writes := edge.writes
				edge.mu.Unlock()
				if writes != 1 {
					t.Fatalf("%d writes to the events app after two boots, want 1", writes)
				}
			}
		})
	}
}

// The edge's state is logged once per change, not once per pass.
func TestCustomDomainCertSweepLogsOnce(t *testing.T) {
	h := newCertSweepHarness(t)
	h.attach(t, "sb-a", "a.acme.com")
	h.svc.CustomDomainIssuanceObserver().Started("a.acme.com")
	h.edge.set(func(e *certEdge) { e.status = http.StatusBadGateway })
	h.pass(t)
	h.pass(t)
	if !h.svc.customDomainCerts.failing.Load() {
		t.Fatal("a failing edge was not noted")
	}
	h.edge.set(func(e *certEdge) { e.status = 0 })
	h.pass(t)
	if h.svc.customDomainCerts.failing.Load() {
		t.Fatal("the edge answers again, still noted failing")
	}
	h.edge.set(func(e *certEdge) { e.plugin = false })
	h.pass(t)
	if !h.svc.customDomainCerts.noPlugin.Load() {
		t.Fatal("an edge without the plugin was not noted")
	}
}
