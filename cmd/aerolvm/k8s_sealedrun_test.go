package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/agenttools/agenttoolstest"
	"github.com/aerol-ai/microvm/internal/netprobe"
	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/sdk/go/pkg/microvm"
	sdktypes "github.com/aerol-ai/microvm/sdk/go/pkg/types"
)

// sealedAPI is a fake AerolVM API for the sealed probe's real path: the
// confidential info, a create, an expose, the toolbox port proxy to the
// probe, the audit read and the delete. Each hook may be replaced.
type sealedAPI struct {
	mu       sync.Mutex
	profiles []string
	// create answers POST /v1/sandboxes: a status and a body, after
	// createDelay (a slow boot).
	createStatus int
	createBody   string
	createDelay  time.Duration
	// createMade: the server made the sandbox before an error answer, so
	// a lookup by its name finds it (an answer of 2xx made it anyway).
	// createHangup breaks the connection in place of the answer. onCreate
	// runs as each create comes in.
	createMade, createHangup bool
	onCreate                 func()
	// lookupStatus, when set, refuses a lookup by name; lookups counts
	// them.
	lookupStatus, lookups int
	// health answers each GET of the probe's /health, in order (the last
	// repeats): a status, and the error text for one that is not 200.
	health []sealedHealth
	// onHealth runs on each health read (a test cancels its context here).
	onHealth func()
	// run answers the POST of the probe's /run.
	runStatus int
	runAnswer netprobe.Answer
	// infoStatus and auditStatus, when set, refuse those reads; runRaw,
	// when set, is the run's whole answer.
	infoStatus, auditStatus int
	runRaw                  string
	// exposeStatus and destroyStatus answer those calls.
	exposeStatus, destroyStatus int
	// What came in.
	created  *models.CreateSandboxRequest
	exposed  []string
	ran      []byte
	healths  int
	destroys int
	audits   int
	// createdAt is when the create's answer was written, ranAt when the
	// run's request came in.
	createdAt, ranAt time.Time
	// egress serves GET .../audit?kind=egress: the page for each cursor ("" is
	// the first), or, in egressStatus, a status that refuses it. paths is
	// every request's path, egressReads the egress reads.
	egress       map[string]sdktypes.AuditPage
	egressStatus map[string]int
	egressReads  int
	paths        []string
	// attest, when set, serves GET .../audit?kind=guest_attestation the same
	// way, in place of the one page below; attestStatus refuses a cursor.
	attest       map[string]sdktypes.AuditPage
	attestStatus map[string]int
}

type sealedHealth struct {
	status int
	err    string
}

// sealedAttestedAt is the fake's verified guest_attestation record's time.
var sealedAttestedAt = time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)

func newSealedAPI() *sealedAPI {
	return &sealedAPI{
		profiles:     []string{confidential.ProfileSealed},
		createStatus: http.StatusCreated,
		createBody:   `{"id":"sb-probe","status":"started","confidential":{"profile":"sealed"}}`,
		health:       []sealedHealth{{http.StatusForbidden, "port not exposed"}, {http.StatusOK, ""}},
		runStatus:    http.StatusOK,
		runAnswer:    netprobe.Answer{Results: []byte(`{"version":"dev"}`), Document: []byte("doc")},
		exposeStatus: http.StatusOK, destroyStatus: http.StatusNoContent,
	}
}

func (s *sealedAPI) handler(t *testing.T) http.Handler {
	writeErr := func(w http.ResponseWriter, status int, msg, code string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg, "code": code})
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/confidential", func(w http.ResponseWriter, _ *http.Request) {
		if s.infoStatus != 0 {
			writeErr(w, s.infoStatus, "confidential info refused", "")
			return
		}
		_ = json.NewEncoder(w).Encode(models.ConfidentialInfo{Available: len(s.profiles) > 0, Profiles: s.profiles, Owner: "team:payments"})
	})
	mux.HandleFunc("POST /v1/sandboxes", func(w http.ResponseWriter, r *http.Request) {
		var req models.CreateSandboxRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("create body: %v", err)
		}
		s.mu.Lock()
		s.created = &req
		delay, hangup, hook := s.createDelay, s.createHangup, s.onCreate
		s.mu.Unlock()
		if hook != nil {
			hook()
		}
		time.Sleep(delay)
		if hangup {
			if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
				_ = conn.Close()
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(s.createStatus)
		_, _ = io.WriteString(w, s.createBody)
		// Before the handler returns, so before the client has the answer.
		s.mu.Lock()
		s.createdAt = time.Now()
		s.mu.Unlock()
	})
	// A lookup by name (k8sDropByName) finds the probe sandbox once the
	// server made it.
	mux.HandleFunc("GET /v1/sandboxes", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		s.mu.Lock()
		s.lookups++
		status := s.lookupStatus
		made := s.created != nil && s.created.Name == name && (s.createStatus < 300 || s.createMade)
		s.mu.Unlock()
		if status != 0 {
			writeErr(w, status, "list refused", "")
			return
		}
		list := []models.Sandbox{}
		if made {
			list = append(list, models.Sandbox{ID: "sb-probe", Name: name})
		}
		_ = json.NewEncoder(w).Encode(list)
	})
	mux.HandleFunc("POST /v1/sandboxes/sb-probe/ports/{port}", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.exposed = append(s.exposed, r.PathValue("port"))
		s.mu.Unlock()
		if s.exposeStatus != http.StatusOK {
			writeErr(w, s.exposeStatus, "expose refused", "")
			return
		}
		_ = json.NewEncoder(w).Encode(models.ExposePortResponse{})
	})
	mux.HandleFunc("GET /v1/sandboxes/sb-probe/toolbox/proxy/8790/health", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.Lock()
		h := s.health[min(s.healths, len(s.health)-1)]
		s.healths++
		hook := s.onHealth
		s.mu.Unlock()
		if hook != nil {
			hook()
		}
		if h.status != http.StatusOK {
			writeErr(w, h.status, h.err, "")
			return
		}
		_, _ = io.WriteString(w, `{"ready":true}`)
	})
	mux.HandleFunc("POST /v1/sandboxes/sb-probe/toolbox/proxy/8790/run", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.ran, s.ranAt = body, time.Now()
		s.mu.Unlock()
		if s.runStatus != http.StatusOK {
			writeErr(w, s.runStatus, "this probe's runs need its key (the request's key field)", "")
			return
		}
		if s.runRaw != "" {
			_, _ = io.WriteString(w, s.runRaw)
			return
		}
		_ = json.NewEncoder(w).Encode(s.runAnswer)
	})
	mux.HandleFunc("GET /v1/sandboxes/sb-probe/audit", func(w http.ResponseWriter, r *http.Request) {
		if q := r.URL.Query(); q.Get("kind") == k8sRejectKind {
			s.mu.Lock()
			s.egressReads++
			page, ok := s.egress[q.Get("cursor")]
			status := s.egressStatus[q.Get("cursor")]
			s.mu.Unlock()
			if status != 0 || !ok {
				writeErr(w, cmp.Or(status, http.StatusNotFound), "no such audit page", "")
				return
			}
			_ = json.NewEncoder(w).Encode(page)
			return
		}
		s.mu.Lock()
		s.audits++
		s.mu.Unlock()
		if s.auditStatus != 0 {
			writeErr(w, s.auditStatus, "audit refused", "")
			return
		}
		if r.URL.Query().Get("kind") != "guest_attestation" {
			t.Errorf("audit read for kind %q", r.URL.Query().Get("kind"))
		}
		if s.attest != nil {
			cursor := r.URL.Query().Get("cursor")
			s.mu.Lock()
			page, ok := s.attest[cursor]
			status := s.attestStatus[cursor]
			s.mu.Unlock()
			if status != 0 || !ok {
				writeErr(w, cmp.Or(status, http.StatusNotFound), "no such audit page", "")
				return
			}
			_ = json.NewEncoder(w).Encode(page)
			return
		}
		_ = json.NewEncoder(w).Encode(sdktypes.AuditPage{Events: []sdktypes.AuditEvent{
			{Kind: "guest_attestation", Result: "failure", Reason: "pcr", Actor: "node-old"},
			{Kind: "guest_attestation", Result: "success", Reason: "verified", Actor: "node-a", Time: sealedAttestedAt},
			// A failed attestation after the verified one (a later boot that did
			// not check, say): it must not move the window's start.
			{Kind: "guest_attestation", Result: "failure", Reason: "pcr", Actor: "node-late", Time: sealedAttestedAt.Add(time.Hour)},
		}})
	})
	mux.HandleFunc("DELETE /v1/sandboxes/sb-probe", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.Lock()
		s.destroys++
		s.mu.Unlock()
		if s.destroyStatus != http.StatusNoContent {
			writeErr(w, s.destroyStatus, "delete refused", "")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.paths = append(s.paths, r.Method+" "+r.URL.Path)
		s.mu.Unlock()
		mux.ServeHTTP(w, r)
	})
}

func sealedClient(t *testing.T, api *sealedAPI) *microvm.Client {
	t.Helper()
	srv := httptest.NewServer(api.handler(t))
	t.Cleanup(srv.Close)
	c, err := microvm.NewClientWithConfig(&sdktypes.MicroVMConfig{APIUrl: srv.URL, PATToken: "test-token"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// sealedStopAfter is a transport that runs stop once the client has read
// and closed the answer to path: a Ctrl-C that lands just after that read.
type sealedStopAfter struct {
	path string
	stop func()
}

func (s sealedStopAfter) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err == nil && r.URL.Path == s.path {
		resp.Body = sealedOnClose{ReadCloser: resp.Body, done: s.stop}
	}
	return resp, err
}

type sealedOnClose struct {
	io.ReadCloser
	done func()
}

func (b sealedOnClose) Close() error {
	err := b.ReadCloser.Close()
	b.done()
	return err
}

// sealedRunner is the app and the run's probe set the sealed probe runs
// with. The set's settled hook (what warn waits on after Ctrl-C) writes
// sealedSettled before each note, so notes can tell a note sent through
// warn from one written straight to stderr.
type sealedRunner struct {
	app    *app
	stderr *syncBuffer
	probes *k8sProbeSet
}

const sealedSettled = "(settled)"

func newSealedRunner() *sealedRunner {
	r := &sealedRunner{stderr: &syncBuffer{}}
	r.app = &app{stderr: r.stderr}
	r.probes = &k8sProbeSet{settled: func() { _, _ = io.WriteString(r.stderr, sealedSettled+"\n") }}
	return r
}

func (r *sealedRunner) run(ctx context.Context, client *microvm.Client, spec k8sSealedSpec) (k8sSealedRun, error) {
	return k8sRunSealedProbe(ctx, r.app, client, r.probes, spec)
}

// notes is each note written, in order. A note written without waiting
// for the settled hook (a.note, not warn) fails the test: after Ctrl-C it
// would come before the "stopping" note.
func (r *sealedRunner) notes(t *testing.T) []string {
	t.Helper()
	var notes []string
	settled := false
	for _, line := range strings.Split(r.stderr.String(), "\n") {
		switch {
		case line == "":
			continue
		case line == sealedSettled:
			settled = true
			continue
		case !settled:
			t.Errorf("the note %q did not go through warn", line)
		}
		notes = append(notes, line)
		settled = false
	}
	return notes
}

func sealedTestSpec() k8sSealedSpec {
	command := netprobe.Command(netprobe.DefaultPort, netprobe.KeyDigest("k"), netprobe.DefaultMaxLife)
	return k8sSealedSpec{
		Create: k8sSealedCreate(sealedImage, command, k8sVerifyOptions{sealedProbeRoleTag: "confidential", sealedProbeRoleARN: sealedRole}, "0a0b0c0d"),
		Port:   netprobe.DefaultPort,
		Run: netprobe.Request{Key: "k", Nonce: bytes.Repeat([]byte{1}, netprobe.NonceSize), Control: netprobe.Control{Host: "sts.eu-west-1.amazonaws.com", Port: 443},
			Targets: []netprobe.Target{{Addr: "10.0.1.5", Port: 8080, Proto: "tcp"}}},
	}
}

func fastSealedPolls(t *testing.T) {
	every, ready, after := k8sSealedPollEvery, k8sSealedReadyTimeout, k8sSealedRunAfter
	k8sSealedPollEvery, k8sSealedReadyTimeout, k8sSealedRunAfter = 5*time.Millisecond, 200*time.Millisecond, 0
	t.Cleanup(func() { k8sSealedPollEvery, k8sSealedReadyTimeout, k8sSealedRunAfter = every, ready, after })
}

// The real path: what it sends, what it reads back, and the delete on
// every way out once the sandbox exists.
func TestK8sRunSealedProbe(t *testing.T) {
	fastSealedPolls(t)
	spec := sealedTestSpec()

	t.Run("a run", func(t *testing.T) {
		api := newSealedAPI()
		r := newSealedRunner()
		// The name is in the run's probe set from before the create (so
		// Ctrl-C's notes count and name it) until the delete.
		var during []string
		api.onCreate = func() { during = r.probes.left() }
		// A private registry's credential rides in the create.
		withAuth := spec
		withAuth.Create.Registry = &models.RegistryAuth{Server: "reg.example.com", Username: "AWS", Password: "tok"}
		run, err := r.run(context.Background(), sealedClient(t, api), withAuth)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(during, []string{spec.Create.Name}) || len(r.probes.left()) != 0 || len(r.probes.appearing()) != 0 {
			t.Fatalf("probe set during the create %v, after the delete %v (may appear %v)", during, r.probes.left(), r.probes.appearing())
		}
		notes := r.notes(t)
		if run.SandboxID != "sb-probe" || run.Owner != "team:payments" || run.Profile != confidential.ProfileSealed || run.Node != "node-a" || !run.AttestedAt.Equal(sealedAttestedAt) ||
			string(run.Answer.Document) != "doc" || run.Got.Before(run.Sent) || run.DestroyErr != nil {
			t.Fatalf("run %+v", run)
		}
		if api.created == nil || api.created.Confidential == nil || api.created.Confidential.Profile != confidential.ProfileSealed ||
			strings.Join(api.created.ContainerCommand, " ") != strings.Join(spec.Create.ContainerCommand, " ") || api.created.Identity.AWSRoleARN != sealedRole ||
			api.created.Registry == nil || api.created.Registry.Password != "tok" {
			t.Fatalf("create %+v", api.created)
		}
		var sent netprobe.Request
		if err := json.Unmarshal(api.ran, &sent); err != nil || sent.Key != "k" || !bytes.Equal(sent.Nonce, spec.Run.Nonce) {
			t.Fatalf("the run sent %s (%v)", api.ran, err)
		}
		// It waited out one 403 while the expose's push was on its way.
		if strings.Join(api.exposed, ",") != "8790" || api.healths != 2 || api.destroys != 1 || api.audits != 1 || len(notes) != 2 {
			t.Fatalf("exposed %v, %d health reads, %d deletes, %d audit reads, notes %q", api.exposed, api.healths, api.destroys, api.audits, notes)
		}
		// The sandbox is named before the create, and its ID once made.
		if !strings.HasPrefix(notes[0], "aerolvm: sealed probe: making sandbox aerolvm-verify-sealed-0a0b0c0d;") || !strings.HasSuffix(notes[0], "or run aerolvm destroy aerolvm-verify-sealed-0a0b0c0d") ||
			!strings.HasPrefix(notes[1], "aerolvm: sealed probe: sandbox sb-probe made;") {
			t.Fatalf("notes %q", notes)
		}
	})

	// A Ctrl-C during the create may leave a sandbox the server made with
	// no ID back: its name was given first.
	t.Run("the name before the create", func(t *testing.T) {
		api := newSealedAPI()
		api.createStatus, api.createBody = http.StatusGatewayTimeout, `{"error":"upstream timed out"}`
		r := newSealedRunner()
		if _, err := r.run(context.Background(), sealedClient(t, api), spec); err == nil {
			t.Fatal("a failed create gave no error")
		}
		if notes := r.notes(t); len(notes) != 1 || !strings.Contains(notes[0], "making sandbox aerolvm-verify-sealed-0a0b0c0d") || api.created == nil {
			t.Fatalf("notes %q (create sent: %v)", notes, api.created != nil)
		}
	})

	// A Ctrl-C after the confidential info's read and before the create:
	// nothing is sent, so nothing is named, looked up or warned of (a
	// create on a stopped context fails before it leaves, and would read
	// as one that may still finish).
	t.Run("Ctrl-C before the create", func(t *testing.T) {
		api := newSealedAPI()
		srv := httptest.NewServer(api.handler(t))
		t.Cleanup(srv.Close)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		client, err := microvm.NewClientWithConfig(&sdktypes.MicroVMConfig{APIUrl: srv.URL, PATToken: "test-token",
			HTTPClient: &http.Client{Transport: sealedStopAfter{path: "/v1/confidential", stop: cancel}}})
		if err != nil {
			t.Fatal(err)
		}
		r := newSealedRunner()
		_, err = r.run(ctx, client, spec)
		api.mu.Lock()
		created, lookups := api.created != nil, api.lookups
		api.mu.Unlock()
		if notes := r.notes(t); !errors.Is(err, context.Canceled) || created || lookups != 0 || len(notes) != 0 ||
			len(r.probes.left()) != 0 || len(r.probes.appearing()) != 0 {
			t.Fatalf("err %v, create sent %v, %d lookup(s), notes %q, left %v, may appear %v", err, created, lookups, notes, r.probes.left(), r.probes.appearing())
		}
	})

	// One health read that hangs cannot hold the wait past its own limit.
	t.Run("a health read that hangs", func(t *testing.T) {
		poll := k8sSealedPollTimeout
		k8sSealedPollTimeout = 20 * time.Millisecond
		t.Cleanup(func() { k8sSealedPollTimeout = poll })
		api := newSealedAPI()
		client := sealedClient(t, api)
		hang := make(chan struct{})
		t.Cleanup(func() { close(hang) }) // before the server's Close (cleanups run last first)
		api.onHealth = func() { <-hang }
		done := make(chan error, 1)
		go func() {
			_, err := newSealedRunner().run(context.Background(), client, spec)
			done <- err
		}()
		select {
		case err := <-done:
			var np k8sNotProven
			if !errors.As(err, &np) || !strings.Contains(np.Error(), "did not answer through the toolbox port proxy") {
				t.Fatalf("err %v, want not proven: the port did not answer", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the wait hung on one health read")
		}
		if api.destroys != 1 {
			t.Fatalf("%d deletes, want 1", api.destroys)
		}
	})

	for _, tc := range []struct {
		name     string
		edit     func(*sealedAPI)
		notProv  string // the k8sNotProven's text, or
		fails    string // a plain error's
		destroys int
	}{
		{"the proxy never reaches the port", func(a *sealedAPI) { a.health = []sealedHealth{{http.StatusForbidden, "port not exposed"}} },
			"(403 port not exposed): it needs a server that pushes a Firecracker sandbox's exposed ports to its agent", "", 1},
		{"the port never answers", func(a *sealedAPI) {
			a.health = []sealedHealth{{http.StatusBadGateway, "dial tcp 172.16.0.2:8790: connection refused"}}
		},
			"did not answer through the toolbox port proxy", "", 1},
		{"the sealed agent refuses its proxy", func(a *sealedAPI) {
			a.health = []sealedHealth{{http.StatusForbidden, "refused: this confidential sandbox's profile is sealed; the host cannot run commands in it or read its files"}}
		}, "", "the sealed agent refused its port proxy", 1},
		{"no node runs sealed guests", func(a *sealedAPI) { a.profiles = []string{confidential.ProfileOpen} }, "no node runs sealed confidential sandboxes now", "", 0},
		{"no node can take it now", func(a *sealedAPI) {
			a.createStatus, a.createBody = http.StatusConflict, `{"error":"no node runs confidential sandboxes","code":"confidential_unavailable"}`
		}, "no node can take a sealed confidential sandbox now", "", 0},
		{"the create refused", func(a *sealedAPI) {
			a.createStatus, a.createBody = http.StatusConflict, `{"error":"the create needs identity with aws_role_arn","code":"confidential_refused"}`
		}, "", "the probe sandbox was not made", 0},
		{"the expose refused", func(a *sealedAPI) { a.exposeStatus = http.StatusConflict }, "", "expose the probe's port 8790", 1},
		{"the run refused", func(a *sealedAPI) { a.runStatus = http.StatusForbidden }, "", "the probe's run", 1},
		{"an answer that is not JSON", func(a *sealedAPI) { a.runRaw = "<html>a proxy page</html>" }, "", "the probe's answer is not JSON", 1},
		{"the confidential info refused", func(a *sealedAPI) { a.infoStatus = http.StatusInternalServerError }, "", "GET /v1/confidential", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := newSealedAPI()
			tc.edit(api)
			run, err := newSealedRunner().run(context.Background(), sealedClient(t, api), spec)
			var np k8sNotProven
			switch {
			case tc.notProv != "" && (!errors.As(err, &np) || !strings.Contains(np.Error(), tc.notProv)):
				t.Fatalf("err %v, want not proven %q", err, tc.notProv)
			case tc.fails != "" && (err == nil || errors.As(err, &np) || !strings.Contains(err.Error(), tc.fails)):
				t.Fatalf("err %v, want a failure %q", err, tc.fails)
			}
			if api.destroys != tc.destroys {
				t.Fatalf("%d deletes, want %d (run %+v)", api.destroys, tc.destroys, run)
			}
		})
	}

	// Only the verified guest_attestation record names the worker and starts
	// the gateway records' window: a failed one after it moves neither.
	t.Run("a failed attestation after the verified one", func(t *testing.T) {
		api := newSealedAPI()
		run, err := newSealedRunner().run(context.Background(), sealedClient(t, api), spec)
		if err != nil {
			t.Fatal(err)
		}
		if run.Node != "node-a" || !run.AttestedAt.Equal(sealedAttestedAt) {
			t.Fatalf("node %q at %s, want node-a at %s (the verified record, not the failed one after it)", run.Node, run.AttestedAt, sealedAttestedAt)
		}
	})

	// The read of the guest_attestation records: every page, the newest
	// verified record, and no start for the window when the read is cut
	// short (a newer record may be in what was not read). The node's gap
	// markers are on every sandbox's pages, oldest first, so enough of them
	// push the record off the first page.
	verified := func(node string, at time.Time) sdktypes.AuditEvent {
		return sdktypes.AuditEvent{Kind: "guest_attestation", Result: "success", Reason: "verified", Actor: node, Time: at}
	}
	gaps := func(n int) []sdktypes.AuditEvent {
		var out []sdktypes.AuditEvent
		for i := range n {
			out = append(out, sdktypes.AuditEvent{Kind: "gap", Result: "gap", Reason: "overflow", Dropped: 1, Time: sealedAttestedAt.Add(-time.Duration(n-i) * time.Hour)})
		}
		return out
	}
	later := sealedAttestedAt.Add(time.Minute)
	for _, tc := range []struct {
		name   string
		pages  map[string]sdktypes.AuditPage
		status map[string]int
		node   string
		at     time.Time
	}{
		{name: "two verified records: the newest", node: "node-b", at: later, pages: map[string]sdktypes.AuditPage{
			"": {Events: []sdktypes.AuditEvent{verified("node-a", sealedAttestedAt), verified("node-b", later)}},
		}},
		{name: "the newest on the first page, an older one on the next", node: "node-b", at: later, pages: map[string]sdktypes.AuditPage{
			"":   {Events: []sdktypes.AuditEvent{verified("node-b", later)}, NextCursor: "c2"},
			"c2": {Events: []sdktypes.AuditEvent{verified("node-a", sealedAttestedAt)}},
		}},
		{name: "gap markers fill the first page", node: "node-a", at: sealedAttestedAt, pages: map[string]sdktypes.AuditPage{
			"":   {Events: gaps(150), NextCursor: "c2"},
			"c2": {Events: []sdktypes.AuditEvent{verified("node-a", sealedAttestedAt)}},
		}},
		{name: "a later page that fails: no start", node: "node-a", pages: map[string]sdktypes.AuditPage{
			"": {Events: []sdktypes.AuditEvent{verified("node-a", sealedAttestedAt)}, NextCursor: "c2"},
		}, status: map[string]int{"c2": http.StatusInternalServerError}},
		{name: "a node that did not answer: no start", node: "node-a", pages: map[string]sdktypes.AuditPage{
			"": {Events: []sdktypes.AuditEvent{verified("node-a", sealedAttestedAt)}, Coverage: sdktypes.AuditCoverage{Partial: true, Missing: []string{"node-b"}}},
		}},
		{name: "the same reason of another kind is no attestation", node: "node-a", at: sealedAttestedAt, pages: map[string]sdktypes.AuditPage{
			"": {Events: []sdktypes.AuditEvent{verified("node-a", sealedAttestedAt), {Kind: "egress", Result: "success", Reason: "verified", Actor: "node-x", Time: later}}},
		}},
		{name: "only gap markers: no record", pages: map[string]sdktypes.AuditPage{"": {Events: gaps(3)}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := newSealedAPI()
			api.attest, api.attestStatus = tc.pages, tc.status
			run, err := newSealedRunner().run(context.Background(), sealedClient(t, api), spec)
			if err != nil {
				t.Fatal(err)
			}
			if run.Node != tc.node || !run.AttestedAt.Equal(tc.at) {
				t.Fatalf("node %q at %s, want %q at %s", run.Node, run.AttestedAt, tc.node, tc.at)
			}
		})
	}

	// The worker is best effort: an audit read refused leaves it unnamed,
	// and the run stands.
	t.Run("the audit read refused", func(t *testing.T) {
		api := newSealedAPI()
		api.auditStatus = http.StatusForbidden
		run, err := newSealedRunner().run(context.Background(), sealedClient(t, api), spec)
		if err != nil || run.Node != "" || api.destroys != 1 {
			t.Fatalf("err %v, node %q, %d deletes", err, run.Node, api.destroys)
		}
	})

	// Ctrl-C between two polls of the port: the wait ends at once, and the
	// delete still runs.
	t.Run("cancelled between polls", func(t *testing.T) {
		every := k8sSealedPollEvery
		k8sSealedPollEvery = time.Minute
		t.Cleanup(func() { k8sSealedPollEvery = every })
		api := newSealedAPI()
		api.health = []sealedHealth{{http.StatusForbidden, "port not exposed"}}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		api.onHealth = func() { go func() { time.Sleep(50 * time.Millisecond); cancel() }() }
		start := time.Now()
		if _, err := newSealedRunner().run(ctx, sealedClient(t, api), spec); !errors.Is(err, context.Canceled) {
			t.Fatalf("err %v, want the cancel", err)
		}
		if time.Since(start) > 10*time.Second || api.destroys != 1 {
			t.Fatalf("took %s, %d deletes", time.Since(start), api.destroys)
		}
	})

	// The run is not asked for until k8sSealedRunAfter has passed since the
	// create returned, however fast the expose and the program are: else
	// the probe's own tries, and the gateway's records of them, fall before
	// the window's start. The attestation record is written inside the
	// create, so the clock starts when the create returns, not when it was
	// sent: a slow create must not shorten the wait.
	t.Run("the run waits for the window's start", func(t *testing.T) {
		k8sSealedRunAfter = 300 * time.Millisecond
		t.Cleanup(func() { k8sSealedRunAfter = 0 })
		api := newSealedAPI()
		api.createDelay = k8sSealedRunAfter
		if _, err := newSealedRunner().run(context.Background(), sealedClient(t, api), spec); err != nil {
			t.Fatal(err)
		}
		if api.ran == nil || api.ranAt.Sub(api.createdAt) < k8sSealedRunAfter {
			t.Fatalf("the run came %s after the create's answer, want at least %s", api.ranAt.Sub(api.createdAt), k8sSealedRunAfter)
		}
	})

	// Ctrl-C while the run waits for the window's start: the wait ends at
	// once, the run is never asked for, and the delete still runs.
	t.Run("cancelled before the run", func(t *testing.T) {
		k8sSealedRunAfter = time.Minute
		t.Cleanup(func() { k8sSealedRunAfter = 0 })
		api := newSealedAPI()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		// Cancelled a while after the port answers, so the wait for the
		// program is over by then.
		api.onHealth = func() {
			api.mu.Lock()
			last := api.healths == len(api.health)
			api.mu.Unlock()
			if last {
				go func() { time.Sleep(100 * time.Millisecond); cancel() }()
			}
		}
		start := time.Now()
		if _, err := newSealedRunner().run(ctx, sealedClient(t, api), spec); !errors.Is(err, context.Canceled) {
			t.Fatalf("err %v, want the cancel", err)
		}
		if time.Since(start) > 10*time.Second || api.ran != nil || api.healths != len(api.health) || api.destroys != 1 {
			t.Fatalf("took %s, run %q, %d health reads, %d deletes", time.Since(start), api.ran, api.healths, api.destroys)
		}
	})

	// A delete that fails is kept, and so is the name in the run's probe
	// set: after Ctrl-C the last note names it.
	t.Run("a delete that fails is kept", func(t *testing.T) {
		api := newSealedAPI()
		api.destroyStatus = http.StatusConflict
		r := newSealedRunner()
		run, err := r.run(context.Background(), sealedClient(t, api), spec)
		if err != nil || run.DestroyErr == nil || !slices.Equal(r.probes.left(), []string{spec.Create.Name}) {
			t.Fatalf("err %v, destroy err %v, left %v", err, run.DestroyErr, r.probes.left())
		}
	})

	// Ctrl-C cancels the run's context mid-wait: the delete still runs, on
	// a context of its own.
	t.Run("cancelled while it waits", func(t *testing.T) {
		api := newSealedAPI()
		api.health = []sealedHealth{{http.StatusForbidden, "port not exposed"}}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		api.onHealth = cancel
		if _, err := newSealedRunner().run(ctx, sealedClient(t, api), spec); !errors.Is(err, context.Canceled) {
			t.Fatalf("err %v, want the cancel", err)
		}
		if api.destroys != 1 {
			t.Fatalf("%d deletes after a cancel, want 1", api.destroys)
		}
	})
}

// A sealed create that fails in a way that may have made the sandbox (any
// 5xx, a 408, a 409 with no code, a broken connection, a 429 after a try
// that made it) is looked up by its name, and what the lookup finds is
// deleted, as for the other probe sandboxes (k8sCreateLeft, k8sDropByName).
// A 4xx that says nothing was made, a 409 with a code included, is not
// looked up. The name leaves the run's probe set, unless a lookup or a
// delete failed: then a warning names it, and it stays for Ctrl-C's notes.
// After Ctrl-C, a name not found yet may still appear, and is named.
func TestK8sRunSealedProbeFailedCreate(t *testing.T) {
	fastSealedPolls(t)
	spec := sealedTestSpec()
	name := spec.Create.Name
	const failed, notProven = "the probe sandbox was not made", "no node can take a sealed confidential sandbox now"
	for _, tc := range []struct {
		name string
		// status and body answer the create; hangup breaks the connection
		// instead; made: the server made the sandbox first.
		status       int
		body         string
		hangup, made bool
		// lookupStatus refuses the lookup by name; destroyStatus the delete.
		lookupStatus, destroyStatus int
		// interrupt: Ctrl-C while the create is under way.
		interrupt bool
		err       string
		lookups   int
		destroys  int
		// warn is the warning, "" for none; left and appear what stays in
		// the run's probe set.
		warn         string
		left, appear bool
	}{
		{name: "500 after the server made it", status: http.StatusInternalServerError, made: true, err: failed, lookups: 1, destroys: 1},
		{name: "502 after the server made it", status: http.StatusBadGateway, made: true, err: failed, lookups: 1, destroys: 1},
		{name: "503 after the server made it", status: http.StatusServiceUnavailable, made: true, err: failed, lookups: 1, destroys: 1},
		{name: "504 after the server made it", status: http.StatusGatewayTimeout, made: true, err: failed, lookups: 1, destroys: 1},
		{name: "a proxy's 408 after the server made it", status: http.StatusRequestTimeout, made: true, err: failed, lookups: 1, destroys: 1},
		{name: "a 409 with no code after the server made it", status: http.StatusConflict, body: `{"error":"sandbox name already in use"}`, made: true, err: failed, lookups: 1, destroys: 1},
		{name: "a broken connection after the server made it", hangup: true, made: true, err: failed, lookups: 1, destroys: 1},
		{name: "a 429 after a try that made it", status: http.StatusTooManyRequests, made: true, err: failed, lookups: 1, destroys: 1},
		// Not made when verify looked: dropped with no word, as the run goes
		// on (one that shows up later deletes itself at 20 minutes old).
		{name: "504, nothing made", status: http.StatusGatewayTimeout, err: failed, lookups: 1},
		{name: "a 403 refusal", status: http.StatusForbidden, err: failed},
		{name: "a 400 refusal", status: http.StatusBadRequest, err: failed},
		{name: "a 409 with a code: a confidential refusal", status: http.StatusConflict, body: `{"error":"the create needs identity with aws_role_arn","code":"confidential_refused"}`, err: failed},
		{name: "a 409 with a code: no node can take it", status: http.StatusConflict, body: `{"error":"no node runs confidential sandboxes","code":"confidential_unavailable"}`, err: notProven},
		// What verify could not finish is named, and stays.
		{name: "504, and the lookup fails", status: http.StatusGatewayTimeout, made: true, lookupStatus: http.StatusForbidden, err: failed, lookups: 1,
			warn: "aerolvm: warning: the probe sandbox " + name + " may be left (", left: true},
		{name: "504 after the server made it, and the delete fails", status: http.StatusGatewayTimeout, made: true, destroyStatus: http.StatusConflict, err: failed, lookups: 1, destroys: 1,
			warn: "aerolvm: warning: the probe sandbox " + name + " may be left (", left: true},
		// Ctrl-C cuts the create short: one the server has not made yet may
		// still appear after verify stopped.
		{name: "Ctrl-C during the create, nothing made yet", status: http.StatusCreated, interrupt: true, err: failed, lookups: 1,
			warn: "aerolvm: warning: the probe sandbox " + name + " was not made before verify stopped, but its create may still finish", appear: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := newSealedAPI()
			api.createStatus, api.createBody = tc.status, cmp.Or(tc.body, `{"error":"`+http.StatusText(tc.status)+`"}`)
			api.createHangup, api.createMade, api.lookupStatus = tc.hangup, tc.made, tc.lookupStatus
			if tc.destroyStatus != 0 {
				api.destroyStatus = tc.destroyStatus
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.interrupt {
				// The create's answer comes late; Ctrl-C comes first, and the
				// server has made nothing by then.
				api.createDelay = 300 * time.Millisecond
				api.onCreate = func() {
					api.mu.Lock()
					api.created = nil
					api.mu.Unlock()
					go func() { time.Sleep(50 * time.Millisecond); cancel() }()
				}
			}
			r := newSealedRunner()
			// No wait between the SDK's own re-sends, which meet the same
			// answer.
			srv := httptest.NewServer(api.handler(t))
			t.Cleanup(srv.Close)
			base, ceiling := 1, 2
			client, err := microvm.NewClientWithConfig(&sdktypes.MicroVMConfig{APIUrl: srv.URL, PATToken: "test-token",
				Retry: &sdktypes.RetryConfig{BaseDelayMs: &base, MaxDelayMs: &ceiling}})
			if err != nil {
				t.Fatal(err)
			}
			_, err = r.run(ctx, client, spec)
			var np k8sNotProven
			if err == nil || !strings.Contains(err.Error(), tc.err) || errors.As(err, &np) != (tc.err == notProven) {
				t.Fatalf("err %v, want %q", err, tc.err)
			}
			notes := r.notes(t)
			warned := ""
			if len(notes) > 1 {
				warned = strings.Join(notes[1:], "\n")
			}
			if api.lookups != tc.lookups || api.destroys != tc.destroys || (tc.warn == "") != (warned == "") || !strings.Contains(warned, tc.warn) ||
				(len(r.probes.left()) == 1) != tc.left || (len(r.probes.appearing()) == 1) != tc.appear {
				t.Fatalf("%d lookup(s), %d delete(s), left %v, may appear %v, notes %q", api.lookups, api.destroys, r.probes.left(), r.probes.appearing(), notes)
			}
		})
	}
}

// Ctrl-C during verify's address probe (the probe's command is still
// running): verify stops, deletes the probe sandbox, and exits with the
// signal's code. Before, the signal ended the process and left the
// sandbox behind.
func TestK8sVerifyCtrlCDeletesTheProbe(t *testing.T) {
	h := newHarness(t)
	f := goodK8s()
	orig := k8sEnvFor
	t.Cleanup(func() { k8sEnvFor = orig })
	k8sEnvFor = func(a *app, c *commonFlags, kubeContext string) k8sEnv {
		env := f.env()
		env.probe = orig(a, c, kubeContext).probe
		return env
	}
	started := make(chan struct{})
	var once sync.Once
	h.fake.Observe(func(s *agenttoolstest.Server) {
		s.ExecFunc = func(_ string, _ io.Reader, _ func(byte, []byte), killed <-chan struct{}) (int, string) {
			once.Do(func() { close(started) })
			select {
			case <-killed:
				return 137, "KILL"
			case <-time.After(10 * time.Second):
				return 0, ""
			}
		}
	})
	go func() {
		<-started
		h.interrupt <- os.Interrupt
	}()
	code := h.run("k8s", "verify", "--probe-runtimes", "gvisor")
	if code != signalExit(os.Interrupt) || !strings.Contains(h.stderr.String(), "aerolvm: k8s verify stopped (interrupt) before it finished") {
		t.Fatalf("exit %d, stderr %s", code, h.stderr.String())
	}
	var list struct {
		Sandboxes []json.RawMessage `json:"sandboxes"`
	}
	if code := h.run("list", "--json"); code != exitOK {
		t.Fatal(h.stderr.String())
	}
	h.jsonOut(&list)
	if len(list.Sandboxes) != 0 {
		t.Fatalf("the probe sandbox was left behind: %s", h.stdout.String())
	}
}

// The real wiring in k8sEnvFor: cosign verify with --output json, its
// digest read, and its failure kept with the cosign v3 hint; and the
// sealed probe through the logged-in API (no login: an error, nothing
// made).
func TestK8sSealedRealWiring(t *testing.T) {
	if runtimeGOOS() == "windows" {
		t.Skip("shell stand-ins")
	}
	t.Run("cosign", func(t *testing.T) {
		dir := t.TempDir()
		d := "sha256:" + strings.Repeat("a", 64)
		script := `#!/bin/sh
case "$2" in *unsigned*) echo "Error: no signatures found" >&2; exit 1;; esac
[ "$1" = verify ] && [ "$7" = --output ] && [ "$8" = json ] || { echo "unexpected: $*" >&2; exit 3; }
echo '[{"critical":{"image":{"docker-manifest-digest":"` + d + `"}}}]'
`
		if err := os.WriteFile(filepath.Join(dir, "cosign"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", dir)
		env := k8sEnvFor(&app{}, &commonFlags{}, "")
		if got, err := env.cosignDigest(context.Background(), "ghcr.io/aerol-ai/aerolvm-netprobe:v1"); err != nil || got != d {
			t.Fatalf("a signed image: %q, %v", got, err)
		}
		if _, err := env.cosignDigest(context.Background(), "ghcr.io/x/unsigned:v1"); err == nil || !strings.Contains(err.Error(), "check with cosign v3 or later") {
			t.Fatalf("an unsigned image: %v", err)
		}
	})
	t.Run("the sealed probe with no login", func(t *testing.T) {
		h := newHarness(t)
		delete(h.env, "SB_API_URL")
		delete(h.env, "SB_PAT_TOKEN")
		t.Setenv("HOME", t.TempDir())
		if _, err := k8sEnvFor(h.app, &commonFlags{}, "").sealedProbe(context.Background(), sealedTestSpec()); err == nil {
			t.Fatal("a sealed probe ran without an AerolVM login")
		}
	})
	t.Run("the sealed probe through the API", func(t *testing.T) {
		h := newHarness(t)
		// The fake API names no confidential profile: nothing is made.
		_, err := k8sEnvFor(h.app, &commonFlags{}, "").sealedProbe(context.Background(), sealedTestSpec())
		var np k8sNotProven
		if err == nil || (!errors.As(err, &np) && !strings.Contains(err.Error(), "/v1/confidential")) {
			t.Fatalf("err %v", err)
		}
	})
	t.Run("a flag error", func(t *testing.T) {
		h := newHarness(t)
		if code := h.run("k8s", "verify", "--role-tag", "confidential"); code == exitOK || !strings.Contains(h.stderr.String(), "--role-tag and --aws-role-arn go together") {
			t.Fatalf("exit %d, stderr %s", code, h.stderr.String())
		}
	})
}
