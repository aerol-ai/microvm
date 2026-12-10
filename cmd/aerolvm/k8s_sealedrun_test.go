package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
		delay := s.createDelay
		s.mu.Unlock()
		time.Sleep(delay)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(s.createStatus)
		_, _ = io.WriteString(w, s.createBody)
		// Before the handler returns, so before the client has the answer.
		s.mu.Lock()
		s.createdAt = time.Now()
		s.mu.Unlock()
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
		var notes []string
		// A private registry's credential rides in the create.
		withAuth := spec
		withAuth.Create.Registry = &models.RegistryAuth{Server: "reg.example.com", Username: "AWS", Password: "tok"}
		run, err := k8sRunSealedProbe(context.Background(), sealedClient(t, api), withAuth, func(f string, a ...any) { notes = append(notes, fmt.Sprintf(f, a...)) })
		if err != nil {
			t.Fatal(err)
		}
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
		if !strings.HasPrefix(notes[0], "aerolvm: sealed probe: making sandbox aerolvm-verify-sealed-0a0b0c0d;") || !strings.HasSuffix(notes[0], "or run aerolvm delete aerolvm-verify-sealed-0a0b0c0d") ||
			!strings.HasPrefix(notes[1], "aerolvm: sealed probe: sandbox sb-probe made;") {
			t.Fatalf("notes %q", notes)
		}
	})

	// A Ctrl-C during the create may leave a sandbox the server made with
	// no ID back: its name was given first.
	t.Run("the name before the create", func(t *testing.T) {
		api := newSealedAPI()
		api.createStatus, api.createBody = http.StatusGatewayTimeout, `{"error":"upstream timed out"}`
		var notes []string
		if _, err := k8sRunSealedProbe(context.Background(), sealedClient(t, api), spec, func(f string, a ...any) { notes = append(notes, fmt.Sprintf(f, a...)) }); err == nil {
			t.Fatal("a failed create gave no error")
		}
		if len(notes) != 1 || !strings.Contains(notes[0], "making sandbox aerolvm-verify-sealed-0a0b0c0d") || api.created == nil {
			t.Fatalf("notes %q (create sent: %v)", notes, api.created != nil)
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
			_, err := k8sRunSealedProbe(context.Background(), client, spec, func(string, ...any) {})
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
			run, err := k8sRunSealedProbe(context.Background(), sealedClient(t, api), spec, func(string, ...any) {})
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
		run, err := k8sRunSealedProbe(context.Background(), sealedClient(t, api), spec, func(string, ...any) {})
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
			run, err := k8sRunSealedProbe(context.Background(), sealedClient(t, api), spec, func(string, ...any) {})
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
		run, err := k8sRunSealedProbe(context.Background(), sealedClient(t, api), spec, func(string, ...any) {})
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
		if _, err := k8sRunSealedProbe(ctx, sealedClient(t, api), spec, func(string, ...any) {}); !errors.Is(err, context.Canceled) {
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
		if _, err := k8sRunSealedProbe(context.Background(), sealedClient(t, api), spec, func(string, ...any) {}); err != nil {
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
		if _, err := k8sRunSealedProbe(ctx, sealedClient(t, api), spec, func(string, ...any) {}); !errors.Is(err, context.Canceled) {
			t.Fatalf("err %v, want the cancel", err)
		}
		if time.Since(start) > 10*time.Second || api.ran != nil || api.healths != len(api.health) || api.destroys != 1 {
			t.Fatalf("took %s, run %q, %d health reads, %d deletes", time.Since(start), api.ran, api.healths, api.destroys)
		}
	})

	t.Run("a delete that fails is kept", func(t *testing.T) {
		api := newSealedAPI()
		api.destroyStatus = http.StatusConflict
		run, err := k8sRunSealedProbe(context.Background(), sealedClient(t, api), spec, func(string, ...any) {})
		if err != nil || run.DestroyErr == nil {
			t.Fatalf("err %v, destroy err %v", err, run.DestroyErr)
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
		if _, err := k8sRunSealedProbe(ctx, sealedClient(t, api), spec, func(string, ...any) {}); !errors.Is(err, context.Canceled) {
			t.Fatalf("err %v, want the cancel", err)
		}
		if api.destroys != 1 {
			t.Fatalf("%d deletes after a cancel, want 1", api.destroys)
		}
	})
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
