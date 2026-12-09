package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/internal/netprobe"
	"github.com/aerol-ai/microvm/internal/version"
)

// server serves the probe's two routes. A run happens once: the probe's
// answer is evidence for one verify, and a second run would only let
// whoever reached the port first spend it.
type server struct {
	flags  serveFlags
	probe  *prober
	stderr io.Writer
	// running is set by the run that takes the probe; ran once it is
	// answered.
	running atomic.Bool
	ran     atomic.Bool
	// done closes once the run's answer is written.
	done     chan struct{}
	doneOnce sync.Once
}

func newServer(f serveFlags, p *prober, stderr io.Writer) *server {
	return &server{flags: f, probe: p, stderr: stderr, done: make(chan struct{})}
}

func (s *server) httpServer() *http.Server {
	return &http.Server{Handler: s.routes(), ReadHeaderTimeout: 10 * time.Second}
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("POST /run", s.handleRun)
	return mux
}

// handleHealth needs no key and says only that the probe is up: verify
// polls it through the proxy until the program answers.
func (s *server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ready": true, "version": version.Version, "ran": s.ran.Load()})
}

// keyOK compares the key's digest with the command's in constant time.
// The digest is in the measured command, which the host sees; the key is
// verify's secret against callers of the port's public URL, not against
// the host, which carries the request anyway.
func (s *server) keyOK(key string) bool {
	if key == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(netprobe.KeyDigest(key)), []byte(s.flags.keyDigest)) == 1
}

// handleRun checks the key and the request before it takes the run, so a
// caller without the key, or a request the probe would not run, never
// spends it. The body is read first (bounded): the key is in it.
func (s *server) handleRun(w http.ResponseWriter, r *http.Request) {
	var req netprobe.Request
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, netprobe.MaxRequestBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body: " + err.Error()})
		return
	}
	if !s.keyOK(req.Key) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "this probe's runs need its key (the request's key field)"})
		return
	}
	if err := req.Validate(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if !s.running.CompareAndSwap(false, true) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "this probe has run already; make a new one"})
		return
	}
	defer s.doneOnce.Do(func() { close(s.done) })
	fmt.Fprintf(s.stderr, "aerolvm-netprobe: running %d tries\n", len(req.Targets))
	ans, err := s.probe.answer(r.Context(), req, s.flags.port)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.ran.Store(true)
	writeJSON(w, http.StatusOK, ans)
}

// answer runs req and binds its results to an attestation document. A
// guest whose NSM gives no document still answers, with NoDocument saying
// why: verify then proves nothing from it, and says so.
func (p *prober) answer(ctx context.Context, req netprobe.Request, port int) (netprobe.Answer, error) {
	res := p.run(ctx, req, p.self(port))
	raw, err := json.Marshal(res)
	if err != nil {
		return netprobe.Answer{}, fmt.Errorf("marshal the results: %w", err)
	}
	ans := netprobe.Answer{Results: raw}
	doc, err := p.attest(netprobe.Binding(req.Nonce, raw))
	switch {
	case err != nil:
		ans.NoDocument = err.Error()
	case len(doc) == 0:
		ans.NoDocument = "the NSM gave an empty document"
	default:
		ans.Document = doc
	}
	return ans, nil
}

var errNoNSM = errors.New("no Nitro Security Module answered in this guest")

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
