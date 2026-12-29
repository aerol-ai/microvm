package ingressproxy

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// stubOwner answers OwnsSandbox from a map; a sandbox not in it has no
// placement here yet.
type stubOwner struct {
	mu    sync.Mutex
	owns  map[string]bool
	calls int
}

var errNoPlacement = errors.New("cluster: unknown sandbox")

func (o *stubOwner) OwnsSandbox(sandboxID string) (bool, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.calls++
	owns, ok := o.owns[sandboxID]
	if !ok {
		return false, errNoPlacement
	}
	return owns, nil
}

func (o *stubOwner) set(sandboxID string, owns bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.owns[sandboxID] = owns
}

// TestTLSAsk_OwnerOnly pins #2624: in cluster mode the ask answers OK only
// on the node that owns the name's sandbox. Before, a server node answered
// OK for every name in the cluster (its resolver reads the FSM's index of
// all names), so its Caddy could order a certificate for a name it never
// serves. That try's failure stayed in that node's plugin, and the owner's
// sweep never saw it.
//
// A refusal spends no ACME budget, starts no ask run, and is not
// negative-cached. A name whose owner is not known here yet is refused
// with 503 and logged at debug only.
func TestTLSAsk_OwnerOnly(t *testing.T) {
	const host = "api.acme.com"
	for _, tc := range []struct {
		name string
		// owner nil: cluster mode off, or a node with no FSM.
		owner      *stubOwner
		wantCode   int
		wantResult string
		wantLog    string // at debug; "" for none
	}{
		{"cluster mode off: no check", nil, http.StatusOK, AskResultOK, ""},
		{"this node owns it (a one-node cluster too)", &stubOwner{owns: map[string]bool{"sb-abc": true}}, http.StatusOK, AskResultOK, ""},
		{"another node owns it", &stubOwner{owns: map[string]bool{"sb-abc": false}}, http.StatusForbidden, AskResultNotOwner, "another node owns the name's sandbox"},
		{"no placement here yet", &stubOwner{owns: map[string]bool{}}, http.StatusServiceUnavailable, AskResultOwnerUnknown, "is not known here yet"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			budget := &stubBudget{allow: true}
			tracker := &stubTracker{}
			deps := TLSAskDeps{
				Resolver:    newFakeDomainResolver(map[string]string{host: "sb-abc"}),
				BaseDomain:  "aerol.cloud",
				NegCacheTTL: time.Minute,
				NegCacheCap: 100,
				Logger:      slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
				Budget:      budget,
				Tracker:     tracker,
			}
			if tc.owner != nil {
				deps.Owner = tc.owner
			}
			h := NewTLSAskHandler(deps)
			before := readCounter(t, askRequestsTotal, tc.wantResult)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, newAskRequest(host))
			if w.Code != tc.wantCode {
				t.Fatalf("got %d, want %d", w.Code, tc.wantCode)
			}
			if got := readCounter(t, askRequestsTotal, tc.wantResult) - before; got != 1 {
				t.Fatalf("%s counter moved by %d, want 1", tc.wantResult, got)
			}
			wantOK := 0
			if tc.wantCode == http.StatusOK {
				wantOK = 1
			}
			if got := budget.total(); got != wantOK {
				t.Fatalf("budget reserved %d times, want %d: only an OK spends it", got, wantOK)
			}
			if got := tracker.total(); got != wantOK {
				t.Fatalf("ask run started %d times, want %d: only an OK starts one", got, wantOK)
			}
			if h.negCache.has(host) {
				t.Fatal("a refusal for a known name was negative-cached")
			}
			if strings.Contains(logs.String(), "level=WARN") || strings.Contains(logs.String(), "level=ERROR") {
				t.Fatalf("logged above debug: %s", logs.String())
			}
			if tc.wantLog == "" && logs.Len() != 0 {
				t.Fatalf("logged %q, want nothing", logs.String())
			}
			if tc.wantLog != "" && (!strings.Contains(logs.String(), "level=DEBUG") || !strings.Contains(logs.String(), tc.wantLog) || !strings.Contains(logs.String(), "sandbox_id=sb-abc")) {
				t.Fatalf("logged %q, want a debug line with %q and the sandbox", logs.String(), tc.wantLog)
			}
		})
	}
}

// TestTLSAsk_OwnerChangeTakesEffectAtOnce: the owner can change at any time
// (a move, a failover, this node's FSM catching up after a leader change).
// The first ask after this node becomes the owner must pass, so no refusal
// is remembered. And a node that stops being the owner refuses its next
// ask.
func TestTLSAsk_OwnerChangeTakesEffectAtOnce(t *testing.T) {
	const host = "api.acme.com"
	owner := &stubOwner{owns: map[string]bool{}}
	h := NewTLSAskHandler(TLSAskDeps{
		Resolver:    newFakeDomainResolver(map[string]string{host: "sb-abc"}),
		NegCacheTTL: time.Hour,
		NegCacheCap: 100,
		Logger:      discardLogger(),
		Owner:       owner,
	})
	ask := func() int {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, newAskRequest(host))
		return w.Code
	}
	for i, step := range []struct {
		name string
		owns *bool // nil: no placement here
		want int
	}{
		{"the create's placement has not reached this node", nil, http.StatusServiceUnavailable},
		{"it lands on another node", ptr(false), http.StatusForbidden},
		{"asked again: still another node's", ptr(false), http.StatusForbidden},
		{"it moves here", ptr(true), http.StatusOK},
		{"it moves away again", ptr(false), http.StatusForbidden},
	} {
		if step.owns != nil {
			owner.set("sb-abc", *step.owns)
		}
		if got := ask(); got != step.want {
			t.Fatalf("step %d (%s): got %d, want %d", i, step.name, got, step.want)
		}
	}
	if owner.calls != 5 {
		t.Fatalf("owner asked %d times, want 5: every ask checks again", owner.calls)
	}
}

// TestTLSAsk_OwnerNotAskedForOtherAnswers: the owner check runs only for a
// name the resolver knows. A name under the base domain, an unknown name
// and a resolver outage answer as before, without it.
func TestTLSAsk_OwnerNotAskedForOtherAnswers(t *testing.T) {
	owner := &stubOwner{owns: map[string]bool{}}
	resolver := newFakeDomainResolver(nil)
	h := NewTLSAskHandler(TLSAskDeps{
		Resolver:   resolver,
		BaseDomain: "aerol.cloud",
		Logger:     discardLogger(),
		Owner:      owner,
	})
	for _, tc := range []struct {
		host string
		fail bool
		want int
	}{
		{"sb-xyz.aerol.cloud", false, http.StatusOK},
		{"evil.example.com", false, http.StatusForbidden},
		{"api.acme.com", true, http.StatusInternalServerError},
	} {
		resolver.mu.Lock()
		resolver.failNext = tc.fail
		resolver.mu.Unlock()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, newAskRequest(tc.host))
		if w.Code != tc.want {
			t.Fatalf("%s: got %d, want %d", tc.host, w.Code, tc.want)
		}
	}
	if owner.calls != 0 {
		t.Fatalf("owner asked %d times, want 0", owner.calls)
	}
}

func ptr[T any](v T) *T { return &v }
