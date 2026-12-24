package clusterroute

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Phase 3 item 4: an owner lookup that fails because this remote-mode node
// cannot reach its control cell answers 503 with Retry-After. v1, which
// sets WriteErrorCode, gets the orchestrator_unreachable code; a facade
// gets the same status and words in its own envelope. A lookup that failed
// another way keeps its old answer, with no Retry-After.
func TestOwnerLookupInACut(t *testing.T) {
	cut := fmt.Errorf("%w: no cell node in view", cluster.ErrOrchestratorUnreachable)
	retry := strconv.Itoa(cluster.OrchestratorUnreachableRetryAfterSeconds)
	for _, tc := range []struct {
		name      string
		err       error
		coded     bool
		method    string
		destroy   bool
		wantCode  string
		wantRetry string
		wantWords string
	}{
		{name: "v1 GET in a cut", err: cut, coded: true, method: http.MethodGet,
			wantCode: models.ErrorCodeOrchestratorUnreachable, wantRetry: retry, wantWords: apihttp.OrchestratorUnreachableMessage},
		{name: "v1 DELETE in a cut", err: cut, coded: true, method: http.MethodDelete, destroy: true,
			wantCode: models.ErrorCodeOrchestratorUnreachable, wantRetry: retry, wantWords: apihttp.OrchestratorUnreachableMessage},
		{name: "facade GET in a cut", err: cut, method: http.MethodGet,
			wantRetry: retry, wantWords: apihttp.OrchestratorUnreachableMessage},
		{name: "another lookup failure", err: errors.New("boom"), coded: true, method: http.MethodGet,
			wantWords: "owner lookup failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &stubCluster{Noop: cluster.NewNoop("self", "", ""), ownerErr: tc.err}
			opts := Options{WriteError: writeErr, Destroy: tc.destroy}
			if tc.coded {
				opts.WriteError, opts.WriteErrorCode = apihttp.WriteError, apihttp.WriteErrorCode
			}
			lh, ran := local()
			r := req("sb-cut")
			r.Method = tc.method
			rr := httptest.NewRecorder()
			Wrap(svcWith(t, stub), opts, lh).ServeHTTP(rr, r)
			if *ran || stub.forwarded {
				t.Fatalf("ran locally=%v forwarded=%v, want neither", *ran, stub.forwarded)
			}
			if rr.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d (body %q), want 503", rr.Code, rr.Body.String())
			}
			if got := rr.Header().Get("Retry-After"); got != tc.wantRetry {
				t.Fatalf("Retry-After = %q, want %q", got, tc.wantRetry)
			}
			if !strings.Contains(rr.Body.String(), tc.wantWords) {
				t.Fatalf("body = %q, want %q", rr.Body.String(), tc.wantWords)
			}
			if tc.coded {
				var body models.ErrorResponse
				if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if body.Code != tc.wantCode {
					t.Fatalf("code = %q, want %q", body.Code, tc.wantCode)
				}
			}
		})
	}
}

// The other lookups (a snapshot's home, a sandbox name) answer a cut the
// same way, and the cut's Retry-After replaces the one the caller set.
func TestWriteLookupFailedInACut(t *testing.T) {
	cut := fmt.Errorf("%w: no cell node in view", cluster.ErrOrchestratorUnreachable)
	rr := httptest.NewRecorder()
	rr.Header().Set("Retry-After", strconv.Itoa(cluster.CapacityRetryAfterSeconds))
	WriteLookupFailed(rr, writeErr, nil, SnapshotHomeLookup, "snap-1", cut)
	if rr.Code != http.StatusServiceUnavailable || rr.Header().Get("Retry-After") != strconv.Itoa(cluster.OrchestratorUnreachableRetryAfterSeconds) ||
		!strings.Contains(rr.Body.String(), apihttp.OrchestratorUnreachableMessage) {
		t.Fatalf("snapshot home lookup in a cut = %d Retry-After %q %q", rr.Code, rr.Header().Get("Retry-After"), rr.Body.String())
	}
}
