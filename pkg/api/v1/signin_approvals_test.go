package v1

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The sign-in approval routes: a caller without fleet.admin stops at the
// route (403); a fleet admin on a node that is not a signer gateway with
// the identity file on gets 404 from the service; a body that is not JSON
// is a 400 before the service. (The service tests cover a signer gateway.)
func TestSignInApprovalRoutes(t *testing.T) {
	svc := service.New(config.Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil, nil, nil, nil)
	as := func(a controlplane.Access) func(http.Handler) http.Handler {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				next.ServeHTTP(w, r.WithContext(controlplane.ContextWithAccess(r.Context(), a)))
			})
		}
	}
	customer := controlplane.Access{Identity: controlplane.Identity{OwnerRef: "acme"}}
	admin := controlplane.Access{Fleet: true, Role: controlplane.RoleAdmin,
		Principal: controlplane.Principal{Kind: controlplane.PrincipalOIDC, ID: "oidc:corp:alice", Name: "alice"}}
	const body = `{"base_version":1,"content_sha256":"` + "00" + `"}`
	routes := []struct{ method, path, body string }{
		{http.MethodGet, "/v1/identity/signin/proposals", ""},
		{http.MethodGet, "/v1/identity/signin/proposals/sip_1", ""},
		{http.MethodPost, "/v1/identity/signin/proposals/sip_1/approve", body},
		{http.MethodGet, "/v1/identity/signin/file", ""},
		{http.MethodGet, "/v1/identity/signin/helm", ""},
		{http.MethodPost, "/v1/identity/signin/helm/approve", body},
	}
	serve := func(a controlplane.Access, method, path, body string) *httptest.ResponseRecorder {
		mux := http.NewServeMux()
		RegisterRoutes(mux, Deps{Service: svc, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Auth: as(a)})
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rr
	}
	for _, r := range routes {
		if rr := serve(customer, r.method, r.path, r.body); rr.Code != http.StatusForbidden {
			t.Errorf("a customer, %s %s: %d %s", r.method, r.path, rr.Code, rr.Body.String())
		}
		if rr := serve(admin, r.method, r.path, r.body); rr.Code != http.StatusNotFound || !strings.Contains(rr.Body.String(), service.ErrSignInApprovalsOff.Error()) {
			t.Errorf("a fleet admin off a gateway, %s %s: %d %s", r.method, r.path, rr.Code, rr.Body.String())
		}
		if r.method == http.MethodPost {
			if rr := serve(admin, r.method, r.path, `{`); rr.Code != http.StatusBadRequest {
				t.Errorf("not JSON, %s: %d", r.path, rr.Code)
			}
		}
	}
}

// An approval's answer: 200 when the cell took it, 202 while it has not,
// 409 with the checks when one failed, and the classifier's status for
// every other error.
func TestWriteSignInApproval(t *testing.T) {
	h := &handlers{deps: Deps{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}}
	checks := []models.SignInCheck{{Pass: false, Text: "base version 1 is not the version this gateway uses (2): read it again"}}
	for _, tc := range []struct {
		name string
		out  models.SignInApproveResult
		err  error
		want int
		in   string
	}{
		{"taken", models.SignInApproveResult{Version: 2, Taken: true}, nil, http.StatusOK, `"taken":true`},
		{"not taken yet", models.SignInApproveResult{Version: 2, Message: "the cell has not taken version 2 yet"}, nil, http.StatusAccepted, "has not taken version 2"},
		{"a failed check", models.SignInApproveResult{Checks: checks}, service.ErrSignInApprovalChecks, http.StatusConflict, "read it again"},
		{"stale at the Secret", models.SignInApproveResult{}, fmt.Errorf("%w (v3)", service.ErrSignInApprovalStale), http.StatusConflict, service.ErrSignInApprovalStale.Error()},
		{"expired", models.SignInApproveResult{}, fmt.Errorf("%w: v2", service.ErrSignInApprovalExpired), http.StatusGone, "ask for it again"},
	} {
		rr := httptest.NewRecorder()
		writeSignInApproval(h, rr, tc.out, tc.err)
		if rr.Code != tc.want || !strings.Contains(rr.Body.String(), tc.in) {
			t.Errorf("%s: %d %s", tc.name, rr.Code, rr.Body.String())
		}
		if tc.want == http.StatusConflict && tc.err == service.ErrSignInApprovalChecks {
			var got models.SignInApproveResult
			if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil || len(got.Checks) != 1 || got.Checks[0].Pass {
				t.Errorf("%s: the checks did not come back: %v %+v", tc.name, err, got)
			}
		}
	}
}
