package v1

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/internal/routetable"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// The token read (#2309) and the renewal (#2300) handlers' own walls, apart
// from the edge and the route table (the harness hands the caller straight
// to the routes).

func renewalService(t *testing.T) *service.Service {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cipher, err := secrets.NewCipher("", filepath.Join(t.TempDir(), "cluster.key"))
	if err != nil {
		t.Fatal(err)
	}
	return service.New(config.Config{IdentityEnabled: true}, slog.New(slog.NewTextHandler(io.Discard, nil)), st, &noopRuntime{}, nil, nil, cipher, nil, nil)
}

func makeTokenAs(t *testing.T, mux http.Handler, name, role, team string) models.CreatedAPIToken {
	t.Helper()
	rr := do(t, mux, http.MethodPost, "/v1/tokens", models.CreateAPITokenRequest{Name: name, Role: role, Team: team, ExpiresIn: "30d"})
	var created models.CreatedAPIToken
	if rr.Code != http.StatusCreated || json.Unmarshal(rr.Body.Bytes(), &created) != nil {
		t.Fatalf("make %s: %d %s", name, rr.Code, rr.Body.String())
	}
	return created
}

// A fleet ticket for cluster.enrollment-credential-status reads an
// enrollment token and no other; gone is a 404. The customer's admin reads
// any token. No answer carries a hash.
func TestFleetTicketTokenRead(t *testing.T) {
	svc := renewalService(t)
	caller := controlplane.OperatorAccess()
	mux := tokensAs(svc, &caller)
	enroll := makeTokenAs(t, mux, "cell-1-enrollment", "enrollment", "*")
	runner := makeTokenAs(t, mux, "ci", "runner", "payments")

	for _, tc := range []struct {
		name   string
		caller controlplane.Access
		id     string
		want   int
		code   string
	}{
		{"the admin, an enrollment token", controlplane.OperatorAccess(), enroll.ID, http.StatusOK, ""},
		{"the admin, a runner token", controlplane.OperatorAccess(), runner.ID, http.StatusOK, ""},
		{"a ticket, an enrollment token", ticketCaller(routetable.EnrollmentCredentialStatusAction), enroll.ID, http.StatusOK, ""},
		{"a ticket, a runner token", ticketCaller(routetable.EnrollmentCredentialStatusAction), runner.ID, http.StatusForbidden, models.ErrorCodeEnrollmentCredentialOnly},
		{"a ticket, a token never made", ticketCaller(routetable.EnrollmentCredentialStatusAction), "tok_abcdefghijkl", http.StatusNotFound, models.ErrorCodeTokenNotFound},
		{"a ticket, a bad id", ticketCaller(routetable.EnrollmentCredentialStatusAction), "nope", http.StatusBadRequest, ""},
		{"a ticket to make a credential", ticketCaller(routetable.EnrollmentCredentialAction), enroll.ID, http.StatusForbidden, ""},
		{"a ticket to revoke a credential", ticketCaller(routetable.EnrollmentCredentialRevokeAction), enroll.ID, http.StatusForbidden, ""},
		{"a ticket for another action", ticketCaller(routetable.ServerJoinTokenAction), enroll.ID, http.StatusForbidden, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caller = tc.caller
			rr := do(t, mux, http.MethodGet, "/v1/tokens/"+tc.id, nil)
			if rr.Code != tc.want || (tc.code != "" && !strings.Contains(rr.Body.String(), `"code":"`+tc.code+`"`)) {
				t.Fatalf("%d %s", rr.Code, rr.Body.String())
			}
			if strings.Contains(rr.Body.String(), "hash") || strings.Contains(rr.Body.String(), "avm_") {
				t.Fatalf("a read carries a secret: %s", rr.Body.String())
			}
			if tc.want == http.StatusOK {
				var tok models.APIToken
				if json.Unmarshal(rr.Body.Bytes(), &tok) != nil || tok.ID != tc.id {
					t.Fatalf("read %s", rr.Body.String())
				}
			}
		})
	}
}

// The renewal takes the enrollment credential presenting itself, and no
// other caller.
func TestRenewTokenHandler(t *testing.T) {
	svc := renewalService(t)
	caller := controlplane.OperatorAccess()
	mux := tokensAs(svc, &caller)
	enroll := makeTokenAs(t, mux, "cell-1-enrollment", "enrollment", "*")
	admin := makeTokenAs(t, mux, "root", "admin", "*")
	access := func(plaintext string) controlplane.Access {
		a, matched, err := identity.NewTokenAuthenticator(svc.APITokenLookup(), nil).Authenticate(httptest.NewRequest("POST", "/", nil), plaintext)
		if err != nil || !matched {
			t.Fatalf("authenticate: %v", err)
		}
		return a
	}
	renew := func(bearer string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, identitywire.RenewPath, nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		return rr
	}
	for _, tc := range []struct {
		name   string
		caller controlplane.Access
		bearer string
	}{
		{"the admin", controlplane.OperatorAccess(), "pat"},
		{"an admin token", access(admin.Token), admin.Token},
		{"a fleet ticket", ticketCaller(routetable.EnrollmentCredentialAction), "ticket"},
		{"the enrollment credential with another bearer", access(enroll.Token), admin.Token},
		{"the enrollment credential with no bearer", access(enroll.Token), ""},
	} {
		caller = tc.caller
		rr := renew(tc.bearer)
		if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), models.ErrorCodeEnrollmentCredentialOnly) {
			t.Errorf("%s: %d %s", tc.name, rr.Code, rr.Body.String())
		}
	}
	caller = access(enroll.Token)
	rr := renew(enroll.Token)
	var got models.CreatedAPIToken
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &got) != nil || got.RenewedFrom != enroll.ID || got.Token == "" ||
		rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("renew: %d %s", rr.Code, rr.Body.String())
	}
	if again := renew(enroll.Token); !strings.Contains(again.Body.String(), got.Token) {
		t.Fatalf("a retry: %s", again.Body.String())
	}
}

// A worker sends the credential's renewal on to a server with the
// credential itself; any other caller is refused on the worker, never
// sent on.
func TestRenewTokenForwardsFromAWorker(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(config.Config{EnableCluster: true, NodeRole: config.NodeRoleWorker}, logger, nil, nil, nil, nil, nil, nil, nil)
	stub := &forwardingCluster{Noop: cluster.NewNoop("n-1", "http://n-1", "")}
	svc.AttachCluster(stub)
	h := &handlers{deps: Deps{Service: svc, Logger: logger}}
	enrollment := controlplane.TokenAccess("tok_aaaaaaaaaaaa", "cell-1-enrollment", controlplane.RoleEnrollment, controlplane.FleetTeam, time.Time{})
	runner := controlplane.TokenAccess("tok_bbbbbbbbbbbb", "ci", controlplane.RoleRunner, "payments", time.Time{})
	for _, tc := range []struct {
		name     string
		access   controlplane.Access
		forwards bool
	}{
		{"the enrollment credential", enrollment, true},
		{"a runner token", runner, false},
		{"the admin", controlplane.OperatorAccess(), false},
		{"a fleet ticket", ticketCaller(routetable.EnrollmentCredentialAction), false},
	} {
		stub.forwarded = nil
		req := httptest.NewRequest(http.MethodPost, identitywire.RenewPath, nil)
		req.Header.Set("Authorization", "Bearer avm_caller")
		rr := httptest.NewRecorder()
		h.renewToken(rr, req.WithContext(controlplane.ContextWithAccess(req.Context(), tc.access)))
		if tc.forwards != (len(stub.forwarded) == 1) {
			t.Fatalf("%s: forwarded %v (%d %s)", tc.name, stub.forwarded, rr.Code, rr.Body.String())
		}
		if !tc.forwards && (rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), models.ErrorCodeEnrollmentCredentialOnly)) {
			t.Fatalf("%s: %d %s", tc.name, rr.Code, rr.Body.String())
		}
	}
}
