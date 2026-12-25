package v1

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/routetable"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/api/apihttp"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// ticketCaller is a fleet ticket for action, as the edge hands it on.
func ticketCaller(action string) controlplane.Access {
	return controlplane.FleetTicketAccess(controlplane.FleetTicketCall{ID: "0123456789abcdef0123456789abcdef", Action: action, Actor: "Ana Lima"}, time.Now().Add(time.Minute))
}

// tokensAs is the v1 token routes over svc, each call made by *caller.
func tokensAs(svc *service.Service, caller *controlplane.Access) *http.ServeMux {
	mux := http.NewServeMux()
	RegisterRoutes(mux, Deps{
		Service: svc,
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth: func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				h.ServeHTTP(w, r.WithContext(controlplane.ContextWithAccess(r.Context(), *caller)))
			})
		},
	})
	return mux
}

// The token handlers' own wall for a fleet ticket, apart from the edge and
// the route table (the harness hands the caller straight to the routes).
// A ticket for cluster.enrollment-credential makes an enrollment token and
// nothing else; a ticket for cluster.enrollment-credential-revoke revokes
// an enrollment token, or one already gone, and nothing else. A ticket
// for any other action holds no token.write, so the route refuses it
// before the handler; a ticket for one of the two actions on the other
// route is refused by the handler. A refusal makes and removes nothing.
// The customer's admin is not limited.
func TestFleetTicketTokenWall(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	svc := service.New(config.Config{IdentityEnabled: true}, slog.New(slog.NewTextHandler(io.Discard, nil)), st, &noopRuntime{}, nil, nil, nil, nil, nil)
	caller := controlplane.OperatorAccess()
	mux := tokensAs(svc, &caller)
	made := map[string]string{} // role -> token id, made by the customer's admin
	for _, tc := range []struct{ name, role, team string }{
		{"enroll-1", "enrollment", "*"}, {"admin-1", "admin", "*"}, {"auditor-1", "auditor", "*"},
		{"runner-1", "runner", "payments"}, {"viewer-1", "viewer", "payments"},
	} {
		rr := do(t, mux, http.MethodPost, "/v1/tokens", models.CreateAPITokenRequest{Name: tc.name, Role: tc.role, Team: tc.team, ExpiresIn: "30d"})
		var created models.CreatedAPIToken
		if rr.Code != http.StatusCreated || json.Unmarshal(rr.Body.Bytes(), &created) != nil {
			t.Fatalf("the admin's %s create: %d %s", tc.role, rr.Code, rr.Body.String())
		}
		made[tc.role] = created.ID
	}
	ids := func() map[string]bool {
		list, err := svc.ListAPITokens(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, tok := range list.Tokens {
			out[tok.ID] = true
		}
		return out
	}
	// A ticket for the credential's actions holds token.write, so the
	// handler's wall refuses it; any other ticket holds no token.write,
	// so the route's permission check refuses it first.
	why := func(action string) string {
		if action == routetable.EnrollmentCredentialAction || action == routetable.EnrollmentCredentialRevokeAction {
			return "enrollment tokens only"
		}
		return apihttp.OperatorRequiredMessage
	}

	t.Run("create", func(t *testing.T) {
		for _, tc := range []struct {
			name, action, role string
			want               int
		}{
			{"an enrollment token", routetable.EnrollmentCredentialAction, "enrollment", http.StatusCreated},
			{"an enrollment token, spaces around the role", routetable.EnrollmentCredentialAction, " enrollment ", http.StatusCreated},
			{"an admin token", routetable.EnrollmentCredentialAction, "admin", http.StatusForbidden},
			{"an auditor token", routetable.EnrollmentCredentialAction, "auditor", http.StatusForbidden},
			{"a runner token", routetable.EnrollmentCredentialAction, "runner", http.StatusForbidden},
			{"a viewer token", routetable.EnrollmentCredentialAction, "viewer", http.StatusForbidden},
			{"no role", routetable.EnrollmentCredentialAction, "", http.StatusForbidden},
			{"the role in capitals", routetable.EnrollmentCredentialAction, "Enrollment", http.StatusForbidden},
			{"an enrollment token, the revoke action", routetable.EnrollmentCredentialRevokeAction, "enrollment", http.StatusForbidden},
			{"an enrollment token, the server join token action", routetable.ServerJoinTokenAction, "enrollment", http.StatusForbidden},
			{"an enrollment token, no action", "", "enrollment", http.StatusForbidden},
		} {
			name := fmt.Sprintf("ticket-%d", len(made)+len(ids()))
			t.Run(tc.name, func(t *testing.T) {
				caller = ticketCaller(tc.action)
				before := ids()
				team := "*"
				if tc.role == "runner" || tc.role == "viewer" {
					team = "payments"
				}
				rr := do(t, mux, http.MethodPost, "/v1/tokens", models.CreateAPITokenRequest{Name: name, Role: tc.role, Team: team, ExpiresIn: "30d"})
				if rr.Code != tc.want {
					t.Fatalf("%d %s", rr.Code, rr.Body.String())
				}
				after := ids()
				if tc.want != http.StatusCreated {
					if len(after) != len(before) || !strings.Contains(rr.Body.String(), why(tc.action)) {
						t.Fatalf("a refused create: %s, %d tokens before and %d after", rr.Body.String(), len(before), len(after))
					}
					return
				}
				var created models.CreatedAPIToken
				_ = json.Unmarshal(rr.Body.Bytes(), &created)
				if created.Role != "enrollment" || created.CreatedBy != "fleet_ticket:0123456789abcdef0123456789abcdef" || len(after) != len(before)+1 {
					t.Fatalf("created %+v", created)
				}
			})
		}
	})

	t.Run("revoke", func(t *testing.T) {
		for _, tc := range []struct {
			name, action, id string
			want             int
		}{
			{"an admin token", routetable.EnrollmentCredentialRevokeAction, made["admin"], http.StatusForbidden},
			{"an auditor token", routetable.EnrollmentCredentialRevokeAction, made["auditor"], http.StatusForbidden},
			{"a runner token", routetable.EnrollmentCredentialRevokeAction, made["runner"], http.StatusForbidden},
			{"a viewer token", routetable.EnrollmentCredentialRevokeAction, made["viewer"], http.StatusForbidden},
			{"an enrollment token, the create action", routetable.EnrollmentCredentialAction, made["enrollment"], http.StatusForbidden},
			{"an enrollment token, no action", "", made["enrollment"], http.StatusForbidden},
			{"an enrollment token", routetable.EnrollmentCredentialRevokeAction, made["enrollment"], http.StatusNoContent},
			{"the same token again, gone", routetable.EnrollmentCredentialRevokeAction, made["enrollment"], http.StatusNoContent},
			{"a token that never was", routetable.EnrollmentCredentialRevokeAction, "tok_zzzzzzzzzzzz", http.StatusNoContent},
			{"a malformed id", routetable.EnrollmentCredentialRevokeAction, "not-a-token-id", http.StatusBadRequest},
		} {
			t.Run(tc.name, func(t *testing.T) {
				caller = ticketCaller(tc.action)
				before := ids()
				rr := do(t, mux, http.MethodDelete, "/v1/tokens/"+tc.id, nil)
				if rr.Code != tc.want {
					t.Fatalf("%d %s", rr.Code, rr.Body.String())
				}
				after := ids()
				switch {
				case tc.want == http.StatusForbidden && (!after[tc.id] || !strings.Contains(rr.Body.String(), why(tc.action))):
					t.Fatalf("a refused revoke: %s; the token is still there: %v", rr.Body.String(), after[tc.id])
				case tc.want == http.StatusNoContent && after[tc.id]:
					t.Fatal("the enrollment token is still there")
				case len(before)-len(after) > 1:
					t.Fatalf("%d tokens went, want at most one", len(before)-len(after))
				}
			})
		}
	})

	// The customer's admin is not limited by the ticket's wall.
	caller = controlplane.OperatorAccess()
	if rr := do(t, mux, http.MethodDelete, "/v1/tokens/"+made["admin"], nil); rr.Code != http.StatusNoContent {
		t.Fatalf("the admin's revoke: %d %s", rr.Code, rr.Body.String())
	}
}

// A ticket's revoke on a server that cannot vouch for its token list
// (no token state of its own) is a 503 with Retry-After, never a guess,
// and nothing is written.
func TestFleetTicketTokenRevokeNeedsTheTokenList(t *testing.T) {
	svc := service.New(config.Config{EnableCluster: true, IdentityEnabled: true, NodeRole: config.NodeRoleServer}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil, nil, nil, nil)
	stub := &tokenFeedCluster{Noop: cluster.NewNoop("srv-1", "http://srv-1", "")}
	svc.AttachCluster(stub)
	caller := ticketCaller(routetable.EnrollmentCredentialRevokeAction)
	rr := do(t, tokensAs(svc, &caller), http.MethodDelete, "/v1/tokens/tok_aaaaaaaaaaaa", nil)
	if rr.Code != http.StatusServiceUnavailable || rr.Header().Get("Retry-After") == "" || stub.writes != 0 {
		t.Fatalf("%d %q %s, %d writes", rr.Code, rr.Header().Get("Retry-After"), rr.Body.String(), stub.writes)
	}
}
