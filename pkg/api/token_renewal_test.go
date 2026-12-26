package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// The enrollment credential's renewal (#2300) and a token's first use
// (#2309) through the whole server: the edge writes the first use of every
// token it takes, only the enrollment credential renews and only itself,
// a retry gets the same successor, and the old credential stops at the
// successor's first call and not before.

// renewalServer is a single node with identity on, a server key ring and
// the real token authenticator over the service's tokens.
func renewalServer(t *testing.T) (http.Handler, *service.Service) {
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
	cfg := config.Config{IdentityEnabled: true, TokenMaxTTL: 365 * 24 * time.Hour}
	svc := service.New(cfg, discardLogger(), st, nil, nil, nil, cipher, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := svc.StartAPITokens(ctx); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(discardLogger(), svc, nil, nil, cfg, "pat-token", nil,
		WithCredentialAuthenticator(controlplane.PrincipalToken, identity.NewTokenAuthenticator(svc.APITokenLookup(), discardLogger())))
	return srv.Handler(), svc
}

// makeToken makes a token as the cell's admin (the PAT).
func makeToken(t *testing.T, h http.Handler, name, role, team string) models.CreatedAPIToken {
	t.Helper()
	body, _ := json.Marshal(models.CreateAPITokenRequest{Name: name, Role: role, Team: team, ExpiresIn: "30d"})
	rec := serveBody(h, http.MethodPost, "/v1/tokens", "pat-token", string(body))
	var created models.CreatedAPIToken
	if rec.Code != http.StatusCreated || json.Unmarshal(rec.Body.Bytes(), &created) != nil {
		t.Fatalf("make %s: %d %s", name, rec.Code, rec.Body.String())
	}
	return created
}

func serveBody(h http.Handler, method, path, bearer, body string) *httptest.ResponseRecorder {
	req := newTicketRequest(method, path, body)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	return serveReq(h, req)
}

// eventually waits for cond, which a background mark makes true.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestRenewTokenThroughTheServer(t *testing.T) {
	h, svc := renewalServer(t)
	old := makeToken(t, h, "cell-1-enrollment", "enrollment", "*")

	// The edge writes the first use of every token it takes.
	if rec := serve(h, http.MethodGet, "/v1/whoami", old.Token, nil); rec.Code != http.StatusOK {
		t.Fatalf("whoami: %d %s", rec.Code, rec.Body.String())
	}
	eventually(t, "the credential's first use", func() bool {
		tok, err := svc.GetAPIToken(context.Background(), old.ID)
		return err == nil && tok.FirstUsedAt != nil
	})

	rec := serve(h, http.MethodPost, identitywire.RenewPath, old.Token, nil)
	var got models.CreatedAPIToken
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &got) != nil || got.Token == "" || got.RenewedFrom != old.ID {
		t.Fatalf("renew: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" || strings.Contains(rec.Body.String(), "secret_hash") {
		t.Fatalf("a renewal's answer: %q %s", rec.Header().Get("Cache-Control"), rec.Body.String())
	}
	if again := serve(h, http.MethodPost, identitywire.RenewPath, old.Token, nil); !strings.Contains(again.Body.String(), got.Token) {
		t.Fatalf("a retry: %d %s", again.Code, again.Body.String())
	}
	// Both work until the successor is used.
	if rec := serve(h, http.MethodGet, "/v1/whoami", old.Token, nil); rec.Code != http.StatusOK {
		t.Fatalf("the old credential before the successor's use: %d", rec.Code)
	}
	if rec := serve(h, http.MethodGet, "/v1/whoami", got.Token, nil); rec.Code != http.StatusOK {
		t.Fatalf("the successor: %d %s", rec.Code, rec.Body.String())
	}
	eventually(t, "the old credential's revoke", func() bool {
		return serve(h, http.MethodGet, "/v1/whoami", old.Token, nil).Code == http.StatusUnauthorized
	})
	if rec := serve(h, http.MethodGet, "/v1/whoami", got.Token, nil); rec.Code != http.StatusOK {
		t.Fatalf("the successor after its first use: %d", rec.Code)
	}
}

// TestRenewTokenCallers: the route takes the enrollment credential only.
// The table lets the customer's admin and the fleet admin through
// (enrollment_scope_test.go); the handler refuses them.
func TestRenewTokenCallers(t *testing.T) {
	h, _ := renewalServer(t)
	admin := makeToken(t, h, "root", "admin", "*")
	runner := makeToken(t, h, "ci", "runner", "payments")
	for name, bearer := range map[string]string{
		"the PAT":          "pat-token",
		"an admin token":   admin.Token,
		"a runner token":   runner.Token,
		"no bearer at all": "",
	} {
		rec := serve(h, http.MethodPost, identitywire.RenewPath, bearer, nil)
		switch {
		case bearer == "":
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("%s: %d %s", name, rec.Code, rec.Body.String())
			}
		case rec.Code != http.StatusForbidden:
			t.Errorf("%s: %d %s, want 403", name, rec.Code, rec.Body.String())
		case bearer != runner.Token && !strings.Contains(rec.Body.String(), models.ErrorCodeEnrollmentCredentialOnly):
			t.Errorf("%s: %s, want the named code", name, rec.Body.String())
		}
	}
}

// The token read: the admin reads any token, never its hash; gone is a
// 404 not_found.
func TestGetTokenThroughTheServer(t *testing.T) {
	h, _ := renewalServer(t)
	runner := makeToken(t, h, "ci", "runner", "payments")
	rec := serve(h, http.MethodGet, "/v1/tokens/"+runner.ID, "pat-token", nil)
	var tok models.APIToken
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &tok) != nil || tok.ID != runner.ID || strings.Contains(rec.Body.String(), "hash") {
		t.Fatalf("read: %d %s", rec.Code, rec.Body.String())
	}
	if rec := serve(h, http.MethodDelete, "/v1/tokens/"+runner.ID, "pat-token", nil); rec.Code != http.StatusNoContent {
		t.Fatalf("revoke: %d", rec.Code)
	}
	if rec := serve(h, http.MethodGet, "/v1/tokens/"+runner.ID, "pat-token", nil); rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), `"code":"not_found"`) {
		t.Fatalf("a revoked token: %d %s", rec.Code, rec.Body.String())
	}
}
