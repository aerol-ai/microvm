package api

import (
	"encoding/json"
	"net/http"
	"regexp"
	"testing"

	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/models"
)

// TestWhoAmIGivesTheCredentialsLife: through the real token authenticator,
// GET /v1/whoami answers an API token's own creation and end times, the
// times its record holds. The remote cell's operator renews its enrollment
// credential at 2/3 of that life (#2300), and reads it here for a
// credential it did not get from a renewal: the first one, or one a person
// put in the Secret.
func TestWhoAmIGivesTheCredentialsLife(t *testing.T) {
	h, _ := renewalServer(t)
	old := makeToken(t, h, "cell-1-enrollment", "enrollment", "*")
	whoami := func(bearer string) models.WhoAmI {
		t.Helper()
		rec := serve(h, http.MethodGet, "/v1/whoami", bearer, nil)
		var got models.WhoAmI
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &got) != nil {
			t.Fatalf("whoami: %d %s", rec.Code, rec.Body.String())
		}
		return got
	}
	same := func(what string, got models.WhoAmI, tok models.APIToken) {
		t.Helper()
		if got.Principal.ID != tok.ID || got.Role != "enrollment" || got.CreatedAt == nil || got.ExpiresAt == nil ||
			!got.CreatedAt.Equal(tok.CreatedAt) || !got.ExpiresAt.Equal(tok.ExpiresAt) {
			t.Fatalf("%s: whoami %+v (created %v, expires %v); want %s created %v, expires %v",
				what, got, got.CreatedAt, got.ExpiresAt, tok.ID, tok.CreatedAt, tok.ExpiresAt)
		}
	}
	same("the first credential", whoami(old.Token), old.APIToken)

	rec := serve(h, http.MethodPost, identitywire.RenewPath, old.Token, nil)
	var next models.CreatedAPIToken
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &next) != nil {
		t.Fatalf("renew: %d %s", rec.Code, rec.Body.String())
	}
	same("the successor", whoami(next.Token), next.APIToken)

	// A renewed credential looks like any other: secret scanners key on
	// the pattern, and the parser takes it back as itself.
	if !regexp.MustCompile(`^` + identitywire.APITokenPattern + `$`).MatchString(next.Token) {
		t.Fatalf("a renewed credential does not match APITokenPattern")
	}
	if tok, err := identitywire.ParseAPIToken(next.Token); err != nil || tok.ID != next.ID {
		t.Fatalf("parse the renewed credential: %v, %v", tok.ID, err)
	}
}
