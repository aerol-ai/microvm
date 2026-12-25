package daemon

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/api"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// approvedSource is the service on a split cell's gateway or worker: it
// keeps the sink it is handed, and answers only when the test says so.
type approvedSource struct {
	fakeIdentityRecorder
	takes bool
	mu    sync.Mutex
	sink  service.ApprovedIdentitySink
}

func (a *approvedSource) TakesApprovedIdentityFiles() bool { return a.takes }

func (a *approvedSource) UseApprovedIdentityFiles(_ context.Context, s service.ApprovedIdentitySink) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sink = s
	return true
}

func (a *approvedSource) wired() service.ApprovedIdentitySink {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sink
}

// oneTokenLookup holds one API token, as a node's token mirror would.
type oneTokenLookup struct{ rec identity.TokenRecord }

func (l oneTokenLookup) LookupToken(id string) (identity.TokenRecord, bool, bool) {
	if id != l.rec.ID {
		return identity.TokenRecord{}, false, true
	}
	return l.rec, true, true
}

// A split cell's gateway or worker wires its watcher held, with or
// without SB_IDENTITY_FILE. While no source has answered (every gateway
// restarted during a link cut, say) a JWT gets 503, and the operator token
// and API tokens pass. The answer "none" puts the Helm file in force, or,
// with no file, turns OIDC off as in tokens-only mode; an approved version
// is in force once the service hands it over.
func TestWireIdentityFileApprovedOnly(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	path := filepath.Join(t.TempDir(), "identity.yaml")
	if err := os.WriteFile(path, []byte(wiringIdentityFile(t, "Helm Okta")), 0o600); err != nil {
		t.Fatal(err)
	}
	approved, err := identity.Parse([]byte(wiringIdentityFile(t, "Approved Okta")))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := identitywire.NewAPIToken(nil)
	if err != nil {
		t.Fatal(err)
	}
	hash := tok.SecretHash()
	lookup := oneTokenLookup{identity.TokenRecord{ID: tok.ID, Name: "ci", Role: controlplane.RoleRunner,
		OwnerRef: identity.OwnerRefForTeam("payments"), CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), SecretHash: hash[:]}}

	for _, tc := range []struct {
		name string
		file string
		// answer is the source's first answer: "" none yet, "none", or
		// "approved".
		answer string
		// jwt is a JWT's status; issuer the discovery's issuer, "" none.
		jwt    int
		issuer string
	}{
		{name: "every gateway restarted during a link cut", file: path, jwt: http.StatusServiceUnavailable},
		{name: "no file, every gateway restarted during a link cut", jwt: http.StatusServiceUnavailable},
		{name: "the cell holds none", file: path, answer: "none", jwt: http.StatusUnauthorized, issuer: "Helm Okta"},
		{name: "no file, the cell holds none", answer: "none", jwt: http.StatusUnauthorized},
		{name: "an approved version", file: path, answer: "approved", jwt: http.StatusUnauthorized, issuer: "Approved Okta"},
		{name: "no file, an approved version", answer: "approved", jwt: http.StatusUnauthorized, issuer: "Approved Okta"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &approvedSource{takes: true}
			cfg := config.Config{IdentityEnabled: true, IdentityFile: tc.file}
			opts := []api.ServerOption{api.WithCredentialAuthenticator(controlplane.PrincipalToken, tokenAuthenticator(lookup, logger))}
			opts = append(opts, wireIdentityFile(ctx, cfg, src, logger)...)
			server := api.NewServer(logger, nil, nil, nil, cfg, "pat-token", nil, opts...)
			sink := src.wired()
			if sink == nil || !sink.Waiting() {
				t.Fatal("the watcher was not handed to the service held")
			}
			switch tc.answer {
			case "none":
				sink.UsePathFile()
			case "approved":
				sink.UseApproved(approved, 1)
			}
			whoami := func(bearer string) int {
				req := httptest.NewRequest(http.MethodGet, "/v1/whoami", nil)
				req.Header.Set("Authorization", "Bearer "+bearer)
				rr := httptest.NewRecorder()
				server.Handler().ServeHTTP(rr, req)
				return rr.Code
			}
			if got := whoami("eyJh.eyJz.c2ln"); got != tc.jwt {
				t.Fatalf("a JWT = %d, want %d", got, tc.jwt)
			}
			if got := whoami("pat-token"); got != http.StatusOK {
				t.Fatalf("the operator token = %d, want 200", got)
			}
			if got := whoami(tok.Plaintext()); got != http.StatusOK {
				t.Fatalf("an API token = %d, want 200", got)
			}
			doc := discoveryOf(t, server)
			got := ""
			if len(doc.Issuers) > 0 {
				got = doc.Issuers[0].DisplayName
			}
			if got != tc.issuer {
				t.Fatalf("discovery issuer %q, want %q", got, tc.issuer)
			}
		})
	}

	// Any other node wires as before: no file, nothing; and the service is
	// never handed a watcher.
	src := &approvedSource{}
	if opts := wireIdentityFile(ctx, config.Config{IdentityEnabled: true}, src, logger); opts != nil || src.wired() != nil {
		t.Fatal("a node that takes no approved files was wired without a file")
	}
	opts := wireIdentityFile(ctx, config.Config{IdentityEnabled: true, IdentityFile: path}, src, logger)
	if opts == nil || src.wired() != nil {
		t.Fatal("a node that takes no approved files was held")
	}
}
