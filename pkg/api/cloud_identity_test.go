package api

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

func newIssuerServer(t *testing.T, issuer string, withCipher bool) http.Handler {
	t.Helper()
	h, _ := newIssuerServerWithStore(t, issuer, withCipher)
	return h
}

// newIssuerServerWithStore is newIssuerServer and the store it keeps the
// signing keys in.
func newIssuerServerWithStore(t *testing.T, issuer string, withCipher bool) (http.Handler, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	var cipher *secrets.Cipher
	if withCipher {
		if cipher, err = secrets.NewCipherRing([]secrets.RingKey{{ID: 0, Key: bytes.Repeat([]byte{3}, 32), Current: true}}); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Config{IdentityIssuerURL: issuer}
	svc := service.New(cfg, discardLogger(), st, nil, nil, nil, cipher, nil, nil)
	return NewServer(discardLogger(), svc, nil, nil, cfg, "pat-token", nil).Handler(), st
}

// Point 4: discovery and the JWKS are public (no credential), read-only, and
// hold public keys only. A single node lists its active key, then the next
// key, which signs nothing yet.
func TestIssuerDocumentsArePublic(t *testing.T) {
	h, st := newIssuerServerWithStore(t, "https://api.example.com", true)
	get := func(path string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
		return rr
	}
	rr := get(cloudidentity.DiscoveryPath)
	var doc map[string]any
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &doc) != nil || doc["jwks_uri"] != "https://api.example.com/.well-known/jwks.json" {
		t.Fatalf("discovery = %d %s", rr.Code, rr.Body.String())
	}
	if rr.Header().Get("Cache-Control") != identityDocumentMaxAge || rr.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("headers = %v", rr.Header())
	}
	rr = get(cloudidentity.JWKSPath)
	var jwks struct {
		Keys []map[string]any `json:"keys"`
	}
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &jwks) != nil || len(jwks.Keys) != 2 {
		t.Fatalf("jwks = %d %s", rr.Code, rr.Body.String())
	}
	set, err := st.ReadIdentityKeys(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	active, _ := set.Active()
	next, ok := set.Pending()
	if !ok || jwks.Keys[0]["kid"] != active.ID || jwks.Keys[1]["kid"] != next.ID {
		t.Fatalf("jwks kids = %v, %v; want the active key %s, then the next key %s", jwks.Keys[0]["kid"], jwks.Keys[1]["kid"], active.ID, next.ID)
	}
	for i, k := range jwks.Keys {
		for _, private := range []string{"d", "p", "q", "dp", "dq", "qi"} {
			if _, has := k[private]; has {
				t.Fatalf("JWKS key %d publishes private member %q", i, private)
			}
		}
	}
	// Read-only: no other method is served.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(method, cloudidentity.JWKSPath, strings.NewReader("{}")))
		if rr.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s jwks = %d, want 405", method, rr.Code)
		}
	}
}

func TestIssuerDocumentsOffAndUnavailable(t *testing.T) {
	off := newIssuerServer(t, "", true)
	for _, path := range []string{cloudidentity.DiscoveryPath, cloudidentity.JWKSPath} {
		rr := httptest.NewRecorder()
		off.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
		if rr.Code != http.StatusNotFound {
			t.Errorf("%s with identity off = %d, want 404", path, rr.Code)
		}
	}
	// No server key to seal a first key with: the JWKS says retry, and says
	// nothing about why.
	broken := newIssuerServer(t, "https://api.example.com", false)
	rr := httptest.NewRecorder()
	broken.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, cloudidentity.JWKSPath, nil))
	if rr.Code != http.StatusServiceUnavailable || rr.Header().Get("Retry-After") == "" || strings.Contains(rr.Body.String(), "server key") {
		t.Fatalf("unavailable jwks = %d %s", rr.Code, rr.Body.String())
	}
	if err := service.ErrIdentityDisabled; err == nil {
		t.Fatal("sentinel missing")
	}
}

// In a remote cell only a signer gateway is the issuer (its URL is the
// gateways'): a worker and a server answer both documents 404, as a node
// that is no issuer, and log nothing for it.
func TestIssuerDocumentsInARemoteCell(t *testing.T) {
	cipher, err := secrets.NewCipherRing([]secrets.RingKey{{ID: 0, Key: bytes.Repeat([]byte{3}, 32), Current: true}})
	if err != nil {
		t.Fatal(err)
	}
	for name, cfg := range map[string]config.Config{
		"worker": {EnableCluster: true, NodeRole: config.NodeRoleWorker, ClusterOrchestratorRemote: true},
		"server": {EnableCluster: true, NodeRole: config.NodeRoleServer, ClusterLinkListenAddr: "127.0.0.1:7443"},
	} {
		cfg.IdentityIssuerURL = "https://edge.example.com"
		var logs bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logs, nil))
		svc := service.New(cfg, logger, nil, nil, nil, nil, cipher, nil, nil)
		h := NewServer(logger, svc, nil, nil, cfg, "pat-token", nil).Handler()
		for _, path := range []string{cloudidentity.DiscoveryPath, cloudidentity.JWKSPath} {
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
			if rr.Code != http.StatusNotFound {
				t.Errorf("%s %s = %d %s", name, path, rr.Code, rr.Body.String())
			}
		}
		if strings.Contains(logs.String(), "JWKS unavailable") {
			t.Errorf("%s logged a JWKS fetch: %s", name, logs.String())
		}
	}
}
