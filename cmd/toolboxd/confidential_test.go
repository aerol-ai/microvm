package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/cmd/toolboxd/sandboxenv"
	"github.com/aerol-ai/microvm/pkg/attestbox"
	"github.com/aerol-ai/microvm/pkg/nsm"
)

// withProfile runs the agent as a confidential guest of profile.
func withProfile(t *testing.T, profile string) {
	t.Helper()
	prev := toolboxProfile
	toolboxProfile = profile
	t.Cleanup(func() { toolboxProfile = prev })
}

// fakeNSM answers an attestation with the nonce and the key it carried,
// so a test can seal to that key.
type fakeNSM struct {
	nonce, pub []byte
	err        error
}

func withFakeNSM(t *testing.T) *fakeNSM {
	t.Helper()
	f := &fakeNSM{}
	prevNSM, prevKey, prevKeys := nsmAttest, newRSAKey, pendingKeys
	nsmAttest = func(nonce, pub []byte) ([]byte, error) {
		f.nonce, f.pub = nonce, pub
		if f.err != nil {
			return nil, f.err
		}
		return append([]byte("nsm answer for "), nonce...), nil
	}
	newRSAKey = func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, attestKeyBits) }
	pendingKeys = &attestKeys{keys: map[string]attestKey{}}
	t.Cleanup(func() { nsmAttest, newRSAKey, pendingKeys = prevNSM, prevKey, prevKeys })
	return f
}

func post(h http.Handler, path, body string) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
	return rr
}

// attest asks the agent for a document and returns its key id and the
// key the fake NSM saw.
func attest(t *testing.T, h http.Handler, f *fakeNSM, nonce string) (string, any) {
	t.Helper()
	rr := post(h, attestPath, `{"nonce":"`+base64.StdEncoding.EncodeToString([]byte(nonce))+`"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("attest = %d %s", rr.Code, rr.Body)
	}
	var got struct {
		Document string `json:"document"`
		KeyID    string `json:"key_id"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	doc, _ := base64.StdEncoding.DecodeString(got.Document)
	if string(doc) != "nsm answer for "+nonce || string(f.nonce) != nonce || got.KeyID == "" {
		t.Fatalf("attest answered %+v", got)
	}
	pub, err := x509.ParsePKIXPublicKey(f.pub)
	if err != nil {
		t.Fatal(err)
	}
	return got.KeyID, pub
}

func sealFor(t *testing.T, f *fakeNSM, secret string) string {
	t.Helper()
	box, err := attestbox.Seal(rand.Reader, f.pub, []byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(box)
}

// The attested refresh: a document on the caller's nonce with a key made
// for it, then the token sealed to that key, opened and written where the
// cloud SDKs read it. The key works once.
func TestConfidentialTokenRefresh(t *testing.T) {
	withProfile(t, profileSealed)
	dir := withIdentityTokenDir(t)
	f := withFakeNSM(t)
	h := authedRoutes(newDaytonaTestServer(t))
	kid, _ := attest(t, h, f, "nonce-1")
	body := `{"key_id":"` + kid + `","sealed":"` + sealFor(t, f, testJWT) + `"}`
	if rr := post(h, sealedTokenPath, body); rr.Code != http.StatusNoContent {
		t.Fatalf("sealed token = %d %s", rr.Code, rr.Body)
	}
	if got, err := os.ReadFile(filepath.Join(dir, identityTokenName)); err != nil || string(got) != testJWT {
		t.Fatalf("token file = %q %v", got, err)
	}
	if rr := post(h, sealedTokenPath, body); rr.Code != http.StatusConflict {
		t.Fatalf("the same key twice = %d", rr.Code)
	}
}

// What the two routes refuse.
func TestConfidentialTokenRefreshRefuses(t *testing.T) {
	withIdentityTokenDir(t)
	h := authedRoutes(newDaytonaTestServer(t))
	t.Run("not confidential", func(t *testing.T) {
		withProfile(t, "")
		withFakeNSM(t)
		for _, p := range []string{attestPath, sealedTokenPath} {
			if rr := post(h, p, `{}`); rr.Code != http.StatusConflict {
				t.Errorf("%s = %d", p, rr.Code)
			}
		}
	})
	withProfile(t, profileOpen)
	for name, tc := range map[string]struct {
		body string
		want int
	}{
		"not JSON":        {`nonce`, http.StatusBadRequest},
		"no nonce":        {`{"nonce":""}`, http.StatusBadRequest},
		"not base64":      {`{"nonce":"!!"}`, http.StatusBadRequest},
		"a nonce too big": {`{"nonce":"` + base64.StdEncoding.EncodeToString(make([]byte, maxNonce+1)) + `"}`, http.StatusBadRequest},
	} {
		withFakeNSM(t)
		if rr := post(h, attestPath, tc.body); rr.Code != tc.want {
			t.Errorf("attest, %s = %d, want %d", name, rr.Code, tc.want)
		}
	}
	nonce := `{"nonce":"bm9uY2U="}`
	f := withFakeNSM(t)
	for _, p := range []string{attestPath, sealedTokenPath} {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, p, strings.NewReader(nonce))
		req.Header.Set("Authorization", "Bearer nope")
		if h.ServeHTTP(rr, req); rr.Code != http.StatusUnauthorized {
			t.Errorf("%s with another token = %d", p, rr.Code)
		}
	}
	f.err = nsm.ErrUnavailable
	if rr := post(h, attestPath, nonce); rr.Code != http.StatusNotImplemented {
		t.Errorf("no NSM = %d", rr.Code)
	}
	f.err = errors.New("ioctl: EIO")
	if rr := post(h, attestPath, nonce); rr.Code != http.StatusBadGateway {
		t.Errorf("NSM failed = %d", rr.Code)
	}
	newRSAKey = func() (*rsa.PrivateKey, error) { return nil, errors.New("no entropy") }
	if rr := post(h, attestPath, nonce); rr.Code != http.StatusInternalServerError {
		t.Errorf("no key = %d", rr.Code)
	}

	f = withFakeNSM(t)
	kid, _ := attest(t, h, f, "n")
	other := withFakeNSM(t)
	attest(t, h, other, "m")
	for name, tc := range map[string]struct {
		body string
		want int
	}{
		"not JSON":          {`sealed`, http.StatusBadRequest},
		"not base64":        {`{"key_id":"` + kid + `","sealed":"!!"}`, http.StatusBadRequest},
		"an unknown key":    {`{"key_id":"nope","sealed":"` + sealFor(t, f, testJWT) + `"}`, http.StatusConflict},
		"sealed to another": {`{"key_id":"` + kid + `","sealed":"` + sealFor(t, other, testJWT) + `"}`, http.StatusConflict},
	} {
		if rr := post(h, sealedTokenPath, tc.body); rr.Code != tc.want {
			t.Errorf("sealed token, %s = %d, want %d", name, rr.Code, tc.want)
		}
	}
}

// A sealed box that opens but holds no JWT, or a box for the right key
// that does not open, writes nothing.
func TestConfidentialSealedTokenContent(t *testing.T) {
	withProfile(t, profileSealed)
	dir := withIdentityTokenDir(t)
	h := authedRoutes(newDaytonaTestServer(t))
	f := withFakeNSM(t)
	kid, _ := attest(t, h, f, "n")
	if rr := post(h, sealedTokenPath, `{"key_id":"`+kid+`","sealed":"`+sealFor(t, f, "not a jwt")+`"}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("not a JWT = %d", rr.Code)
	}
	kid, _ = attest(t, h, f, "n")
	if rr := post(h, sealedTokenPath, `{"key_id":"`+kid+`","sealed":"QUIwMQ=="}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("a broken box = %d", rr.Code)
	}
	if _, err := os.Stat(filepath.Join(dir, identityTokenName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused token was written: %v", err)
	}
	// A token folder that cannot be made: the agent says so, and the
	// answer holds no token.
	blocker := filepath.Join(t.TempDir(), "a file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	identityTokenDir = filepath.Join(blocker, "identity")
	kid, _ = attest(t, h, f, "n")
	rr := post(h, sealedTokenPath, `{"key_id":"`+kid+`","sealed":"`+sealFor(t, f, testJWT)+`"}`)
	if rr.Code != http.StatusInternalServerError || strings.Contains(rr.Body.String(), testJWT) {
		t.Fatalf("a token folder that cannot be made = %d %s", rr.Code, rr.Body)
	}
}

// The agent's own key generator makes keys of attestKeyBits.
func TestNewRSAKey(t *testing.T) {
	k, err := newRSAKey()
	if err != nil || k.N.BitLen() != attestKeyBits {
		t.Fatalf("newRSAKey = %v bits, %v", k.N.BitLen(), err)
	}
}

// Keys wait two minutes at most, four at a time, and expired ones go.
func TestAttestKeys(t *testing.T) {
	now := time.Unix(1000, 0)
	prev := attestNow
	attestNow = func() time.Time { return now }
	t.Cleanup(func() { attestNow = prev })
	k := &attestKeys{keys: map[string]attestKey{}}
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	for _, id := range []string{"a", "b", "c", "d", "e"} {
		k.put(id, key)
		now = now.Add(time.Second)
	}
	if _, ok := k.take("a"); ok || len(k.keys) != 4 {
		t.Fatalf("the oldest key stayed: %d keys", len(k.keys))
	}
	now = now.Add(attestKeyTTL)
	if _, ok := k.take("e"); ok {
		t.Fatal("an expired key was taken")
	}
	k.put("f", key)
	if len(k.keys) != 1 {
		t.Fatalf("expired keys stayed: %d", len(k.keys))
	}
	if got, ok := k.take("f"); !ok || got != key {
		t.Fatal("a waiting key was not taken")
	}
}

// A sealed agent serves only what the sandbox needs to be reached and to
// get its token; an open one serves everything but the plaintext token,
// which no confidential guest takes.
func TestSealedProfileRoutes(t *testing.T) {
	withIdentityTokenDir(t)
	h := authedRoutes(newDaytonaTestServer(t))
	refused := []struct{ method, path string }{
		{http.MethodPost, "/process/execute"},
		{http.MethodGet, "/process/exec/stream"},
		{http.MethodPost, "/process/code-run"},
		{http.MethodPost, "/process/interpreter/execute"},
		{http.MethodPost, "/process/session"},
		{http.MethodGet, "/files"},
		{http.MethodGet, "/files/download"},
		{http.MethodPost, "/files/upload"},
		{http.MethodGet, "/files/watch"},
		{http.MethodGet, "/sessions"},
		{http.MethodPost, "/git/clone"},
		{http.MethodPost, "/envd/process.Process/Start"},
		{http.MethodGet, "/process/pty"},
		{http.MethodPut, "/admin/identity/token"},
	}
	withProfile(t, profileSealed)
	for _, r := range refused {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(r.method, r.path, strings.NewReader(`{}`)))
		if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "sealed") {
			t.Errorf("sealed %s %s = %d %s", r.method, r.path, rr.Code, rr.Body)
		}
	}
	for _, r := range []struct{ method, path string }{
		{http.MethodGet, "/health"}, {http.MethodGet, "/version"}, {http.MethodGet, "/"}, {http.MethodGet, "/clone-generation"},
	} {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(r.method, r.path, nil))
		if rr.Code != http.StatusOK {
			t.Errorf("sealed %s %s = %d", r.method, r.path, rr.Code)
		}
	}
	// The proxy, the allowed ports and the two attested routes are served.
	for _, r := range []struct{ method, path string }{
		{http.MethodGet, "/proxy/8080/"}, {http.MethodPost, "/admin/allowed-ports"},
		{http.MethodPost, attestPath}, {http.MethodPost, sealedTokenPath},
	} {
		if !sealedRoute(httptest.NewRequest(r.method, r.path, nil)) {
			t.Errorf("sealed %s %s is not served", r.method, r.path)
		}
	}
	// Open: commands run, the plaintext token is still refused.
	withProfile(t, profileOpen)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodPut, "/admin/identity/token", strings.NewReader(`{"token":"`+testJWT+`"}`)))
	if rr.Code != http.StatusForbidden {
		t.Errorf("open: plaintext token = %d", rr.Code)
	}
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/files?path=/", nil))
	if rr.Code == http.StatusForbidden {
		t.Errorf("open: files refused")
	}
}

// A confidential guest's agent takes no env from the host; an empty push
// changes nothing and is fine.
func TestConfidentialAgentRefusesHostEnv(t *testing.T) {
	withProfile(t, profileOpen)
	h := newQuiesceHandler(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil)
	h.env = &sandboxenv.Store{}
	if err := h.OnSetEnv(context.Background(), json.RawMessage(`{"env":{"K":"v"}}`)); err == nil || !strings.Contains(err.Error(), "confidential") {
		t.Fatalf("OnSetEnv = %v", err)
	}
	if err := h.OnSetEnv(context.Background(), json.RawMessage(`{"env":{}}`)); err != nil {
		t.Fatalf("an empty env = %v", err)
	}
}
