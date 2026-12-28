package ingressproxy

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/sandboxtoken"
)

// pendingKeys is a node that may hold no key yet, as a new remote cell's
// worker before its mount holds the gateways' root: with no key, a token
// it cannot tell is bad is sandboxtoken.ErrUnchecked, as the service
// answers (VerifySandboxToken).
type pendingKeys struct {
	testKeys
	held atomic.Bool
}

func (k *pendingKeys) SandboxTokenVerifyKey(id uint32) (ed25519.PublicKey, bool) {
	if !k.held.Load() {
		return nil, false
	}
	return k.testKeys.SandboxTokenVerifyKey(id)
}

func (k *pendingKeys) VerifySandboxToken(raw string) (sandboxtoken.Claims, error) {
	c, err := sandboxtoken.Verify(k, raw, time.Now(), 24*time.Hour)
	if errors.Is(err, sandboxtoken.ErrInvalidSignature) && !k.held.Load() {
		return sandboxtoken.Claims{}, sandboxtoken.ErrUnchecked
	}
	return c, err
}

// A token-gated port on a node with no key to check a token with answers
// 503 with Retry-After, sets no cookie and wakes nothing: the token may be
// good, so the visitor's client tries again. A token the node can tell is
// bad keeps its 401. Of several cookies, one the node could not check
// outranks the others' refusals, since it may be the one that covers the
// request. Once the node holds the key, the same token gets in, and a
// flipped signature is a 401 invalid_signature.
func TestTokenGateUncheckedIsRetryable(t *testing.T) {
	keys := &pendingKeys{testKeys: newTestKeys()}
	up := &gateUpstream{}
	ts := up.server(t)
	res := &fakeResolver{target: ts.URL, started: true, gated: true}
	h := gatedHandler(res, keys, nil)
	good := keys.token(t, "sb1", 8080, "", time.Hour)
	dot := strings.LastIndexByte(good, '.')
	sig, err := base64.RawURLEncoding.Strict().DecodeString(good[dot+1:])
	if err != nil {
		t.Fatal(err)
	}
	sig[0] ^= 0x01
	flipped := good[:dot+1] + base64.RawURLEncoding.EncodeToString(sig)
	malformed := sandboxtoken.Prefix + "x"
	cookie := func(raws ...string) string {
		parts := make([]string, len(raws))
		for i, raw := range raws {
			parts[i] = TokenCookieName + "=" + raw
		}
		return strings.Join(parts, "; ")
	}

	before := []struct {
		name, target, cookie string
		status               int
		says                 string
	}{
		{"?token= with the good token", "/app?token=" + good, "", http.StatusServiceUnavailable, "retry"},
		{"?token= with a flipped signature", "/app?token=" + flipped, "", http.StatusServiceUnavailable, "retry"},
		{"?token= malformed", "/app?token=" + malformed, "", http.StatusUnauthorized, "malformed"},
		{"the good cookie", "/app", cookie(good), http.StatusServiceUnavailable, "retry"},
		{"an unchecked cookie, then a malformed one", "/app", cookie(good, malformed), http.StatusServiceUnavailable, "retry"},
		{"a malformed cookie, then an unchecked one", "/app", cookie(malformed, good), http.StatusServiceUnavailable, "retry"},
		{"a malformed cookie", "/app", cookie(malformed), http.StatusUnauthorized, "malformed"},
	}
	for _, tc := range before {
		rr := gateDo(h, http.MethodGet, PathPrefix+"/sb1/8080"+tc.target, tc.cookie)
		if rr.Code != tc.status || !strings.Contains(rr.Body.String(), tc.says) {
			t.Fatalf("no key, %s: %d %s, want %d saying %q", tc.name, rr.Code, rr.Body.String(), tc.status, tc.says)
		}
		if tc.status == http.StatusServiceUnavailable && rr.Header().Get("Retry-After") != tokenUncheckedRetryAfter {
			t.Fatalf("no key, %s: Retry-After %q", tc.name, rr.Header().Get("Retry-After"))
		}
		if rr.Header().Get("Set-Cookie") != "" || strings.Contains(rr.Body.String(), good) {
			t.Fatalf("no key, %s: the refusal set a cookie or echoed the token", tc.name)
		}
	}
	if up.calls != 0 || res.callCnt != 0 {
		t.Fatalf("a token the node could not check reached the app (%d) or the wake path (%d)", up.calls, res.callCnt)
	}

	keys.held.Store(true) // the root reached the node's mount
	if rr := gateDo(h, http.MethodGet, PathPrefix+"/sb1/8080/app?token="+good, ""); rr.Code != http.StatusFound || rr.Header().Get("Set-Cookie") == "" {
		t.Fatalf("the same token once the node holds the key: %d %s", rr.Code, rr.Body.String())
	}
	if rr := gateDo(h, http.MethodGet, PathPrefix+"/sb1/8080/app", cookie(good)); rr.Code != http.StatusOK || up.calls != 1 {
		t.Fatalf("the same cookie once the node holds the key: %d %s", rr.Code, rr.Body.String())
	}
	for _, tc := range []struct{ name, target, cookie, says string }{
		{"?token=", "/app?token=" + flipped, "", "invalid_signature"},
		{"the cookie", "/app", cookie(flipped), "invalid_signature"},
		{"the cookie beside a malformed one", "/app", cookie(flipped, malformed), "malformed"},
	} {
		rr := gateDo(h, http.MethodGet, PathPrefix+"/sb1/8080"+tc.target, tc.cookie)
		if rr.Code != http.StatusUnauthorized || !strings.Contains(rr.Body.String(), tc.says) {
			t.Fatalf("a flipped signature as %s with the key held: %d %s, want 401 %s", tc.name, rr.Code, rr.Body.String(), tc.says)
		}
	}
}
