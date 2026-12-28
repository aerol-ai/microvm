package service

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/sandboxtoken"
	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aerol-ai/microvm/pkg/signedkey"
)

// flipSignature is raw with one bit of its signature flipped: the same
// key id and claims, a signature no key checks. (The first byte, not the
// last characters: an Ed25519 signature's last byte has its high bits
// clear, so overwriting the tail can leave the token unchanged.)
func flipSignature(t *testing.T, raw string) string {
	t.Helper()
	dot := strings.LastIndexByte(raw, '.')
	sig, err := base64.RawURLEncoding.Strict().DecodeString(raw[dot+1:])
	if err != nil {
		t.Fatal(err)
	}
	sig[0] ^= 0x01
	out := raw[:dot+1] + base64.RawURLEncoding.EncodeToString(sig)
	if out == raw {
		t.Fatal("setup: the flip left the token unchanged")
	}
	return out
}

func uncheckedCount() int64 {
	return mapCount(sandboxTokensUnchecked, identity.RecordRefusedNoKeys)
}

// A new remote cell's worker, before its mount holds the gateways' root,
// holds no gateway key. It could not check a token then, so a well-formed
// token with a gateway key id is sandboxtoken.ErrUnchecked (a 503 the
// client retries), counted as no_keys, never a bad signature. A token it
// can tell is bad with no key (malformed, or a key id no gateway may use)
// keeps its 401 reason. The gateway, which holds its keys, answers a bad
// signature as one throughout. Once the mount catches up, the worker's
// next check reads the entries by itself, the same good token checks, and
// a bad signature is a bad signature again.
func TestSandboxTokensBeforeTheRootAreRetryable(t *testing.T) {
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	rc.st.setGateways(gw)
	rc.workerRoots.set(func(f *rootConfigMap) { f.lag = true }) // the kubelet has not refreshed the worker's mount
	gw.gatewaySigningPass(context.Background())

	good, _, err := gw.gatewaySigner().Sign(tokenClaims())
	if err != nil {
		t.Fatal(err)
	}
	signWith := func(k sandboxtoken.Signer) string {
		t.Helper()
		raw, _, err := sandboxtoken.Sign(k, tokenClaims())
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	cases := []struct {
		name   string
		raw    string
		before error // on the worker, with no key
		after  error // on the worker once it holds the keys, and on the gateway throughout
	}{
		{"the gateway's token", good, sandboxtoken.ErrUnchecked, nil},
		{"a flipped signature", flipSignature(t, good), sandboxtoken.ErrUnchecked, sandboxtoken.ErrInvalidSignature},
		{"a gateway key id no gateway made", signWith(newOtherKey(signedkey.GatewayKeyIDBit | 9)), sandboxtoken.ErrUnchecked, sandboxtoken.ErrInvalidSignature},
		{"the data ring's key", signWith(rc.ring), sandboxtoken.ErrInvalidSignature, sandboxtoken.ErrInvalidSignature},
		{"a server key id", signWith(newOtherKey(secrets.ServerKeyIDBit | 3)), sandboxtoken.ErrInvalidSignature, sandboxtoken.ErrInvalidSignature},
		{"malformed", sandboxtoken.Prefix + "garbage", sandboxtoken.ErrMalformed, sandboxtoken.ErrMalformed},
	}
	is := func(err, want error) bool {
		if want == nil {
			return err == nil
		}
		return errors.Is(err, want)
	}
	wantUnchecked := int64(0)
	for _, tc := range cases {
		if tc.before == sandboxtoken.ErrUnchecked {
			wantUnchecked++
		}
	}

	start := uncheckedCount()
	for _, tc := range cases {
		if _, err := rc.worker.VerifySandboxToken(tc.raw); !is(err, tc.before) {
			t.Fatalf("before the root, on the worker, %s: err = %v, want %v", tc.name, err, tc.before)
		}
		if _, err := gw.VerifySandboxToken(tc.raw); !is(err, tc.after) {
			t.Fatalf("on the gateway, which holds its keys, %s: err = %v, want %v", tc.name, err, tc.after)
		}
	}
	if got := uncheckedCount() - start; got != wantUnchecked {
		t.Fatalf("no_keys counted %d times, want %d: once per token the worker could not check", got, wantUnchecked)
	}
	if !strings.Contains(sandboxtoken.ErrUnchecked.Error(), "no key") {
		t.Fatalf("the error does not say why: %q", sandboxtoken.ErrUnchecked)
	}

	// The kubelet's refresh. No refresh is forced: the worker's next miss
	// reads every source once the retry wait has passed, as it does live.
	rc.workerRoots.sync()
	m := rc.worker.gatewayMirror()
	m.mu.Lock()
	m.now = func() time.Time { return time.Now().Add(gatewayKeysRetryWait) }
	m.mu.Unlock()
	start = uncheckedCount()
	for _, tc := range cases {
		if _, err := rc.worker.VerifySandboxToken(tc.raw); !is(err, tc.after) {
			t.Fatalf("once the mount holds the root, %s: err = %v, want %v", tc.name, err, tc.after)
		}
	}
	if got := uncheckedCount() - start; got != 0 {
		t.Fatalf("no_keys counted %d times on a worker that holds its keys", got)
	}
}

// The first mint on a worker whose mount has just caught up: its last
// read, a moment ago, found no root, so the check of the gateway's token
// finds no key and reads again at once (as for a first state's new key),
// rather than refusing the mint until the retry wait ends.
func TestFirstMintAfterTheRootReadsAtOnce(t *testing.T) {
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	rc.st.setGateways(gw)
	rc.workerRoots.set(func(f *rootConfigMap) { f.lag = true })
	gw.gatewaySigningPass(context.Background())
	if _, err := rc.issue(); !errors.Is(err, ErrSandboxTokensUnavailable) {
		t.Fatalf("a mint with no root: %v, want the 503 of ErrSandboxTokensUnavailable", err)
	}
	rc.workerRoots.sync()
	tok, err := rc.issue()
	if err != nil {
		t.Fatalf("the mint right after the mount caught up: %v", err)
	}
	if _, err := rc.worker.VerifySandboxToken(tok.Token); err != nil {
		t.Fatalf("the minted token: %v", err)
	}
}

// A mirror that holds only keys of another use, or a token key that has
// ended, holds no key a token can be checked with: lookup says so. One
// live token key is enough for a miss to be a miss.
func TestGatewayMirrorLookupHeld(t *testing.T) {
	now := time.Now()
	m := &gatewayKeyMirror{now: func() time.Time { return now }, triedAt: now, keys: map[gatewayKeyRef]signedkey.Entry{}}
	live := newOtherKey(signedkey.GatewayKeyIDBit | 1)
	ended := newOtherKey(signedkey.GatewayKeyIDBit | 2)
	approval := newOtherKey(signedkey.GatewayKeyIDBit | 3)
	m.keys[gatewayKeyRef{use: signedkey.UseApproval, kid: approval.kid}] = signedkey.Entry{Use: signedkey.UseApproval, Public: approval.priv.Public()}
	m.keys[gatewayKeyRef{use: signedkey.UseSandboxToken, kid: ended.kid}] = signedkey.Entry{Use: signedkey.UseSandboxToken, Public: ended.priv.Public(), NotAfter: now.Add(-time.Minute)}
	for _, kid := range []uint32{approval.kid, ended.kid, live.kid} {
		if _, ok, held := m.lookup(kid); ok || held {
			t.Fatalf("kid %d with no live token key: ok %t held %t", kid, ok, held)
		}
	}
	m.keys[gatewayKeyRef{use: signedkey.UseSandboxToken, kid: live.kid}] = signedkey.Entry{Use: signedkey.UseSandboxToken, Public: live.priv.Public()}
	if pub, ok, held := m.lookup(live.kid); !ok || !held || !pub.Equal(live.priv.Public()) {
		t.Fatalf("the live key: ok %t held %t", ok, held)
	}
	if _, ok, held := m.lookup(ended.kid); ok || !held {
		t.Fatalf("an ended key beside a live one: ok %t held %t, want a miss under a held key", ok, held)
	}
}
