package daemon

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// wiringFeed is a server tier with one list of tokens; version n is the
// n-th record. It counts the delta polls.
type wiringFeed struct {
	mu    sync.Mutex
	recs  []identity.TokenRecord
	polls atomic.Int64
}

func (f *wiringFeed) FetchTokenChanges(_ context.Context, since uint64) ([]byte, error) {
	f.polls.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	last := uint64(len(f.recs))
	if since >= last {
		return nil, identity.ErrTokensUnchanged
	}
	resp := identity.TokenChanges{Changes: []identity.TokenChange{}, Next: last}
	for i := since; i < last; i++ {
		rec := f.recs[i]
		rec.Version = i + 1
		resp.Changes = append(resp.Changes, identity.TokenChange{Index: i + 1, ID: rec.ID, Token: &rec})
	}
	return json.Marshal(resp)
}

func (f *wiringFeed) FetchTokenPage(context.Context, string, int) ([]byte, error) {
	return json.Marshal(identity.TokenPage{Tokens: []identity.TokenRecord{}})
}

// TestTokenAuthenticatorCatchesUpOnAPeerForward pins the daemon's token
// check to the #2025 catch-up: a token made after a worker's last poll is
// refused, with no poll, on every call that is not a live peer's forward,
// and taken after one poll when a live peer forwards it over the internal
// listener. A daemon that dropped CatchUpOnForward(api.PeerForwarded)
// refuses the forward; one that wired a weaker check polls for a call it
// should refuse.
func TestTokenAuthenticatorCatchesUpOnAPeerForward(t *testing.T) {
	feed := &wiringFeed{}
	m := identity.NewTokenMirror(feed, identity.MirrorConfig{})
	if err := m.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	tok, err := identitywire.NewAPIToken(nil)
	if err != nil {
		t.Fatal(err)
	}
	hash := tok.SecretHash()
	rec := identity.TokenRecord{ID: tok.ID, Name: "ci", Role: controlplane.RoleRunner,
		OwnerRef: identity.OwnerRefForTeam("payments"), CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), SecretHash: hash[:]}
	feed.mu.Lock()
	feed.recs = append(feed.recs, rec) // made after the worker's last poll
	feed.mu.Unlock()

	a := tokenAuthenticator(m, slog.New(slog.NewTextHandler(io.Discard, nil)))
	type call struct {
		internal  string // the peer the internal listener vouched for
		cert      string // the verified mTLS peer
		bareTLS   bool   // TLS with no client certificate, as any HTTPS caller has
		forwarded bool   // the forward marker
	}
	request := func(c call) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
		r = r.WithContext(controlplane.ContextWithRoutePermission(r.Context(), controlplane.PermSandboxWrite))
		if c.bareTLS {
			r.TLS = &tls.ConnectionState{}
		}
		if c.cert != "" {
			cert := &x509.Certificate{DNSNames: []string{"node:" + c.cert}}
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
		}
		if c.forwarded {
			r.Header.Set(cluster.HeaderForwarded, "1")
		}
		if c.internal != "" {
			r = r.WithContext(cluster.ContextWithInternalPeer(r.Context(), c.internal))
		}
		return r
	}

	// Not a live peer's forward: each is refused as unknown and asks the
	// server tier nothing. The same rows as TestPeerForwarded (pkg/api), so
	// a check weaker than PeerForwarded (the marker alone, or any TLS)
	// fails here.
	for _, tc := range []struct {
		name string
		call call
	}{
		{"a direct call", call{}},
		{"the marker from a caller with no certificate", call{forwarded: true}},
		{"TLS with no client certificate, with the marker", call{bareTLS: true, forwarded: true}},
		{"a peer certificate and the marker, not on the internal listener", call{cert: "peer-test", forwarded: true}},
		{"the peer calling for itself (no marker)", call{internal: "peer-test", cert: "peer-test"}},
		{"the listener vouched for another node than the certificate", call{internal: "peer-other", cert: "peer-test", forwarded: true}},
		{"the listener's mark and the marker, no verified certificate", call{internal: "peer-test", forwarded: true}},
	} {
		polls := feed.polls.Load()
		_, matched, err := a.Authenticate(request(tc.call), tok.Plaintext())
		var ce *controlplane.CredentialError
		if !matched || !errors.As(err, &ce) || ce.Reason != controlplane.RejectUnknownOrRevoked {
			t.Fatalf("%s: matched=%v err=%v, want the unknown-token refusal", tc.name, matched, err)
		}
		if feed.polls.Load() != polls {
			t.Fatalf("%s: polled the server tier", tc.name)
		}
	}

	polls := feed.polls.Load()
	access, _, err := a.Authenticate(request(call{internal: "peer-test", cert: "peer-test", forwarded: true}), tok.Plaintext())
	if err != nil || access.Principal.ID != rec.ID {
		t.Fatalf("a peer's forward: access=%+v err=%v, want the token taken after a catch-up", access, err)
	}
	if n := feed.polls.Load() - polls; n != 1 {
		t.Fatalf("server-tier polls = %d, want 1", n)
	}
}
