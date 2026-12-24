package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The catch-up on a forwarded token miss (#2025), from the request's side:
// who counts as a peer's forward, and the real chain on a cluster node.

// TestPeerForwarded: only a call the internal listener took from a live
// peer, whose verified certificate names that same peer, and that carries
// the forward marker, may start a catch-up.
func TestPeerForwarded(t *testing.T) {
	for _, tc := range []struct {
		name      string
		internal  string // the peer the internal listener vouched for
		cert      string // the verified mTLS peer
		forwarded bool
		want      bool
	}{
		{"a peer's forward on the internal listener", "peer-test", "peer-test", true, true},
		{"the peer calling for itself", "peer-test", "peer-test", false, false},
		{"the marker on another listener, with a peer certificate", "", "peer-test", true, false},
		{"the marker from a caller with no certificate", "", "", true, false},
		{"the listener vouched for another node", "peer-other", "peer-test", true, false},
		{"the listener's mark with no verified certificate", "peer-test", "", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", nil)
			if tc.cert != "" {
				r.TLS = peerTLS(tc.cert)
			}
			if tc.forwarded {
				r.Header.Set(cluster.HeaderForwarded, "1")
			}
			if tc.internal != "" {
				r = r.WithContext(cluster.ContextWithInternalPeer(r.Context(), tc.internal))
			}
			if got := PeerForwarded(r); got != tc.want {
				t.Fatalf("PeerForwarded = %v, want %v", got, tc.want)
			}
		})
	}
}

// listFeed is a server tier that holds a token list and serves the mirror
// feed from it, counting the delta polls. Version n is the n-th record.
type listFeed struct {
	mu    sync.Mutex
	recs  []identity.TokenRecord
	polls atomic.Int64
}

func (f *listFeed) add(rec identity.TokenRecord) {
	f.mu.Lock()
	f.recs = append(f.recs, rec)
	f.mu.Unlock()
}

func (f *listFeed) FetchTokenChanges(_ context.Context, since uint64) ([]byte, error) {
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

func (f *listFeed) FetchTokenPage(context.Context, string, int) ([]byte, error) {
	return json.Marshal(identity.TokenPage{Tokens: []identity.TokenRecord{}})
}

func newListToken(t *testing.T, team string) (string, identity.TokenRecord) {
	t.Helper()
	tok, err := identitywire.NewAPIToken(nil)
	if err != nil {
		t.Fatal(err)
	}
	hash := tok.SecretHash()
	return tok.Plaintext(), identity.TokenRecord{ID: tok.ID, Name: "ci", Role: controlplane.RoleRunner,
		OwnerRef: identity.OwnerRefForTeam(team), CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), SecretHash: hash[:]}
}

// TestForwardedTokenMissCatchesUpThroughTheServer is the #2025 case on a
// worker: a token made after the worker's last poll. A caller that sends
// it here directly gets the 401 it always got, and makes no poll, even
// with the forward marker. The same token forwarded by a live peer over
// the internal listener is taken after one poll.
func TestForwardedTokenMissCatchesUpThroughTheServer(t *testing.T) {
	feed := &listFeed{}
	m := identity.NewTokenMirror(feed, identity.MirrorConfig{})
	if err := m.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	bearer, rec := newListToken(t, "payments")
	feed.add(rec) // made on the server tier after the worker's last poll

	cfg := config.Config{EnableCluster: true, IdentityEnabled: true, PATToken: "pat-token"}
	svc := service.New(cfg, discardLogger(), nil, nil, nil, nil, nil, nil, nil)
	svc.AttachCluster(&apiLivePeerCluster{Noop: cluster.NewNoop("node-a", "http://node-a", "")})
	h := NewServer(discardLogger(), svc, nil, nil, cfg, "pat-token", nil,
		WithCredentialAuthenticator(controlplane.PrincipalToken,
			identity.NewTokenAuthenticator(m, discardLogger()).CatchUpOnForward(PeerForwarded))).Handler()

	send := func(peer, internal, forwarded bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/v1/whoami", nil)
		req.RemoteAddr = "203.0.113.7:4000"
		req.Header.Set("Authorization", "Bearer "+bearer)
		if peer {
			req.TLS = peerTLS("peer-test")
		}
		if forwarded {
			req.Header.Set(cluster.HeaderForwarded, "1")
		}
		if internal {
			req = req.WithContext(cluster.ContextWithInternalPeer(req.Context(), "peer-test"))
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	for _, tc := range []struct {
		name                     string
		peer, internal, forwards bool
		code                     int
	}{
		{"direct, no marker", false, false, false, http.StatusUnauthorized},
		{"direct, with the marker", false, false, true, http.StatusForbidden},
		{"a peer calling for itself", true, true, false, http.StatusUnauthorized},
	} {
		polls := feed.polls.Load()
		if got := send(tc.peer, tc.internal, tc.forwards); got.Code != tc.code {
			t.Fatalf("%s: %d %s, want %d", tc.name, got.Code, got.Body.String(), tc.code)
		}
		if feed.polls.Load() != polls {
			t.Fatalf("%s: polled the server tier", tc.name)
		}
	}

	polls := feed.polls.Load()
	got := send(true, true, true)
	var who models.WhoAmI
	_ = json.Unmarshal(got.Body.Bytes(), &who)
	if got.Code != http.StatusOK || who.Principal.ID != rec.ID || who.Team != "payments" {
		t.Fatalf("a peer's forward: %d %s", got.Code, got.Body.String())
	}
	if n := feed.polls.Load() - polls; n != 1 {
		t.Fatalf("server-tier polls = %d, want 1", n)
	}
	// The copy has it now: the next direct call is taken, with no poll.
	polls = feed.polls.Load()
	if got := send(false, false, false); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), rec.ID) {
		t.Fatalf("after the catch-up: %d %s", got.Code, got.Body.String())
	}
	if feed.polls.Load() != polls {
		t.Fatal("a hit polled the server tier")
	}
}
