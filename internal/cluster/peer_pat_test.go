package cluster

import (
	"context"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// linkHostFor is the host part of linkInternalURL(id).
func linkHostFor(id string) string { return hex.EncodeToString([]byte(id)) + linkHostSuffix }

// TestSetPeerPAT: the PAT goes on a peer call as its bearer, except to a
// link address, a node in the customer's network (BYOC M1 review N2).
func TestSetPeerPAT(t *testing.T) {
	for _, tc := range []struct {
		url, pat, want string
	}{
		{"https://10.0.0.7:7002/internal/x", "operator-pat", "Bearer operator-pat"},
		{linkInternalURL("w-1") + "/internal/x", "operator-pat", ""},
		{"http://" + linkHostFor("w-1") + ":21212/internal/x", "operator-pat", ""},
		{"https://10.0.0.7:7002/internal/x", "", ""},
	} {
		req, err := http.NewRequest(http.MethodGet, tc.url, nil)
		if err != nil {
			t.Fatal(err)
		}
		setPeerPAT(req, tc.pat)
		if got := req.Header.Get("Authorization"); got != tc.want {
			t.Errorf("%s with pat %q: Authorization = %q, want %q", tc.url, tc.pat, got, tc.want)
		}
	}
	setPeerPAT(nil, "operator-pat") // no request: no panic
}

// TestPeerPATOnlyThroughOneHelper walks this package's code: only
// setPeerPAT may build a bearer, so no new peer call can send the PAT to a
// remote node by setting the header itself (BYOC M1 review N2).
func TestPeerPATOnlyThroughOneHelper(t *testing.T) {
	bearer := regexp.MustCompile(`"Bearer "\s*\+`)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	walked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		walked++
		for i, line := range strings.Split(string(raw), "\n") {
			if bearer.MatchString(line) && !(f == "peer_cert_auth.go" && strings.Contains(line, `"Bearer "+pat)`)) {
				t.Errorf("%s:%d builds a bearer itself; use setPeerPAT: %s", f, i+1, strings.TrimSpace(line))
			}
		}
	}
	if walked < 100 {
		t.Fatalf("walked %d files: not this package's folder", walked)
	}
}

// TestUpgradePrepareSendsNoPATToARemoteNode drives one real call site
// end to end: the upgrade pre-step to a node at a link address arrives
// with the node cert's identity alone, and to a flat node with the PAT.
func TestUpgradePrepareSendsNoPATToARemoteNode(t *testing.T) {
	seen := make(chan string, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	// Every host dials the test server, as the link's dial hook would.
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}}}
	for _, tc := range []struct{ base, want string }{
		{"http://" + linkHostFor("w-1") + ":443", ""},
		{"http://10.0.0.7:7002", "Bearer operator-pat"},
	} {
		_, _ = upgradePrepareOnPeer(context.Background(), client, "operator-pat", "orch-1", tc.base, &upgradewire.UpgradePrepareRequest{})
		if got := <-seen; got != tc.want {
			t.Fatalf("%s: Authorization = %q, want %q", tc.base, got, tc.want)
		}
	}
}
